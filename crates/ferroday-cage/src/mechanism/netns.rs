//! Work done inside a sandbox's network namespace, on a helper process, for a
//! caller whose own threads never change namespace.
//!
//! The shape is dictated by a kernel rule. `setns` to a network namespace
//! demands `CAP_SYS_ADMIN` in the caller's *own* user namespace as well as the
//! target's, so no thread of an unprivileged caller can join the sandbox's
//! network namespace directly; owning it is not enough. Entering the sandbox's
//! *user* namespace first acquires those capabilities (the caller's user created
//! it, which is exactly what that entry requires), but the kernel refuses
//! user-namespace entry to any multithreaded process. A freshly forked child is
//! single-threaded by construction, so a helper forks, joins the user namespace
//! and then the network namespace, does its work, and hands one descriptor back
//! over a socket pair before it exits.
//!
//! Everything the helper opens after joining belongs to the sandbox's network
//! namespace: a socket is created in the namespace of the process creating it,
//! the tun clone device captures its namespace at open, and `/proc/sys/net`
//! resolves against the opener's namespace. The descriptor keeps that
//! namespace once the helper has gone.
//!
//! Two callers share the helper: the network stack's tap
//! (`netstack::tap::create`), and [`listen`], the listener
//! [`Pending::listen`](crate::Pending::listen) hands a caller.
//!
//! The fork may happen while other caller threads hold locks, so the helper
//! runs under the constraints [`child`](super::postfork::child) documents: everything it
//! needs is marshaled before the fork, and it allocates nothing, takes no
//! lock, and never panics. A failure travels back as one outcome record naming
//! the step in the caller's own vocabulary, and the caller turns it into its
//! typed error.

pub(crate) use super::postfork::netns::raise_interface;
#[cfg(feature = "netstack")]
pub(crate) use super::postfork::netns::{IfreqFlags, RaiseStep, socket_for};

use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType};

use super::channel;
use super::frame::{self, RECORD_DONE, RECORD_LEN};
use super::postfork::netns::{helper, make_listener};
use super::postfork::process::Forked;
use super::sys::{self, PidfdFork};
use crate::wire::wire_enum;

/// The sandbox's user and network namespaces, opened for a helper to join.
///
/// The user namespace is joined first, for the capabilities the network
/// namespace's join demands; the network namespace is where the helper works.
pub(crate) struct Namespaces {
    /// The sandbox's user namespace.
    pub(super) user: OwnedFd,
    /// The sandbox's network namespace.
    pub(super) net: OwnedFd,
}

impl Namespaces {
    /// Opens the namespaces of the process `pid` names, through
    /// `/proc/<pid>/ns`, holding the pid to the process `pidfd` refers to.
    ///
    /// `pid` is a pending launch's supervisor, and the pending handle holds its
    /// pidfd but does not reap it. With a PID namespace the init's parent is
    /// the launch stage, which exits, and the init is reaped by whatever reaper
    /// it was reparented to, so an init killed from outside leaves its pid free
    /// for the next process to take. The pidfd is asked after the files are
    /// opened: a supervisor that has not exited by then was alive when they
    /// were, and a live process's pid names it, so they are its namespaces.
    /// One that has exited is refused with `ESRCH`. A failure names what was
    /// being opened, as a phrase that completes "while".
    pub(crate) fn of(pid: u32, pidfd: BorrowedFd<'_>) -> Result<Namespaces, (&'static str, Errno)> {
        let open = |kind: &str| {
            rustix::fs::open(
                format!("/proc/{pid}/ns/{kind}"),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        };
        let mut net =
            open("net").map_err(|errno| ("opening the sandbox's network namespace", errno))?;
        let mut user =
            open("user").map_err(|errno| ("opening the sandbox's user namespace", errno))?;
        if super::has_exited(pidfd) {
            return Err(("opening the sandbox's namespaces", Errno::SRCH));
        }
        // Held by the caller once the launch is under way; see `above_stdio`.
        let _ = super::above_stdio(&mut net);
        let _ = super::above_stdio(&mut user);
        Ok(Namespaces { user, net })
    }
}

/// The wire values a caller gives the four steps every helper takes, in the
/// caller's own step vocabulary.
///
/// Each caller reports every failure of its helper in one vocabulary of its
/// own, the steps the helper shares with the other caller's included, as each
/// mapped-namespace helper names `super::postfork::netns::MapStep` in its own.
pub(crate) struct JoinSteps {
    /// Closing the helper's inherited descriptors.
    pub(crate) sweep_fds: u32,
    /// Joining the sandbox's user namespace.
    pub(crate) join_user: u32,
    /// Joining the sandbox's network namespace.
    pub(crate) join_net: u32,
    /// Sending the descriptor back to the caller.
    pub(crate) send: u32,
}

/// How a helper ended without delivering its descriptor.
#[derive(Debug)]
pub(crate) enum HelperFailure {
    /// The helper could not be started: its socket pair or its fork failed.
    Spawn(Errno),
    /// The helper failed at a step, named by the caller's own wire value.
    Step {
        /// The step's wire value, in the caller's vocabulary.
        wire: u32,
        /// What the kernel answered.
        errno: Errno,
    },
    /// The helper exited without delivering a result: it was killed from
    /// outside, or its result could not be read.
    Lost,
}

/// Forks a helper that joins the sandbox's user namespace and then its network
/// namespace, runs `work` there, and sends back the descriptor `work` returns.
///
/// `work` names a failure by a wire value of the caller's own, as `steps` names
/// the four steps the helper takes around it. The helper is reaped through its
/// pidfd before this returns.
///
/// # Safety
///
/// `work` runs in the forked helper, under the post-fork discipline
/// [`child`](super::postfork::child) states: it allocates nothing, takes no lock, calls no
/// libc, and does not panic. It may use no descriptor of the caller's: the
/// helper sweeps every one but the namespaces and its socket before it joins.
pub(crate) unsafe fn in_network_namespace(
    namespaces: &Namespaces,
    steps: &JoinSteps,
    work: impl FnOnce() -> Result<OwnedFd, (u32, Errno)>,
) -> Result<OwnedFd, HelperFailure> {
    let (mut caller, mut helper_end) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(HelperFailure::Spawn)?;
    // Created by the caller once the launch is under way; see `above_stdio`.
    let _ = super::above_stdio(&mut caller);
    let _ = super::above_stdio(&mut helper_end);

    // SAFETY: the child branch runs `helper`, which makes raw syscalls over the
    // descriptors and step values marshaled above and calls `work`, whose
    // discipline the caller vouches for; it never returns, ending in
    // `exit_group` on every path.
    match unsafe { sys::fork_with_pidfd() } {
        Err(errno) => Err(HelperFailure::Spawn(errno)),
        Ok(PidfdFork::Child) => {
            sys::in_child(|| helper(namespaces, helper_end.as_fd(), steps, work))
        }
        Ok(PidfdFork::ParentOf(child)) => {
            drop(helper_end);
            let outcome = receive(caller.as_fd(), &child);
            let _ = child.reap();
            outcome
        }
    }
}

/// Receives the helper's one record: the descriptor on success, the step and
/// errno of a failure, or nothing where the helper died.
fn receive(socket: BorrowedFd<'_>, helper: &Forked) -> Result<OwnedFd, HelperFailure> {
    let mut record = [0u8; RECORD_LEN];
    let (bytes, descriptor) = channel::receive(socket, helper, |socket| {
        frame::recv_with_fd(socket, &mut record)
    })
    .ok()
    .flatten()
    .ok_or(HelperFailure::Lost)?;
    if bytes != RECORD_LEN {
        return Err(HelperFailure::Lost);
    }
    match frame::decode_record(record) {
        (RECORD_DONE, _) => {
            let mut received = descriptor.ok_or(HelperFailure::Lost)?;
            // Placed at the lowest number free, as any descriptor is; see
            // `above_stdio`.
            let _ = super::above_stdio(&mut received);
            Ok(received)
        }
        (wire, errno) => Err(HelperFailure::Step {
            wire,
            errno: Errno::from_raw_os_error(errno),
        }),
    }
}

wire_enum! {
    /// The steps of making a listener in the sandbox's network namespace, in
    /// wire form: a failure names the step and the errno.
    pub(crate) enum ListenStep {
        /// Close the inherited descriptors the helper does not own.
        SweepFds = 1 => "closing the listener helper's inherited descriptors",
        /// Join the sandbox's user namespace.
        JoinUser = 2 => "joining the sandbox's user namespace",
        /// Join the sandbox's network namespace.
        JoinNet = 3 => "joining the sandbox's network namespace",
        /// Create the socket.
        Socket = 4 => "creating the listening socket",
        /// Bind it to the address.
        Bind = 5 => "binding the listening socket",
        /// Make it listen.
        Listen = 6 => "listening on the socket",
        /// Send it back to the caller.
        Send = 7 => "sending the listening socket back to the caller",
    }
}

/// Why a listener could not be made in the sandbox's network namespace.
#[derive(Debug)]
pub(crate) enum ListenFailure {
    /// The helper could not be started.
    Spawn(Errno),
    /// A step failed.
    Step(ListenStep, Errno),
    /// The helper ended without delivering a result.
    Lost,
}

/// Makes a TCP socket listening at `address` in the sandbox's network
/// namespace, and returns it.
///
/// The helper holds the sandbox's `CAP_NET_BIND_SERVICE` while it binds, so a
/// privileged port is as available as any other. Nothing here judges the
/// address: [`Pending::listen`](crate::Pending::listen) holds it to the
/// sandbox's loopback before calling.
pub(crate) fn listen(
    namespaces: &Namespaces,
    address: SocketAddr,
) -> Result<OwnedFd, ListenFailure> {
    let steps = JoinSteps {
        sweep_fds: ListenStep::SweepFds.wire(),
        join_user: ListenStep::JoinUser.wire(),
        join_net: ListenStep::JoinNet.wire(),
        send: ListenStep::Send.wire(),
    };
    // SAFETY: `make_listener` makes three raw syscalls over the address copied
    // into it and returns; it allocates nothing, takes no lock and cannot panic,
    // and it uses no descriptor of the caller's.
    let made = unsafe {
        in_network_namespace(namespaces, &steps, move || {
            make_listener(&address).map_err(|(step, errno)| (step.wire(), errno))
        })
    };
    made.map_err(|failure| match failure {
        HelperFailure::Spawn(errno) => ListenFailure::Spawn(errno),
        HelperFailure::Step { wire, errno } => match ListenStep::from_wire(wire) {
            Some(step) => ListenFailure::Step(step, errno),
            None => ListenFailure::Lost,
        },
        HelperFailure::Lost => ListenFailure::Lost,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every step decodes back to itself, and every step names itself in prose.
    #[test]
    fn listen_step_wire_round_trip() {
        for &step in ListenStep::ALL {
            assert_eq!(ListenStep::from_wire(step.wire()), Some(step));
            assert!(!step.describe().is_empty(), "{step:?} describes itself");
        }
        assert_eq!(ListenStep::from_wire(0), None);
        assert_eq!(ListenStep::from_wire(ListenStep::past_the_last()), None);
        assert_eq!(ListenStep::from_wire(RECORD_DONE), None);
    }

    /// The namespaces a pid names are refused once the process the pidfd
    /// refers to has exited, and taken while it lives.
    ///
    /// The files are opened through this process's own pid, which a live
    /// process holds, so only the pidfd decides.
    #[test]
    fn namespaces_held_to_a_supervisor_that_has_exited_are_refused() {
        // SAFETY: the child makes one raw syscall, `exit_group`, and never
        // returns.
        let child = match unsafe { sys::fork_with_pidfd() }.expect("the fork succeeds") {
            PidfdFork::Child => sys::in_child(|| sys::exit_group(0)),
            PidfdFork::ParentOf(child) => child,
        };
        super::super::await_exit(child.pidfd()).expect("the child exits");
        let refused = Namespaces::of(std::process::id(), child.pidfd());
        assert!(
            matches!(refused, Err((_, Errno::SRCH))),
            "{:?}",
            refused.err()
        );
        child.reap().expect("the child is reaped");

        let alive = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .expect("a pidfd of this process");
        assert!(Namespaces::of(std::process::id(), alive.as_fd()).is_ok());
    }

    /// A helper killed before it reports is lost, while another process holds
    /// its end of the socket.
    #[test]
    fn a_helper_gone_without_a_word_is_lost_while_a_sibling_holds_the_socket() {
        use super::channel::testing::{ends, gone};

        let (caller, held) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("the pair is made");
        assert!(matches!(
            ends(move || receive(caller.as_fd(), &gone())),
            Err(HelperFailure::Lost)
        ));
        drop(held);
    }
}
