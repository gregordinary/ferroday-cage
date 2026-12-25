//! Tap-device creation and configuration inside the sandbox's network
//! namespace.
//!
//! This module is one of the crate's three homes of `unsafe`; the others are
//! the launch mechanism and the terminal relay's signals. The unsafe surface
//! here is the interface-ioctl boundary, and the call that runs this module's
//! configuration on the helper process: each ioctl passes a `#[repr(C)]` view
//! of the kernel's request struct, laid out field-for-field with a
//! compile-time size assertion, or an integer, and carries a SAFETY comment
//! stating what it relies on.
//!
//! The configuration happens on the forked, short-lived helper that
//! [`mechanism::netns`] runs in the sandbox's network namespace, which explains
//! why a helper is needed. The helper's configuration therefore runs under the
//! post-fork rule [`mechanism::postfork`] states: everything it needs is
//! marshaled before the fork, and it allocates nothing, takes no locks, and
//! never panics.
//! Failures travel back as a step-and-errno record, and the parent turns them
//! into typed errors.
//!
//! Configuration runs in interface-down order first — hardware address and
//! MTU, then the sysctls that disable IPv6 duplicate address detection,
//! then the IPv4 address and netmask — and brings the interface up before
//! the pieces that need it live: the IPv4 default route (whose gateway
//! must resolve on the now-connected subnet), the IPv6 address, and the
//! IPv6 default route.

#![allow(unsafe_code)]

mod helper;

use std::ffi::{CString, c_int};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::ioctl;

use super::error::NetStackError;
use super::plan::Plan;
use crate::mechanism::{
    self,
    netns::{self, HelperFailure, JoinSteps, Namespaces},
};
use crate::wire::wire_enum;
use helper::{HelperContext, build_tap};

wire_enum! {
    /// The steps of the helper's work, in wire form: a failure report names the
    /// step and the errno. The explicit discriminants are the record encoding
    /// between the helper and its parent within one build.
    ///
    /// A configuration step's phrase is what [`NetStackError::TapConfigure`]
    /// carries as its `detail`, and a namespace join's what
    /// [`NetStackError::NamespaceJoin`] carries as its `which`, so each reads
    /// after the words those errors render it behind. The other steps fail as
    /// errors of their own, whose phrases name nothing further.
    enum Step {
        /// Close the inherited descriptors this process does not own.
        SweepFds = 1 => "closing the tap helper's inherited descriptors",
        /// Join the sandbox's user namespace.
        JoinUser = 2 => "joining the sandbox's user namespace",
        /// Join the sandbox's network namespace.
        JoinNet = 3 => "joining the sandbox's network namespace",
        /// Open `/dev/net/tun`.
        OpenTun = 4 => "opening /dev/net/tun",
        /// Create the tap interface.
        CreateTap = 5 => "creating the tap interface",
        /// Open the IPv4 configuration socket.
        OpenInet = 6 => "opening the IPv4 configuration socket",
        /// Set the hardware address.
        SetHwaddr = 7 => "setting the hardware address",
        /// Set the MTU.
        SetMtu = 8 => "setting the MTU",
        /// Assign the IPv4 address.
        SetV4Addr = 9 => "assigning the IPv4 address",
        /// Set the IPv4 netmask.
        SetV4Mask = 10 => "setting the IPv4 netmask",
        /// Read the interface flags.
        ReadFlags = 11 => "reading the interface flags",
        /// Bring the interface up.
        RaiseFlags = 12 => "bringing the interface up",
        /// Add the IPv4 default route.
        AddV4Route = 13 => "adding the IPv4 default route",
        /// Read the interface index.
        ReadIndex = 14 => "reading the interface index",
        /// Open the IPv6 configuration socket.
        OpenInet6 = 15 => "opening the IPv6 configuration socket",
        /// Assign the IPv6 address.
        SetV6Addr = 16 => "assigning the IPv6 address",
        /// Add the IPv6 default route.
        AddV6Route = 17 => "adding the IPv6 default route",
        /// Send the tap descriptor back to the caller.
        SendTap = 18 => "sending the tap descriptor back to the caller",
    }
}

/// `TUNSETPERSIST`: whether the interface outlives the last descriptor of it,
/// `_IOW('T', 203, int)`, encoded as [`helper`]'s `TUNSETIFF` is.
const TUNSETPERSIST: ioctl::Opcode = ioctl::opcode::write::<c_int>(b'T', 203);

/// The descriptor of a sandbox's tap device, whose close takes the device out
/// of the sandbox.
///
/// The kernel unregisters a tap as its last descriptor closes, and the close
/// waits for that: 10 to 30 milliseconds, several times what the rest of a
/// launch takes. A tap marked persistent is only detached, and goes with its
/// network namespace, which the kernel takes apart on a thread of its own. So
/// the tap is marked as it is dropped, once the sandbox has ended and the
/// descriptor is what keeps the namespace.
///
/// A sandbox still running when its stack stops keeps its namespace, and a
/// persistent tap would stay in it, routes and all, with nothing to carry what
/// the command sends: a connection would hang until it timed out. There the
/// tap is left to its close, which removes it, and the command's next
/// connection is refused at once as unreachable.
pub(super) struct Tap {
    device: OwnedFd,
    /// The init of the sandbox's PID namespace, whose exit means that no
    /// process of the sandbox is left. `None` where the sandbox shares the
    /// caller's PID namespace, since the command's descendants can outlive it
    /// there, and hold the network namespace, with no process to ask after.
    init: Option<OwnedFd>,
}

impl Tap {
    /// The tap `device` is a descriptor of, in the sandbox whose init `init`
    /// refers to, where it has one.
    pub(super) fn new(device: OwnedFd, init: Option<OwnedFd>) -> Tap {
        Tap { device, init }
    }
}

impl AsFd for Tap {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.device.as_fd()
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        if self
            .init
            .as_ref()
            .is_some_and(|init| mechanism::has_exited(init.as_fd()))
        {
            // Best effort: a tap the kernel does not mark is unregistered by
            // the close, which only takes longer.
            //
            // SAFETY: TUNSETPERSIST takes its argument by value, an integer
            // the kernel reads as a boolean, and no pointer.
            let _ = unsafe {
                ioctl::ioctl(
                    &self.device,
                    ioctl::IntegerSetter::<TUNSETPERSIST>::new_usize(1),
                )
            };
        }
    }
}

/// Creates and configures the tap device inside the sandbox's namespaces
/// and returns it, on the helper [`netns`] runs there. `init` is the sandbox's,
/// as [`Tap::new`] takes it.
pub(super) fn create(
    namespaces: &Namespaces,
    plan: &Plan,
    init: Option<OwnedFd>,
) -> Result<Tap, NetStackError> {
    let dad_interface = CString::new(format!(
        "/proc/sys/net/ipv6/conf/{}/accept_dad",
        plan.interface
    ))
    .expect("a validated interface name has no NUL byte");
    let context = HelperContext {
        name: interface_name(&plan.interface),
        plan,
        dad_interface: &dad_interface,
    };
    let steps = JoinSteps {
        sweep_fds: Step::SweepFds.wire(),
        join_user: Step::JoinUser.wire(),
        join_net: Step::JoinNet.wire(),
        send: Step::SendTap.wire(),
    };

    // SAFETY: `build_tap` makes raw syscalls and ioctls over the context
    // marshaled above, opening only what it creates itself once the helper has
    // joined; it performs no allocation, takes no locks, and cannot panic.
    let made = unsafe {
        netns::in_network_namespace(namespaces, &steps, || {
            build_tap(&context).map_err(|(step, errno)| (step.wire(), errno))
        })
    };
    made.map(|device| Tap::new(device, init))
        .map_err(|failure| match failure {
            HelperFailure::Spawn(errno) => NetStackError::Spawn {
                source: errno.into(),
            },
            HelperFailure::Step { wire, errno } => match Step::from_wire(wire) {
                Some(step) => step_error(step, errno.raw_os_error(), plan),
                None => NetStackError::HelperLost,
            },
            HelperFailure::Lost => NetStackError::HelperLost,
        })
}

/// Maps a reported step failure onto the public error.
fn step_error(step: Step, errno: i32, plan: &Plan) -> NetStackError {
    let source = || std::io::Error::from_raw_os_error(errno);
    match step {
        // The helper never reached its work: it could not read its own
        // descriptor table, which is a failure to start rather than a failure
        // of the tap.
        Step::SweepFds => NetStackError::Spawn { source: source() },
        Step::JoinUser | Step::JoinNet => NetStackError::NamespaceJoin {
            which: step.describe(),
            source: Some(source()),
        },
        Step::OpenTun => NetStackError::TapOpen { source: source() },
        Step::CreateTap => NetStackError::TapCreate {
            name: plan.interface.clone(),
            source: source(),
        },
        Step::OpenInet
        | Step::SetHwaddr
        | Step::SetMtu
        | Step::SetV4Addr
        | Step::SetV4Mask
        | Step::ReadFlags
        | Step::RaiseFlags
        | Step::AddV4Route
        | Step::ReadIndex
        | Step::OpenInet6
        | Step::SetV6Addr
        | Step::AddV6Route => NetStackError::TapConfigure {
            detail: step.describe(),
            source: source(),
        },
        // Not a configuration failure: the interface is built and working, and
        // only the handoff of its descriptor failed.
        Step::SendTap => NetStackError::TapHandoff { source: source() },
    }
}

/// The interface name as the fixed-size, NUL-padded field every request
/// carries. The name's length is validated at build time.
fn interface_name(name: &str) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every step decodes back to itself, and every step names itself in prose.
    ///
    /// The round trip is structural now — the decoder's match arms are the same
    /// literals the variants are declared with, so a value used twice is a
    /// duplicate discriminant and a duplicate pattern, both of which the
    /// compiler refuses. What this still checks is that the list of steps and
    /// the encoding agree about which values exist, and that no step was left
    /// without a description.
    #[test]
    fn step_wire_round_trip() {
        for &step in Step::ALL {
            assert_eq!(Step::from_wire(step.wire()), Some(step));
            assert!(!step.describe().is_empty(), "{step:?} describes itself");
        }
    }

    /// `TUNSETPERSIST` is the number the kernel's headers give it, which is the
    /// one after `TUNSETIFF`.
    #[test]
    fn tunsetpersist_follows_tunsetiff() {
        assert_eq!(TUNSETPERSIST, helper::TUNSETIFF + 1);
    }

    /// Neither zero nor the success record is a step, and nothing past the
    /// last step is one either.
    #[test]
    fn unknown_wire_values_are_rejected() {
        assert_eq!(Step::from_wire(0), None);
        assert_eq!(Step::from_wire(crate::mechanism::frame::RECORD_DONE), None);
        assert_eq!(Step::from_wire(Step::past_the_last()), None);
        assert_eq!(Step::from_wire(u32::MAX), None);
    }
}
