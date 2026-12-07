//! The network namespace helper's side: what runs in the forked helper, from
//! its join to the descriptor it sends back, and the system calls over values
//! in hand that it and the caller both make.

use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::ioctl;
use rustix::net::{AddressFamily, SendFlags, SocketFlags, SocketType};
use rustix::thread::LinkNameSpaceType;

use super::child::sweep_fds_keeping;
use super::frame::{self, RECORD_DONE};
use super::sys;
use crate::mechanism::netns::{JoinSteps, ListenStep, Namespaces};

/// The helper: joins the namespaces, runs the work, and sends its descriptor
/// back, or the step it failed at. Never returns; there is no one to report a
/// failure to report to.
pub(in crate::mechanism) fn helper(
    namespaces: &Namespaces,
    socket: BorrowedFd<'_>,
    steps: &JoinSteps,
    work: impl FnOnce() -> Result<OwnedFd, (u32, Errno)>,
) -> ! {
    match join_and_work(namespaces, socket, steps, work) {
        Ok(()) => sys::exit_group(0),
        Err((wire, errno)) => {
            let record = frame::encode_record(wire, errno.raw_os_error());
            let _ = rustix::net::send(socket, &record, SendFlags::NOSIGNAL);
            sys::exit_group(127)
        }
    }
}

/// The helper's work, returning only on failure, naming the step.
fn join_and_work(
    namespaces: &Namespaces,
    socket: BorrowedFd<'_>,
    steps: &JoinSteps,
    work: impl FnOnce() -> Result<OwnedFd, (u32, Errno)>,
) -> Result<(), (u32, Errno)> {
    // Every signal stays blocked, as the fork left it: the copied address
    // space still names the caller's signal handlers, which must not run here,
    // and nothing here relies on receiving a signal. `SIGKILL` still ends the
    // helper, which the caller observes as a hangup.
    //
    // The descriptor table first, before anything that can block. The fork
    // copied the caller's whole table into this process, and an inherited copy
    // is not inert: it holds open a concurrently live sandbox's control socket
    // (which defers the supervisor's hangup detection), a concurrently
    // allocated pseudoterminal replica (which defers end-of-file on the
    // primary), and a concurrently open map gate. The helper's life is short
    // but bounded by nothing, so it sweeps like every other forked child. Only
    // the three channels it was given survive.
    sweep_fds_keeping(&[
        namespaces.user.as_raw_fd(),
        namespaces.net.as_raw_fd(),
        socket.as_raw_fd(),
    ])
    .map_err(|errno| (steps.sweep_fds, errno))?;

    rustix::thread::move_into_link_name_space(
        namespaces.user.as_fd(),
        Some(LinkNameSpaceType::User),
    )
    .map_err(|errno| (steps.join_user, errno))?;
    rustix::thread::move_into_link_name_space(
        namespaces.net.as_fd(),
        Some(LinkNameSpaceType::Network),
    )
    .map_err(|errno| (steps.join_net, errno))?;

    let made = work()?;
    frame::send_with_fd(socket, &frame::encode_record(RECORD_DONE, 0), made.as_fd())
        .map_err(|errno| (steps.send, errno))
}

/// The backlog of a listener made here: the one [`std::net::TcpListener::bind`]
/// gives its own.
const BACKLOG: i32 = 128;

/// Creates, binds, and listens on a TCP socket, in whatever network namespace
/// the calling process is in.
pub(in crate::mechanism) fn make_listener(
    address: &SocketAddr,
) -> Result<OwnedFd, (ListenStep, Errno)> {
    let socket = socket_for(address, SocketType::STREAM, SocketFlags::CLOEXEC)
        .map_err(|errno| (ListenStep::Socket, errno))?;
    rustix::net::bind(&socket, address).map_err(|errno| (ListenStep::Bind, errno))?;
    rustix::net::listen(&socket, BACKLOG).map_err(|errno| (ListenStep::Listen, errno))?;
    Ok(socket)
}

/// Opens a socket of `kind` in the address family of `address`, which is the
/// family a socket that connects to it or binds it takes.
///
/// One system call over values in hand, allocating nothing, so a forked helper
/// may make it as freely as the caller.
pub(crate) fn socket_for(
    address: &SocketAddr,
    kind: SocketType,
    flags: SocketFlags,
) -> Result<OwnedFd, Errno> {
    let family = match address {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    rustix::net::socket_with(family, kind, flags, None)
}

/// The flags view of `struct ifreq`, as the interface-flags ioctls expect it:
/// the 16-byte interface name, then the flags opening the request union,
/// padded to 40 bytes. That is the kernel's size on 64-bit targets; on 32-bit
/// ones `struct ifreq` is 32 bytes, and the padding past it goes unread, since
/// each ioctl copies the kernel's own size.
///
/// The one flags view: [`raise_interface`] sets an interface's flags through
/// it, and the network stack's tap passes its tun flags through it to
/// `TUNSETIFF`.
#[repr(C)]
pub(crate) struct IfreqFlags {
    /// The interface name, NUL-padded.
    pub(crate) name: [u8; 16],
    /// The flags: the interface's, or a tun device's.
    pub(crate) flags: i16,
    /// Padding to the 40 bytes above.
    pub(crate) _pad: [u8; 22],
}

/// A layout that drifts from the kernel's must fail the build, not misissue
/// the ioctl.
// The compiler evaluates the check, so it cannot panic after a fork.
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<IfreqFlags>() == 40);

/// `IFF_UP` from the kernel's interface flags.
const IFF_UP: i16 = 0x1;
/// `SIOCGIFFLAGS`: read an interface's flags.
const SIOCGIFFLAGS: ioctl::Opcode = 0x8913;
/// `SIOCSIFFLAGS`: set an interface's flags.
const SIOCSIFFLAGS: ioctl::Opcode = 0x8914;

/// Which half of [`raise_interface`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RaiseStep {
    /// Reading the interface's flags (`SIOCGIFFLAGS`).
    ReadFlags,
    /// Setting them with `IFF_UP` added (`SIOCSIFFLAGS`).
    SetFlags,
}

/// Brings the interface `name`, NUL-padded, up in the network namespace
/// `socket` was created in, keeping its other flags.
///
/// Through the interface-flags ioctls, which any socket of the namespace
/// takes, rather than netlink machinery for a single flag. It allocates
/// nothing, so a forked child may call it: a launch's child raises its
/// loopback with it, and the network stack's helper its tap.
pub(crate) fn raise_interface(
    socket: BorrowedFd<'_>,
    name: [u8; 16],
) -> Result<(), (RaiseStep, Errno)> {
    let mut request = IfreqFlags {
        name,
        flags: 0,
        _pad: [0; 22],
    };
    // SAFETY: SIOCGIFFLAGS reads and writes a `struct ifreq` with the flags at
    // the start of the union; `IfreqFlags` lays that out at the kernel's
    // offsets, in no fewer bytes than the kernel copies.
    unsafe {
        ioctl::ioctl(
            socket,
            ioctl::Updater::<SIOCGIFFLAGS, IfreqFlags>::new(&mut request),
        )
    }
    .map_err(|errno| (RaiseStep::ReadFlags, errno))?;
    request.flags |= IFF_UP;
    // SAFETY: SIOCSIFFLAGS reads the same `struct ifreq` layout.
    unsafe {
        ioctl::ioctl(
            socket,
            ioctl::Setter::<SIOCSIFFLAGS, IfreqFlags>::new(request),
        )
    }
    .map_err(|errno| (RaiseStep::SetFlags, errno))
}
