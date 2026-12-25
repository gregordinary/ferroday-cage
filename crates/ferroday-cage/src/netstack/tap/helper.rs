//! The helper's configuration: what the forked helper runs in the sandbox's
//! network namespace to create the tap and configure it, over the kernel's
//! request views and the context marshaled before the fork.
//!
//! It runs under the post-fork rule
//! [`mechanism::postfork`](crate::mechanism::postfork) states, and denies the
//! lints that subtree denies.

#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::disallowed_macros,
        clippy::disallowed_types,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

use std::ffi::{CStr, c_int};
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, OwnedFd};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::ioctl;
use rustix::net::{AddressFamily, SocketFlags, SocketType};

use super::super::plan::{GUEST_MAC, Plan, PlanV4, PlanV6};
use super::Step;
use crate::mechanism::netns::{self, IfreqFlags, RaiseStep};

/// `TUNSETIFF`: create or attach to a tun/tap interface, `_IOW('T', 202,
/// int)`, encoded as the architecture's own headers encode it: powerpc, mips
/// and sparc place the direction bits elsewhere than the rest.
pub(super) const TUNSETIFF: ioctl::Opcode = ioctl::opcode::write::<c_int>(b'T', 202);
/// `IFF_TAP`: an Ethernet-level device, frames in and out whole.
const IFF_TAP: i16 = 0x0002;
/// `IFF_NO_PI`: no packet-information header before each frame.
const IFF_NO_PI: i16 = 0x1000;
/// `IFF_TUN_EXCL`: create the interface, and fail with `EBUSY` where one of
/// the name exists, rather than attach to it. The flags are a C `short`, so
/// the high bit is its sign.
const IFF_TUN_EXCL: i16 = 0x8000_u16.cast_signed();

/// `SIOCADDRT`: add a route.
const SIOCADDRT: ioctl::Opcode = 0x890B;
/// `SIOCSIFADDR`: set an interface's address (v4 on an `AF_INET` socket,
/// v6 — with a different request struct — on an `AF_INET6` socket).
const SIOCSIFADDR: ioctl::Opcode = 0x8916;
/// `SIOCSIFNETMASK`: set an interface's IPv4 netmask.
const SIOCSIFNETMASK: ioctl::Opcode = 0x891C;
/// `SIOCSIFMTU`: set an interface's MTU.
const SIOCSIFMTU: ioctl::Opcode = 0x8922;
/// `SIOCSIFHWADDR`: set an interface's hardware address.
const SIOCSIFHWADDR: ioctl::Opcode = 0x8924;
/// `SIOCGIFINDEX`: read an interface's index.
const SIOCGIFINDEX: ioctl::Opcode = 0x8933;

/// `ARPHRD_ETHER`: the hardware type accompanying an Ethernet MAC.
const ARPHRD_ETHER: u16 = 1;
/// `RTF_UP`: the route is usable.
const RTF_UP: u16 = 0x0001;
/// `RTF_GATEWAY`: the route's destination is reached via a gateway.
const RTF_GATEWAY: u16 = 0x0002;

/// The `accept_dad` sysctl for every interface in the namespace. The kernel
/// runs duplicate address detection unless both this and the per-interface
/// value are zero.
const DAD_ALL: &CStr = c"/proc/sys/net/ipv6/conf/all/accept_dad";

// The interface-request views below mirror `struct ifreq`: the 16-byte
// interface name, then one member of the request union, padded to a fixed 40
// bytes. That is the kernel's own size on 64-bit targets; on 32-bit ones
// `struct ifreq` is 32 bytes and the trailing padding simply goes unread, since
// each ioctl copies its own size and every member used here lies within the
// first 32. What must not drift is a member's offset, which the size assertions
// pin along with the overall layout: a mismatch has to fail the build rather
// than misissue the ioctl. The flags view, which a launch's loopback shares,
// is `netns::IfreqFlags`.

/// The MTU view of `struct ifreq`.
#[repr(C)]
struct IfreqMtu {
    name: [u8; 16],
    mtu: i32,
    _pad: [u8; 20],
}

/// The interface-index view of `struct ifreq` (`SIOCGIFINDEX`).
#[repr(C)]
struct IfreqIndex {
    name: [u8; 16],
    index: i32,
    _pad: [u8; 20],
}

/// The hardware-address view of `struct ifreq`: a `struct sockaddr` whose
/// family is the ARP hardware type and whose data carries the MAC's octets.
#[repr(C)]
struct IfreqHwaddr {
    name: [u8; 16],
    family: u16,
    data: [u8; 14],
    _pad: [u8; 8],
}

/// The IPv4-address view of `struct ifreq`: an embedded `sockaddr_in`.
#[repr(C)]
struct IfreqAddrV4 {
    name: [u8; 16],
    addr: SockaddrIn,
    _pad: [u8; 8],
}

// The compiler evaluates the checks, so none can panic after a fork.
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<IfreqMtu>() == 40);
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<IfreqIndex>() == 40);
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<IfreqHwaddr>() == 40);
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<IfreqAddrV4>() == 40);

/// `struct sockaddr_in`: the IPv4 socket address the address ioctls and the
/// route request embed. Address and port are big-endian on the wire; the
/// address and route ioctls ignore the port.
#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

// The compiler evaluates the check, so it cannot panic after a fork.
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<SockaddrIn>() == 16);

impl SockaddrIn {
    /// A `sockaddr_in` holding `addr`, family `AF_INET`, port zero.
    fn new(addr: Ipv4Addr) -> Self {
        SockaddrIn {
            family: AddressFamily::INET.as_raw(),
            port: 0,
            addr: addr.octets(),
            zero: [0; 8],
        }
    }
}

/// The size of an `unsigned long` or a pointer, which the route requests align
/// to.
const WORD: usize = size_of::<usize>();

/// `struct rtentry` for `SIOCADDRT`: the IPv4 route request. The `unsigned
/// long` and pointer members are held as `usize`, which matches their size
/// on both 32- and 64-bit Linux ABIs; a size assertion pins each layout.
///
/// The bytes the C layout leaves between its members and after the last are
/// fields here, named with an underscore. The kernel copies the whole struct,
/// and padding the compiler placed would hold whatever was on the stack: a move
/// need not carry its bytes, so zeroing the struct first would not define them.
#[repr(C)]
struct Rtentry {
    pad1: usize,
    dst: SockaddrIn,
    gateway: SockaddrIn,
    genmask: SockaddrIn,
    flags: u16,
    pad2: i16,
    _to_pad3: [u8; WORD - 4],
    pad3: usize,
    pad4: usize,
    metric: i16,
    _to_dev: [u8; WORD - 2],
    dev: usize,
    mtu: usize,
    window: usize,
    irtt: u16,
    _to_end: [u8; WORD - 2],
}

// The compiler evaluates the check, so it cannot panic after a fork.
#[cfg(target_pointer_width = "64")]
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<Rtentry>() == 120);
#[cfg(target_pointer_width = "32")]
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<Rtentry>() == 84);

/// `struct in6_ifreq` for `SIOCSIFADDR` on an `AF_INET6` socket: the
/// address, its prefix length, and the interface index.
#[repr(C)]
struct In6Ifreq {
    addr: [u8; 16],
    prefixlen: u32,
    ifindex: i32,
}

// The compiler evaluates the check, so it cannot panic after a fork.
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<In6Ifreq>() == 24);

/// `struct in6_rtmsg` for `SIOCADDRT` on an `AF_INET6` socket. A zero
/// `type_` reads as unspecified, which the kernel treats as a unicast
/// route. Its one gap is a field, as [`Rtentry`]'s are.
#[repr(C)]
struct In6Rtmsg {
    dst: [u8; 16],
    src: [u8; 16],
    gateway: [u8; 16],
    type_: u32,
    dst_len: u16,
    src_len: u16,
    metric: u32,
    _to_info: [u8; WORD - 4],
    info: usize,
    flags: u32,
    ifindex: i32,
}

// The compiler evaluates the check, so it cannot panic after a fork.
#[cfg(target_pointer_width = "64")]
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<In6Rtmsg>() == 80);
#[cfg(target_pointer_width = "32")]
#[expect(clippy::disallowed_macros)]
const _: () = assert!(size_of::<In6Rtmsg>() == 72);

/// Everything the helper's configuration needs, marshaled before the fork so
/// the helper performs no allocating or fallible preparation of its own.
pub(super) struct HelperContext<'a> {
    /// The interface name, NUL-padded to the ifreq field size.
    pub(super) name: [u8; 16],
    /// The address and interface plan.
    pub(super) plan: &'a Plan,
    /// The per-interface `accept_dad` sysctl path.
    pub(super) dad_interface: &'a CStr,
}

/// The helper's configuration, in the sandbox's network namespace: creates
/// the tap, configures it, and returns its descriptor, or the step it failed
/// at.
pub(super) fn build_tap(context: &HelperContext<'_>) -> Result<OwnedFd, (Step, Errno)> {
    // Open the clone device only now: a tun descriptor belongs to the
    // namespace its opener was in, and TUNSETIFF creates the interface
    // there. Nonblocking, as the pump's poll loop requires.
    let tap = rustix::fs::open(
        c"/dev/net/tun",
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|errno| (Step::OpenTun, errno))?;

    // Exclusive, so the tap is always one this call creates: without it,
    // TUNSETIFF attaches to an interface of the name where one exists.
    let mut request = IfreqFlags {
        name: context.name,
        flags: IFF_TAP | IFF_NO_PI | IFF_TUN_EXCL,
        _pad: [0; 22],
    };
    // SAFETY: TUNSETIFF reads a `struct ifreq` carrying the requested name
    // and tun flags, and writes the accepted name back; `IfreqFlags` lays
    // out the 16-byte name and the flags at the start of the union, padded
    // to 40 bytes, no less than the kernel's size, as the note on the
    // request views states.
    unsafe {
        ioctl::ioctl(
            &tap,
            ioctl::Updater::<TUNSETIFF, IfreqFlags>::new(&mut request),
        )
    }
    .map_err(|errno| (Step::CreateTap, errno))?;

    let inet = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|errno| (Step::OpenInet, errno))?;

    set_hardware_address(&inet, context.name).map_err(|errno| (Step::SetHwaddr, errno))?;
    set_mtu(&inet, context.name, context.plan.mtu).map_err(|errno| (Step::SetMtu, errno))?;
    if context.plan.v6.is_some() {
        disable_duplicate_address_detection(context.dad_interface);
    }
    if let Some(v4) = &context.plan.v4 {
        set_v4_address(&inet, context.name, v4.guest).map_err(|errno| (Step::SetV4Addr, errno))?;
        let mask = Ipv4Addr::from(crate::netstack::prefix::mask_v4(v4.prefix_len));
        set_v4_netmask(&inet, context.name, mask).map_err(|errno| (Step::SetV4Mask, errno))?;
    }
    netns::raise_interface(inet.as_fd(), context.name).map_err(|(step, errno)| match step {
        RaiseStep::ReadFlags => (Step::ReadFlags, errno),
        RaiseStep::SetFlags => (Step::RaiseFlags, errno),
    })?;
    if let Some(v4) = &context.plan.v4 {
        add_v4_default_route(&inet, v4).map_err(|errno| (Step::AddV4Route, errno))?;
    }
    if let Some(v6) = &context.plan.v6 {
        let index =
            interface_index(&inet, context.name).map_err(|errno| (Step::ReadIndex, errno))?;
        let inet6 = rustix::net::socket_with(
            AddressFamily::INET6,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .map_err(|errno| (Step::OpenInet6, errno))?;
        set_v6_address(&inet6, index, v6).map_err(|errno| (Step::SetV6Addr, errno))?;
        add_v6_default_route(&inet6, index, v6).map_err(|errno| (Step::AddV6Route, errno))?;
    }

    Ok(tap)
}

/// Gives the guest interface its stable MAC address.
fn set_hardware_address(inet: &OwnedFd, name: [u8; 16]) -> Result<(), Errno> {
    let mut data = [0u8; 14];
    data[..6].copy_from_slice(&GUEST_MAC);
    let request = IfreqHwaddr {
        name,
        family: ARPHRD_ETHER,
        data,
        _pad: [0; 8],
    };
    // SAFETY: SIOCSIFHWADDR reads a `struct ifreq` whose union member is a
    // `struct sockaddr` — the hardware type in `sa_family`, the MAC in the
    // first six data octets; `IfreqHwaddr` lays those fields out at the
    // kernel's offsets and size.
    unsafe {
        ioctl::ioctl(
            inet,
            ioctl::Setter::<SIOCSIFHWADDR, IfreqHwaddr>::new(request),
        )
    }
}

/// Sets the interface MTU.
fn set_mtu(inet: &OwnedFd, name: [u8; 16], mtu: u16) -> Result<(), Errno> {
    let request = IfreqMtu {
        name,
        mtu: i32::from(mtu),
        _pad: [0; 20],
    };
    // SAFETY: SIOCSIFMTU reads a `struct ifreq` whose union member is the
    // `int` MTU; `IfreqMtu` lays it out at the kernel's offset and size.
    unsafe { ioctl::ioctl(inet, ioctl::Setter::<SIOCSIFMTU, IfreqMtu>::new(request)) }
}

/// Turns off IPv6 duplicate address detection for the interface, so the
/// guest address is usable the moment the sandbox's command runs.
///
/// Best effort: the sysctls may be absent (IPv6 compiled out) or denied,
/// and detection merely delays the address by about a second, so failure
/// is not an error. The kernel runs it unless both the `all` and the
/// per-interface `accept_dad` values are zero, so both are written. The
/// writes act on the sandbox's namespace: `/proc/sys/net` resolves against
/// the network namespace of the opening process, which has joined by now.
fn disable_duplicate_address_detection(dad_interface: &CStr) {
    for path in [DAD_ALL, dad_interface] {
        if let Ok(fd) = rustix::fs::open(path, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty()) {
            let _ = rustix::io::write(&fd, b"0");
        }
    }
}

/// Assigns the guest IPv4 address.
fn set_v4_address(inet: &OwnedFd, name: [u8; 16], addr: Ipv4Addr) -> Result<(), Errno> {
    let request = IfreqAddrV4 {
        name,
        addr: SockaddrIn::new(addr),
        _pad: [0; 8],
    };
    // SAFETY: SIOCSIFADDR on an AF_INET socket reads a `struct ifreq` whose
    // union member is a `sockaddr_in`; `IfreqAddrV4` lays it out at the
    // kernel's offsets and size.
    unsafe {
        ioctl::ioctl(
            inet,
            ioctl::Setter::<SIOCSIFADDR, IfreqAddrV4>::new(request),
        )
    }
}

/// Sets the IPv4 netmask.
fn set_v4_netmask(inet: &OwnedFd, name: [u8; 16], mask: Ipv4Addr) -> Result<(), Errno> {
    let request = IfreqAddrV4 {
        name,
        addr: SockaddrIn::new(mask),
        _pad: [0; 8],
    };
    // SAFETY: SIOCSIFNETMASK reads the same `sockaddr_in` view of
    // `struct ifreq` as SIOCSIFADDR.
    unsafe {
        ioctl::ioctl(
            inet,
            ioctl::Setter::<SIOCSIFNETMASK, IfreqAddrV4>::new(request),
        )
    }
}

/// Installs the IPv4 default route via the gateway.
///
/// Runs after the interface is up: the gateway must resolve on the
/// connected subnet the address assignment created.
fn add_v4_default_route(inet: &OwnedFd, v4: &PlanV4) -> Result<(), Errno> {
    let request = Rtentry {
        pad1: 0,
        dst: SockaddrIn::new(Ipv4Addr::UNSPECIFIED),
        gateway: SockaddrIn::new(v4.gateway),
        genmask: SockaddrIn::new(Ipv4Addr::UNSPECIFIED),
        flags: RTF_UP | RTF_GATEWAY,
        pad2: 0,
        _to_pad3: [0; WORD - 4],
        pad3: 0,
        pad4: 0,
        metric: 0,
        _to_dev: [0; WORD - 2],
        dev: 0,
        mtu: 0,
        window: 0,
        irtt: 0,
        _to_end: [0; WORD - 2],
    };
    // SAFETY: SIOCADDRT on an AF_INET socket reads a `struct rtentry`;
    // `Rtentry` lays out its fields — `sockaddr_in` views in the three
    // `sockaddr` slots, `usize` for the word-sized members, a null `rt_dev`
    // — at the kernel's offsets, with the size asserted above.
    unsafe { ioctl::ioctl(inet, ioctl::Setter::<SIOCADDRT, Rtentry>::new(request)) }
}

/// Reads the interface's index, which the IPv6 requests identify it by.
fn interface_index(inet: &OwnedFd, name: [u8; 16]) -> Result<i32, Errno> {
    let mut request = IfreqIndex {
        name,
        index: 0,
        _pad: [0; 20],
    };
    // SAFETY: SIOCGIFINDEX reads the name from a `struct ifreq` and writes
    // the `int` index into the union; `IfreqIndex` lays both out at the
    // kernel's offsets and size.
    unsafe {
        ioctl::ioctl(
            inet,
            ioctl::Updater::<SIOCGIFINDEX, IfreqIndex>::new(&mut request),
        )
    }?;
    Ok(request.index)
}

/// Assigns the guest IPv6 address.
fn set_v6_address(inet6: &OwnedFd, index: i32, v6: &PlanV6) -> Result<(), Errno> {
    let request = In6Ifreq {
        addr: v6.guest.octets(),
        prefixlen: u32::from(v6.prefix_len),
        ifindex: index,
    };
    // SAFETY: SIOCSIFADDR on an AF_INET6 socket reads a `struct in6_ifreq`;
    // `In6Ifreq` matches its three fields exactly, with the size asserted
    // above.
    unsafe { ioctl::ioctl(inet6, ioctl::Setter::<SIOCSIFADDR, In6Ifreq>::new(request)) }
}

/// Installs the IPv6 default route via the gateway.
///
/// Runs after the IPv6 address assignment, whose prefix route makes the
/// gateway resolvable; the interface index pins the lookup to the tap.
fn add_v6_default_route(inet6: &OwnedFd, index: i32, v6: &PlanV6) -> Result<(), Errno> {
    let request = In6Rtmsg {
        dst: [0; 16],
        src: [0; 16],
        gateway: v6.gateway.octets(),
        type_: 0,
        dst_len: 0,
        src_len: 0,
        metric: 0,
        _to_info: [0; WORD - 4],
        info: 0,
        flags: u32::from(RTF_UP | RTF_GATEWAY),
        ifindex: index,
    };
    // SAFETY: SIOCADDRT on an AF_INET6 socket reads a `struct in6_rtmsg`;
    // `In6Rtmsg` lays out its fields — the `unsigned long` member as
    // `usize` — at the kernel's offsets, with the size asserted above.
    unsafe { ioctl::ioctl(inet6, ioctl::Setter::<SIOCADDRT, In6Rtmsg>::new(request)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `TUNSETIFF` is the number the kernel's headers give it on the
    /// architecture built for.
    #[test]
    fn tunsetiff_is_the_architecture_s_own_number() {
        let expected = if cfg!(any(
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips32r6",
            target_arch = "mips64",
            target_arch = "mips64r6",
            target_arch = "sparc",
            target_arch = "sparc64",
        )) {
            0x800454CA
        } else {
            0x400454CA
        };
        assert_eq!(TUNSETIFF, expected);
    }
}
