//! The host's own networks: the addresses its interfaces hold, each with the
//! network its prefix makes of it, and the networks its routes reach directly.
//!
//! A name anyone can register can be resolved to an address on the host's own
//! network, so an allow name rule admits none there, as it admits none in a
//! private range ([`Policy::decide`](super::policy::Policy::decide)), and an
//! `@local` rule matches them as it matches the private ranges. The private
//! ranges are fixed; these are read from the host when a stack whose rules
//! decide by them attaches, so they cover a LAN numbered from global addresses,
//! and the host's own public addresses, where a service bound to every address
//! answers. They are a snapshot: a network the host joins later is not among
//! them.
//!
//! They are asked of the kernel over rtnetlink, from the thread that attaches
//! the stack, so they are those of the network namespace the stack's own
//! sockets reach the host's networks from: every address (`RTM_GETADDR`) and
//! the routes of every table (`RTM_GETROUTE`), of IPv4 and of IPv6. `/proc/net`
//! is no source for them: its files show the namespace of the process's first
//! thread, and a service's procfs can hide them.
//!
//! Each address is taken whatever routes it has: a public `/32` reached through
//! an `onlink` gateway, one added with `noprefixroute`, and one whose routes
//! are in a table other than main. A route that reaches a network directly,
//! through no gateway, adds the networks no address's prefix makes: a LAN whose
//! router advertises its prefix as on-link while DHCPv6 gives each address
//! alone, as a `/128`, among them. So does a route to an address the host
//! answers at itself, its own or an anycast one, since `local` can give the
//! host a whole block to answer for, which no interface's address shows. A
//! route that refuses what it matches, a blackhole, an unreachable or
//! prohibited network or a `throw`, reaches nothing. A multipath route reaches
//! a network directly where one of its nexthops names no gateway. A route held
//! in a nexthop object names the object and not its gateway where the kernel
//! answers without its compatibility mode, and is taken as reaching its
//! network directly. A network taken that is not the host's has a name rule
//! refuse what it could have admitted, where one left out would have it admit
//! what it must refuse. Loopback, link-local and multicast networks are
//! refused under every rule and are left out here.
//!
//! The reading succeeds whole or fails. A network left unread is one a rule
//! would admit an address on where it must refuse, so a socket that cannot be
//! opened, an answer the kernel ends with an error, one that does not read, one
//! that changes as it is read, and one past a bound ([`MAX_ANSWER_BYTES`],
//! [`MAX_NETWORKS`]) fail the attachment with [`NetStackError::OwnNetworks`].

use std::net::IpAddr;

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::{NetStackError, prefix};
use crate::mechanism::frame::retry_on_intr;

/// The most of the kernel's answer to one request that is read. A host's
/// addresses and the routes of its tables take a message each, of about a
/// hundred bytes, so a host lists a few thousand within the bound. A router
/// holding a full table lists more than a hundred megabytes of routes, and its
/// attachment fails: it is no host a name rule can be held to.
const MAX_ANSWER_BYTES: u64 = 1 << 20;

/// The most networks taken, past which the attachment fails.
const MAX_NETWORKS: usize = 1024;

/// The shortest prefix taken for that of a network the host is on. The
/// registries are given IPv4's address space a `/8` at a time, and IPv6's a
/// `/12`, so no network holds a wider block.
///
/// A wider route is the default route, or a part of one: a tunnel's is often
/// given in parts, as `0.0.0.0/1` and `128.0.0.0/1`, `::/1` and `8000::/1`, or
/// `2000::/4` and `3000::/4`, which override the default without replacing it.
/// Through a tunnel it names no gateway, and taken for a network of the host's
/// own it would have a name rule admit nothing the tunnel carries.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 12;

/// How many times the whole reading is begun again where the kernel's tables
/// change while it is read, before the attachment fails.
const ATTEMPTS: usize = 3;

/// What rtnetlink is asked and answered with (`linux/netlink.h`,
/// `linux/rtnetlink.h`, `linux/if_addr.h`): the sizes of a message's header,
/// of `struct ifaddrmsg`, `struct rtmsg`, `struct rtnexthop` and an
/// attribute's header, the message types and flags of a request and its
/// answer, and the attributes read. Every field is in the host's byte order.
const NLMSG_HEADER: usize = 16;
const IFADDRMSG: usize = 8;
const RTMSG: usize = 12;
const RTNEXTHOP: usize = 8;
const RTA_HEADER: usize = 4;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_GATEWAY: u16 = 5;
const RTA_MULTIPATH: u16 = 9;
const RTA_VIA: u16 = 18;

/// The bits of an attribute's type that name it, past the two that flag a
/// nested attribute and one in network byte order.
const NLA_TYPE_MASK: u16 = 0x3fff;

/// The route types (`rtm_type`) that reach a network: an ordinary route, and
/// one to an address the host answers at itself, its own or an anycast one.
/// Every other type refuses what it matches, or is broadcast or multicast.
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_ANYCAST: u8 = 4;

/// The largest datagram a part of the kernel's answer comes in. The kernel
/// sizes each part of a dump to what the reader's last read could take, up to
/// 32 KiB, so a buffer of that size takes any part whole.
const MAX_DATAGRAM: usize = 32 * 1024;

/// One of the four answers read: which messages are asked for, of which
/// family, and what the reading of them is called where it fails.
#[derive(Clone, Copy, Debug)]
struct Dump {
    /// What the answer lists, as the attachment's failure names it.
    what: &'static str,
    /// The request's message type.
    request: u16,
    /// The type of the messages answering it.
    answer: u16,
    /// The address family asked for.
    family: AddressFamily,
}

/// The answers read, the addresses first.
const DUMPS: [Dump; 4] = [
    Dump {
        what: "IPv4 addresses",
        request: RTM_GETADDR,
        answer: RTM_NEWADDR,
        family: AddressFamily::INET,
    },
    Dump {
        what: "IPv6 addresses",
        request: RTM_GETADDR,
        answer: RTM_NEWADDR,
        family: AddressFamily::INET6,
    },
    Dump {
        what: "IPv4 routes",
        request: RTM_GETROUTE,
        answer: RTM_NEWROUTE,
        family: AddressFamily::INET,
    },
    Dump {
        what: "IPv6 routes",
        request: RTM_GETROUTE,
        answer: RTM_NEWROUTE,
        family: AddressFamily::INET6,
    },
];

/// Why an answer was not read whole, before the attachment's failure names
/// the answer.
#[derive(Debug, PartialEq, Eq)]
enum Unread {
    /// A call failed: the step it was, and its error.
    Call(&'static str, Errno),
    /// The kernel ended its answer with an error in place of its last message.
    Kernel(Errno),
    /// The kernel's tables changed while the answer was written.
    Changed,
    /// The answer does not read, or passes a bound: what is wrong with it.
    Answer(&'static str),
}

/// The host's own networks, as networks and their prefix lengths, read now.
///
/// A reading the kernel's tables change under is begun again, up to
/// [`ATTEMPTS`] times.
pub(super) fn networks() -> Result<Vec<(IpAddr, u8)>, NetStackError> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        match read_networks() {
            Err((_, Unread::Changed)) if attempt < ATTEMPTS => continue,
            Ok(networks) => return Ok(networks),
            Err((what, unread)) => return Err(failure(what, unread)),
        }
    }
}

/// The attachment's failure for an answer listing `what` that was not read.
fn failure(what: &'static str, unread: Unread) -> NetStackError {
    let (reason, source) = match unread {
        Unread::Call(step, errno) => (step, Some(errno.into())),
        Unread::Kernel(errno) => ("the kernel answered with an error", Some(errno.into())),
        Unread::Changed => ("the kernel's tables changed while they were read", None),
        Unread::Answer(reason) => (reason, None),
    };
    NetStackError::OwnNetworks {
        what,
        reason,
        source,
    }
}

/// Asks the kernel for each of [`DUMPS`] on one socket, in turn, and reads
/// every network they give, or names the answer that was not read and why.
///
/// The socket does not block. The kernel writes the first part of its answer
/// while it takes the request, and each further part while the read of the one
/// before it takes that, so a read that would wait finds an answer that will
/// not come, and fails rather than holding the attachment on it. A datagram
/// any sender but the kernel sent is passed over: another process can address
/// a netlink socket by its port. So is a message answering another request.
fn read_networks() -> Result<Vec<(IpAddr, u8)>, (&'static str, Unread)> {
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .map_err(|errno| {
        (
            "addresses and routes",
            Unread::Call("a netlink socket could not be opened", errno),
        )
    })?;
    let kernel = SocketAddrNetlink::new(0, 0);
    let mut networks = Vec::new();
    let mut datagram = vec![0; MAX_DATAGRAM];
    for (dump, sequence) in DUMPS.iter().zip(1..) {
        let refused = |unread| (dump.what, unread);
        retry_on_intr!(rustix::net::sendto(
            &socket,
            &request(dump, sequence),
            SendFlags::empty(),
            &kernel
        ))
        .map_err(|errno| refused(Unread::Call("the request could not be sent", errno)))?;
        let mut read = 0;
        loop {
            let (taken, length, sender) = retry_on_intr!(rustix::net::recvfrom(
                &socket,
                &mut datagram[..],
                RecvFlags::TRUNC
            ))
            .map_err(|errno| match errno {
                Errno::AGAIN => refused(Unread::Answer("the answer ended before its last part")),
                errno => refused(Unread::Call("the answer could not be received", errno)),
            })?;
            read += u64::try_from(length).unwrap_or(u64::MAX);
            if read > MAX_ANSWER_BYTES {
                return Err(refused(Unread::Answer("the answer is longer than 1 MiB")));
            }
            if length > taken {
                return Err(refused(Unread::Answer(
                    "a part of the answer is longer than 32 KiB",
                )));
            }
            let from_kernel = sender
                .and_then(|sender| SocketAddrNetlink::try_from(sender).ok())
                .is_some_and(|sender| sender.pid() == 0);
            if from_kernel
                && read_part(&datagram[..taken], dump, sequence, &mut networks).map_err(refused)?
            {
                break;
            }
        }
    }
    Ok(networks)
}

/// The request for every message of `dump`, numbered `sequence`: a message
/// header, then a `struct ifaddrmsg` or a `struct rtmsg` naming the family
/// alone, which asks for every table's routes.
fn request(dump: &Dump, sequence: u32) -> Vec<u8> {
    let body = match dump.request {
        RTM_GETROUTE => RTMSG,
        _ => IFADDRMSG,
    };
    let mut request = vec![0; NLMSG_HEADER + body];
    let length = u32::try_from(request.len()).expect("the request is a few bytes long");
    request[0..4].copy_from_slice(&length.to_ne_bytes());
    request[4..6].copy_from_slice(&dump.request.to_ne_bytes());
    request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request[8..12].copy_from_slice(&sequence.to_ne_bytes());
    // The sender's port, zero, lets the kernel fill in the socket's own.
    request[NLMSG_HEADER] = family_byte(dump.family);
    request
}

/// An address family, as the one byte `struct ifaddrmsg` and `struct rtmsg`
/// hold one in.
fn family_byte(family: AddressFamily) -> u8 {
    u8::try_from(family.as_raw()).expect("an address family fits a byte")
}

/// Reads one datagram of the kernel's answer to the request `sequence` for
/// `dump`, adding to `networks` what each of its messages gives, and returns
/// whether the answer has ended with its last message.
///
/// An answer that ends with an error in place of its last message, that
/// carries a message flagged as written while the kernel's tables changed, or
/// one this does not read to its end, is not read.
fn read_part(
    datagram: &[u8],
    dump: &Dump,
    sequence: u32,
    networks: &mut Vec<(IpAddr, u8)>,
) -> Result<bool, Unread> {
    let mut rest = datagram;
    while !rest.is_empty() {
        let header = rest
            .get(..NLMSG_HEADER)
            .ok_or(Unread::Answer("a message is cut short"))?;
        let length = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        let flags = u16::from_ne_bytes([header[6], header[7]]);
        let answers = u32::from_ne_bytes([header[8], header[9], header[10], header[11]]);
        let payload = rest
            .get(NLMSG_HEADER..length)
            .ok_or(Unread::Answer("a message is cut short"))?;
        if answers == sequence {
            if flags & NLM_F_DUMP_INTR != 0 {
                return Err(Unread::Changed);
            }
            match kind {
                NLMSG_DONE | NLMSG_ERROR => {
                    // Both carry the answer's error, negated, or none.
                    let error = payload
                        .first_chunk::<4>()
                        .map(|error| i32::from_ne_bytes(*error))
                        .ok_or(Unread::Answer("a message is cut short"))?;
                    return match error {
                        0 if kind == NLMSG_DONE => Ok(true),
                        ..0 => Err(Unread::Kernel(Errno::from_raw_os_error(
                            error.saturating_neg(),
                        ))),
                        _ => Err(Unread::Answer("the answer ends without its last message")),
                    };
                }
                kind if kind == dump.answer => match kind {
                    RTM_NEWADDR => read_address(payload, networks)?,
                    _ => read_route(payload, networks)?,
                },
                _ => return Err(Unread::Answer("a message is of a type not asked for")),
            }
            if networks.len() > MAX_NETWORKS {
                return Err(Unread::Answer("the host's networks number more than 1024"));
            }
        }
        rest = rest.get(aligned(length)..).unwrap_or_default();
    }
    Ok(false)
}

/// The attributes of a message, from `bytes`: each one's type and data, in
/// order.
fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), Unread>> {
    std::iter::from_fn(move || {
        if bytes.is_empty() {
            return None;
        }
        let read = bytes
            .get(..RTA_HEADER)
            .and_then(|header| {
                let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
                let kind = u16::from_ne_bytes([header[2], header[3]]) & NLA_TYPE_MASK;
                let data = bytes.get(RTA_HEADER..length)?;
                Some((length, kind, data))
            })
            .map(|(length, kind, data)| {
                bytes = bytes.get(aligned(length)..).unwrap_or_default();
                (kind, data)
            })
            .ok_or(Unread::Answer("an attribute runs past its message"));
        if read.is_err() {
            bytes = &[];
        }
        Some(read)
    })
}

/// The address `data` holds, of `family`'s width: four bytes for IPv4 and
/// sixteen for IPv6.
fn address(family: u8, data: &[u8]) -> Result<IpAddr, Unread> {
    let wrong = Unread::Answer("an address is not of its family's width");
    match family {
        family if family == family_byte(AddressFamily::INET) => <[u8; 4]>::try_from(data)
            .map(IpAddr::from)
            .map_err(|_| wrong),
        _ => <[u8; 16]>::try_from(data)
            .map(IpAddr::from)
            .map_err(|_| wrong),
    }
}

/// The shortest prefix a network of `family` is taken with, and the family's
/// width, for a family this reads.
fn prefix_bounds(family: u8) -> Option<(u8, u8)> {
    match family {
        family if family == family_byte(AddressFamily::INET) => Some((MIN_PREFIX_V4, 32)),
        family if family == family_byte(AddressFamily::INET6) => Some((MIN_PREFIX_V6, 128)),
        _ => None,
    }
}

/// Whether a network or an address is one the host's own networks can hold:
/// not loopback, link-local or multicast, which every rule refuses.
fn ownable(address: &IpAddr) -> bool {
    let link_local = match address {
        IpAddr::V4(address) => address.is_link_local(),
        IpAddr::V6(address) => address.is_unicast_link_local(),
    };
    !address.is_loopback() && !address.is_multicast() && !link_local
}

/// Adds to `networks` what one `RTM_NEWADDR` message's `payload` names, a
/// `struct ifaddrmsg` and then its attributes. A message for a family this
/// does not read adds nothing.
///
/// Each address contributes the network its prefix length makes of it, and
/// its local address alone where that network does not hold it: on a
/// point-to-point link, the address a message names is the peer's. A prefix
/// length shorter than [a network's](MIN_PREFIX_V4) gives the address alone.
fn read_address(payload: &[u8], networks: &mut Vec<(IpAddr, u8)>) -> Result<(), Unread> {
    let (head, attributes_bytes) = payload
        .split_at_checked(IFADDRMSG)
        .ok_or(Unread::Answer("a message is cut short"))?;
    let (family, prefix_len) = (head[0], head[1]);
    let (mut peer, mut local) = (None, None);
    for attribute in attributes(attributes_bytes) {
        match attribute? {
            (IFA_ADDRESS, data) => peer = Some(address(family, data)?),
            (IFA_LOCAL, data) => local = Some(address(family, data)?),
            _ => {}
        }
    }
    let Some((shortest, width)) = prefix_bounds(family) else {
        return Ok(());
    };
    if prefix_len > width {
        return Err(Unread::Answer("a prefix is longer than its family's width"));
    }
    let network = peer
        .filter(ownable)
        .filter(|_| prefix_len >= shortest)
        .map(|peer| (peer, prefix_len));
    let local = local.or(peer).filter(ownable).filter(|&local| {
        !network.is_some_and(|(network, len)| prefix::contains(network, len, local))
    });
    networks.extend(network);
    networks.extend(local.map(|local| (local, width)));
    Ok(())
}

/// Adds to `networks` the network one `RTM_NEWROUTE` message's `payload`
/// reaches directly, a `struct rtmsg` and then its attributes, where it
/// reaches one: a route with no gateway, other than [the
/// default](MIN_PREFIX_V4), of a type that reaches a network.
fn read_route(payload: &[u8], networks: &mut Vec<(IpAddr, u8)>) -> Result<(), Unread> {
    let (head, attributes_bytes) = payload
        .split_at_checked(RTMSG)
        .ok_or(Unread::Answer("a message is cut short"))?;
    let (family, prefix_len, kind) = (head[0], head[1], head[7]);
    let (mut destination, mut gateway, mut nexthops) = (None, false, None);
    for attribute in attributes(attributes_bytes) {
        match attribute? {
            (RTA_DST, data) => destination = Some(address(family, data)?),
            (RTA_GATEWAY | RTA_VIA, _) => gateway = true,
            (RTA_MULTIPATH, data) => nexthops = Some(some_nexthop_is_direct(data)?),
            _ => {}
        }
    }
    let Some((shortest, width)) = prefix_bounds(family) else {
        return Ok(());
    };
    if prefix_len > width {
        return Err(Unread::Answer("a prefix is longer than its family's width"));
    }
    let reaches = matches!(kind, RTN_UNICAST | RTN_LOCAL | RTN_ANYCAST);
    let direct = !gateway && nexthops.unwrap_or(true);
    if !reaches || !direct || prefix_len < shortest {
        return Ok(());
    }
    let network = destination.ok_or(Unread::Answer("a route names no destination"))?;
    if ownable(&network) {
        networks.push((network, prefix_len));
    }
    Ok(())
}

/// Whether one of the nexthops an `RTA_MULTIPATH` attribute's `data` lists,
/// each a `struct rtnexthop` and then its attributes, names no gateway.
fn some_nexthop_is_direct(mut data: &[u8]) -> Result<bool, Unread> {
    let mut direct = false;
    while !data.is_empty() {
        let length = data
            .first_chunk::<2>()
            .map(|length| usize::from(u16::from_ne_bytes(*length)))
            .ok_or(Unread::Answer("a nexthop is cut short"))?;
        let attributes_bytes = data
            .get(RTNEXTHOP..length)
            .ok_or(Unread::Answer("a nexthop is cut short"))?;
        let mut gateway = false;
        for attribute in attributes(attributes_bytes) {
            if matches!(attribute?, (RTA_GATEWAY | RTA_VIA, _)) {
                gateway = true;
            }
        }
        direct |= !gateway;
        data = data.get(aligned(length)..).unwrap_or_default();
    }
    Ok(direct)
}

/// `length` rounded up to the four-byte boundary netlink aligns each message,
/// each attribute and each nexthop to.
fn aligned(length: usize) -> usize {
    length.saturating_add(3) & !3
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use ferroday_cage_testkit::require;

    use super::*;
    use crate::netstack::prefix::holds;

    /// The answer to the request numbered `SEQUENCE`, which the tests read.
    const SEQUENCE: u32 = 7;

    const V4: Dump = DUMPS[0];
    const V6: Dump = DUMPS[1];
    const ROUTES_V4: Dump = DUMPS[2];
    const ROUTES_V6: Dump = DUMPS[3];

    /// A netlink message of type `kind` with `flags`, answering the request
    /// `sequence` numbers, around `payload`, padded as the kernel pads one.
    fn flagged(kind: u16, flags: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(NLMSG_HEADER + payload.len()).unwrap();
        let mut message = length.to_ne_bytes().to_vec();
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&flags.to_ne_bytes());
        message.extend_from_slice(&sequence.to_ne_bytes());
        message.extend_from_slice(&4242u32.to_ne_bytes());
        message.extend_from_slice(payload);
        message.resize(aligned(message.len()), 0);
        message
    }

    /// A message of a dump's answer: flagged as a part of one.
    fn message(kind: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
        flagged(kind, 0x2, sequence, payload)
    }

    /// The message ending an answer, carrying `error`, negated, or none.
    fn done(error: i32) -> Vec<u8> {
        message(NLMSG_DONE, SEQUENCE, &error.to_ne_bytes())
    }

    /// An attribute of type `kind` around `data`, padded.
    fn attribute(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut attribute = u16::try_from(RTA_HEADER + data.len())
            .unwrap()
            .to_ne_bytes()
            .to_vec();
        attribute.extend_from_slice(&kind.to_ne_bytes());
        attribute.extend_from_slice(data);
        attribute.resize(aligned(attribute.len()), 0);
        attribute
    }

    /// An address's bytes, as an attribute holds it.
    fn octets(text: &str) -> Vec<u8> {
        match text.parse::<IpAddr>().unwrap() {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        }
    }

    /// The family byte of an address's text.
    fn family_of(text: &str) -> u8 {
        match text.parse::<IpAddr>().unwrap() {
            IpAddr::V4(_) => family_byte(AddressFamily::INET),
            IpAddr::V6(_) => family_byte(AddressFamily::INET6),
        }
    }

    /// An `RTM_NEWADDR` message's payload: an address of `prefix_len` on
    /// interface 2, of the family of the first of `attributes`, each a type
    /// and an address.
    fn address_payload(prefix_len: u8, attributes: &[(u16, &str)]) -> Vec<u8> {
        let mut payload = vec![family_of(attributes[0].1), prefix_len, 0, 0];
        payload.extend_from_slice(&2u32.to_ne_bytes());
        for (kind, value) in attributes {
            payload.extend(attribute(*kind, &octets(value)));
        }
        payload
    }

    /// How a route in a test reaches what it routes.
    enum Reach<'a> {
        /// Over a device alone.
        Device,
        /// Through a gateway of the route's family.
        Gateway(&'a str),
        /// Through a gateway of another family (`RTA_VIA`).
        OtherFamily,
        /// Through nexthops, each through the gateway given or over a device
        /// alone.
        Multipath(&'a [Option<&'a str>]),
        /// Through a nexthop object the answer names alone.
        Object,
    }

    /// An `RTM_NEWROUTE` message's payload: a route of type `kind` to
    /// `destination`/`prefix_len`, in table 254, reached as `reach` says. A
    /// destination of the unspecified address is written as none, as the
    /// kernel writes a default route.
    fn route_payload(destination: &str, prefix_len: u8, kind: u8, reach: Reach<'_>) -> Vec<u8> {
        let mut payload = vec![family_of(destination), prefix_len, 0, 0, 254, 4, 0, kind];
        payload.extend_from_slice(&0u32.to_ne_bytes());
        if !destination.parse::<IpAddr>().unwrap().is_unspecified() {
            payload.extend(attribute(RTA_DST, &octets(destination)));
        }
        let interface = attribute(4, &2u32.to_ne_bytes());
        match reach {
            Reach::Device => payload.extend(interface),
            Reach::Gateway(gateway) => {
                payload.extend(attribute(RTA_GATEWAY, &octets(gateway)));
                payload.extend(interface);
            }
            Reach::OtherFamily => {
                let mut via = u16::from(family_byte(AddressFamily::INET6))
                    .to_ne_bytes()
                    .to_vec();
                via.extend(octets("fe80::1"));
                payload.extend(attribute(RTA_VIA, &via));
                payload.extend(interface);
            }
            Reach::Multipath(hops) => {
                let mut nexthops = Vec::new();
                for hop in hops {
                    let gateway = hop.map(|gateway| attribute(RTA_GATEWAY, &octets(gateway)));
                    let length = RTNEXTHOP + gateway.as_ref().map_or(0, Vec::len);
                    nexthops.extend_from_slice(&u16::try_from(length).unwrap().to_ne_bytes());
                    nexthops.extend_from_slice(&[0, 0]);
                    nexthops.extend_from_slice(&2u32.to_ne_bytes());
                    nexthops.extend(gateway.unwrap_or_default());
                }
                payload.extend(attribute(RTA_MULTIPATH, &nexthops));
            }
            Reach::Object => payload.extend(attribute(30, &9u32.to_ne_bytes())),
        }
        payload
    }

    /// Reads `messages`, then the answer's end, as one datagram of `dump`'s
    /// answer.
    fn read(dump: &Dump, messages: &[Vec<u8>]) -> Result<Vec<(IpAddr, u8)>, Unread> {
        let mut datagram = messages.concat();
        datagram.extend(done(0));
        let mut networks = Vec::new();
        assert!(read_part(&datagram, dump, SEQUENCE, &mut networks)?);
        Ok(networks)
    }

    fn address(prefix_len: u8, attributes: &[(u16, &str)]) -> Vec<u8> {
        message(
            RTM_NEWADDR,
            SEQUENCE,
            &address_payload(prefix_len, attributes),
        )
    }

    fn route(destination: &str, prefix_len: u8, kind: u8, reach: Reach<'_>) -> Vec<u8> {
        message(
            RTM_NEWROUTE,
            SEQUENCE,
            &route_payload(destination, prefix_len, kind, reach),
        )
    }

    fn network(text: &str, prefix_len: u8) -> (IpAddr, u8) {
        (text.parse().unwrap(), prefix_len)
    }

    #[test]
    fn each_ipv4_address_gives_itself_and_its_network() {
        // A public /32 reached through an `onlink` gateway, an address added
        // with `noprefixroute`, the two ends of a point-to-point link, an
        // address whose prefix is too wide for a network, and loopback and
        // link-local addresses, which are left out.
        let mut messages = Vec::new();
        for (prefix_len, attributes) in [
            (
                32,
                &[(IFA_ADDRESS, "203.0.113.5"), (IFA_LOCAL, "203.0.113.5")][..],
            ),
            (
                24,
                &[(IFA_LOCAL, "198.51.100.7"), (IFA_ADDRESS, "198.51.100.7")],
            ),
            (32, &[(IFA_LOCAL, "192.0.2.1"), (IFA_ADDRESS, "192.0.2.2")]),
            (1, &[(IFA_ADDRESS, "192.0.2.9"), (IFA_LOCAL, "192.0.2.9")]),
            (8, &[(IFA_ADDRESS, "127.0.0.1"), (IFA_LOCAL, "127.0.0.1")]),
            (
                16,
                &[(IFA_ADDRESS, "169.254.7.7"), (IFA_LOCAL, "169.254.7.7")],
            ),
        ] {
            messages.push(address(prefix_len, attributes));
        }
        // A message answering another request is passed over.
        messages.push(message(
            RTM_NEWADDR,
            SEQUENCE + 1,
            &address_payload(32, &[(IFA_ADDRESS, "233.252.0.1")]),
        ));
        let networks = read(&V4, &messages).unwrap();
        assert_eq!(
            networks,
            [
                network("203.0.113.5", 32),
                network("198.51.100.7", 24),
                network("192.0.2.2", 32),
                network("192.0.2.1", 32),
                network("192.0.2.9", 32),
            ]
        );
        assert!(holds(&networks, "198.51.100.200".parse().unwrap()));
        assert!(!holds(&networks, "203.0.113.6".parse().unwrap()));
    }

    #[test]
    fn each_ipv6_address_gives_itself_and_its_network() {
        // A global address and a unique local one, each with its prefix; one
        // whose prefix is too wide for a network, and one just narrow enough;
        // a point-to-point link's two ends; and loopback and link-local
        // addresses, which are left out.
        let networks = read(
            &V6,
            &[
                address(64, &[(IFA_ADDRESS, "2001:db8:1:2::5")]),
                address(48, &[(IFA_ADDRESS, "fd12:3456:789a::1")]),
                address(11, &[(IFA_ADDRESS, "2001:db8:17::1")]),
                address(12, &[(IFA_ADDRESS, "2001:db8:18::1")]),
                address(
                    128,
                    &[
                        (IFA_ADDRESS, "2001:db8:20::2"),
                        (IFA_LOCAL, "2001:db8:20::1"),
                    ],
                ),
                address(128, &[(IFA_ADDRESS, "::1")]),
                address(64, &[(IFA_ADDRESS, "fe80::5")]),
            ],
        )
        .unwrap();
        assert_eq!(
            networks,
            [
                network("2001:db8:1:2::5", 64),
                network("fd12:3456:789a::1", 48),
                network("2001:db8:17::1", 128),
                network("2001:db8:18::1", 12),
                network("2001:db8:20::2", 128),
                network("2001:db8:20::1", 128),
            ]
        );
        assert!(holds(&networks, "2001:db8:1:2::77".parse().unwrap()));
        assert!(!holds(&networks, "fd12:3456:789b::1".parse().unwrap()));
    }

    #[test]
    fn the_routes_that_reach_a_network_directly_are_read_and_the_rest_left_out() {
        // A LAN over a device; a /32 a table other than main reaches; a
        // multipath route one of whose nexthops is direct; a network a nexthop
        // object reaches, whose gateway the answer does not name; a block
        // `local` has the host answer for; and an anycast address.
        for (dump, own, reached) in [
            (
                &ROUTES_V4,
                vec![
                    route("192.0.2.0", 24, RTN_UNICAST, Reach::Device),
                    route("198.51.100.9", 32, RTN_UNICAST, Reach::Device),
                    route(
                        "203.0.113.0",
                        25,
                        RTN_UNICAST,
                        Reach::Multipath(&[Some("192.0.2.1"), None]),
                    ),
                    route("203.0.113.128", 25, RTN_UNICAST, Reach::Object),
                    route("198.18.0.0", 15, RTN_LOCAL, Reach::Device),
                    route("10.0.0.0", 8, RTN_ANYCAST, Reach::Device),
                ],
                [
                    network("192.0.2.0", 24),
                    network("198.51.100.9", 32),
                    network("203.0.113.0", 25),
                    network("203.0.113.128", 25),
                    network("198.18.0.0", 15),
                    network("10.0.0.0", 8),
                ],
            ),
            (
                &ROUTES_V6,
                vec![
                    route("2001:db8:1:2::", 64, RTN_UNICAST, Reach::Device),
                    route("2001:db8:17::2", 128, RTN_UNICAST, Reach::Device),
                    route(
                        "2001:db8:b::",
                        48,
                        RTN_UNICAST,
                        Reach::Multipath(&[None, Some("fe80::1")]),
                    ),
                    route("2001:db8:c::", 48, RTN_UNICAST, Reach::Object),
                    route("2001:db8:12::", 48, RTN_LOCAL, Reach::Device),
                    route("2001:db8:19::", 128, RTN_ANYCAST, Reach::Device),
                ],
                [
                    network("2001:db8:1:2::", 64),
                    network("2001:db8:17::2", 128),
                    network("2001:db8:b::", 48),
                    network("2001:db8:c::", 48),
                    network("2001:db8:12::", 48),
                    network("2001:db8:19::", 128),
                ],
            ),
        ] {
            assert_eq!(read(dump, &own).unwrap(), reached);
        }
        let (blackhole, unreachable, prohibit, throw) = (6, 7, 8, 9);
        let (broadcast, multicast) = (3, 5);
        for (dump, left_out) in [
            // Through a gateway, of the route's family or of another, and
            // through nexthops that all name one.
            (
                &ROUTES_V4,
                route("192.0.2.0", 24, RTN_UNICAST, Reach::Gateway("198.51.100.1")),
            ),
            (
                &ROUTES_V4,
                route("192.0.2.0", 24, RTN_UNICAST, Reach::OtherFamily),
            ),
            (
                &ROUTES_V6,
                route(
                    "2001:db8:9::",
                    48,
                    RTN_UNICAST,
                    Reach::Multipath(&[Some("fe80::1"), Some("fe80::2")]),
                ),
            ),
            // The default route over a tunnel, and the parts of one.
            (&ROUTES_V4, route("0.0.0.0", 0, RTN_UNICAST, Reach::Device)),
            (
                &ROUTES_V4,
                route("128.0.0.0", 1, RTN_UNICAST, Reach::Device),
            ),
            (&ROUTES_V4, route("10.0.0.0", 7, RTN_UNICAST, Reach::Device)),
            (&ROUTES_V6, route("::", 0, RTN_UNICAST, Reach::Device)),
            (&ROUTES_V6, route("2000::", 4, RTN_UNICAST, Reach::Device)),
            // Routes that refuse what they match, and broadcast and multicast
            // ones.
            (&ROUTES_V4, route("192.0.2.0", 24, blackhole, Reach::Device)),
            (
                &ROUTES_V6,
                route("2001:db8:e::", 48, unreachable, Reach::Device),
            ),
            (
                &ROUTES_V6,
                route("2001:db8:e::", 48, prohibit, Reach::Device),
            ),
            (&ROUTES_V4, route("192.0.2.0", 24, throw, Reach::Device)),
            (
                &ROUTES_V4,
                route("192.0.2.255", 32, broadcast, Reach::Device),
            ),
            (&ROUTES_V6, route("ff00::", 8, multicast, Reach::Device)),
            // Loopback, link-local and multicast networks, refused under
            // every rule.
            (&ROUTES_V4, route("127.0.0.0", 8, RTN_LOCAL, Reach::Device)),
            (&ROUTES_V6, route("::1", 128, RTN_LOCAL, Reach::Device)),
            (
                &ROUTES_V4,
                route("169.254.0.0", 16, RTN_UNICAST, Reach::Device),
            ),
            (&ROUTES_V6, route("fe80::", 64, RTN_UNICAST, Reach::Device)),
            (&ROUTES_V6, route("ff02::", 16, RTN_UNICAST, Reach::Device)),
        ] {
            assert_eq!(read(dump, &[left_out]).unwrap(), [], "{dump:?}");
        }
    }

    #[test]
    fn an_answer_that_does_not_read_is_not_read_at_all() {
        let whole = address(32, &[(IFA_ADDRESS, "203.0.113.5")]);
        // A message shorter than its header says, or than a header, an
        // attribute running past its message, an address of the wrong width,
        // and a prefix longer than its family's.
        let mut overlong = whole.clone();
        overlong[0] += 4;
        let mut attribute = whole.clone();
        attribute[NLMSG_HEADER + IFADDRMSG] = 12;
        let mut wide = whole.clone();
        wide[NLMSG_HEADER + IFADDRMSG] = 7;
        let mut prefix = whole.clone();
        prefix[NLMSG_HEADER + 1] = 33;
        for datagram in [
            &whole[..whole.len() - 1],
            &whole[..8],
            &overlong,
            &attribute,
            &wide,
            &prefix,
        ] {
            let mut networks = Vec::new();
            assert!(matches!(
                read_part(datagram, &V4, SEQUENCE, &mut networks),
                Err(Unread::Answer(_))
            ));
        }
        // A route naming no destination but the default's prefix, and a
        // nexthop running past its attribute.
        let mut nameless = route_payload("192.0.2.0", 24, RTN_UNICAST, Reach::Device);
        nameless.drain(RTMSG..RTMSG + 8);
        let mut hop = route_payload("192.0.2.0", 24, RTN_UNICAST, Reach::Multipath(&[None]));
        let at = hop.len() - RTNEXTHOP;
        hop[at] = 12;
        for payload in [nameless, hop] {
            assert!(matches!(
                read(&ROUTES_V4, &[message(RTM_NEWROUTE, SEQUENCE, &payload)]),
                Err(Unread::Answer(_))
            ));
        }
    }

    #[test]
    fn an_answer_ends_with_its_last_message_and_fails_with_an_error() {
        let one = address(32, &[(IFA_ADDRESS, "203.0.113.5")]);
        // An answer goes on until its last message.
        let mut networks = Vec::new();
        assert_eq!(read_part(&one, &V4, SEQUENCE, &mut networks), Ok(false));
        assert_eq!(networks, [network("203.0.113.5", 32)]);
        // The kernel's error, in place of the last message or in it.
        for end in [
            message(NLMSG_ERROR, SEQUENCE, &(-1i32).to_ne_bytes()),
            done(-16),
        ] {
            let mut networks = Vec::new();
            assert!(matches!(
                read_part(&[one.clone(), end].concat(), &V4, SEQUENCE, &mut networks),
                Err(Unread::Kernel(_))
            ));
        }
        // An acknowledgement in place of the last message, and a message of a
        // type not asked for.
        for end in [
            message(NLMSG_ERROR, SEQUENCE, &0i32.to_ne_bytes()),
            message(RTM_NEWROUTE, SEQUENCE, &[0; RTMSG]),
        ] {
            let mut networks = Vec::new();
            assert!(matches!(
                read_part(&end, &V4, SEQUENCE, &mut networks),
                Err(Unread::Answer(_))
            ));
        }
        // A message the kernel wrote while its tables changed.
        let changed = flagged(
            RTM_NEWADDR,
            0x2 | NLM_F_DUMP_INTR,
            SEQUENCE,
            &address_payload(32, &[(IFA_ADDRESS, "203.0.113.5")]),
        );
        assert_eq!(
            read_part(&changed, &V4, SEQUENCE, &mut Vec::new()),
            Err(Unread::Changed)
        );
        // Each is named for the answer it ended.
        let failure = failure(V4.what, Unread::Kernel(Errno::PERM));
        assert!(failure.to_string().contains("IPv4 addresses"), "{failure}");
        assert!(std::error::Error::source(&failure).is_some());
    }

    #[test]
    fn networks_past_the_bound_are_not_read() {
        let messages: Vec<_> = (0..=MAX_NETWORKS)
            .map(|at| {
                let at = u32::try_from(at).unwrap();
                let address = Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 0, 0)) + at);
                route(&address.to_string(), 32, RTN_UNICAST, Reach::Device)
            })
            .collect();
        assert_eq!(
            read(&ROUTES_V4, &messages[..MAX_NETWORKS]).map(|networks| networks.len()),
            Ok(MAX_NETWORKS)
        );
        assert!(matches!(
            read(&ROUTES_V4, &messages),
            Err(Unread::Answer(_))
        ));
    }

    /// Set, in a rerun of
    /// [`the_kernel_lists_the_networks_the_host_reaches_directly`], to make the
    /// rerun's namespace the host it reads.
    const ROUTES: &str = "FERRODAY_CAGE_TEST_OWN_ROUTES";

    /// The rerun's host is a network namespace of its own, with a tunnel
    /// device whose name is not UTF-8, an IPv4 address of its own, the address
    /// DHCPv6 gives a host, and the routes beside them, in the main table and
    /// another.
    #[test]
    fn the_kernel_lists_the_networks_the_host_reaches_directly() {
        use std::process::{Command, Stdio};

        if std::env::var_os(ROUTES).is_some() {
            let networks = networks().expect("the host's networks read");
            for (own, what) in [
                ("192.0.2.5", "the host's own IPv4 address"),
                ("198.51.100.77", "a network another table reaches"),
                ("2001:db8:1:2::5", "the host's own address"),
                ("2001:db8:1:2::77", "a peer on the on-link prefix"),
                ("2001:db8:12::9", "a block the host answers for"),
            ] {
                assert!(
                    holds(&networks, own.parse().unwrap()),
                    "{what} in {networks:?}"
                );
            }
            for (elsewhere, what) in [
                ("203.0.113.9", "an IPv4 network through a gateway"),
                ("2001:db8:9::9", "a network through a gateway"),
                ("2001:db8:e::9", "a blackhole"),
                ("2a00::1", "the tunnel's default route"),
                ("127.0.0.1", "loopback"),
            ] {
                assert!(
                    !holds(&networks, elsewhere.parse().unwrap()),
                    "{what} in {networks:?}"
                );
            }
            return;
        }
        if !require::userns()
            || !require::tun()
            || !require::TUN.holds(
                std::path::Path::new("/proc/net/if_inet6").exists(),
                "the kernel has IPv6 turned off",
            )
            || !require::TUN.holds(
                Command::new("ip")
                    .arg("-V")
                    .output()
                    .is_ok_and(|version| version.stdout.starts_with(b"ip utility, iproute2")),
                "the host has no `ip` of iproute2's",
            )
        {
            return;
        }
        let script = "set -e
            tun=$(printf 't\\377')
            ip link set lo up
            ip tuntap add dev $tun mode tun
            ip link set $tun up
            ip address add 192.0.2.5/32 dev $tun
            ip route add 198.51.100.0/24 dev $tun table 7
            ip route add 203.0.113.0/24 via 192.0.2.1 dev $tun onlink
            ip -6 address add 2001:db8:1:2::5/128 dev $tun nodad
            ip -6 route add 2001:db8:1:2::/64 dev $tun
            ip -6 route add 2001:db8:9::/48 via 2001:db8:1:2::1 dev $tun
            ip -6 route add blackhole 2001:db8:e::/48
            ip -6 route add local 2001:db8:12::/48 dev lo
            ip -6 route add default dev $tun
            ip -6 route add 2000::/4 dev $tun
            exec \"$@\"";
        let mut command = Command::new("unshare");
        command
            .args(["--user", "--map-root-user", "--net", "--", "sh", "-c"])
            .args([script, "sh"])
            .arg(std::env::current_exe().expect("the test binary has a path"))
            .args(ferroday_cage_testkit::process::rerun_args(
                &ferroday_cage_testkit::test_name!(
                    the_kernel_lists_the_networks_the_host_reaches_directly
                ),
            ))
            .env(ROUTES, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = ferroday_cage_testkit::process::run_bounded(
            &mut command,
            std::time::Duration::from_secs(60),
        );
        assert!(
            output.status.success(),
            "the rerun read otherwise:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn the_kernel_lists_the_address_the_host_connects_from() {
        let Some(own) = require::routable_v4() else {
            return;
        };
        let networks = networks().expect("the host's networks read");
        assert!(holds(&networks, IpAddr::V4(own)), "{own} in {networks:?}");
        assert!(
            !holds(&networks, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "{networks:?}"
        );
    }
}
