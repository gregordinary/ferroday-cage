//! The host's own networks: the addresses its interfaces hold, each with the
//! network its prefix makes of it, and the networks its routes reach directly.
//!
//! A name anyone can register can be resolved to an address on the host's own
//! network, so an allow name rule admits none there, as it admits none in a
//! private range ([`Policy::decide`](super::policy::Policy::decide)). The
//! private ranges are fixed; these are read from the host when a stack
//! attaches, so they cover a LAN numbered from global addresses, and the
//! host's own public addresses, where a service bound to every address
//! answers. They are a snapshot: a network the host joins later is not among
//! them.
//!
//! IPv4's addresses are read over rtnetlink (`RTM_GETADDR`), since the kernel
//! lists them in no file, and IPv6's from `/proc/net/if_inet6`. Each address is
//! taken whatever routes it has: a public `/32` reached through an `onlink`
//! gateway, one added with `noprefixroute`, and one whose routes are in a table
//! other than main. The routes `/proc/net/route` and `/proc/net/ipv6_route` list
//! with no gateway, the default route aside, add the networks no address's
//! prefix makes: a LAN whose router advertises its prefix as on-link while
//! DHCPv6 gives each address alone, as a `/128`, among them. The files say all
//! that is asked of a route here, so no route is asked for over rtnetlink.
//! IPv4's file lists the main table alone, so a network that only another
//! table's route reaches is not among them. IPv6's lists every table. Loopback
//! and link-local addresses are refused under every rule and are left out here.

use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType};

use super::prefix;
use crate::mechanism::frame::retry_on_intr;
use crate::number;

/// The most of one of the three files, or of the kernel's answer listing the
/// IPv4 addresses, that is read. A host's on-link routes and addresses take a
/// line or a message each, of about a hundred bytes; a router holding a full
/// table lists its routes with a gateway, which this leaves out, and reading
/// past this would read them.
///
/// The files are the kernel's, which are otherwise read whole, and what is
/// read of them is cut here rather than refused past the bound. A host holding
/// a full routing table lists more than a hundred megabytes in them, and a file
/// refused would contribute no network at all, where one cut contributes those
/// listed before the cut.
const MAX_FILE_BYTES: u64 = 1 << 20;

/// The most networks kept, past which the rest of a file, or of the kernel's
/// answer, is not read.
const MAX_NETWORKS: usize = 1024;

/// The scope `/proc/net/if_inet6` gives a global address.
const SCOPE_GLOBAL: u32 = 0;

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

/// The flags `/proc/net/ipv6_route` gives a route (`linux/route.h`,
/// `linux/ipv6_route.h`) through a gateway, and one to an address the host
/// answers at itself.
const RTF_GATEWAY: u32 = 0x0002;
const RTF_LOCAL: u32 = 0x8000_0000;

/// The name of the loopback device, which the kernel gives it in every network
/// namespace.
const LOOPBACK_DEVICE: &str = "lo";

/// What `/proc/net/route` gives as the device of a route with none.
const NO_DEVICE: &str = "*";

/// What rtnetlink's dump of the IPv4 addresses is asked and answered with
/// (`linux/netlink.h`, `linux/rtnetlink.h`, `linux/if_addr.h`): the sizes of a
/// message's header, of `struct ifaddrmsg` and of an attribute's header, the
/// message types and flags of the request and its answer, and the two
/// attributes that carry an address. Every field is in the host's byte order.
const NLMSG_HEADER: usize = 16;
const IFADDRMSG: usize = 8;
const RTA_HEADER: usize = 4;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

/// The sequence number the request carries, which every message answering it
/// repeats.
const SEQUENCE: u32 = 1;

/// The largest datagram a part of the kernel's answer comes in. The kernel
/// sizes each part of a dump to what the reader's last read could take, up to
/// 32 KiB, so a buffer of that size takes any part whole.
const MAX_DATAGRAM: usize = 32 * 1024;

/// The host's own networks, as networks and their prefix lengths, read now.
/// A file that cannot be read, or an rtnetlink socket the caller cannot open
/// or the kernel does not answer, contributes none.
///
/// The addresses come first, so the bound on how many are kept leaves routes
/// out before them.
pub(super) fn networks() -> Vec<(IpAddr, u8)> {
    // Read as bytes, since an interface's name, which a line can hold, is any
    // bytes but whitespace, a colon and a slash.
    let read = |path: &str| {
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(MAX_FILE_BYTES).read_to_end(&mut bytes))
            .map(|_| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default()
    };
    let mut networks = addresses_v4();
    networks.extend(addresses_v6(&read("/proc/net/if_inet6")));
    networks.extend(routes_v4(&read("/proc/net/route")));
    networks.extend(routes_v6(&read("/proc/net/ipv6_route")));
    networks.truncate(MAX_NETWORKS);
    networks
}

/// The networks of the IPv4 addresses the host's interfaces hold, asked of
/// the kernel over rtnetlink.
///
/// An answer that ends early, or that cannot be read on, contributes what it
/// held so far. A datagram any sender but the kernel sent is passed over:
/// another process can address a netlink socket by its port.
fn addresses_v4() -> Vec<(IpAddr, u8)> {
    let mut networks = Vec::new();
    let _ = dump_addresses_v4(&mut networks);
    networks.truncate(MAX_NETWORKS);
    networks
}

/// Asks the kernel for every IPv4 address and reads its answer into
/// `networks`, until the answer ends or [`MAX_FILE_BYTES`] of it have been
/// read.
///
/// The socket does not block. The kernel writes the first part of its answer
/// while it takes the request, and each further part while the read of the one
/// before it takes that, so a read that would wait finds an answer that has
/// ended, or one that will not come, and ends the reading rather than holding
/// the attachment on it.
fn dump_addresses_v4(networks: &mut Vec<(IpAddr, u8)>) -> Result<(), Errno> {
    let socket = rustix::net::socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    let kernel = SocketAddrNetlink::new(0, 0);
    retry_on_intr!(rustix::net::sendto(
        &socket,
        &address_request(),
        SendFlags::empty(),
        &kernel
    ))?;
    let mut datagram = vec![0; MAX_DATAGRAM];
    let mut read = 0;
    while read < MAX_FILE_BYTES && networks.len() < MAX_NETWORKS {
        let (taken, length, sender) = retry_on_intr!(rustix::net::recvfrom(
            &socket,
            &mut datagram[..],
            RecvFlags::TRUNC
        ))?;
        read += u64::try_from(length).unwrap_or(u64::MAX);
        if length > taken {
            break;
        }
        let from_kernel = sender
            .and_then(|sender| SocketAddrNetlink::try_from(sender).ok())
            .is_some_and(|sender| sender.pid() == 0);
        if from_kernel && read_addresses(&datagram[..taken], networks) {
            break;
        }
    }
    Ok(())
}

/// The request for a dump of every IPv4 address: a message header, then a
/// `struct ifaddrmsg` naming the family alone.
fn address_request() -> [u8; NLMSG_HEADER + IFADDRMSG] {
    let mut request = [0; NLMSG_HEADER + IFADDRMSG];
    let length = u32::try_from(request.len()).expect("the request is a few bytes long");
    request[0..4].copy_from_slice(&length.to_ne_bytes());
    request[4..6].copy_from_slice(&RTM_GETADDR.to_ne_bytes());
    request[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    request[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
    // The sender's port, zero, lets the kernel fill in the socket's own.
    request[NLMSG_HEADER] = address_family_inet();
    request
}

/// `AF_INET`, as the one byte `struct ifaddrmsg` holds a family in.
fn address_family_inet() -> u8 {
    u8::try_from(AddressFamily::INET.as_raw()).expect("AF_INET fits a byte")
}

/// Reads one datagram of the kernel's answer to [`address_request`], adding
/// to `networks` each address an `RTM_NEWADDR` message names, and returns
/// whether the answer has ended: with its last message, with an error in
/// place of one, or with a message this does not read to its end.
///
/// Each address contributes the network its prefix length makes of it, and
/// its local address alone where that network does not hold it: on a
/// point-to-point link, the address a message names is the peer's. A prefix
/// length shorter than [a network's](MIN_PREFIX_V4) is taken as no network. A
/// message answering another request than [`SEQUENCE`] is passed over.
fn read_addresses(datagram: &[u8], networks: &mut Vec<(IpAddr, u8)>) -> bool {
    let mut rest = datagram;
    while !rest.is_empty() {
        let Some(header) = rest.get(..NLMSG_HEADER) else {
            return true;
        };
        let length = u32::from_ne_bytes([header[0], header[1], header[2], header[3]]);
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        let kind = u16::from_ne_bytes([header[4], header[5]]);
        let sequence = u32::from_ne_bytes([header[8], header[9], header[10], header[11]]);
        let Some(payload) = rest.get(NLMSG_HEADER..length) else {
            return true;
        };
        if sequence == SEQUENCE {
            match kind {
                NLMSG_DONE | NLMSG_ERROR => return true,
                RTM_NEWADDR if !read_address(payload, networks) => return true,
                _ => {}
            }
        }
        rest = rest.get(aligned(length)..).unwrap_or_default();
    }
    false
}

/// Adds to `networks` what one `RTM_NEWADDR` message's `payload` names, a
/// `struct ifaddrmsg` and then its attributes, and returns whether it read to
/// its end. A message for another family than IPv4 adds nothing.
fn read_address(payload: &[u8], networks: &mut Vec<(IpAddr, u8)>) -> bool {
    let Some((head, mut attributes)) = payload.split_at_checked(IFADDRMSG) else {
        return false;
    };
    let (family, prefix_len) = (head[0], head[1]);
    let (mut address, mut local) = (None, None);
    while let Some(header) = attributes.get(..RTA_HEADER) {
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let kind = u16::from_ne_bytes([header[2], header[3]]);
        let Some(data) = attributes.get(RTA_HEADER..length) else {
            return false;
        };
        let value = <[u8; 4]>::try_from(data).ok().map(Ipv4Addr::from);
        match kind {
            IFA_ADDRESS => address = value,
            IFA_LOCAL => local = value,
            _ => {}
        }
        attributes = attributes.get(aligned(length)..).unwrap_or_default();
    }
    if family != address_family_inet() || prefix_len > 32 {
        return true;
    }
    let own = |address: &Ipv4Addr| !address.is_loopback() && !address.is_link_local();
    let network = address
        .filter(own)
        .filter(|_| prefix_len >= MIN_PREFIX_V4)
        .map(|address| (IpAddr::V4(address), prefix_len));
    let local = local
        .or(address)
        .filter(own)
        .map(IpAddr::V4)
        .filter(|&local| {
            !network.is_some_and(|(network, len)| prefix::contains(network, len, local))
        });
    networks.extend(network);
    networks.extend(local.map(|local| (local, 32)));
    true
}

/// `length` rounded up to the four-byte boundary netlink aligns each message
/// and each attribute to.
fn aligned(length: usize) -> usize {
    length.saturating_add(3) & !3
}

/// The networks `/proc/net/route`'s `text` routes to directly: a route with no
/// gateway, other than [the default](MIN_PREFIX_V4), over a device. A route
/// that refuses what it matches is listed over none, and reaches no network.
///
/// The kernel prints each address as the hexadecimal of the 32-bit value it
/// holds in network order, so its native-order bytes are the address's.
fn routes_v4(text: &str) -> Vec<(IpAddr, u8)> {
    let hex = |field: &str| number::digits_in::<u32>(field, 16);
    text.lines()
        .skip(1)
        .filter_map(|line| {
            // The kernel keeps ASCII whitespace out of an interface's name, the
            // first field, and no other.
            let fields: Vec<&str> = line.split_ascii_whitespace().collect();
            let device = *fields.first()?;
            let (destination, gateway, mask) = (
                hex(fields.get(1)?)?,
                hex(fields.get(2)?)?,
                hex(fields.get(7)?)?,
            );
            let mask = Ipv4Addr::from(mask.to_ne_bytes());
            let prefix_len = u8::try_from(u32::from(mask).leading_ones()).ok()?;
            let direct = gateway == 0 && device != NO_DEVICE;
            (direct && prefix_len >= MIN_PREFIX_V4).then(|| {
                let network = IpAddr::V4(Ipv4Addr::from(destination.to_ne_bytes()));
                (network, prefix_len)
            })
        })
        .filter(|&(network, _)| !network.is_loopback())
        .take(MAX_NETWORKS)
        .collect()
}

/// The networks `/proc/net/if_inet6`'s `text` gives the host's global
/// addresses: each address with the prefix length it is configured with, or
/// alone where that is shorter than [a network's](MIN_PREFIX_V6).
fn addresses_v6(text: &str) -> Vec<(IpAddr, u8)> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let address: u128 = number::digits_in(fields.first()?, 16)?;
            let prefix_len: u8 = number::digits_in(fields.get(2)?, 16)?;
            let scope: u32 = number::digits_in(fields.get(3)?, 16)?;
            let network_len = match prefix_len {
                ..MIN_PREFIX_V6 => 128,
                _ => prefix_len,
            };
            (scope == SCOPE_GLOBAL && prefix_len <= 128)
                .then_some((IpAddr::V6(Ipv6Addr::from(address)), network_len))
        })
        .take(MAX_NETWORKS)
        .collect()
}

/// The networks `/proc/net/ipv6_route`'s `text` routes to directly: a route
/// with no gateway, other than [the default](MIN_PREFIX_V6).
///
/// The file lists the routes of every table, those the kernel keeps for the
/// host's own addresses among them. A route to an address the host answers at,
/// its own or an anycast one, is taken as any other is: `local` can give the
/// host a whole block to answer for, which no interface's address shows. Any
/// other route over the loopback device is one that refuses what it matches,
/// a blackhole or an unreachable network, which the kernel lists there and
/// which reaches nothing. Such a route is commonly a site's aggregate, around
/// networks other routes reach through a gateway.
fn routes_v6(text: &str) -> Vec<(IpAddr, u8)> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let network: u128 = number::digits_in(fields.first()?, 16)?;
            let prefix_len: u8 = number::digits_in(fields.get(1)?, 16)?;
            let flags: u32 = number::digits_in(fields.get(8)?, 16)?;
            let device = *fields.get(9)?;
            let network = Ipv6Addr::from(network);
            let direct =
                flags & RTF_GATEWAY == 0 && (device != LOOPBACK_DEVICE || flags & RTF_LOCAL != 0);
            let unicast = !network.is_loopback()
                && !network.is_multicast()
                && !network.is_unicast_link_local();
            (direct && unicast && (MIN_PREFIX_V6..=128).contains(&prefix_len))
                .then_some((IpAddr::V6(network), prefix_len))
        })
        .take(MAX_NETWORKS)
        .collect()
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::require;

    use super::*;
    use crate::netstack::prefix::holds;

    // The text is as a little-endian host's kernel prints it.
    #[cfg(target_endian = "little")]
    #[test]
    fn the_directly_routed_networks_are_read_and_the_rest_left_out() {
        // A default route through a gateway, the LAN it reaches directly, a
        // docker bridge, a route through another gateway, and loopback. A
        // tunnel's default route in its two halves, a `/8` through a tunnel
        // whose name holds a space that is not ASCII, a blackhole, and an
        // unreachable network.
        let routes = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
eth0\t00000A0A\t0201A8C0\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0
lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0
tun0\t00000000\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0
tun0\t00000080\t00000000\t0001\t0\t0\t0\t00000080\t0\t0\t0
tun\u{2003}0\t0000000A\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0
*\t006433C6\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
*\t006533C6\t00000000\t0201\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        assert_eq!(
            routes_v4(routes),
            [
                ("192.168.1.0".parse().unwrap(), 24),
                ("172.17.0.0".parse().unwrap(), 16),
                ("10.0.0.0".parse().unwrap(), 8),
            ]
        );
    }

    #[test]
    fn a_global_address_gives_its_network_and_a_link_local_one_none() {
        let addresses = "\
00000000000000000000000000000001 01 80 10 80       lo
20010db8000100020000000000000005 02 40 00 80     eth0
fe800000000000000000000000000005 02 40 20 80     eth0
";
        assert_eq!(
            addresses_v6(addresses),
            [("2001:db8:1:2::5".parse().unwrap(), 64)]
        );
        let networks = addresses_v6(addresses);
        assert!(holds(&networks, "2001:db8:1:2::77".parse().unwrap()));
        assert!(!holds(&networks, "2001:db8:1:3::5".parse().unwrap()));
    }

    #[test]
    fn an_address_s_prefix_too_wide_for_a_network_gives_the_address_alone() {
        let addresses = "\
20010db8001600000000000000000001 03 00 00 82       v1
20010db8001700000000000000000001 04 0b 00 80       v2
20010db8001800000000000000000001 05 0c 00 80       v3
";
        assert_eq!(
            addresses_v6(addresses),
            [
                network("2001:db8:16::1", 128),
                network("2001:db8:17::1", 128),
                network("2001:db8:18::1", 12),
            ]
        );
    }

    /// The lines as a kernel printed them for routes made over a dummy device
    /// `d0` and a tunnel `t0`.
    #[test]
    fn the_ipv6_networks_the_host_reaches_directly_are_read_and_the_rest_left_out() {
        let none = "00000000000000000000000000000000";
        let line = |network: &str, len: &str, gateway: &str, flags: &str, device: &str| {
            format!(
                "{network} {len} {none} 00 {gateway} 00000400 00000001 00000000 {flags} {device:>8}\n"
            )
        };
        let direct = |network: &str, len: &str, flags: &str, device: &str| {
            line(network, len, none, flags, device)
        };
        // A LAN whose router advertises its prefix as on-link, with the host's
        // own /128 on it and that address's entry in the local table; a network
        // of a nexthop object's; the far end of a point-to-point link; a block
        // `local` has the host answer for; and an anycast address of the host's
        // own.
        let own = [
            direct("20010db8000100020000000000000000", "40", "00000001", "d0"),
            direct("20010db8000100020000000000000005", "80", "80200001", "d0"),
            direct("20010db8000b00000000000000000000", "30", "00000001", "d0"),
            direct("20010db8001700000000000000000002", "80", "00000001", "t0"),
            direct("20010db8001200000000000000000000", "30", "80000001", "lo"),
            direct("20010db8001900000000000000000000", "80", "00300001", "d0"),
        ];
        assert_eq!(
            routes_v6(&own.concat()),
            [
                network("2001:db8:1:2::", 64),
                network("2001:db8:1:2::5", 128),
                network("2001:db8:b::", 48),
                network("2001:db8:17::2", 128),
                network("2001:db8:12::", 48),
                network("2001:db8:19::", 128),
            ]
        );
        let gateway = "fe800000000000000000000000000001";
        for left_out in [
            // Through a gateway.
            line(
                "20010db8000900000000000000000000",
                "30",
                gateway,
                "00000003",
                "d0",
            ),
            // The default route through a tunnel, and the parts of one.
            direct(none, "00", "00000001", "t0"),
            direct(none, "01", "00000001", "t0"),
            direct("20000000000000000000000000000000", "04", "00000001", "t0"),
            // A blackhole, one held in a nexthop object, and the kernel's own
            // entry for what nothing routes.
            direct("20010db8000e00000000000000000000", "30", "00200200", "lo"),
            direct("20010db8000d00000000000000000000", "30", "00000001", "lo"),
            direct(none, "00", "00200200", "lo"),
            // Loopback, link-local and multicast, refused under every rule.
            direct("00000000000000000000000000000001", "80", "80200001", "lo"),
            direct("fe800000000000000000000000000000", "40", "00000001", "d0"),
            direct("ff000000000000000000000000000000", "08", "00000001", "d0"),
            // Lines that do not read.
            "20010db8001a00000000000000000000 40\n".to_string(),
            direct("20010db8001b00000000000000000000", "90", "00000001", "d0"),
        ] {
            assert_eq!(routes_v6(&left_out), [], "{left_out}");
        }
    }

    /// Set, in a rerun of
    /// [`the_kernel_lists_the_ipv6_networks_the_host_reaches_directly`], to
    /// make the rerun's namespace the host it reads.
    const IPV6_ROUTES: &str = "FERRODAY_CAGE_TEST_IPV6_ROUTES";

    /// The rerun's host is a network namespace of its own, with a tunnel
    /// device whose name is not UTF-8, the address DHCPv6 gives a host, and the
    /// routes beside it.
    #[test]
    fn the_kernel_lists_the_ipv6_networks_the_host_reaches_directly() {
        use std::process::{Command, Stdio};

        if std::env::var_os(IPV6_ROUTES).is_some() {
            let networks = networks();
            for (own, what) in [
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
                ("2001:db8:9::9", "a network through a gateway"),
                ("2001:db8:e::9", "a blackhole"),
                ("2a00::1", "the tunnel's default route"),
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
                    the_kernel_lists_the_ipv6_networks_the_host_reaches_directly
                ),
            ))
            .env(IPV6_ROUTES, "1")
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

    /// A netlink message of type `kind`, answering the request `sequence`
    /// numbers, around `payload`, padded as the kernel pads one.
    fn message(kind: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(NLMSG_HEADER + payload.len()).unwrap();
        let mut message = length.to_ne_bytes().to_vec();
        message.extend_from_slice(&kind.to_ne_bytes());
        message.extend_from_slice(&2u16.to_ne_bytes());
        message.extend_from_slice(&sequence.to_ne_bytes());
        message.extend_from_slice(&4242u32.to_ne_bytes());
        message.extend_from_slice(payload);
        message.resize(aligned(message.len()), 0);
        message
    }

    /// An `RTM_NEWADDR` message's payload: an IPv4 address of `prefix_len`
    /// on interface 2, and `attributes`, each a type and an address.
    fn address(prefix_len: u8, attributes: &[(u16, &str)]) -> Vec<u8> {
        let mut payload = vec![address_family_inet(), prefix_len, 0, 0];
        payload.extend_from_slice(&2u32.to_ne_bytes());
        for (kind, value) in attributes {
            let value: Ipv4Addr = value.parse().unwrap();
            payload.extend_from_slice(&8u16.to_ne_bytes());
            payload.extend_from_slice(&kind.to_ne_bytes());
            payload.extend_from_slice(&value.octets());
        }
        payload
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
        let mut datagram = Vec::new();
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
            datagram.extend(message(
                RTM_NEWADDR,
                SEQUENCE,
                &address(prefix_len, attributes),
            ));
        }
        // A message answering another request is passed over.
        datagram.extend(message(
            RTM_NEWADDR,
            SEQUENCE + 1,
            &address(32, &[(IFA_ADDRESS, "233.252.0.1")]),
        ));
        let mut networks = Vec::new();
        assert!(
            !read_addresses(&datagram, &mut networks),
            "the answer goes on"
        );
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
        // The answer ends with its last message, or with an error in place of
        // one, and what follows either is not read.
        for end in [NLMSG_DONE, NLMSG_ERROR] {
            let mut datagram = message(end, SEQUENCE, &0i32.to_ne_bytes());
            datagram.extend(message(
                RTM_NEWADDR,
                SEQUENCE,
                &address(32, &[(IFA_ADDRESS, "233.252.0.1")]),
            ));
            let mut networks = Vec::new();
            assert!(read_addresses(&datagram, &mut networks));
            assert_eq!(networks, []);
        }
    }

    #[test]
    fn an_answer_that_does_not_read_to_its_end_ends_where_it_stops() {
        let whole = message(
            RTM_NEWADDR,
            SEQUENCE,
            &address(32, &[(IFA_ADDRESS, "203.0.113.5")]),
        );
        // A message shorter than its header says, or than a header, and an
        // attribute running past its message.
        let mut overlong = whole.clone();
        overlong[0] += 4;
        let mut attribute = whole.clone();
        attribute[NLMSG_HEADER + IFADDRMSG] = 12;
        for datagram in [
            &whole[..whole.len() - 1],
            &whole[..8],
            &overlong,
            &attribute,
        ] {
            let mut networks = Vec::new();
            assert!(read_addresses(datagram, &mut networks));
            assert_eq!(networks, []);
        }
    }

    #[test]
    fn the_kernel_lists_the_address_the_host_connects_from() {
        let Some(own) = require::routable_v4() else {
            return;
        };
        let addresses = addresses_v4();
        assert!(holds(&addresses, IpAddr::V4(own)), "{own} in {addresses:?}");
        assert!(
            !holds(&addresses, IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "{addresses:?}"
        );
        assert!(holds(&networks(), IpAddr::V4(own)));
    }
}
