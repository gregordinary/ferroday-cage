use std::net::{Ipv4Addr, Ipv6Addr};

use smoltcp::wire::IpAddress;

use super::super::NetStack;
use super::*;

/// The default plan, with or without the loopback mapping.
fn plan(host_loopback: bool) -> Plan {
    let stack = NetStack::builder()
        .host_loopback(host_loopback)
        .build()
        .expect("the default configuration is valid");
    stack.plan
}

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::Ipv4(Ipv4Addr::new(a, b, c, d)), port)
}

fn v6(addr: &str, port: u16) -> IpEndpoint {
    IpEndpoint::new(IpAddress::Ipv6(addr.parse::<Ipv6Addr>().unwrap()), port)
}

/// Where the stack carries a flow to `dst`, or `None` where it refuses it.
fn target(transport: Transport, dst: IpEndpoint, plan: &Plan) -> Option<SocketAddr> {
    host_target(transport, dst, plan, None)
        .ok()
        .map(|carried| carried.target)
}

/// Why the stack refuses a flow to `dst`, or `None` where it carries it.
fn refusal(transport: Transport, dst: IpEndpoint, plan: &Plan) -> Option<FlowRefusal> {
    host_target(transport, dst, plan, None)
        .err()
        .map(|refused| refused.refusal)
}

#[test]
fn ordinary_destinations_pass_through_unchanged() {
    let plan = plan(false);
    assert_eq!(
        target(Transport::Tcp, v4(203, 0, 113, 9, 443), &plan),
        Some("203.0.113.9:443".parse().unwrap()),
    );
    assert_eq!(
        target(Transport::Tcp, v6("2001:db8::1", 443), &plan),
        Some("[2001:db8::1]:443".parse().unwrap()),
    );
}

#[test]
fn loopback_link_local_and_group_destinations_are_refused() {
    let plan = plan(false);
    for (dst, why) in [
        (v4(127, 0, 0, 1, 80), FlowRefusal::Loopback),
        (v4(127, 9, 9, 9, 80), FlowRefusal::Loopback),
        (v4(169, 254, 1, 1, 80), FlowRefusal::LinkLocal),
        (v4(224, 0, 0, 1, 80), FlowRefusal::Multicast),
        (v4(255, 255, 255, 255, 80), FlowRefusal::Broadcast),
        (v4(0, 0, 0, 0, 80), FlowRefusal::Unspecified),
        // The rest of 0.0.0.0/8, not just the unspecified address itself.
        (v4(0, 1, 2, 3, 80), FlowRefusal::Unspecified),
        (v6("::1", 80), FlowRefusal::Loopback),
        (v6("fe80::1", 80), FlowRefusal::LinkLocal),
        (v6("ff02::1", 80), FlowRefusal::Multicast),
        (v6("::", 80), FlowRefusal::Unspecified),
        (v6("::ffff:127.0.0.1", 80), FlowRefusal::EmbeddedIpv4),
        (v6("::ffff:203.0.113.9", 80), FlowRefusal::EmbeddedIpv4),
        // The deprecated IPv4-compatible form of the same addresses.
        (v6("::127.0.0.1", 80), FlowRefusal::EmbeddedIpv4),
        (v6("::203.0.113.9", 80), FlowRefusal::EmbeddedIpv4),
    ] {
        assert_eq!(refusal(Transport::Tcp, dst, &plan), Some(why), "{dst}");
    }
}

#[test]
fn the_cloud_metadata_services_are_refused() {
    // The IPv4 service is link-local; the clouds' IPv6 services are at
    // unique local addresses the host routes, so they are refused by name.
    let plan = plan(false);
    let services = |cloud| FlowRefusal::InstanceServices { cloud };
    for (dst, why) in [
        (v4(169, 254, 169, 254, 80), FlowRefusal::LinkLocal),
        (v6("fd00:ec2::254", 80), services("AWS")),
        (v6("fd00:ec2::253", 53), services("AWS")),
        (v6("fd00:ec2:ffff::1", 443), services("AWS")),
        (v6("fd20:ce::254", 80), services("Google Cloud")),
        (v6("fd00:c1::a9fe:a9fe", 80), services("Oracle Cloud")),
    ] {
        assert_eq!(refusal(Transport::Tcp, dst, &plan), Some(why), "{dst}");
    }
    // AWS's block is exactly a /32, and the others are an address each:
    // their neighbours are ordinary unique local destinations, which a
    // cloud's customers number their own networks from.
    for dst in [
        v6("fd00:ec3::254", 80),
        v6("fd00:ec1:ffff::1", 80),
        v6("fd20:ce::253", 80),
        v6("fd20:ce:1::254", 80),
        v6("fd00:c1::a9fe:a9ff", 80),
    ] {
        assert_eq!(
            target(Transport::Tcp, dst, &plan),
            Some(SocketAddr::from((IpAddr::from(dst.addr), dst.port))),
            "{dst}",
        );
    }
}

#[test]
fn nat64_carries_what_the_ipv4_rules_carry_and_nothing_else() {
    // A translator connects to the embedded IPv4 address from its own
    // position, possibly the host's, so that address is held to the IPv4
    // rules: the metadata service, loopback, and the guest's own IPv4
    // subnet stay refused when spelled under the well-known prefix.
    // Each is refused for the reason its embedded address is.
    let plan = plan(false);
    for (dst, why) in [
        (v6("64:ff9b::169.254.169.254", 80), FlowRefusal::LinkLocal),
        (v6("64:ff9b::127.0.0.1", 80), FlowRefusal::Loopback),
        (v6("64:ff9b::10.0.2.2", 80), FlowRefusal::GuestNetwork),
        (v6("64:ff9b::10.0.2.15", 80), FlowRefusal::GuestNetwork),
        (v6("64:ff9b::0.1.2.3", 80), FlowRefusal::Unspecified),
        (v6("64:ff9b::224.0.0.1", 80), FlowRefusal::Multicast),
    ] {
        assert_eq!(refusal(Transport::Tcp, dst, &plan), Some(why), "{dst}");
    }
    // What the IPv4 rules carry, a translator is asked to carry too: an
    // IPv6-only host reaches the IPv4 world this way.
    assert_eq!(
        target(Transport::Tcp, v6("64:ff9b::203.0.113.9", 443), &plan),
        Some("[64:ff9b::cb00:7109]:443".parse().unwrap()),
    );
    // Only the well-known /96 embeds an address in its last 32 bits. Its
    // neighbours, the local-use /48 among them, are ordinary destinations.
    for dst in [
        v6("64:ff9b:1::a9fe:a9fe", 80),
        v6("64:ff9b:0:0:0:1:a9fe:a9fe", 80),
    ] {
        assert_eq!(
            target(Transport::Tcp, dst, &plan),
            Some(SocketAddr::from((IpAddr::from(dst.addr), dst.port))),
            "{dst}",
        );
    }
    // Without an IPv4 side the guest has no IPv4 subnet to collide with,
    // and the special-purpose blocks are refused all the same.
    let v6_only = NetStack::builder()
        .ipv4(false)
        .build()
        .expect("a v6-only configuration is valid")
        .plan;
    assert_eq!(
        target(Transport::Tcp, v6("64:ff9b::10.0.2.7", 80), &v6_only),
        Some("[64:ff9b::a00:207]:80".parse().unwrap()),
    );
    assert_eq!(
        target(Transport::Tcp, v6("64:ff9b::169.254.169.254", 80), &v6_only),
        None
    );
}

#[test]
fn the_guests_own_subnet_is_refused() {
    // The guest's link is private to the guest and this stack. Forwarding
    // it would reach the host's view of those addresses instead, which
    // collides with a real LAN wherever the default range overlaps one.
    let plan = plan(false);
    for dst in [
        // The guest itself, a neighbour, and the subnet's broadcast.
        v4(10, 0, 2, 15, 80),
        v4(10, 0, 2, 7, 80),
        v4(10, 0, 2, 255, 80),
        v4(10, 0, 2, 0, 80),
        v6("fd00::15", 80),
        v6("fd00::7", 80),
        // The nameserver's address on any port but its own.
        v4(10, 0, 2, 3, 80),
    ] {
        assert_eq!(
            refusal(Transport::Tcp, dst, &plan),
            Some(FlowRefusal::GuestNetwork),
            "{dst}"
        );
    }
    // A neighbouring subnet is not the guest's own and still forwards.
    assert_eq!(
        target(Transport::Tcp, v4(10, 0, 3, 7, 80), &plan),
        Some("10.0.3.7:80".parse().unwrap()),
    );
}

#[test]
fn the_gateway_is_refused_by_default_and_maps_with_host_loopback() {
    let closed = plan(false);
    assert_eq!(
        refusal(Transport::Tcp, v4(10, 0, 2, 2, 8080), &closed),
        Some(FlowRefusal::GatewayUnmapped)
    );
    assert_eq!(
        refusal(Transport::Tcp, v6("fd00::2", 8080), &closed),
        Some(FlowRefusal::GatewayUnmapped)
    );

    let open = plan(true);
    assert_eq!(
        target(Transport::Tcp, v4(10, 0, 2, 2, 8080), &open),
        Some("127.0.0.1:8080".parse().unwrap()),
    );
    assert_eq!(
        target(Transport::Tcp, v6("fd00::2", 8080), &open),
        Some("[::1]:8080".parse().unwrap()),
    );
}

#[test]
fn a_named_port_maps_alone() {
    // The narrower grant: one host service, not the whole loopback. A
    // neighbouring port of the gateway stays refused.
    let plan = NetStack::builder()
        .host_loopback_port(5432)
        .build()
        .expect("a valid configuration")
        .plan;
    assert_eq!(
        target(Transport::Tcp, v4(10, 0, 2, 2, 5432), &plan),
        Some("127.0.0.1:5432".parse().unwrap()),
    );
    assert_eq!(
        target(Transport::Tcp, v6("fd00::2", 5432), &plan),
        Some("[::1]:5432".parse().unwrap()),
    );
    assert_eq!(target(Transport::Tcp, v4(10, 0, 2, 2, 5433), &plan), None);
    assert_eq!(target(Transport::Tcp, v6("fd00::2", 80), &plan), None);
}

#[test]
fn every_port_and_a_named_port_combine() {
    // The two grants are a union, so neither order of the calls narrows
    // what the other granted.
    for plan in [
        NetStack::builder()
            .host_loopback(true)
            .host_loopback_port(5432)
            .build(),
        NetStack::builder()
            .host_loopback_port(5432)
            .host_loopback(true)
            .build(),
    ] {
        let plan = plan.expect("a valid configuration").plan;
        assert_eq!(
            target(Transport::Tcp, v4(10, 0, 2, 2, 8080), &plan),
            Some("127.0.0.1:8080".parse().unwrap()),
        );
    }
}

#[test]
fn a_disabled_protocol_admits_nothing() {
    let stack = NetStack::builder()
        .ipv6(false)
        .build()
        .expect("a v4-only configuration is valid");
    assert_eq!(
        refusal(Transport::Tcp, v6("2001:db8::1", 443), &stack.plan),
        Some(FlowRefusal::ProtocolDisabled)
    );
}

#[test]
fn a_carried_flow_names_what_admitted_it() {
    let admission = |plan: &Plan, dst| {
        host_target(Transport::Tcp, dst, plan, None)
            .expect("the stack carries the flow")
            .admission
    };
    let open = plan(true);
    assert_eq!(
        admission(&open, v4(203, 0, 113, 9, 443)),
        FlowAdmission::Default
    );
    assert_eq!(
        admission(&open, v4(10, 0, 2, 2, 5432)),
        FlowAdmission::HostLoopback
    );
    let denying = ruled(&[], &["192.168.0.0/16"], None);
    assert_eq!(
        admission(&denying, v4(203, 0, 113, 9, 443)),
        FlowAdmission::Default
    );
    let allowing = ruled(&["198.51.100.0/24", "203.0.113.0/24:443"], &[], Some(5432));
    assert_eq!(
        admission(&allowing, v4(203, 0, 113, 9, 443)),
        FlowAdmission::Allowed {
            rule: "203.0.113.0/24:443".parse().unwrap()
        }
    );
    // The gateway's mapping is outside the rules, and says so.
    assert_eq!(
        admission(&allowing, v4(10, 0, 2, 2, 5432)),
        FlowAdmission::HostLoopback
    );
    assert_eq!(
        refusal(Transport::Tcp, v4(192, 0, 2, 1, 443), &allowing),
        Some(FlowRefusal::NotAllowed)
    );
    assert_eq!(
        refusal(Transport::Tcp, v4(192, 168, 1, 1, 443), &denying),
        Some(FlowRefusal::Denied {
            rule: "192.168.0.0/16".parse().unwrap()
        })
    );
}

/// The default plan under `allow` and `deny` rules, given as text.
fn ruled(allow: &[&str], deny: &[&str], host_loopback_port: Option<u16>) -> Plan {
    let mut builder = NetStack::builder();
    for rule in allow {
        builder = builder.allow(rule.parse().unwrap());
    }
    for rule in deny {
        builder = builder.deny(rule.parse().unwrap());
    }
    if let Some(port) = host_loopback_port {
        builder = builder.host_loopback_port(port);
    }
    builder.build().expect("address rules build").plan
}

#[test]
fn allow_rules_carry_what_they_admit_and_nothing_else() {
    let plan = ruled(&["203.0.113.0/24:443", "udp:198.51.100.53:53"], &[], None);
    assert_eq!(
        target(Transport::Tcp, v4(203, 0, 113, 9, 443), &plan),
        Some("203.0.113.9:443".parse().unwrap()),
    );
    assert_eq!(target(Transport::Tcp, v4(203, 0, 113, 9, 80), &plan), None);
    assert_eq!(
        target(Transport::Tcp, v4(198, 51, 100, 7, 443), &plan),
        None
    );
    assert_eq!(
        target(Transport::Udp, v4(198, 51, 100, 53, 53), &plan),
        Some("198.51.100.53:53".parse().unwrap()),
    );
    assert_eq!(
        target(Transport::Tcp, v4(198, 51, 100, 53, 53), &plan),
        None
    );
    // An IPv4 allow rule leaves IPv6 refused, and the reverse.
    assert_eq!(target(Transport::Tcp, v6("2001:db8::1", 443), &plan), None);
}

#[test]
fn deny_rules_alone_carry_everything_else() {
    let plan = ruled(&[], &["192.168.0.0/16", "2001:db8::/32"], None);
    assert_eq!(target(Transport::Tcp, v4(192, 168, 1, 1, 80), &plan), None);
    assert_eq!(target(Transport::Udp, v4(192, 168, 1, 1, 53), &plan), None);
    assert_eq!(target(Transport::Tcp, v6("2001:db8::1", 443), &plan), None);
    assert_eq!(
        target(Transport::Tcp, v4(203, 0, 113, 9, 443), &plan),
        Some("203.0.113.9:443".parse().unwrap()),
    );
    assert_eq!(
        target(Transport::Udp, v6("2001:db9::1", 443), &plan),
        Some("[2001:db9::1]:443".parse().unwrap()),
    );
}

#[test]
fn a_deny_rule_beats_an_allow_rule_for_the_flow_it_names() {
    let plan = ruled(&["203.0.113.0/24"], &["tcp:203.0.113.9:22"], None);
    assert_eq!(target(Transport::Tcp, v4(203, 0, 113, 9, 22), &plan), None);
    assert_eq!(
        target(Transport::Udp, v4(203, 0, 113, 9, 22), &plan),
        Some("203.0.113.9:22".parse().unwrap()),
    );
    assert_eq!(
        target(Transport::Tcp, v4(203, 0, 113, 10, 22), &plan),
        Some("203.0.113.10:22".parse().unwrap()),
    );
}

#[test]
fn no_rule_admits_what_the_stack_always_refuses() {
    // Allow rules over everything still leave each fixed refusal standing:
    // they are settled before any rule is read.
    let plan = ruled(&["0.0.0.0/0", "::/0"], &[], None);
    for dst in [
        v4(127, 0, 0, 1, 80),
        v4(169, 254, 169, 254, 80),
        v4(224, 0, 0, 1, 80),
        v4(0, 1, 2, 3, 80),
        v4(10, 0, 2, 7, 80),
        v4(10, 0, 2, 2, 80),
        v6("::1", 80),
        v6("fe80::1", 80),
        v6("fd00:ec2::254", 80),
        v6("::ffff:203.0.113.9", 80),
        v6("64:ff9b::169.254.169.254", 80),
        v6("fd00::7", 80),
    ] {
        for transport in [Transport::Tcp, Transport::Udp] {
            assert_eq!(target(transport, dst, &plan), None, "{dst}");
        }
    }
    assert_eq!(
        target(Transport::Tcp, v4(203, 0, 113, 9, 80), &plan),
        Some("203.0.113.9:80".parse().unwrap()),
    );
}

#[test]
fn the_gateways_loopback_mapping_sits_outside_the_rules() {
    // A policy that admits nothing the guest could reach, and a deny over
    // the whole of both families: the mapped port still maps, being a grant
    // of its own, and the gateway's other ports stay refused.
    for plan in [
        ruled(&["192.0.2.0/32"], &[], Some(5432)),
        ruled(&[], &["0.0.0.0/0", "::/0"], Some(5432)),
    ] {
        assert_eq!(
            target(Transport::Tcp, v4(10, 0, 2, 2, 5432), &plan),
            Some("127.0.0.1:5432".parse().unwrap()),
        );
        assert_eq!(
            target(Transport::Udp, v6("fd00::2", 5432), &plan),
            Some("[::1]:5432".parse().unwrap()),
        );
        assert_eq!(target(Transport::Tcp, v4(10, 0, 2, 2, 5433), &plan), None);
        assert_eq!(target(Transport::Tcp, v4(203, 0, 113, 9, 443), &plan), None);
        // The nameserver is the stack's own: served, never forwarded.
        assert!(plan.serves(v4(10, 0, 2, 3, 53)));
    }
}

#[test]
fn a_translated_destination_is_held_to_the_ipv4_rules() {
    let denied = ruled(&[], &["203.0.113.0/24"], None);
    assert_eq!(
        target(Transport::Tcp, v6("64:ff9b::203.0.113.9", 443), &denied),
        None
    );
    let allowed = ruled(&["203.0.113.0/24"], &[], None);
    assert_eq!(
        target(Transport::Tcp, v6("64:ff9b::203.0.113.9", 443), &allowed),
        Some("[64:ff9b::cb00:7109]:443".parse().unwrap()),
    );
    assert_eq!(
        target(Transport::Tcp, v6("64:ff9b::198.51.100.1", 443), &allowed),
        None
    );
}

#[test]
fn the_public_question_is_answered_by_the_policy_itself() {
    // `NetStack::forwards` is how a consumer composing the guest's resolver
    // configuration asks this, so it must answer as the pump does for every
    // kind of destination, the resolvers a host lists among them.
    let resolvers = [
        v4(9, 9, 9, 9, 53),
        v4(127, 0, 0, 53, 53),
        v4(169, 254, 169, 253, 53),
        v4(10, 0, 2, 3, 53),
        v4(10, 0, 2, 2, 53),
        v6("2606:4700:4700::1111", 53),
        v6("fd00:ec2::253", 53),
        v6("fe80::1", 53),
        v6("fd00::2", 53),
    ];
    for stack in [
        NetStack::default(),
        NetStack::builder()
            .host_loopback_port(53)
            .build()
            .expect("a valid configuration"),
        NetStack::builder()
            .ipv6(false)
            .build()
            .expect("a valid configuration"),
    ] {
        for dst in resolvers {
            let destination = SocketAddr::from((IpAddr::from(dst.addr), dst.port));
            for transport in [Transport::Tcp, Transport::Udp] {
                assert_eq!(
                    stack.forwards(transport, destination),
                    target(transport, dst, &stack.plan).is_some(),
                    "{dst} over {transport:?}",
                );
            }
        }
    }
    let stack = NetStack::default();
    assert!(stack.forwards(Transport::Udp, "9.9.9.9:53".parse().unwrap()));
    assert!(!stack.forwards(Transport::Udp, "169.254.169.253:53".parse().unwrap()));
    assert!(!stack.forwards(Transport::Udp, "[fd00:ec2::253]:53".parse().unwrap()));
}

// -- The pump driven over a socket pair ----------------------------------
//
// A sequenced-packet socket pair stands in for the tap: each write is one
// frame, as a tap's is. The test holds the guest's end and writes the
// guest's frames into it, so the policy the pump applies to what arrives
// there is testable without a tap device or a sandbox.

use rustix::net::{AddressFamily, SocketType};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol, EthernetRepr, Icmpv6Message,
    Icmpv6Packet, Icmpv6Repr, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, NdiscRepr,
    TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket, UdpRepr,
};
use std::net::{Ipv6Addr as StdIpv6Addr, SocketAddr as StdSocketAddr, TcpListener, UdpSocket};

use super::super::plan::{GUEST_MAC, Publication};
use super::super::policy::Hold;
use super::super::{PumpExit, listen};
use super::sniff::classify;
use crate::reports::Reports;

/// The guest's own IPv4 address under the default plan.
const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// The gateway's IPv4 address under the default plan.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// An address nothing on the guest's link holds: the source a guest
/// spoofs.
const STRANGER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// Wraps an IP packet in the Ethernet frame the guest would send it in.
fn ethernet(protocol: EthernetProtocol, packet: &[u8]) -> Vec<u8> {
    let repr = EthernetRepr {
        src_addr: EthernetAddress(GUEST_MAC),
        dst_addr: EthernetAddress(GATEWAY_MAC),
        ethertype: protocol,
    };
    let mut frame = vec![0u8; repr.buffer_len() + packet.len()];
    let mut ethernet = EthernetFrame::new_unchecked(&mut frame);
    repr.emit(&mut ethernet);
    ethernet.payload_mut().copy_from_slice(packet);
    frame
}

/// An IPv4 packet carrying `transport`, a segment or datagram already
/// checksummed for these addresses.
fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, protocol: IpProtocol, transport: &[u8]) -> Vec<u8> {
    let repr = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: protocol,
        payload_len: transport.len(),
        hop_limit: 64,
    };
    let mut packet = vec![0u8; repr.buffer_len() + transport.len()];
    let mut ip = Ipv4Packet::new_unchecked(&mut packet);
    repr.emit(&mut ip, &ChecksumCapabilities::default());
    ip.payload_mut().copy_from_slice(transport);
    ethernet(EthernetProtocol::Ipv4, &packet)
}

/// A UDP datagram from `src` to `dst`, checksummed for their addresses.
fn datagram(src: IpEndpoint, dst: IpEndpoint, payload: &[u8]) -> Vec<u8> {
    let repr = UdpRepr {
        src_port: src.port,
        dst_port: dst.port,
    };
    let mut bytes = vec![0u8; repr.header_len() + payload.len()];
    repr.emit(
        &mut UdpPacket::new_unchecked(&mut bytes),
        &src.addr,
        &dst.addr,
        payload.len(),
        |buffer| buffer.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    bytes
}

/// A UDP datagram in an IPv4 frame.
fn udp_v4(src: Ipv4Addr, dst: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let udp = datagram(
        IpEndpoint::new(src.into(), 40_000),
        IpEndpoint::new(dst.into(), port),
        payload,
    );
    ipv4(src, dst, IpProtocol::Udp, &udp)
}

/// The port the guest's connections leave from.
const GUEST_PORT: u16 = 41_000;

/// The sequence number the guest's connection-opening segment carries.
const GUEST_ISN: u32 = 7;

/// The window the guest advertises: small, so a transfer toward it stops
/// well short of the stack's transmit buffer.
const GUEST_WINDOW: u16 = 4096;

/// A TCP segment from [`GUEST_PORT`] on `src` to `port` on `dst`, in an
/// IPv4 frame.
fn segment_v4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    port: u16,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    tcp_v4((src, GUEST_PORT), (dst, port), control, seq, ack, payload)
}

/// A TCP segment from `src` to `dst`, address and port, in an IPv4 frame.
fn tcp_v4(
    (src, src_port): (Ipv4Addr, u16),
    (dst, dst_port): (Ipv4Addr, u16),
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    let repr = TcpRepr {
        src_port,
        dst_port,
        control,
        seq_number: TcpSeqNumber(i32::from_ne_bytes(seq.to_ne_bytes())),
        ack_number: ack.map(|ack| TcpSeqNumber(i32::from_ne_bytes(ack.to_ne_bytes()))),
        window_len: GUEST_WINDOW,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let mut segment = vec![0u8; repr.buffer_len()];
    repr.emit(
        &mut TcpPacket::new_unchecked(&mut segment),
        &src.into(),
        &dst.into(),
        &ChecksumCapabilities::default(),
    );
    ipv4(src, dst, IpProtocol::Tcp, &segment)
}

/// A connection-opening segment in an IPv4 frame.
fn syn_v4(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Vec<u8> {
    segment_v4(src, dst, port, TcpControl::Syn, GUEST_ISN, None, &[])
}

/// A UDP datagram in an IPv6 frame, behind a hop-by-hop options header
/// when `hop_by_hop` is set.
fn udp_v6(
    src: StdIpv6Addr,
    dst: StdIpv6Addr,
    port: u16,
    payload: &[u8],
    hop_by_hop: bool,
) -> Vec<u8> {
    let udp = datagram(
        IpEndpoint::new(src.into(), 40_000),
        IpEndpoint::new(dst.into(), port),
        payload,
    );
    // Next header UDP, a length of zero (eight bytes in all), and one PadN
    // option filling the rest.
    let options: &[u8] = match hop_by_hop {
        true => &[17, 0, 1, 4, 0, 0, 0, 0],
        false => &[],
    };
    let repr = Ipv6Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: match hop_by_hop {
            true => IpProtocol::HopByHop,
            false => IpProtocol::Udp,
        },
        payload_len: options.len() + udp.len(),
        hop_limit: 64,
    };
    let mut packet = vec![0u8; repr.buffer_len() + options.len() + udp.len()];
    let mut ip = Ipv6Packet::new_unchecked(&mut packet);
    repr.emit(&mut ip);
    let payload = ip.payload_mut();
    payload[..options.len()].copy_from_slice(options);
    payload[options.len()..].copy_from_slice(&udp);
    ethernet(EthernetProtocol::Ipv6, &packet)
}

/// One end of a sequenced-packet pair for the engine, as its tap, and the
/// guest's end for the test.
fn tap_pair() -> (OwnedFd, OwnedFd) {
    rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .expect("a socket pair stands in for the tap")
}

/// An engine over `tap`, for a test that drives it on its own thread. Its
/// reports go nowhere.
fn engine(tap: OwnedFd, plan: Plan, listeners: Vec<Listener>) -> Engine {
    reporting_engine(tap, plan, listeners).0
}

/// An engine over `tap`, and the receiving end of its reports.
fn reporting_engine(
    tap: OwnedFd,
    plan: Plan,
    listeners: Vec<Listener>,
) -> (Engine, Reports<NetStackReport>) {
    let (reporter, reports) = Reporter::new();
    match Engine::new(tap, plan, listeners, None, reporter) {
        Ok(engine) => (engine, reports),
        Err(_) => panic!("the engine could not gather entropy"),
    }
}

/// A pump running on a thread of its own over a socket pair.
struct Driven {
    /// The guest's end of the pair.
    guest: OwnedFd,
    /// What stops the pump, which dropping the harness sends.
    stop: Stop,
    /// The pump's thread.
    pump: Option<std::thread::JoinHandle<PumpExit>>,
    /// The pump thread's id, for its processor time.
    tid: i32,
}

impl Driven {
    fn start(plan: Plan, listeners: Vec<Listener>) -> Driven {
        let (tap, guest) = tap_pair();
        let (stop, polled) = Stop::new().expect("an eventfd");
        let (tid_send, tid_receive) = std::sync::mpsc::channel();
        let pump = std::thread::spawn(move || {
            let _ = tid_send.send(rustix::thread::gettid().as_raw_nonzero().get());
            run(tap, polled, plan, listeners, None, Reporter::new().0)
        });
        let tid = tid_receive.recv().expect("the pump thread reports its id");
        Driven {
            guest,
            stop,
            pump: Some(pump),
            tid,
        }
    }

    /// Sends one frame as the guest.
    fn send(&self, frame: &[u8]) {
        rustix::io::write(&self.guest, frame).expect("the pump's end takes the frame");
    }

    /// The processor time the pump's thread has used, in clock ticks.
    fn ticks(&self) -> u64 {
        ferroday_cage_testkit::process::thread_ticks(self.tid)
    }

    /// How many ticks the pump's thread uses over `window`.
    fn ticks_over(&self, window: Duration) -> u64 {
        let before = self.ticks();
        std::thread::sleep(window);
        self.ticks() - before
    }
}

impl Drop for Driven {
    /// Stops the pump and holds it to a clean exit: a pump that ended on
    /// its own, on a broken invariant among other causes, fails the test
    /// that drove it, which would otherwise not notice.
    fn drop(&mut self) {
        self.stop.send();
        let Some(pump) = self.pump.take() else {
            return;
        };
        let exit = pump.join();
        if std::thread::panicking() {
            return;
        }
        match exit {
            Ok(PumpExit::Clean) => {}
            Ok(PumpExit::Failed { op, source }) => {
                panic!("the pump failed {op} before it was stopped: {source:?}")
            }
            // The panic hook has already reported it, on the pump's thread.
            Ok(PumpExit::Panicked) | Err(_) => {
                panic!("the pump panicked before it was stopped")
            }
        }
    }
}

/// A pump that sleeps between events uses next to no processor time; one
/// that spins uses a tick every hundredth of a second it is scheduled.
/// The window is one second, so a spinning pump shows close to a hundred
/// and this bound leaves a sleeping one wide margin.
const IDLE_TICKS: u64 = 20;

/// A host UDP socket on `address` that answers each datagram it receives
/// `replies` times, more than the guest's ring holds at once.
fn replying_peer(address: StdSocketAddr, replies: usize) -> (UdpSocket, u16) {
    let socket = UdpSocket::bind(address).expect("a host socket binds");
    let port = socket.local_addr().expect("an address").port();
    let peer = socket.try_clone().expect("the socket clones");
    std::thread::spawn(move || {
        let mut buffer = [0u8; 1500];
        while let Ok((len, from)) = peer.recv_from(&mut buffer) {
            for _ in 0..replies {
                let _ = peer.send_to(&buffer[..len], from);
            }
        }
    });
    (socket, port)
}

/// The plan with the gateway's `port` mapped onto host loopback.
fn mapping(port: u16) -> Plan {
    NetStack::builder()
        .host_loopback_port(port)
        .build()
        .expect("a valid configuration")
        .plan
}

#[test]
fn tcp_and_udp_from_another_source_are_withheld() {
    // A reply to an address nothing on the link holds waits on a neighbor
    // that never answers, so neither kind of traffic is carried from one.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, _guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());

    for frame in [
        syn_v4(STRANGER, GATEWAY, port),
        udp_v4(STRANGER, GATEWAY, port, b"spoofed"),
    ] {
        assert!(
            !engine.consider(classify(&frame)),
            "a stranger's frame passed"
        );
    }
    assert!(engine.flows.is_empty(), "a stranger's SYN opened a flow");
    // Every segment is held to the rule, not only the one that opens a
    // connection.
    assert!(!engine.consider(Sniff::TcpSegment {
        src: STRANGER.into()
    }));

    // The guest's own address is carried as before.
    assert!(engine.consider(classify(&syn_v4(GUEST, GATEWAY, port))));
    assert_eq!(engine.flows.len(), 1, "the guest's SYN opened a flow");
    assert!(engine.consider(Sniff::TcpSegment { src: GUEST.into() }));
}

/// Hands `frame` to the engine's interface as ingestion would once
/// `consider` let it through, and lets the interface and the flows act on
/// it.
fn deliver(engine: &mut Engine, frame: &[u8]) {
    let mut queued = engine.device.take_buffer();
    queued.extend_from_slice(frame);
    engine.device.enqueue(queued);
    engine.poll_interface();
    engine.service();
}

/// Receives one datagram, retrying a read a signal interrupted: the test
/// binary's other tests deliver signals to this process, and a read with a
/// timeout is not restarted after a handler runs.
fn recv_retrying(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> std::io::Result<(usize, std::net::SocketAddr)> {
    loop {
        match socket.recv_from(buffer) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

#[test]
fn a_datagram_from_another_source_opens_no_flow_whatever_carries_it() {
    let Ok(socket) = UdpSocket::bind((StdIpv6Addr::LOCALHOST, 0)) else {
        ferroday_cage_testkit::require::TUN.skip("the host has no IPv6 loopback");
        return;
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("the timeout is settable");
    let port = socket.local_addr().expect("an address").port();
    let (tap, _guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    let guest: StdIpv6Addr = "fd00::15".parse().unwrap();
    let gateway: StdIpv6Addr = "fd00::2".parse().unwrap();
    let stranger: StdIpv6Addr = "2001:db8::99".parse().unwrap();

    // The guest's own datagram binds the port's socket and opens a flow.
    let own = udp_v6(guest, gateway, port, b"from the guest", false);
    assert!(engine.consider(classify(&own)));
    deliver(&mut engine, &own);
    let mut buffer = [0u8; 64];
    let (len, _) = recv_retrying(&socket, &mut buffer).expect("the guest's datagram arrives");
    assert_eq!(&buffer[..len], b"from the guest");

    // A stranger's behind a hop-by-hop header is withheld as one without
    // it is: the classifier reads past that header as the interface does.
    let spoofed = udp_v6(stranger, gateway, port, b"from a stranger", true);
    assert!(
        !engine.consider(classify(&spoofed)),
        "a stranger's datagram behind a hop-by-hop header passed",
    );

    // And one that reaches the interface without being classified, as one
    // behind a header smoltcp walked and the classifier did not would,
    // reaches the port's socket and still opens no flow.
    deliver(&mut engine, &spoofed);
    socket
        .set_read_timeout(Some(Duration::from_millis(500)))
        .expect("the timeout is settable");
    match recv_retrying(&socket, &mut buffer) {
        Ok((len, _)) => panic!(
            "a stranger's datagram was carried to the host: {:?}",
            String::from_utf8_lossy(&buffer[..len]),
        ),
        Err(error) => assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "{error}",
        ),
    }
}

/// A neighbor solicitation from the guest for `target`, sent to its
/// solicited-node group with the hop limit neighbor discovery requires.
fn solicit(target: StdIpv6Addr) -> Vec<u8> {
    let guest: StdIpv6Addr = "fd00::15".parse().unwrap();
    let [.., a, b, c] = target.octets();
    let group = StdIpv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | u16::from(a),
        u16::from_be_bytes([b, c]),
    );
    let message = Icmpv6Repr::Ndisc(NdiscRepr::NeighborSolicit {
        target_addr: target,
        lladdr: Some(EthernetAddress(GUEST_MAC).into()),
    });
    let mut icmp = vec![0u8; message.buffer_len()];
    message.emit(
        &guest,
        &group,
        &mut Icmpv6Packet::new_unchecked(&mut icmp),
        &ChecksumCapabilities::default(),
    );
    let repr = Ipv6Repr {
        src_addr: guest,
        dst_addr: group,
        next_header: IpProtocol::Icmpv6,
        payload_len: icmp.len(),
        hop_limit: 255,
    };
    let mut packet = vec![0u8; repr.buffer_len() + icmp.len()];
    let mut ip = Ipv6Packet::new_unchecked(&mut packet);
    repr.emit(&mut ip);
    ip.payload_mut().copy_from_slice(&icmp);
    ethernet(EthernetProtocol::Ipv6, &packet)
}

/// Whether the stack advertises `target` to the guest within `within`.
fn advertised(driven: &Driven, target: StdIpv6Addr, within: Duration) -> bool {
    let deadline = std::time::Instant::now() + within;
    let mut buffer = [0u8; 2048];
    loop {
        if !ferroday_cage_testkit::fd::readable_by(&driven.guest, deadline) {
            return false;
        }
        let len = match rustix::io::read(&driven.guest, &mut buffer) {
            Ok(len) => len,
            Err(Errno::AGAIN | Errno::INTR) => continue,
            Err(errno) => panic!("the guest's end cannot be read: {errno}"),
        };
        let Ok(frame) = EthernetFrame::new_checked(&buffer[..len]) else {
            continue;
        };
        let Ok(packet) = Ipv6Packet::new_checked(frame.payload()) else {
            continue;
        };
        if packet.next_header() != IpProtocol::Icmpv6 {
            continue;
        }
        let Ok(message) = Icmpv6Packet::new_checked(packet.payload()) else {
            continue;
        };
        if message.msg_type() == Icmpv6Message::NeighborAdvert && message.target_addr() == target {
            return true;
        }
    }
}

/// A fork copies the descriptor table, so a process the caller forks while
/// the stack runs, another launch's stage before its sweep among them,
/// holds a copy of whatever the stack's handle holds. The handle's stop
/// reaches the pump all the same.
#[test]
fn a_stop_reaches_the_pump_while_a_copy_of_the_handles_end_lives() {
    let mut driven = Driven::start(NetStack::default().plan, Vec::new());
    let copy = driven.stop.0.try_clone().expect("a duplicate");
    driven.stop.send();
    let pump = driven.pump.take().expect("the pump runs");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !pump.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let stopped = pump.is_finished();
    drop(copy);
    assert!(matches!(pump.join(), Ok(PumpExit::Clean)));
    assert!(stopped, "the pump ran on past its stop");
}

#[test]
fn neighbor_discovery_answers_for_the_gateway_alone() {
    let driven = Driven::start(NetStack::default().plan, Vec::new());

    // An on-link address that shares its low sixteen bits with the
    // gateway's, which is all smoltcp's own check compares; under `any_ip`
    // the interface would advertise it.
    let stranger: StdIpv6Addr = "fd00::1:2".parse().unwrap();
    driven.send(&solicit(stranger));
    assert!(
        !advertised(&driven, stranger, Duration::from_millis(500)),
        "the stack advertised an on-link address it does not hold",
    );

    // The gateway is the stack, and answers for itself.
    let gateway: StdIpv6Addr = "fd00::2".parse().unwrap();
    driven.send(&solicit(gateway));
    assert!(
        advertised(&driven, gateway, Duration::from_secs(2)),
        "the gateway did not answer for itself",
    );
}

#[test]
fn a_reply_the_guest_cannot_take_yet_does_not_spin_the_pump() {
    // The stack has not learned the guest's hardware address, since the
    // guest never asked for the gateway's, so replies queue in the port's
    // ring until the ring is full. The rest stay on the host socket, which
    // stays readable; polling it regardless would return at once forever.
    let (_peer, port) = replying_peer((Ipv4Addr::LOCALHOST, 0).into(), 12);
    let driven = Driven::start(mapping(port), Vec::new());
    driven.send(&udp_v4(GUEST, GATEWAY, port, b"query"));
    // The replies arrive and fill the ring before the window opens.
    std::thread::sleep(Duration::from_millis(500));
    let used = driven.ticks_over(Duration::from_secs(1));
    assert!(
        used < IDLE_TICKS,
        "the pump spun: {used} ticks in one second"
    );
}

/// Polls the engine's descriptors once and records what each reported, as an
/// iteration of the pump begins. A stop sent ahead of the poll makes it return
/// at once, with what is ready by then, and ends the iteration there.
fn poll_once(engine: &mut Engine) {
    let (stop, polled) = Stop::new().expect("an eventfd");
    stop.send();
    assert!(
        matches!(engine.run(&polled), PumpExit::Clean),
        "the stop ends the iteration"
    );
}

/// Services the engine's flows and has the interface send what came of it, as
/// each round of an iteration does, and returns the UDP datagrams the guest
/// received.
fn round(engine: &mut Engine, guest: &OwnedFd) -> Vec<Vec<u8>> {
    engine.service();
    engine.poll_interface();
    datagrams_to_guest(guest)
}

/// A host UDP socket on the loopback for a flow to reach, with its port.
fn udp_peer() -> (UdpSocket, u16) {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let port = peer.local_addr().expect("an address").port();
    (peer, port)
}

/// A plan with each of `ports` of the gateway's mapped onto host loopback.
fn mapping_each(ports: &[u16]) -> Plan {
    let builder = ports.iter().fold(NetStack::builder(), |builder, &port| {
        builder.host_loopback_port(port)
    });
    builder.build().expect("a valid configuration").plan
}

/// Opens a flow from the guest's `guest_port` to the gateway's port of `peer`,
/// and returns the host address `peer` hears the flow from. The pass that opens
/// the flow reads its host socket dry.
fn open_udp_flow(engine: &mut Engine, guest_port: u16, peer: &UdpSocket) -> StdSocketAddr {
    let port = peer.local_addr().expect("an address").port();
    guest_sends(engine, &datagram_from(guest_port, to(GATEWAY, port)));
    let mut datagram = [0u8; 64];
    let (_, from) = recv_retrying(peer, &mut datagram).expect("the datagram goes out");
    from
}

/// Sends `payload` from `peer` to the flow at `index`, which `peer` hears from
/// `flow` and which has nothing to read, and waits until it has arrived at the
/// flow's host socket.
fn reply(engine: &Engine, index: usize, peer: &UdpSocket, flow: StdSocketAddr, payload: &[u8]) {
    peer.send_to(payload, flow).expect("the reply goes out");
    assert_arrived(engine.udp.host(index));
}

/// Holds that something arrives at `host` to be read.
fn assert_arrived(host: impl std::os::fd::AsFd) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    assert!(
        ferroday_cage_testkit::fd::readable_by(host, deadline),
        "nothing arrived at the host socket"
    );
}

/// A UDP flow's host socket is read once a poll reports it, and no other is:
/// a quiet flow costs the rounds of an iteration nothing.
#[test]
fn a_udp_flow_is_read_where_the_poll_reported_it() {
    let (peer, port) = udp_peer();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    guest_sends(&mut engine, &resolve_gateway());
    let flows = [40_000, 40_001, 40_002].map(|from| open_udp_flow(&mut engine, from, &peer));
    let _ = datagrams_to_guest(&guest);

    // Nothing had arrived at the poll, so what arrives after it waits for the
    // next.
    poll_once(&mut engine);
    reply(&engine, 1, &peer, flows[1], b"second");
    assert_eq!(round(&mut engine, &guest), [b""; 0], "read unreported");

    // The next reports that flow alone.
    poll_once(&mut engine);
    reply(&engine, 0, &peer, flows[0], b"first");
    reply(&engine, 2, &peer, flows[2], b"third");
    assert_eq!(round(&mut engine, &guest), [b"second"]);
    assert_eq!(round(&mut engine, &guest), [b""; 0], "read unreported");

    poll_once(&mut engine);
    assert_eq!(round(&mut engine, &guest), [&b"first"[..], b"third"]);
}

/// A flow the poll set left out, its port's ring full, is owed the room an
/// iteration makes, and the flows left out beside one that was polled are not
/// taken for it.
#[test]
fn a_udp_flow_the_poll_set_left_out_is_read_once_its_port_has_room() {
    let (full, full_port) = udp_peer();
    let (other, other_port) = udp_peer();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping_each(&[full_port, other_port]), Vec::new());
    open_udp_flow(&mut engine, 40_000, &full);
    let quiet = open_udp_flow(&mut engine, 40_001, &full);
    let polled = open_udp_flow(&mut engine, 40_002, &other);

    // The stack has not learned the guest's hardware address, so what fills
    // the port's ring stays in it.
    let handle = engine.udp.port_socket(full_port).expect("a port socket");
    let ring = engine.sockets.get_mut::<udp_socket::Socket>(handle);
    let mut filled = 0;
    while ring.can_send() {
        let meta = udp_socket::UdpMetadata {
            endpoint: from_guest(40_000),
            local_address: Some(GATEWAY.into()),
            meta: Default::default(),
        };
        ring.send_slice(b"queued", meta).expect("the ring has room");
        filled += 1;
    }
    reply(&engine, 1, &full, quiet, b"quiet");
    reply(&engine, 2, &other, polled, b"polled");
    let watched = engine.udp.reply_interest(&engine.sockets);
    assert_eq!(watched.map(|(index, _)| index).collect::<Vec<_>>(), [2]);

    // The poll reports the third flow alone. The guest then makes itself
    // known, as it does to send anything, which empties the ring, and the same
    // iteration's rounds read what waited on it.
    poll_once(&mut engine);
    guest_sends(&mut engine, &resolve_gateway());
    let mut sent = datagrams_to_guest(&guest);
    sent.extend(round(&mut engine, &guest));
    sent.sort_unstable();
    let mut expected = vec![b"polled".to_vec(), b"quiet".to_vec()];
    expected.resize(2 + filled, b"queued".to_vec());
    expected.sort_unstable();
    assert_eq!(sent, expected);
}

/// A poll that reports an error at a host socket, and nothing to read, is
/// acted on as a reply is: the flow's host side has failed, and the flow ends.
#[test]
fn a_udp_flow_whose_host_socket_reports_an_error_alone_ends() {
    let (peer, port) = udp_peer();
    let (tap, _guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    open_udp_flow(&mut engine, 40_000, &peer);
    refuse_next(&peer, engine.udp.host(0));

    poll_once(&mut engine);
    engine.service();
    engine.reap(std::time::Instant::now());
    assert_eq!(engine.udp.flow_count(), 0);
}

/// Has the host refuse the next datagram `host` sends `peer`, sends one, and
/// waits until the refusal has reached `host`.
///
/// Connecting `peer` elsewhere leaves nothing on its port that takes a datagram
/// from `host`. Closing it would not, where a process another test forked
/// meanwhile holds a copy of it.
fn refuse_next(peer: &UdpSocket, host: &OwnedFd) {
    peer.connect((Ipv4Addr::LOCALHOST, UNMAPPED))
        .expect("the peer turns elsewhere");
    rustix::net::send(host, b"refused", rustix::net::SendFlags::NOSIGNAL).expect("a send");
    assert_arrived(host);
}

#[test]
fn published_connections_have_a_budget_of_their_own() {
    let host = (Ipv4Addr::LOCALHOST, 0).into();
    let publication = Publication {
        host,
        guest_port: 8000,
    };
    let listener = listen(&publication).expect("the published port binds");
    let address = listener.bound;
    let plan = NetStack::builder()
        .publish(host, 8000)
        .host_loopback(true)
        .build()
        .expect("a valid configuration")
        .plan;
    let (tap, _guest) = tap_pair();
    let mut engine = engine(tap, plan, vec![listener]);

    // Fill the published budget with flows standing in for idle peers.
    let mut peers = Vec::new();
    for at in 0..tcp::MAX_PUBLISHED_FLOWS {
        let (host_side, peer) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .expect("a socket pair stands in for a published peer");
        let handle = engine.sockets.add(tcp_socket::Socket::new(
            tcp_socket::SocketBuffer::new(vec![0; 64]),
            tcp_socket::SocketBuffer::new(vec![0; 64]),
        ));
        let port = 50_000 + u16::try_from(at).expect("the budget fits a port range");
        engine.flows.push(TcpFlow::accepted(
            handle,
            IpEndpoint::new(GUEST.into(), 8000),
            IpEndpoint::new(GATEWAY.into(), port),
            host_side,
            std::time::Instant::now(),
        ));
        peers.push(peer);
    }

    // One more published connection is accepted and reset at once.
    let mut late = std::net::TcpStream::connect(address).expect("the listener accepts");
    late.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout is settable");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut ending = None;
    while ending.is_none()
        && engine.flows.len() == tcp::MAX_PUBLISHED_FLOWS
        && std::time::Instant::now() < deadline
    {
        engine.accept(0);
        let mut byte = [0u8; 1];
        use std::io::Read as _;
        match late.read(&mut byte) {
            Ok(0) => ending = Some("an end of stream"),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
                ending = Some("a reset");
            }
            _ => {}
        }
    }
    assert_eq!(
        ending,
        Some("a reset"),
        "a published connection past the budget was not refused with a reset",
    );
    assert_eq!(
        engine.flows.len(),
        tcp::MAX_PUBLISHED_FLOWS,
        "a published connection past the budget was carried",
    );

    // And the guest's own connections are not crowded out by them.
    let target = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let target = target.local_addr().expect("an address").port();
    assert!(engine.consider(classify(&syn_v4(GUEST, GATEWAY, target))));
    assert_eq!(
        engine.flows.len(),
        tcp::MAX_PUBLISHED_FLOWS + 1,
        "the guest's connection was refused for the published ones",
    );
    drop(peers);
}

#[test]
fn a_listener_that_fails_to_accept_sits_out_the_poll() {
    // Descriptor exhaustion is the failure this guards against, which a
    // test cannot arrange without starving every other test in the
    // process. A listener shut down for reading stands in for it: every
    // accept on it fails, and it reports itself ready on every poll, as a
    // listener with a connection it cannot accept does.
    let host = (Ipv4Addr::LOCALHOST, 0).into();
    let listener = listen(&Publication {
        host,
        guest_port: 8000,
    })
    .expect("the published port binds");
    rustix::net::shutdown(&listener.socket, rustix::net::Shutdown::Read)
        .expect("the listener shuts down");
    let mut ready = [PollFd::new(&listener.socket, PollFlags::IN)];
    assert_eq!(
        rustix::event::poll(&mut ready, Some(&crate::poll::timeout(Duration::ZERO))),
        Ok(1),
        "the stand-in is ready for good, as the failure it stands in for is",
    );
    assert!(rustix::net::accept(&listener.socket).is_err());
    let plan = NetStack::builder()
        .publish(host, 8000)
        .build()
        .expect("a valid configuration")
        .plan;

    let driven = Driven::start(plan, vec![listener]);
    std::thread::sleep(Duration::from_millis(200));
    let used = driven.ticks_over(Duration::from_secs(1));
    assert!(
        used < IDLE_TICKS,
        "the pump spun: {used} ticks in one second"
    );
}

/// One TCP segment the stack sent the guest, as much of it as the tests
/// read.
#[derive(Debug)]
struct Sent {
    syn: bool,
    rst: bool,
    fin: bool,
    seq: u32,
    /// The payload's bytes.
    data: Vec<u8>,
}

/// The TCP segments the stack has written to the guest's end of the pair
/// since the last call, in order. Every other frame, an ARP reply say, is
/// passed over.
fn sent_to_guest(guest: &OwnedFd) -> Vec<Sent> {
    let mut sent = Vec::new();
    let mut frame = [0u8; 2048];
    loop {
        let read = match rustix::io::read(guest, &mut frame) {
            Ok(read) => read,
            Err(Errno::AGAIN) => return sent,
            Err(errno) => panic!("the guest's end failed: {errno}"),
        };
        let Ok(ethernet) = EthernetFrame::new_checked(&frame[..read]) else {
            continue;
        };
        if ethernet.ethertype() != EthernetProtocol::Ipv4 {
            continue;
        }
        let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else {
            continue;
        };
        if ip.next_header() != IpProtocol::Tcp {
            continue;
        }
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
            continue;
        };
        sent.push(Sent {
            syn: tcp.syn(),
            rst: tcp.rst(),
            fin: tcp.fin(),
            seq: u32::from_ne_bytes(tcp.seq_number().0.to_ne_bytes()),
            data: tcp.payload().to_vec(),
        });
    }
}

/// An ARP request from the guest for the gateway's hardware address, which
/// is how the stack learns the guest's own: a guest resolves its gateway
/// before it sends anything through it.
fn resolve_gateway() -> Vec<u8> {
    let repr = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: EthernetAddress(GUEST_MAC),
        source_protocol_addr: GUEST,
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: GATEWAY,
    };
    let mut packet = vec![0u8; repr.buffer_len()];
    repr.emit(&mut ArpPacket::new_unchecked(&mut packet));
    ethernet(EthernetProtocol::Arp, &packet)
}

/// Hands `frame` to the engine as ingestion does: classified first, so a
/// connection attempt gets its flow, then delivered.
fn guest_sends(engine: &mut Engine, frame: &[u8]) {
    assert!(
        engine.consider(classify(frame)),
        "the stack withheld the guest's frame"
    );
    deliver(engine, frame);
}

/// Opens a connection from the guest to the gateway's `port`, which the
/// plan maps onto host loopback, and completes the guest's side of it.
///
/// The guest's handshake completes against the stack's own listener at
/// once, while the host connect runs in parallel. Nothing reports that
/// connect's conclusion to the flow until the test does, so the flow is
/// left established on the guest's side alone. Returns the sequence number
/// the stack's next byte to the guest carries, which the guest's own
/// segments acknowledge.
fn guest_connects(engine: &mut Engine, guest: &OwnedFd, port: u16) -> u32 {
    guest_sends(engine, &resolve_gateway());
    guest_sends(engine, &syn_v4(GUEST, GATEWAY, port));
    let sent = sent_to_guest(guest);
    let syn_ack = sent
        .iter()
        .find(|segment| segment.syn)
        .unwrap_or_else(|| panic!("the stack never answered the guest's SYN: {sent:?}"));
    let next = syn_ack.seq.wrapping_add(1);
    guest_sends(
        engine,
        &segment_v4(
            GUEST,
            GATEWAY,
            port,
            TcpControl::None,
            GUEST_ISN + 1,
            Some(next),
            &[],
        ),
    );
    assert_eq!(
        engine
            .sockets
            .get::<tcp_socket::Socket>(engine.flows[0].handle)
            .state(),
        tcp_socket::State::Established,
        "the guest's side of the connection is established",
    );
    next
}

/// A flow the establish deadline aborts resets the guest, whose side of the
/// connection is already established and would otherwise wait on it for as
/// long as it cares to.
#[test]
fn a_flow_the_establish_deadline_aborts_resets_the_guest() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    guest_connects(&mut engine, &guest, port);
    let now = std::time::Instant::now();
    let flow = &engine.flows[0];
    assert!(
        flow.deadline_in(engine.sockets.get(flow.handle), now)
            .is_some_and(|left| left > Duration::ZERO),
        "the flow waits on its host connect, under the establish deadline",
    );

    engine.reap(now + tcp::ESTABLISH_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
    let sent = sent_to_guest(&guest);
    assert!(
        sent.iter().any(|segment| segment.rst),
        "the guest was never told the connection is gone: {sent:?}",
    );
}

/// A flow the drain deadline reclaims, a guest that never reads behind a
/// host that has finished sending, resets the guest the same way.
#[test]
fn a_flow_the_drain_deadline_reclaims_resets_the_guest() {
    use std::io::Write as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    guest_connects(&mut engine, &guest, port);

    // The host connect concludes, as a poll reports it.
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    engine.flows[0].events = PollFlags::OUT;
    engine.service();

    // The host sends half as much again as the guest's transmit buffer
    // holds and hangs up, so the tail and its end of stream stay queued
    // behind a buffer the guest never drains. Written on a thread of its
    // own, since the kernel buffers only so much while the stack is not
    // reading.
    let writer = std::thread::spawn(move || {
        peer.write_all(&vec![b'x'; tcp::BUFFER_SIZE * 3 / 2])
            .expect("the host writes");
        peer.shutdown(std::net::Shutdown::Write)
            .expect("the host hangs up");
        peer
    });
    let patience = std::time::Instant::now() + Duration::from_secs(10);
    while !writer.is_finished() {
        assert!(
            std::time::Instant::now() < patience,
            "the host never finished writing"
        );
        engine.flows[0].events = PollFlags::IN;
        engine.service();
        engine.poll_interface();
        std::thread::sleep(Duration::from_millis(10));
    }
    let _peer = writer.join().expect("the writer completes");

    // The hangup is reported, the guest is sent what its window takes, and
    // the flow can move nothing more.
    engine.flows[0].events = PollFlags::IN | PollFlags::RDHUP;
    engine.service();
    engine.poll_interface();
    engine.flows[0].events = PollFlags::empty();
    engine.service();
    let now = std::time::Instant::now();
    let flow = &engine.flows[0];
    assert!(
        flow.deadline_in(engine.sockets.get(flow.handle), now)
            .is_some_and(|left| left > Duration::ZERO),
        "the flow is stalled, under the drain deadline",
    );
    let delivered: usize = sent_to_guest(&guest)
        .iter()
        .map(|segment| segment.data.len())
        .sum();
    assert!(
        delivered > 0 && delivered <= usize::from(GUEST_WINDOW),
        "the guest's window, and no more, was filled: {delivered} bytes",
    );

    engine.reap(now + tcp::DRAIN_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
    let sent = sent_to_guest(&guest);
    assert!(
        sent.iter().any(|segment| segment.rst),
        "the guest was never told the connection is gone: {sent:?}",
    );
}

/// A guest that never acknowledges the tail a finished host left in the
/// transmit buffer is reclaimed at the drain deadline, though the host's
/// whole stream, its end included, fits in the buffer and nothing is left
/// for the flow itself to copy.
///
/// A real guest answering the stack's zero-window probes keeps the guest
/// socket's own idle timeout from firing; this one says nothing at all,
/// and the deadline is reached on the host's clock before that timeout
/// would be on the interface's.
#[test]
fn a_guest_that_never_reads_behind_a_finished_host_is_reclaimed() {
    use std::io::{Read as _, Write as _};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    guest_connects(&mut engine, &guest, port);
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    engine.flows[0].events = PollFlags::OUT;
    engine.service();

    // Twice what the guest's window takes, and the end of stream behind it.
    peer.write_all(&[b'x'; 2 * GUEST_WINDOW as usize])
        .expect("the host writes");
    peer.shutdown(std::net::Shutdown::Write)
        .expect("the host hangs up");
    let patience = std::time::Instant::now() + Duration::from_secs(5);
    let handle = engine.flows[0].handle;
    while engine.sockets.get::<tcp_socket::Socket>(handle).state() != tcp_socket::State::FinWait1 {
        assert!(
            std::time::Instant::now() < patience,
            "the host's end of stream never reached the guest socket"
        );
        engine.flows[0].events = PollFlags::IN | PollFlags::RDHUP;
        engine.service();
        engine.poll_interface();
    }
    assert!(
        engine
            .sockets
            .get::<tcp_socket::Socket>(handle)
            .send_queue()
            > 0,
        "the guest has the host's tail to take",
    );

    // A pass that moves nothing finds the flow stalled.
    engine.flows[0].events = PollFlags::empty();
    engine.service();
    let now = std::time::Instant::now();
    let flow = &engine.flows[0];
    assert!(
        flow.deadline_in(engine.sockets.get(flow.handle), now)
            .is_some_and(|left| left > Duration::ZERO),
        "the flow is stalled, under the drain deadline",
    );

    engine.reap(now + tcp::DRAIN_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
    let sent = sent_to_guest(&guest);
    assert!(
        sent.iter().any(|segment| segment.rst),
        "the guest was never told the connection is gone: {sent:?}",
    );
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout is settable");
    let mut rest = Vec::new();
    let ended = peer.read_to_end(&mut rest);
    assert!(
        matches!(&ended, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
        "the host peer saw {ended:?} where its stream was cut off",
    );
}

/// A host that never reads the bytes a reset guest left queued for it is
/// reclaimed at the drain deadline. The guest is gone, so nothing answers
/// probes on its side, but the host side answers its own keep-alive.
#[test]
fn a_host_that_never_reads_behind_a_finished_guest_is_reclaimed() {
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, NetStack::default().plan, Vec::new());
    let mut published = Published::open(&mut engine, &guest);

    published.upload(&mut engine);
    // The stall begins no earlier than the reset, which bounds the
    // deadline from below whatever the scheduler does between here and
    // the checks.
    let before = std::time::Instant::now();
    published.guest_sends(&mut engine, TcpControl::Rst, &[]);
    let socket = published.socket(&engine);
    assert_eq!(socket.state(), tcp_socket::State::Closed);
    assert!(socket.recv_queue() > 0, "the guest's tail is still queued");

    let now = std::time::Instant::now();
    let flow = &engine.flows[0];
    assert!(
        flow.deadline_in(engine.sockets.get(flow.handle), now)
            .is_some(),
        "the flow is stalled, under the drain deadline",
    );
    engine.reap(before + tcp::DRAIN_DEADLINE - Duration::from_millis(1));
    assert_eq!(engine.flows.len(), 1, "the flow was reclaimed early");
    engine.reap(now + tcp::DRAIN_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
}

/// What the host peer of a guest's upload reads: the bytes, then how the
/// stream ended, `Ok` for an end of stream and the error otherwise.
///
/// The guest connects, sends `UPLOAD`, and ends the connection with
/// `ending`, a FIN or a reset, sequenced after the upload. The flow is
/// then reaped, as the pump's pass ends, and dropped if it is over.
fn upload_ending_in(ending: TcpControl) -> (Vec<u8>, std::io::Result<()>) {
    use std::io::Read as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    let next = guest_connects(&mut engine, &guest, port);
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout is settable");
    engine.flows[0].events = PollFlags::OUT;
    engine.service();

    let after = GUEST_ISN + 1 + u32::try_from(UPLOAD.len()).expect("a short upload");
    guest_sends(
        &mut engine,
        &segment_v4(
            GUEST,
            GATEWAY,
            port,
            TcpControl::Psh,
            GUEST_ISN + 1,
            Some(next),
            UPLOAD,
        ),
    );
    let ack = (ending != TcpControl::Rst).then_some(next);
    guest_sends(
        &mut engine,
        &segment_v4(GUEST, GATEWAY, port, ending, after, ack, &[]),
    );
    engine.reap(std::time::Instant::now());

    let mut received = Vec::new();
    let mut buf = [0u8; 256];
    let ended = loop {
        match peer.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(read) => received.extend_from_slice(&buf[..read]),
            Err(error) => break Err(error),
        }
    };
    (received, ended)
}

/// What [`upload_ending_in`]'s guest sends ahead of its ending.
const UPLOAD: &[u8] = b"the first part of an upload";

/// A reset from the guest reaches the host peer as a reset, after the bytes
/// the guest sent ahead of it. An end of stream in its place would pass the
/// truncated stream off as complete: a server reading an upload to its end
/// takes what arrived as the whole of it.
#[test]
fn a_reset_from_the_guest_resets_the_host_peer() {
    let (received, ended) = upload_ending_in(TcpControl::Rst);
    assert_eq!(received, UPLOAD, "the bytes ahead of the reset arrived");
    assert!(
        matches!(&ended, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
        "the host peer saw {ended:?} where the guest reset the connection",
    );
}

/// The guest's FIN reaches the host peer as an end of stream, after the
/// bytes ahead of it: the orderly close a reset is told apart from.
#[test]
fn a_fin_from_the_guest_ends_the_host_peers_stream() {
    let (received, ended) = upload_ending_in(TcpControl::Fin);
    assert_eq!(received, UPLOAD, "the bytes ahead of the FIN arrived");
    assert!(
        ended.is_ok(),
        "the host peer saw {ended:?} where the guest finished its stream",
    );
}

/// A guest that resets its connection while the host side's connect is in
/// progress, with nothing of its own left for the host, ends the flow there:
/// its slot is free and its host side closed, rather than held to the
/// establish deadline.
#[test]
fn a_reset_from_the_guest_abandons_a_host_connect_in_progress() {
    use std::io::Read as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    let next = guest_connects(&mut engine, &guest, port);
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout is settable");

    let rst = segment_v4(
        GUEST,
        GATEWAY,
        port,
        TcpControl::Rst,
        GUEST_ISN + 1,
        Some(next),
        &[],
    );
    guest_sends(&mut engine, &rst);
    engine.reap(std::time::Instant::now());
    assert!(engine.flows.is_empty(), "the reset ended the flow");
    let ended = peer.read(&mut [0; 1]);
    assert!(
        matches!(&ended, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
        "the host side closed: {ended:?}",
    );
}

/// A guest that has only finished sending, or that sent bytes before it reset
/// the connection, leaves the host connect something to run for: the first
/// still waits for what the host sends, and the second's bytes are owed to the
/// host, which takes them once its connect concludes.
#[test]
fn a_host_connect_the_guest_left_something_for_runs_on() {
    use std::io::Read as _;

    for endings in [
        &[TcpControl::Fin][..],
        &[TcpControl::Rst],
        &[TcpControl::Fin, TcpControl::Rst],
    ] {
        let upload = match endings {
            [TcpControl::Fin] => &b""[..],
            _ => UPLOAD,
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
        let port = listener.local_addr().expect("an address").port();
        let (tap, guest) = tap_pair();
        let mut engine = engine(tap, mapping(port), Vec::new());
        let next = guest_connects(&mut engine, &guest, port);
        let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
        peer.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("the timeout is settable");

        let mut seq = GUEST_ISN + 1;
        let mut send = |control, payload: &[u8]| {
            guest_sends(
                &mut engine,
                &segment_v4(GUEST, GATEWAY, port, control, seq, Some(next), payload),
            );
            let length = u32::try_from(payload.len()).expect("a short upload");
            seq += length + u32::from(control == TcpControl::Fin);
        };
        if !upload.is_empty() {
            send(TcpControl::Psh, upload);
        }
        for &ending in endings {
            send(ending, &[]);
        }
        engine.reap(std::time::Instant::now());
        assert_eq!(engine.flows.len(), 1, "{endings:?}: the connect runs on");

        // The connect concludes, as poll would report it.
        engine.flows[0].events = PollFlags::OUT;
        engine.service();
        engine.reap(std::time::Instant::now());
        let mut received = vec![0; upload.len()];
        peer.read_exact(&mut received)
            .unwrap_or_else(|error| panic!("{endings:?}: the upload never arrived: {error}"));
        assert_eq!(received, upload, "{endings:?}");
        assert_eq!(
            engine.flows.is_empty(),
            endings.contains(&TcpControl::Rst),
            "{endings:?}: a reset ends the flow once its bytes are passed on",
        );
    }
}

/// A published connection the guest has accepted, carried by a flow whose
/// host side takes a few kilobytes and then nothing more until its peer
/// reads.
struct Published {
    /// The guest-facing socket.
    handle: SocketHandle,
    /// The host side's peer, which the test reads as the host would.
    peer: OwnedFd,
    /// The guest's end of the connection, address and port.
    guest_at: (Ipv4Addr, u16),
    /// The stack's end of the connection, address and port.
    stack_at: (Ipv4Addr, u16),
    /// The sequence number the stack's next byte to the guest carries.
    stack_next: u32,
    /// The sequence number the guest's next byte carries.
    guest_next: u32,
}

impl Published {
    /// Opens the connection: the stack connects to the guest, which
    /// accepts.
    fn open(engine: &mut Engine, guest: &OwnedFd) -> Published {
        guest_sends(engine, &resolve_gateway());
        let (host_side, peer) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .expect("a socket pair stands in for the host side");
        rustix::net::sockopt::set_socket_send_buffer_size(&host_side, 4096)
            .expect("the buffer is sizable");
        let (guest_at, stack_at) = ((GUEST, 8000), (GATEWAY, 50_000));
        let guest_end = IpEndpoint::new(GUEST.into(), guest_at.1);
        let stack_end = IpEndpoint::new(GATEWAY.into(), stack_at.1);
        let mut socket = tcp::guest_facing_socket();
        socket
            .connect(engine.iface.context(), guest_end, stack_end)
            .expect("the stack connects to the guest");
        let handle = engine.sockets.add(socket);
        engine.flows.push(TcpFlow::accepted(
            handle,
            guest_end,
            stack_end,
            host_side,
            std::time::Instant::now(),
        ));
        engine.poll_interface();
        let sent = sent_to_guest(guest);
        let syn = sent
            .iter()
            .find(|segment| segment.syn)
            .unwrap_or_else(|| panic!("the stack never connected to the guest: {sent:?}"));
        let mut published = Published {
            handle,
            peer,
            guest_at,
            stack_at,
            stack_next: syn.seq.wrapping_add(1),
            guest_next: 1000,
        };
        published.guest_sends(engine, TcpControl::Syn, &[]);
        published
    }

    /// Sends one segment from the guest, acknowledging everything the
    /// stack has sent, and advances the guest's sequence past it.
    fn guest_sends(&mut self, engine: &mut Engine, control: TcpControl, payload: &[u8]) {
        guest_sends(
            engine,
            &tcp_v4(
                self.guest_at,
                self.stack_at,
                control,
                self.guest_next,
                Some(self.stack_next),
                payload,
            ),
        );
        let flags = u32::from(matches!(control, TcpControl::Syn | TcpControl::Fin));
        let length = u32::try_from(payload.len()).expect("a segment's payload fits");
        self.guest_next = self.guest_next.wrapping_add(length + flags);
    }

    /// Uploads more than the host side takes, and returns what was sent.
    fn upload(&mut self, engine: &mut Engine) -> Vec<u8> {
        let mut uploaded = Vec::new();
        for fill in b'a'..b'q' {
            let chunk = [fill; 1024];
            self.guest_sends(engine, TcpControl::Psh, &chunk);
            uploaded.extend_from_slice(&chunk);
        }
        assert!(
            self.socket(engine).recv_queue() > 0,
            "the host side stopped taking the upload",
        );
        uploaded
    }

    /// The host side finishes without reading, and the stack passes its
    /// end of stream on as a FIN, which the guest's next segment
    /// acknowledges.
    fn host_finishes(&mut self, engine: &mut Engine, guest: &OwnedFd) {
        rustix::net::shutdown(&self.peer, rustix::net::Shutdown::Write).expect("the peer finishes");
        engine.flows[0].events = PollFlags::IN | PollFlags::RDHUP;
        engine.service();
        engine.poll_interface();
        let sent = sent_to_guest(guest);
        let fin = sent
            .iter()
            .find(|segment| segment.fin)
            .unwrap_or_else(|| panic!("the stack never finished its side: {sent:?}"));
        let length = u32::try_from(fin.data.len()).expect("a segment's payload fits");
        self.stack_next = fin.seq.wrapping_add(length + 1);
    }

    /// The guest-facing socket.
    fn socket<'a>(&self, engine: &'a Engine) -> &'a tcp_socket::Socket<'static> {
        engine.sockets.get::<tcp_socket::Socket>(self.handle)
    }

    /// Reads the host side to its end as the host would, servicing the
    /// flow whenever the host has taken what was there, and returns what
    /// arrived.
    fn host_reads(&self, engine: &mut Engine, expected: usize) -> Vec<u8> {
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        let patience = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                std::time::Instant::now() < patience,
                "the upload never finished arriving: {} of {expected} bytes",
                received.len(),
            );
            match rustix::io::read(&self.peer, &mut buf) {
                Ok(0) => return received,
                Ok(read) => received.extend_from_slice(&buf[..read]),
                Err(Errno::AGAIN) => {
                    if let Some(flow) = engine.flows.first_mut() {
                        flow.events = PollFlags::OUT;
                    }
                    engine.service();
                    engine.reap(std::time::Instant::now());
                }
                Err(errno) => panic!("the host side failed: {errno}"),
            }
        }
    }
}

/// Moves the interface's clock `by` ahead of the host's, as though that
/// much time had passed with nothing to wake the pump.
fn advance_clock(engine: &mut Engine, by: Duration) {
    engine.epoch = engine
        .epoch
        .checked_sub(by)
        .expect("the monotonic clock has run for longer than the advance");
}

/// Bytes the guest sent that the host side has yet to take outlast the
/// guest socket's close: the flow forwards them, then passes the guest's
/// end of stream on.
///
/// An orderly exchange reaches that close while a slow host still has
/// bytes to take. The guest finishes, the host finishes without reading,
/// and the guest acknowledges the stack's FIN, which closes the socket
/// with the guest's tail still queued in it.
#[test]
fn bytes_queued_for_the_host_outlast_the_guests_close() {
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, NetStack::default().plan, Vec::new());
    let mut published = Published::open(&mut engine, &guest);

    let uploaded = published.upload(&mut engine);
    published.guest_sends(&mut engine, TcpControl::Fin, &[]);
    published.host_finishes(&mut engine, &guest);
    published.guest_sends(&mut engine, TcpControl::None, &[]);
    let socket = published.socket(&engine);
    assert_eq!(socket.state(), tcp_socket::State::Closed);
    assert!(socket.recv_queue() > 0, "the guest's tail is still queued");
    engine.reap(std::time::Instant::now());

    let received = published.host_reads(&mut engine, uploaded.len());
    assert!(
        received == uploaded,
        "{} of {} bytes arrived",
        received.len(),
        uploaded.len()
    );
    assert!(engine.flows.is_empty(), "the finished flow was reclaimed");
}

/// Bytes the guest sent with the FIN that answers the host's outlast
/// TIME_WAIT, however long the host takes to read them: the flow takes the
/// guest socket out of TIME_WAIT keeping them, and smoltcp's own expiry of
/// that state, which empties the socket, never comes.
#[test]
fn bytes_queued_for_the_host_outlast_time_wait() {
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, NetStack::default().plan, Vec::new());
    let mut published = Published::open(&mut engine, &guest);

    // The host finishes first, the guest uploads behind the stack's FIN,
    // and its own FIN brings the socket to TIME_WAIT with the upload still
    // queued for a host that has yet to read it.
    published.host_finishes(&mut engine, &guest);
    let uploaded = published.upload(&mut engine);
    published.guest_sends(&mut engine, TcpControl::Fin, &[]);
    let socket = published.socket(&engine);
    assert_eq!(
        socket.state(),
        tcp_socket::State::Closed,
        "the guest socket was left in TIME_WAIT",
    );
    assert!(socket.recv_queue() > 0, "the guest's tail is still queued");

    // The host reads nothing for far longer than smoltcp holds TIME_WAIT,
    // which is ten seconds.
    engine.reap(std::time::Instant::now());
    advance_clock(&mut engine, Duration::from_secs(30));
    engine.poll_interface();
    engine.service();
    engine.reap(std::time::Instant::now());

    let received = published.host_reads(&mut engine, uploaded.len());
    assert!(
        received == uploaded,
        "{} of {} bytes arrived",
        received.len(),
        uploaded.len()
    );
    assert!(engine.flows.is_empty(), "the finished flow was reclaimed");
}

/// A host-closes-first exchange whose host has taken everything ends its
/// flow as the guest's FIN arrives, rather than holding a slot and two
/// buffers through TIME_WAIT.
#[test]
fn a_finished_host_closes_first_exchange_releases_its_flow_at_once() {
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, NetStack::default().plan, Vec::new());
    let mut published = Published::open(&mut engine, &guest);

    published.host_finishes(&mut engine, &guest);
    published.guest_sends(&mut engine, TcpControl::Psh, b"the last word");
    published.guest_sends(&mut engine, TcpControl::Fin, &[]);
    engine.reap(std::time::Instant::now());
    assert!(engine.flows.is_empty(), "the finished flow is still held");
    assert_eq!(published.host_reads(&mut engine, 13), b"the last word");
}

// -- Reports -------------------------------------------------------------

/// Every report the engine has queued so far.
fn reported(reports: &Reports<NetStackReport>) -> Vec<NetStackReport> {
    std::iter::from_fn(|| reports.try_recv().ok()).collect()
}

/// The guest's IPv4 endpoint on `port`.
fn from_guest(port: u16) -> IpEndpoint {
    IpEndpoint::new(GUEST.into(), port)
}

/// An IPv4 endpoint.
fn to(address: Ipv4Addr, port: u16) -> IpEndpoint {
    IpEndpoint::new(address.into(), port)
}

/// A connection-opening segment from the guest's `guest_port` to
/// `destination`.
fn syn_from(guest_port: u16, destination: IpEndpoint) -> Vec<u8> {
    let IpAddress::Ipv4(address) = destination.addr else {
        panic!("an IPv4 destination");
    };
    tcp_v4(
        (GUEST, guest_port),
        (address, destination.port),
        TcpControl::Syn,
        GUEST_ISN,
        None,
        &[],
    )
}

/// A datagram from the guest's `guest_port` to `destination`.
fn datagram_from(guest_port: u16, destination: IpEndpoint) -> Vec<u8> {
    let IpAddress::Ipv4(address) = destination.addr else {
        panic!("an IPv4 destination");
    };
    let udp = datagram(from_guest(guest_port), destination, b"datagram");
    ipv4(GUEST, address, IpProtocol::Udp, &udp)
}

/// The gateway's port 9, which no test maps to the host's loopback.
const UNMAPPED: u16 = 9;

#[test]
fn each_connection_attempt_is_reported_once_carried_or_refused() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());

    // The mapped port is carried, and reported once however often the
    // guest repeats its opening segment.
    let syn = syn_from(GUEST_PORT, to(GATEWAY, port));
    assert!(engine.consider(classify(&syn)));
    assert!(engine.consider(classify(&syn)));
    // Another port of the gateway, and the metadata service, are refused.
    let metadata = to(Ipv4Addr::new(169, 254, 169, 254), 80);
    engine.consider(classify(&syn_from(GUEST_PORT, to(GATEWAY, UNMAPPED))));
    engine.consider(classify(&syn_from(GUEST_PORT, metadata)));

    assert_eq!(
        reported(&reports),
        [
            NetStackReport::admitted(
                Transport::Tcp,
                from_guest(GUEST_PORT),
                to(GATEWAY, port),
                None,
                FlowAdmission::HostLoopback,
            ),
            NetStackReport::refused(
                Transport::Tcp,
                from_guest(GUEST_PORT),
                to(GATEWAY, UNMAPPED),
                None,
                FlowRefusal::GatewayUnmapped,
            ),
            NetStackReport::refused(
                Transport::Tcp,
                from_guest(GUEST_PORT),
                metadata,
                None,
                FlowRefusal::LinkLocal,
            ),
        ]
    );
}

/// Hands `frame` to the engine as ingestion does, classified and then
/// queued, without the interface poll that follows a batch.
fn queue(engine: &mut Engine, frame: &[u8]) {
    assert!(
        engine.consider(classify(frame)),
        "the stack withheld the guest's frame"
    );
    let mut queued = engine.device.take_buffer();
    queued.extend_from_slice(frame);
    engine.device.enqueue(queued);
}

#[test]
fn a_connection_attempt_is_served_by_the_flow_opened_for_it() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());
    guest_sends(&mut engine, &resolve_gateway());
    let destination = to(GATEWAY, port);

    // An attempt the stack has answered, which the guest resets, as its
    // kernel does where the connecting socket closed meanwhile. smoltcp
    // answers the reset by listening again. Another port's attempt to the
    // same destination arrives in the same batch as the reset.
    guest_sends(&mut engine, &syn_from(30_000, destination));
    assert!(sent_to_guest(&guest).iter().any(|segment| segment.syn));
    queue(&mut engine, &reset_from(30_000, port));
    queue(&mut engine, &syn_from(30_001, destination));
    engine.poll_interface();

    // The reset attempt's flow has ended, and the other attempt is served
    // by the flow opened, and reported, for it.
    let live: Vec<&TcpFlow> = engine.flows.iter().filter(|flow| !flow.dead).collect();
    assert_eq!(live.len(), 1, "one flow serves the one attempt left");
    assert_eq!(live[0].guest, from_guest(30_001));
    let socket = engine.sockets.get::<tcp_socket::Socket>(live[0].handle);
    assert_eq!(socket.remote_endpoint(), Some(from_guest(30_001)));
    assert_eq!(socket.state(), tcp_socket::State::SynReceived);
    assert_eq!(
        reported(&reports),
        [30_000, 30_001].map(|guest_port| NetStackReport::admitted(
            Transport::Tcp,
            from_guest(guest_port),
            destination,
            None,
            FlowAdmission::HostLoopback,
        ))
    );
    engine.reap(std::time::Instant::now());
    assert_eq!(engine.flows.len(), 1);
}

/// The reset a guest's kernel sends for the attempt it made from `guest_port`
/// to the gateway's `port`, once the stack has answered it.
fn reset_from(guest_port: u16, port: u16) -> Vec<u8> {
    tcp_v4(
        (GUEST, guest_port),
        (GATEWAY, port),
        TcpControl::Rst,
        GUEST_ISN + 1,
        None,
        &[],
    )
}

#[test]
fn an_attempt_repeated_in_the_batch_its_first_was_reset_in_gets_a_flow_of_its_own() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());
    guest_sends(&mut engine, &resolve_gateway());
    let destination = to(GATEWAY, port);
    guest_sends(&mut engine, &syn_from(30_000, destination));
    assert!(sent_to_guest(&guest).iter().any(|segment| segment.syn));

    // One batch: the reset, another port's attempt, which has the stack
    // process the reset and end the first flow, and the first port's again.
    queue(&mut engine, &reset_from(30_000, port));
    queue(&mut engine, &syn_from(30_001, destination));
    queue(&mut engine, &syn_from(30_000, destination));
    engine.poll_interface();
    engine.reap(std::time::Instant::now());
    let live: Vec<IpEndpoint> = engine.flows.iter().map(|flow| flow.guest).collect();
    assert_eq!(live.len(), 2, "{live:?}");
    assert!(live.contains(&from_guest(30_000)) && live.contains(&from_guest(30_001)));
    let sent = sent_to_guest(&guest);
    assert!(
        sent.iter().all(|segment| !segment.rst),
        "an attempt was reset: {sent:?}"
    );
    assert_eq!(reported(&reports).len(), 3, "each attempt is reported");
}

#[test]
fn a_flow_reset_earlier_in_a_batch_is_not_counted_against_the_budget() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());
    guest_sends(&mut engine, &resolve_gateway());
    let destination = to(GATEWAY, port);
    let first = 20_000;
    for guest_port in (first..).take(tcp::MAX_FLOWS - 1) {
        guest_sends(&mut engine, &syn_from(guest_port, destination));
        let _ = sent_to_guest(&guest);
    }
    let _ = reported(&reports);

    // One batch: a reset, an attempt that takes the last place and has the
    // stack process the reset, and an attempt that takes the place it frees.
    queue(&mut engine, &reset_from(first, port));
    queue(&mut engine, &syn_from(30_000, destination));
    queue(&mut engine, &syn_from(30_001, destination));
    engine.poll_interface();
    let refused: Vec<_> = reported(&reports)
        .into_iter()
        .filter(NetStackReport::is_refusal)
        .collect();
    assert_eq!(refused, [], "a place was free");
    engine.reap(std::time::Instant::now());
    assert_eq!(engine.flows.len(), tcp::MAX_FLOWS);
}

#[test]
fn a_connection_to_the_nameserver_is_served_by_the_session_opened_for_it() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let address = upstream.local_addr().expect("an address");
    let (tap, guest) = tap_pair();
    let (mut engine, _reports) = naming_engine(tap, NetStack::default().plan, address);
    guest_sends(&mut engine, &resolve_gateway());
    let server = to(NAMESERVER, nameserver::PORT);

    // As with a flow: a connection the guest resets once answered, and
    // another port's in the same batch as the reset.
    guest_sends(&mut engine, &syn_from(30_000, server));
    assert!(sent_to_guest(&guest).iter().any(|segment| segment.syn));
    let reset = tcp_v4(
        (GUEST, 30_000),
        (NAMESERVER, nameserver::PORT),
        TcpControl::Rst,
        GUEST_ISN + 1,
        None,
        &[],
    );
    queue(&mut engine, &reset);
    queue(&mut engine, &syn_from(30_001, server));
    engine.poll_interface();

    let Some(nameserver) = &engine.nameserver else {
        panic!("the stack serves a nameserver");
    };
    assert_eq!(
        nameserver.session_ends(&engine.sockets),
        [(from_guest(30_001), Some(from_guest(30_001)))]
    );
}

#[test]
fn a_packet_of_port_0_opens_no_flow_and_is_not_decided() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());
    // The interface discards each, so a flow opened for one would carry
    // nothing, and a refusal would be answered with no reset.
    for (frame, what) in [
        (syn_from(0, to(GATEWAY, port)), "a SYN from port 0"),
        (syn_from(GUEST_PORT, to(GATEWAY, 0)), "a SYN to port 0"),
        (
            datagram_from(40_000, to(GATEWAY, 0)),
            "a datagram to port 0",
        ),
    ] {
        assert_eq!(classify(&frame), Sniff::Other, "{what}");
        guest_sends(&mut engine, &frame);
        assert!(engine.flows.is_empty(), "{what}");
        assert_eq!(reported(&reports), [], "{what}");
    }
    listener
        .set_nonblocking(true)
        .expect("the listener accepts without waiting");
    assert!(
        listener.accept().is_err(),
        "the host was connected to for a segment the interface discards"
    );
}

#[test]
fn a_connection_past_the_budget_is_reported_refused_for_it() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());

    let first_port = 20_000;
    for guest_port in (first_port..).take(tcp::MAX_FLOWS) {
        engine.consider(classify(&syn_from(guest_port, to(GATEWAY, port))));
    }
    assert_eq!(engine.flows.len(), tcp::MAX_FLOWS);
    let carried = reported(&reports);
    assert_eq!(carried.len(), tcp::MAX_FLOWS);
    assert!(
        carried.iter().all(|report| matches!(
            report,
            NetStackReport::FlowAdmitted {
                admission: FlowAdmission::HostLoopback,
                ..
            }
        )),
        "{carried:?}"
    );

    // One past the budget is refused for it, and a destination refused for
    // a reason of its own is refused for that reason, budget or none.
    engine.consider(classify(&syn_from(30_000, to(GATEWAY, port))));
    engine.consider(classify(&syn_from(30_001, to(GATEWAY, UNMAPPED))));
    assert_eq!(
        reported(&reports),
        [
            NetStackReport::refused(
                Transport::Tcp,
                from_guest(30_000),
                to(GATEWAY, port),
                None,
                FlowRefusal::TooManyFlows,
            ),
            NetStackReport::refused(
                Transport::Tcp,
                from_guest(30_001),
                to(GATEWAY, UNMAPPED),
                None,
                FlowRefusal::GatewayUnmapped,
            ),
        ]
    );
}

#[test]
fn a_refused_udp_flow_is_reported_at_its_first_datagram() {
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, NetStack::default().plan, Vec::new());

    // A guest repeats a datagram nothing answered, and the flow is
    // reported once; another port of the guest's is another flow.
    for _ in 0..3 {
        engine.consider(classify(&datagram_from(40_000, to(GATEWAY, UNMAPPED))));
    }
    engine.consider(classify(&datagram_from(40_001, to(GATEWAY, UNMAPPED))));
    assert_eq!(
        reported(&reports),
        [40_000, 40_001].map(|guest_port| NetStackReport::refused(
            Transport::Udp,
            from_guest(guest_port),
            to(GATEWAY, UNMAPPED),
            None,
            FlowRefusal::GatewayUnmapped,
        ))
    );
}

#[test]
fn a_carried_udp_flow_is_reported_when_it_opens() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let port = socket.local_addr().expect("an address").port();
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());

    for _ in 0..2 {
        let frame = datagram_from(40_000, to(GATEWAY, port));
        assert!(engine.consider(classify(&frame)));
        deliver(&mut engine, &frame);
    }
    assert_eq!(
        reported(&reports),
        [NetStackReport::admitted(
            Transport::Udp,
            from_guest(40_000),
            to(GATEWAY, port),
            None,
            FlowAdmission::HostLoopback,
        )]
    );
}

// -- Names ----------------------------------------------------------------

/// The stack's nameserver under the default plan.
const NAMESERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// A query for `name`'s records of `record_type`, under `id`.
fn dns_query(id: u16, name: &str, record_type: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(u8::try_from(label.len()).expect("a label's length"));
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&record_type.to_be_bytes());
    query.extend_from_slice(&[0, 1]);
    query
}

/// The guest's query `query`, from its `guest_port` to the nameserver, as
/// a frame.
fn query_frame(guest_port: u16, query: &[u8]) -> Vec<u8> {
    let udp = datagram(from_guest(guest_port), to(NAMESERVER, 53), query);
    ipv4(GUEST, NAMESERVER, IpProtocol::Udp, &udp)
}

/// An engine over `tap` whose nameserver asks `upstream`, and the
/// receiving end of its reports.
fn naming_engine(
    tap: OwnedFd,
    plan: Plan,
    upstream: StdSocketAddr,
) -> (Engine, Reports<NetStackReport>) {
    let (reporter, reports) = Reporter::new();
    match Engine::new(tap, plan, Vec::new(), Some(upstream), reporter) {
        Ok(engine) => (engine, reports),
        Err(_) => panic!("the engine could not gather entropy"),
    }
}

/// The payloads of the UDP datagrams the engine has sent the guest.
fn datagrams_to_guest(guest: &OwnedFd) -> Vec<Vec<u8>> {
    let mut sent = Vec::new();
    let mut frame = [0u8; 2048];
    while let Ok(read) = rustix::io::read(guest, &mut frame) {
        let Ok(ethernet) = EthernetFrame::new_checked(&frame[..read]) else {
            continue;
        };
        let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else {
            continue;
        };
        if ethernet.ethertype() == EthernetProtocol::Ipv4
            && ip.next_header() == IpProtocol::Udp
            && let Ok(udp) = UdpPacket::new_checked(ip.payload())
        {
            sent.push(udp.payload().to_vec());
        }
    }
    sent
}

/// Has the guest ask `name` through `engine`, and the test's `upstream`
/// answer it with `address`, then serves the engine until the answer is
/// pinned.
fn resolve(engine: &mut Engine, upstream: &UdpSocket, name: &str, address: Ipv4Addr) {
    resolve_by(engine, upstream, name, None, address);
}

/// As [`resolve`], the answer giving `name` as an alias of `alias`, where that
/// is given, and `address` as that name's.
fn resolve_by(
    engine: &mut Engine,
    upstream: &UdpSocket,
    name: &str,
    alias: Option<&str>,
    address: Ipv4Addr,
) {
    let query = dns_query(0x4242, name, 1);
    let frame = query_frame(5353, &query);
    assert!(engine.consider(classify(&frame)));
    deliver(engine, &frame);
    let mut asked = [0u8; 512];
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let (len, from) = upstream
        .recv_from(&mut asked)
        .expect("the query went upstream");
    assert_eq!(asked[..len], query[..], "relayed as the guest sent it");
    let mut answer = query.clone();
    answer[2] |= 0x80;
    answer[3] = 0x80;
    answer[7] = 1;
    // The name the address is given for: the question's, or the target of the
    // alias record, whose data is the name a query for it asks about.
    let mut owner = 12;
    if let Some(alias) = alias {
        let asked = dns_query(0, alias, 5);
        let target = &asked[12..asked.len() - 4];
        answer[7] = 2;
        answer.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 1, 0]);
        answer.push(u8::try_from(target.len()).expect("a name's length"));
        owner = u8::try_from(answer.len()).expect("a short answer");
        answer.extend_from_slice(target);
    }
    answer.extend_from_slice(&[0xc0, owner, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
    answer.extend_from_slice(&address.octets());
    upstream
        .send_to(&answer, from)
        .expect("the answer goes back");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while engine
        .pins()
        .is_none_or(|pins| pins.names(address.into()).next().is_none())
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the answer was pinned"
        );
        std::thread::sleep(Duration::from_millis(5));
        poll_once(engine);
        engine.service();
    }
}

#[test]
fn a_flow_is_named_by_the_answer_that_resolved_its_address() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let address = upstream.local_addr().expect("an address");
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = naming_engine(tap, NetStack::default().plan, address);

    let pinned = Ipv4Addr::new(198, 51, 100, 7);
    resolve(&mut engine, &upstream, "named.example", pinned);
    engine.consider(classify(&syn_from(GUEST_PORT, to(pinned, 443))));
    engine.consider(classify(&syn_from(
        GUEST_PORT,
        to(Ipv4Addr::new(198, 51, 100, 8), 443),
    )));
    assert_eq!(
        reported(&reports),
        [
            NetStackReport::relayed(from_guest(5353), "named.example", 1, FlowAdmission::Default),
            NetStackReport::admitted(
                Transport::Tcp,
                from_guest(GUEST_PORT),
                to(pinned, 443),
                Some("named.example"),
                FlowAdmission::Default,
            ),
            NetStackReport::admitted(
                Transport::Tcp,
                from_guest(GUEST_PORT),
                to(Ipv4Addr::new(198, 51, 100, 8), 443),
                None,
                FlowAdmission::Default,
            ),
        ]
    );
}

#[test]
fn a_udp_flow_keeps_the_decision_it_opened_with() {
    use ferroday_cage_testkit::require;
    let Some(own) = require::routable_v4() else {
        return;
    };
    let peer = UdpSocket::bind((own, 0)).expect("a host socket binds");
    let port = peer.local_addr().expect("an address").port();
    let destination = to(own, port);
    let denied = format!("denied.example:{port}");
    let plan = ruled(&[], &[denied.as_str()], None);
    if !require::TUN.holds(
        host_target(Transport::Udp, destination, &plan, None).is_ok(),
        format!("the stack refuses the host's own address {own}"),
    ) {
        return;
    }
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let address = upstream.local_addr().expect("an address");
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = naming_engine(tap, plan, address);

    // The flow opens with no name pinned at its address, which no rule
    // refuses. A name the deny rule matches is pinned there next: the
    // flow is carried as it was decided, and not decided or reported
    // again, while another port's flow is decided with the pin.
    let sends = |engine: &mut Engine, guest_port| {
        let frame = datagram_from(guest_port, destination);
        assert!(engine.consider(classify(&frame)));
        deliver(engine, &frame);
    };
    sends(&mut engine, 40_000);
    resolve(&mut engine, &upstream, "denied.example", own);
    sends(&mut engine, 40_000);
    sends(&mut engine, 40_001);
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let mut received = [0u8; 64];
    for _ in 0..2 {
        let (len, _) = recv_retrying(&peer, &mut received).expect("the flow's datagram");
        assert_eq!(received[..len], *b"datagram");
    }
    peer.set_nonblocking(true)
        .expect("the peer reads without waiting");
    assert!(
        peer.recv_from(&mut received).is_err(),
        "the refused flow's datagram reached the peer"
    );
    assert_eq!(
        reported(&reports),
        [
            NetStackReport::admitted(
                Transport::Udp,
                from_guest(40_000),
                destination,
                None,
                FlowAdmission::Default,
            ),
            NetStackReport::relayed(
                from_guest(5353),
                "denied.example",
                1,
                FlowAdmission::Default
            ),
            NetStackReport::refused(
                Transport::Udp,
                from_guest(40_001),
                destination,
                Some("denied.example"),
                FlowRefusal::Denied {
                    rule: denied.parse().unwrap()
                },
            ),
        ]
    );
}

#[test]
fn a_name_rule_admits_what_its_name_resolved_to_and_answers_the_rest() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let address = upstream.local_addr().expect("an address");
    let (tap, guest) = tap_pair();
    let plan = ruled(&["named.example"], &[], None);
    let (mut engine, reports) = naming_engine(tap, plan, address);
    let rule: super::super::DestinationRule = "named.example".parse().unwrap();
    // The guest's address resolution teaches the stack its hardware
    // address, which the answers below go to.
    guest_sends(&mut engine, &resolve_gateway());
    let _ = datagrams_to_guest(&guest);

    // A name no rule admits is answered at once, and never asked upstream.
    let refused = dns_query(0x0101, "other.example", 1);
    let frame = query_frame(5354, &refused);
    assert!(engine.consider(classify(&frame)));
    deliver(&mut engine, &frame);
    engine.poll_interface();
    let answers = datagrams_to_guest(&guest);
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_eq!(answers[0][..2], [0x01, 0x01]);
    assert_eq!(answers[0][3] & 0x0f, 3, "NXDOMAIN");
    // An HTTPS question for an admitted name is answered with no records.
    let https = dns_query(0x0102, "named.example", 65);
    let frame = query_frame(5355, &https);
    deliver(&mut engine, &frame);
    engine.poll_interface();
    let answers = datagrams_to_guest(&guest);
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_eq!(answers[0][3] & 0x0f, 0, "NOERROR");
    assert_eq!(answers[0][6..8], [0, 0], "no records");
    upstream
        .set_nonblocking(true)
        .expect("the upstream reads without waiting");
    assert!(
        upstream.recv_from(&mut [0u8; 512]).is_err(),
        "nothing was asked upstream"
    );
    upstream
        .set_nonblocking(false)
        .expect("the upstream waits again");

    let pinned = Ipv4Addr::new(198, 51, 100, 7);
    resolve(&mut engine, &upstream, "named.example", pinned);
    let literal = Ipv4Addr::new(198, 51, 100, 8);
    engine.consider(classify(&syn_from(GUEST_PORT, to(pinned, 443))));
    engine.consider(classify(&syn_from(GUEST_PORT, to(literal, 443))));
    engine.consider(classify(&datagram_from(40_000, to(pinned, 443))));
    assert_eq!(
        reported(&reports),
        [
            NetStackReport::question_refused(
                from_guest(5354),
                "other.example",
                1,
                FlowRefusal::NotAllowed
            ),
            NetStackReport::withheld(from_guest(5355), "named.example", 65),
            NetStackReport::relayed(
                from_guest(5353),
                "named.example",
                1,
                FlowAdmission::Allowed { rule: rule.clone() }
            ),
            NetStackReport::admitted(
                Transport::Tcp,
                from_guest(GUEST_PORT),
                to(pinned, 443),
                Some("named.example"),
                FlowAdmission::Allowed { rule: rule.clone() },
            ),
            NetStackReport::refused(
                Transport::Tcp,
                from_guest(GUEST_PORT),
                to(literal, 443),
                None,
                FlowRefusal::NotResolved,
            ),
            NetStackReport::refused(
                Transport::Udp,
                from_guest(40_000),
                to(pinned, 443),
                Some("named.example"),
                FlowRefusal::NameOverUdp { rule },
            ),
        ]
    );
}

/// Opens a connection from the guest's port 30,000 to the nameserver and
/// completes the guest's side of it. Returns the sequence number the stack's
/// next byte to the guest carries.
fn guest_connects_to_the_nameserver(engine: &mut Engine, guest: &OwnedFd) -> u32 {
    guest_sends(engine, &resolve_gateway());
    guest_sends(engine, &syn_from(30_000, to(NAMESERVER, nameserver::PORT)));
    let sent = sent_to_guest(guest);
    let syn_ack = sent
        .iter()
        .find(|segment| segment.syn)
        .unwrap_or_else(|| panic!("the stack never answered the guest's SYN: {sent:?}"));
    let next = syn_ack.seq.wrapping_add(1);
    guest_tells_the_nameserver(engine, TcpControl::None, GUEST_ISN + 1, next, &[]);
    next
}

/// A segment of the guest's on its connection to the nameserver.
fn guest_tells_the_nameserver(
    engine: &mut Engine,
    control: TcpControl,
    seq: u32,
    ack: u32,
    payload: &[u8],
) {
    let segment = tcp_v4(
        (GUEST, 30_000),
        (NAMESERVER, nameserver::PORT),
        control,
        seq,
        Some(ack),
        payload,
    );
    guest_sends(engine, &segment);
}

/// The stack's sessions with the nameserver: each one's guest end.
fn sessions(engine: &Engine) -> Vec<IpEndpoint> {
    let nameserver = engine.nameserver.as_ref().expect("a nameserver");
    let ends = nameserver.session_ends(&engine.sockets);
    ends.into_iter().map(|(guest, _)| guest).collect()
}

#[test]
fn a_guest_that_ends_its_connection_within_a_query_is_closed_at_once() {
    let upstream: StdSocketAddr = "127.0.0.1:53".parse().unwrap();
    // A whole query's prefix and part of it, part of a prefix, and nothing.
    for cut_short in [&[0, 40, 1, 2, 3][..], &[0], &[]] {
        let (tap, guest) = tap_pair();
        let (mut engine, _reports) = naming_engine(tap, NetStack::default().plan, upstream);
        let next = guest_connects_to_the_nameserver(&mut engine, &guest);
        assert_eq!(sessions(&engine), [from_guest(30_000)]);
        guest_tells_the_nameserver(&mut engine, TcpControl::Fin, GUEST_ISN + 1, next, cut_short);
        engine.service();
        engine.poll_interface();
        let sent = sent_to_guest(&guest);
        assert!(
            sent.iter().any(|segment| segment.fin),
            "{cut_short:?} holds the connection open: {sent:?}"
        );
        // The guest acknowledges the stack's end, and the session goes.
        let seq = GUEST_ISN + 2 + u32::try_from(cut_short.len()).unwrap();
        let last = next.wrapping_add(1);
        guest_tells_the_nameserver(&mut engine, TcpControl::None, seq, last, &[]);
        engine.poll_interface();
        engine.reap(std::time::Instant::now());
        assert_eq!(sessions(&engine), [], "{cut_short:?}");
    }
}

/// An upstream for the nameserver that takes datagrams and connections on one
/// address, with the address.
fn upstream_both() -> (UdpSocket, TcpListener, StdSocketAddr) {
    loop {
        let streams = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
        let address = streams.local_addr().expect("an address");
        if let Ok(datagrams) = UdpSocket::bind(address) {
            datagrams
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("a read timeout");
            return (datagrams, streams, address);
        }
    }
}

/// The answer to `query`, with no records.
fn empty_answer(query: &[u8]) -> Vec<u8> {
    let mut answer = query.to_vec();
    answer[2] |= 0x80;
    answer
}

/// An exchange is served once a poll reports its upstream socket, over each
/// transport, and no other is.
#[test]
fn an_exchange_is_served_where_the_poll_reported_it() {
    use std::io::{Read as _, Write as _};

    let (datagrams, streams, upstream) = upstream_both();
    let (tap, guest) = tap_pair();
    let (mut engine, _reports) = naming_engine(tap, NetStack::default().plan, upstream);
    let next = guest_connects_to_the_nameserver(&mut engine, &guest);
    // Holds that an answer has arrived at the exchange at `index`.
    let assert_answered = |engine: &Engine, index: usize| {
        let nameserver = engine.nameserver.as_ref().expect("a nameserver");
        let mut sockets = nameserver.interest();
        let (_, host, _) = sockets
            .find(|(of, _, _)| *of == index)
            .expect("the exchange is in flight");
        assert_arrived(host);
    };

    // Two queries over datagrams, and between them one over the connection.
    let queries = [1, 2, 3].map(|id| dns_query(id, "ready.example", 1));
    let mut asked = [0u8; 512];
    let mut ask = |engine: &mut Engine, query: &[u8]| {
        guest_sends(engine, &query_frame(5353, query));
        recv_retrying(&datagrams, &mut asked)
            .expect("the query went upstream")
            .1
    };
    let first = ask(&mut engine, &queries[0]);
    let framed = |message: &[u8]| {
        let length = u8::try_from(message.len()).expect("a short message");
        [&[0, length][..], message].concat()
    };
    let query = framed(&queries[1]);
    guest_tells_the_nameserver(&mut engine, TcpControl::Psh, GUEST_ISN + 1, next, &query);
    assert_arrived(&streams);
    let (mut stream, _) = streams.accept().expect("the query connects");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    // Its connect may conclude only after the pass that started it.
    poll_once(&mut engine);
    engine.service();
    let mut arrived = vec![0u8; query.len()];
    stream.read_exact(&mut arrived).expect("the query is sent");
    let third = ask(&mut engine, &queries[2]);
    engine.poll_interface();
    let _ = datagrams_to_guest(&guest);

    // Nothing had arrived at the poll, so what arrives after it waits for the
    // next.
    poll_once(&mut engine);
    datagrams
        .send_to(&empty_answer(&queries[2]), third)
        .expect("the answer goes back");
    assert_answered(&engine, 2);
    assert_eq!(round(&mut engine, &guest), [b""; 0], "served unreported");

    // The next reports that exchange alone.
    poll_once(&mut engine);
    datagrams
        .send_to(&empty_answer(&queries[0]), first)
        .expect("the answer goes back");
    assert_answered(&engine, 0);
    assert_eq!(round(&mut engine, &guest), [empty_answer(&queries[2])]);

    // The stream's answer arrives once a poll has reported the other alone.
    poll_once(&mut engine);
    stream
        .write_all(&framed(&empty_answer(&queries[1])))
        .expect("the answer goes back");
    assert_answered(&engine, 1);
    assert_eq!(round(&mut engine, &guest), [empty_answer(&queries[0])]);
    assert_answered(&engine, 1);
    poll_once(&mut engine);
    engine.service();
    engine.poll_interface();
    assert_eq!(
        payload_of(&sent_to_guest(&guest)),
        framed(&empty_answer(&queries[1]))
    );
}

/// A poll that reports an error at an exchange's socket, and nothing to read,
/// fails the exchange, which is answered at once.
#[test]
fn an_exchange_whose_socket_reports_an_error_alone_fails() {
    let (peer, _) = udp_peer();
    let upstream = peer.local_addr().expect("an address");
    let (tap, guest) = tap_pair();
    let (mut engine, _reports) = naming_engine(tap, NetStack::default().plan, upstream);
    guest_sends(&mut engine, &resolve_gateway());
    let query = dns_query(0x0606, "refused.example", 1);
    guest_sends(&mut engine, &query_frame(5353, &query));
    {
        let nameserver = engine.nameserver.as_ref().expect("a nameserver");
        let (_, host, _) = nameserver.interest().next().expect("a query in flight");
        refuse_next(&peer, host);
    }
    let _ = datagrams_to_guest(&guest);

    poll_once(&mut engine);
    let sent = round(&mut engine, &guest);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0][3] & 0x0f, 2, "SERVFAIL");
}

#[test]
fn a_query_given_up_is_answered_on_the_pass_that_gives_it_up() {
    // A resolver that takes the connection and never answers on it.
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let upstream = silent.local_addr().expect("an address");
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = naming_engine(tap, NetStack::default().plan, upstream);
    let next = guest_connects_to_the_nameserver(&mut engine, &guest);
    let query = dns_query(0x0707, "slow.example", 1);
    let length = u8::try_from(query.len()).expect("a short query");
    let framed = [&[0, length][..], &query].concat();
    guest_tells_the_nameserver(&mut engine, TcpControl::Psh, GUEST_ISN + 1, next, &framed);
    engine.service();
    engine.poll_interface();
    assert_eq!(reported(&reports).len(), 1, "the question is relayed");
    let _ = sent_to_guest(&guest);

    engine.reap(std::time::Instant::now() + nameserver::EXCHANGE_DEADLINE);
    let sent = sent_to_guest(&guest);
    let reply: Vec<u8> = sent
        .iter()
        .flat_map(|segment| segment.data.clone())
        .collect();
    assert_eq!(reply.get(2..4), Some(&[0x07, 0x07][..]), "{sent:?}");
    assert_eq!(reply[5] & 0x0f, 2, "SERVFAIL");
}

#[test]
fn a_flow_is_held_to_the_aliases_its_name_resolved_through() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let address = upstream.local_addr().expect("an address");
    let (tap, _guest) = tap_pair();
    // The alias is admitted on a port of its own, and denied on another.
    let allow = ["www.shop.example:80,443", "edge.example:22"];
    let plan = ruled(&allow, &["edge.example:443"], None);
    let (mut engine, reports) = naming_engine(tap, plan, address);

    let pinned = Ipv4Addr::new(198, 51, 100, 7);
    resolve_by(
        &mut engine,
        &upstream,
        "www.shop.example",
        Some("edge.example"),
        pinned,
    );
    for port in [443, 80, 22] {
        engine.consider(classify(&syn_from(GUEST_PORT, to(pinned, port))));
    }
    engine.consider(classify(&datagram_from(40_000, to(pinned, 443))));
    let allowed: super::super::DestinationRule = allow[0].parse().unwrap();
    let denied = || FlowRefusal::Denied {
        rule: "edge.example:443".parse().unwrap(),
    };
    let from = from_guest(GUEST_PORT);
    assert_eq!(
        reported(&reports),
        [
            NetStackReport::relayed(
                from_guest(5353),
                "www.shop.example",
                1,
                FlowAdmission::Allowed {
                    rule: allowed.clone()
                }
            ),
            // The deny rule refuses the alias's port over either transport,
            // and the report names the alias.
            NetStackReport::refused(
                Transport::Tcp,
                from,
                to(pinned, 443),
                Some("edge.example"),
                denied(),
            ),
            // The asked name admits its other port, and the alias's own rule
            // admits nothing.
            NetStackReport::admitted(
                Transport::Tcp,
                from,
                to(pinned, 80),
                Some("www.shop.example"),
                FlowAdmission::Allowed { rule: allowed },
            ),
            NetStackReport::refused(
                Transport::Tcp,
                from,
                to(pinned, 22),
                Some("www.shop.example"),
                FlowRefusal::NotAllowed,
            ),
            NetStackReport::refused(
                Transport::Udp,
                from_guest(40_000),
                to(pinned, 443),
                Some("edge.example"),
                denied(),
            ),
        ]
    );
}

// -- First bytes ------------------------------------------------------------

/// The destination the held flows below reach, by a name the stack
/// resolved to it.
const PINNED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

/// A ClientHello naming `example.com`, in one record of 1,588 bytes: more
/// than one segment carries under the default MTU.
const LONG_HELLO: &[u8] = include_bytes!("../../../tests/fixtures/client-hello/node-24.18.bin");

/// A ClientHello naming `example.com`, in one record of 517 bytes.
const SHORT_HELLO: &[u8] =
    include_bytes!("../../../tests/fixtures/client-hello/curl-8.5-openssl-3.0.bin");

/// How long a host side's peer reads on after the last byte or the start,
/// before a test takes it as quiet. Loopback hands a segment, or the reset
/// a closed socket sends, to the peer in the kernel's own time, which
/// under load trails the call that sent it.
const PEER_QUIET: Duration = Duration::from_millis(250);

/// How a host side's peer stands after a test has read it.
#[derive(Debug, PartialEq)]
enum PeerEnd {
    /// Still open.
    Open,
    /// The flow passed an end of stream on.
    Finished,
    /// The flow reset the host side.
    Reset,
}

/// A flow from the guest to port 443 of [`PINNED`], held to the rules as
/// `hold` says, its host side a connection to a listener of the test's on
/// the host's loopback, established on both sides with nothing sent.
struct HeldFlow {
    /// The host side's peer, the listener's end of the connection.
    peer: std::net::TcpStream,
    /// The sequence number the guest's next byte carries.
    guest_next: u32,
    /// The sequence number the stack's next byte to the guest carries.
    stack_next: u32,
}

impl HeldFlow {
    /// Opens the flow, as the engine's admission of a TCP attempt to a
    /// pinned name's address would, with `named.example` the name.
    fn open(engine: &mut Engine, guest: &OwnedFd, hold: Hold) -> HeldFlow {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
        guest_sends(engine, &resolve_gateway());
        let destination = to(PINNED, 443);
        let mut socket = tcp::guest_facing_socket();
        socket.listen(destination).expect("a fresh socket listens");
        let handle = engine.sockets.add(socket);
        let mut flow = TcpFlow::connect(
            handle,
            from_guest(GUEST_PORT),
            destination,
            listener.local_addr().expect("an address"),
            std::time::Instant::now(),
        )
        .expect("the host side starts connecting");
        flow.hold(hold, Some(Arc::from("named.example")));
        engine.flows.push(flow);
        let (peer, _) = listener.accept().expect("the host side arrives");
        peer.set_read_timeout(Some(PEER_QUIET))
            .expect("the peer's read timeout is set");
        // The attempt finds its flow, as a retransmission would.
        guest_sends(engine, &syn_from(GUEST_PORT, destination));
        let sent = sent_to_guest(guest);
        let syn_ack = sent
            .iter()
            .find(|segment| segment.syn)
            .unwrap_or_else(|| panic!("the stack never answered the guest's SYN: {sent:?}"));
        let mut held = HeldFlow {
            peer,
            guest_next: GUEST_ISN + 1,
            stack_next: syn_ack.seq.wrapping_add(1),
        };
        held.guest_sends(engine, TcpControl::None, &[]);
        // The host connect's conclusion, as poll would report it.
        engine.flows[0].events = PollFlags::OUT;
        engine.service();
        held
    }

    /// Sends one segment from the guest, acknowledging everything the
    /// stack has sent, and advances the guest's sequence past it.
    fn guest_sends(&mut self, engine: &mut Engine, control: TcpControl, payload: &[u8]) {
        guest_sends(
            engine,
            &tcp_v4(
                (GUEST, GUEST_PORT),
                (PINNED, 443),
                control,
                self.guest_next,
                Some(self.stack_next),
                payload,
            ),
        );
        let flags = u32::from(control == TcpControl::Fin);
        let length = u32::try_from(payload.len()).expect("a segment's payload fits");
        self.guest_next = self.guest_next.wrapping_add(length + flags);
    }

    /// What the stack has since sent the guest, with the stack's next
    /// sequence number advanced past it.
    fn guest_receives(&mut self, engine: &mut Engine, guest: &OwnedFd) -> Vec<Sent> {
        engine.poll_interface();
        let sent = sent_to_guest(guest);
        for segment in &sent {
            let length = u32::try_from(segment.data.len()).expect("a segment's payload fits");
            let end = segment.seq.wrapping_add(length + u32::from(segment.fin));
            if end.wrapping_sub(self.stack_next) < u32::MAX / 2 {
                self.stack_next = end;
            }
        }
        sent
    }

    /// What the host side's peer has received since the last call, until
    /// it has been quiet for [`PEER_QUIET`], and how it stands.
    fn host_receives(&mut self) -> (Vec<u8>, PeerEnd) {
        use std::io::Read as _;
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.peer.read(&mut buf) {
                Ok(0) => return (received, PeerEnd::Finished),
                Ok(read) => received.extend_from_slice(&buf[..read]),
                Err(err)
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return (received, PeerEnd::Open);
                }
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {
                    return (received, PeerEnd::Reset);
                }
                Err(err) => panic!("the host side's peer failed: {err}"),
            }
        }
    }
}

/// The payload bytes of `sent`, in order.
fn payload_of(sent: &[Sent]) -> Vec<u8> {
    sent.iter()
        .flat_map(|segment| segment.data.iter().copied())
        .collect()
}

#[test]
fn a_held_flow_forwards_nothing_until_its_server_name_is_admitted() {
    let (tap, guest) = tap_pair();
    let plan = ruled(&["named.example", "example.com"], &[], None);
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    let mut held = HeldFlow::open(&mut engine, &guest, Hold::AllowRules);

    // The ClientHello in the two segments a guest sends it in: nothing
    // reaches the host until it is whole and its server name admitted.
    held.guest_sends(&mut engine, TcpControl::Psh, &LONG_HELLO[..1460]);
    assert_eq!(held.host_receives(), (Vec::new(), PeerEnd::Open));
    held.guest_sends(&mut engine, TcpControl::Psh, &LONG_HELLO[1460..]);
    engine.flows[0].events = PollFlags::OUT;
    engine.service();
    assert_eq!(held.host_receives(), (LONG_HELLO.to_vec(), PeerEnd::Open));
    // From then on, the flow carries what the guest sends as any other.
    held.guest_sends(&mut engine, TcpControl::Psh, b"after");
    assert_eq!(held.host_receives(), (b"after".to_vec(), PeerEnd::Open));
    assert!(reported(&reports).is_empty());
    assert!(
        engine.flows[0]
            .deadline_in(
                engine.sockets.get(engine.flows[0].handle),
                std::time::Instant::now()
            )
            .is_none(),
        "a released flow is held to no deadline"
    );
}

#[test]
fn a_server_name_the_rules_refuse_is_answered_in_its_protocol() {
    for (first_bytes, answer) in [
        (
            SHORT_HELLO.to_vec(),
            b"\x15\x03\x03\x00\x02\x02\x70".to_vec(),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            b"HTTP/1.1 403 Forbidden\r\n".to_vec(),
        ),
    ] {
        let (tap, guest) = tap_pair();
        let plan = ruled(&["named.example"], &[], None);
        let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
        let mut held = HeldFlow::open(&mut engine, &guest, Hold::AllowRules);
        held.guest_sends(&mut engine, TcpControl::Psh, &first_bytes);

        // The answer, then the stack's FIN; the host side is reset having
        // received nothing.
        let sent = held.guest_receives(&mut engine, &guest);
        assert!(
            payload_of(&sent).starts_with(&answer),
            "{:?}",
            payload_of(&sent).escape_ascii().to_string()
        );
        assert!(sent.iter().any(|segment| segment.fin), "{sent:?}");
        assert!(!sent.iter().any(|segment| segment.rst), "{sent:?}");
        assert_eq!(held.host_receives(), (Vec::new(), PeerEnd::Reset));
        assert_eq!(
            reported(&reports),
            [NetStackReport::refused(
                Transport::Tcp,
                from_guest(GUEST_PORT),
                to(PINNED, 443),
                Some("named.example"),
                FlowRefusal::ServerNameNotAllowed {
                    name: "example.com".to_string()
                },
            )]
        );

        // Whatever the guest sends from here is dropped, and its own close
        // ends the flow.
        held.guest_sends(&mut engine, TcpControl::Psh, b"more");
        held.guest_receives(&mut engine, &guest);
        held.guest_sends(&mut engine, TcpControl::Fin, &[]);
        engine.reap(std::time::Instant::now());
        assert!(engine.flows.is_empty(), "the guest's close ended the flow");
        // The reset was read above; the peer reads only an end from here.
        assert!(held.host_receives().0.is_empty(), "nothing more arrived");
    }
}

#[test]
fn a_server_that_speaks_first_is_heard_while_the_flow_is_held() {
    use std::io::Write as _;

    let (tap, guest) = tap_pair();
    let plan = ruled(&["named.example"], &[], None);
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    let mut held = HeldFlow::open(&mut engine, &guest, Hold::AllowRules);
    held.peer
        .write_all(b"220 ready\r\n")
        .expect("the host side speaks");
    engine.flows[0].events = PollFlags::IN;
    engine.service();
    let sent = held.guest_receives(&mut engine, &guest);
    assert_eq!(payload_of(&sent), b"220 ready\r\n");
    // An answer in a protocol of no server name's is carried as it stands.
    held.guest_sends(&mut engine, TcpControl::Psh, b"EHLO guest\r\n");
    engine.flows[0].events = PollFlags::OUT;
    engine.service();
    assert_eq!(
        held.host_receives(),
        (b"EHLO guest\r\n".to_vec(), PeerEnd::Open)
    );
    assert!(reported(&reports).is_empty());
}

#[test]
fn first_bytes_begun_and_left_unfinished_are_reset_at_their_deadline() {
    let (tap, guest) = tap_pair();
    let plan = ruled(&["named.example", "example.com"], &[], None);
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    let mut held = HeldFlow::open(&mut engine, &guest, Hold::AllowRules);
    let now = std::time::Instant::now();
    // A guest that has sent nothing is held to no deadline.
    let flow = &engine.flows[0];
    assert_eq!(flow.deadline_in(engine.sockets.get(flow.handle), now), None);

    held.guest_sends(&mut engine, TcpControl::Psh, &SHORT_HELLO[..100]);
    let began = std::time::Instant::now();
    let flow = &engine.flows[0];
    assert!(
        flow.deadline_in(engine.sockets.get(flow.handle), began)
            .is_some_and(|left| left <= tcp::FIRST_BYTES_DEADLINE),
    );
    engine.reap(began + tcp::FIRST_BYTES_DEADLINE - Duration::from_secs(1));
    assert_eq!(engine.flows.len(), 1, "the deadline has not fallen due");
    engine.reap(began + tcp::FIRST_BYTES_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
    let sent = held.guest_receives(&mut engine, &guest);
    assert!(sent.iter().any(|segment| segment.rst), "{sent:?}");
    assert_eq!(held.host_receives(), (Vec::new(), PeerEnd::Reset));
    assert_eq!(
        reported(&reports),
        [NetStackReport::refused(
            Transport::Tcp,
            from_guest(GUEST_PORT),
            to(PINNED, 443),
            Some("named.example"),
            FlowRefusal::ServerNameUnfinished,
        )]
    );
}

#[test]
fn first_bytes_the_guest_ends_unfinished_are_reset_at_once() {
    let (tap, guest) = tap_pair();
    let plan = ruled(&["named.example"], &[], None);
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    let mut held = HeldFlow::open(&mut engine, &guest, Hold::AllowRules);
    held.guest_sends(&mut engine, TcpControl::Psh, b"GET / HTTP/1.1\r\n");
    held.guest_sends(&mut engine, TcpControl::Fin, &[]);
    let sent = held.guest_receives(&mut engine, &guest);
    assert!(sent.iter().any(|segment| segment.rst), "{sent:?}");
    engine.reap(std::time::Instant::now());
    assert!(engine.flows.is_empty());
    assert_eq!(held.host_receives(), (Vec::new(), PeerEnd::Reset));
    assert!(matches!(
        reported(&reports)[..],
        [NetStackReport::FlowRefused {
            refusal: FlowRefusal::ServerNameUnfinished,
            ..
        }]
    ));
}

#[test]
fn a_guest_that_ends_its_side_unheard_passes_the_end_on() {
    // Nothing to read is nothing to hold: the guest's FIN reaches the host
    // as an end of stream, as it would on any flow.
    let (tap, guest) = tap_pair();
    let plan = ruled(&["named.example"], &[], None);
    let (mut engine, _reports) = reporting_engine(tap, plan, Vec::new());
    let mut held = HeldFlow::open(&mut engine, &guest, Hold::AllowRules);
    held.guest_sends(&mut engine, TcpControl::Fin, &[]);
    assert_eq!(held.host_receives(), (Vec::new(), PeerEnd::Finished));
}

// -- Later requests ----------------------------------------------------------

/// Requests for a server the held flows below admit and for one they do not,
/// and ones that ask to leave HTTP.
const ADMITTED: &[u8] = b"GET /1 HTTP/1.1\r\nHost: example.com\r\n\r\n";
const REFUSED: &[u8] = b"GET /2 HTTP/1.1\r\nHost: other.example\r\n\r\n";
const TUNNEL: &[u8] = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\n\r\n";
const WEBSOCKET: &[u8] = b"GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\n\
    Upgrade: websocket\r\n\r\n";

/// A held flow, as [`HeldFlow::open`] opens it, whose rules admit
/// `example.com`, with the engine it runs in.
fn held_to_example() -> (Engine, Reports<NetStackReport>, OwnedFd, HeldFlow) {
    let (tap, guest) = tap_pair();
    let plan = ruled(&["named.example", "example.com"], &[], None);
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    let held = HeldFlow::open(&mut engine, &guest, Hold::AllowRules);
    (engine, reports, guest, held)
}

/// What `engine`'s one flow asks the poll for.
fn interest(engine: &Engine) -> PollFlags {
    let flow = &engine.flows[0];
    flow.interest(engine.sockets.get(flow.handle))
}

/// How long `engine`'s one flow has until its next deadline.
fn deadline(engine: &Engine, now: std::time::Instant) -> Option<Duration> {
    let flow = &engine.flows[0];
    flow.deadline_in(engine.sockets.get(flow.handle), now)
}

impl HeldFlow {
    /// The host side's peer sends `bytes`, which reach the guest, and the
    /// guest acknowledges them.
    fn host_sends(&mut self, engine: &mut Engine, guest: &OwnedFd, bytes: &[u8]) {
        use std::io::Write as _;

        self.peer.write_all(bytes).expect("the host side sends");
        let mut received = Vec::new();
        let patience = std::time::Instant::now() + Duration::from_secs(5);
        while received.len() < bytes.len() {
            assert!(
                std::time::Instant::now() < patience,
                "the host's bytes never reached the guest"
            );
            engine.flows[0].events = PollFlags::IN;
            engine.service();
            received.extend(payload_of(&self.guest_receives(engine, guest)));
        }
        assert_eq!(received, bytes);
        self.guest_sends(engine, TcpControl::None, &[]);
    }

    /// Asserts that the flow was refused for `refusal` behind a request the
    /// host had: both sides are reset, and it is reported.
    fn assert_reset(
        &mut self,
        engine: &mut Engine,
        guest: &OwnedFd,
        reports: &Reports<NetStackReport>,
        refusal: FlowRefusal,
    ) {
        let sent = self.guest_receives(engine, guest);
        assert!(sent.iter().any(|segment| segment.rst), "{sent:?}");
        assert_eq!(payload_of(&sent), b"", "the stack answers nothing itself");
        assert_eq!(self.host_receives(), (Vec::new(), PeerEnd::Reset));
        engine.reap(std::time::Instant::now());
        assert!(engine.flows.is_empty(), "the refusal ended the flow");
        assert_eq!(
            reported(reports),
            [NetStackReport::refused(
                Transport::Tcp,
                from_guest(GUEST_PORT),
                to(PINNED, 443),
                Some("named.example"),
                refusal,
            )]
        );
    }
}

#[test]
fn a_later_request_for_another_server_resets_a_held_flow() {
    let refusal = FlowRefusal::ServerNameNotAllowed {
        name: "other.example".to_string(),
    };
    // Behind a request the host has had, in a segment of its own.
    let (mut engine, reports, guest, mut held) = held_to_example();
    held.guest_sends(&mut engine, TcpControl::Psh, ADMITTED);
    assert_eq!(held.host_receives(), (ADMITTED.to_vec(), PeerEnd::Open));
    held.guest_sends(&mut engine, TcpControl::Psh, REFUSED);
    held.assert_reset(&mut engine, &guest, &reports, refusal.clone());

    // Behind one in the same segment.
    let (mut engine, reports, guest, mut held) = held_to_example();
    let pipelined = [ADMITTED, REFUSED].concat();
    held.guest_sends(&mut engine, TcpControl::Psh, &pipelined);
    held.assert_reset(&mut engine, &guest, &reports, refusal);

    // Bytes that are no request are refused behind one too.
    let (mut engine, reports, guest, mut held) = held_to_example();
    held.guest_sends(&mut engine, TcpControl::Psh, ADMITTED);
    assert_eq!(held.host_receives(), (ADMITTED.to_vec(), PeerEnd::Open));
    held.guest_sends(&mut engine, TcpControl::Psh, SHORT_HELLO);
    held.assert_reset(
        &mut engine,
        &guest,
        &reports,
        FlowRefusal::ServerNameUnreadable {
            reason: "bytes behind a request on its connection begin none",
        },
    );
}

#[test]
fn a_held_flow_carries_each_request_the_rules_admit() {
    let (mut engine, reports, _guest, mut held) = held_to_example();
    held.guest_sends(&mut engine, TcpControl::Psh, ADMITTED);
    assert_eq!(held.host_receives(), (ADMITTED.to_vec(), PeerEnd::Open));
    assert!(engine.flows[0].is_held());
    // Between two requests nothing is due.
    assert_eq!(deadline(&engine, std::time::Instant::now()), None);

    // The next head waits until it is whole, under its own deadline.
    held.guest_sends(&mut engine, TcpControl::Psh, &ADMITTED[..20]);
    assert_eq!(held.host_receives(), (Vec::new(), PeerEnd::Open));
    assert!(!interest(&engine).contains(PollFlags::OUT));
    assert!(
        deadline(&engine, std::time::Instant::now())
            .is_some_and(|left| left <= tcp::FIRST_BYTES_DEADLINE)
    );
    held.guest_sends(&mut engine, TcpControl::Psh, &ADMITTED[20..]);
    assert_eq!(held.host_receives(), (ADMITTED.to_vec(), PeerEnd::Open));
    assert_eq!(deadline(&engine, std::time::Instant::now()), None);

    // Bodies are carried as they come, whatever they hold, and the request
    // behind one is read.
    let sized = [
        format!(
            "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
            REFUSED.len()
        )
        .as_bytes(),
        REFUSED,
    ]
    .concat();
    let chunked = [
        &b"PUT / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
        format!("{:x}\r\n", REFUSED.len()).as_bytes(),
        REFUSED,
        b"\r\n0\r\n\r\n",
    ]
    .concat();
    for request in [&sized, &chunked] {
        let (first, rest) = request.split_at(request.len() - 30);
        held.guest_sends(&mut engine, TcpControl::Psh, first);
        assert_eq!(held.host_receives(), (first.to_vec(), PeerEnd::Open));
        assert_eq!(deadline(&engine, std::time::Instant::now()), None);
        let rest = [rest, ADMITTED].concat();
        held.guest_sends(&mut engine, TcpControl::Psh, &rest);
        assert_eq!(held.host_receives(), (rest, PeerEnd::Open));
    }
    assert!(reported(&reports).is_empty());
}

#[test]
fn a_run_of_pipelined_requests_is_carried_in_order() {
    use std::io::Read as _;

    let (mut engine, reports, _guest, mut held) = held_to_example();
    // Far more than the receive buffer holds, in segments that split heads at
    // every offset, so the run passes the ring's end several times.
    let requests: Vec<u8> = (0..6_000)
        .flat_map(|n| format!("GET /{n} HTTP/1.1\r\nHost: example.com\r\n\r\n").into_bytes())
        .collect();
    assert!(requests.len() > 3 * tcp::BUFFER_SIZE);
    let mut received = Vec::new();
    let mut buf = [0; 4096];
    for segment in requests.chunks(1447) {
        held.guest_sends(&mut engine, TcpControl::Psh, segment);
        held.peer.set_nonblocking(true).expect("the peer is set");
        while let Ok(read) = held.peer.read(&mut buf) {
            received.extend_from_slice(&buf[..read]);
        }
    }
    held.peer.set_nonblocking(false).expect("the peer is set");
    received.extend(held.host_receives().0);
    assert!(received == requests, "{} bytes arrived", received.len());
    assert!(reported(&reports).is_empty());
}

#[test]
fn a_later_head_is_read_across_the_receive_buffers_end() {
    // A body that leaves a later head's bytes on both sides of the ring's end,
    // at each of a few offsets, in one segment or in two that part at the end.
    let refusal = FlowRefusal::ServerNameNotAllowed {
        name: "other.example".to_string(),
    };
    for (before_the_end, parted) in [(1, false), (20, false), (20, true), (36, false)] {
        for (head, admitted) in [(ADMITTED, true), (REFUSED, false)] {
            let (mut engine, reports, guest, mut held) = held_to_example();
            let body = tcp::BUFFER_SIZE - before_the_end;
            let mut upload = format!(
                "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: {}\r\n\r\n",
                body - 80
            )
            .into_bytes();
            assert!(upload.len() <= 80, "the head is counted as 80 bytes");
            upload.resize(body - 80 + upload.len(), b'x');
            // Whatever is left of the 80 is empty lines, which are forwarded
            // as they come.
            upload.resize(body, b'\n');
            for segment in upload.chunks(1024) {
                held.guest_sends(&mut engine, TcpControl::Psh, segment);
            }
            assert_eq!(held.host_receives(), (upload, PeerEnd::Open));
            match parted {
                true => {
                    held.guest_sends(&mut engine, TcpControl::Psh, &head[..before_the_end]);
                    held.guest_sends(&mut engine, TcpControl::Psh, &head[before_the_end..]);
                }
                false => held.guest_sends(&mut engine, TcpControl::Psh, head),
            }
            match admitted {
                true => {
                    assert_eq!(held.host_receives(), (head.to_vec(), PeerEnd::Open));
                    assert!(reported(&reports).is_empty());
                }
                false => held.assert_reset(&mut engine, &guest, &reports, refusal.clone()),
            }
        }
    }
}

#[test]
fn a_host_that_is_slow_to_take_a_request_holds_up_the_next_without_losing_it() {
    use std::io::Read as _;

    let (mut engine, reports, _guest, mut held) = held_to_example();
    let length = 32 * 1024 * 1024;
    let head = format!("POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: {length}\r\n\r\n");
    held.guest_sends(&mut engine, TcpControl::Psh, head.as_bytes());
    // The host takes none of the body, until some of it waits in the ring.
    let mut sent = 0;
    let queue = |engine: &Engine| {
        let flow = &engine.flows[0];
        engine
            .sockets
            .get::<tcp_socket::Socket>(flow.handle)
            .recv_queue()
    };
    while queue(&engine) < tcp::BUFFER_SIZE - 2048 {
        assert!(sent + 1024 <= length, "the host side never stopped taking");
        held.guest_sends(&mut engine, TcpControl::Psh, &[b'x'; 1024]);
        sent += 1024;
    }
    assert!(
        interest(&engine).contains(PollFlags::OUT),
        "the body waits on the host to take it"
    );
    // Then it reads it all, and the guest sends the rest, with a request
    // behind it.
    let mut expected = length + head.len() + ADMITTED.len();
    let mut tail = Vec::new();
    let mut buf = vec![0; 256 * 1024];
    held.peer.set_nonblocking(true).expect("the peer is set");
    let patience = std::time::Instant::now() + Duration::from_secs(60);
    let mut asked = false;
    while expected > 0 {
        assert!(
            std::time::Instant::now() < patience,
            "{expected} bytes never arrived"
        );
        match held.peer.read(&mut buf) {
            Ok(read) => {
                expected -= read;
                tail.extend_from_slice(&buf[..read]);
                tail.drain(..tail.len().saturating_sub(ADMITTED.len()));
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(err) => panic!("the host side's peer failed: {err}"),
        }
        while queue(&engine) < tcp::BUFFER_SIZE / 2 && sent < length {
            let piece = (length - sent).min(1024);
            held.guest_sends(&mut engine, TcpControl::Psh, &vec![b'x'; piece]);
            sent += piece;
        }
        if sent == length && !asked && queue(&engine) < tcp::BUFFER_SIZE / 2 {
            held.guest_sends(&mut engine, TcpControl::Psh, ADMITTED);
            asked = true;
        }
        engine.service();
    }
    assert_eq!(tail, ADMITTED);
    assert!(reported(&reports).is_empty());
}

#[test]
fn a_guest_that_ends_its_side_behind_a_body_passes_the_end_on() {
    let (mut engine, reports, guest, mut held) = held_to_example();
    let request = b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody".to_vec();
    held.guest_sends(&mut engine, TcpControl::Psh, &request[..request.len() - 2]);
    held.guest_sends(&mut engine, TcpControl::Psh, &request[request.len() - 2..]);
    held.guest_sends(&mut engine, TcpControl::Fin, &[]);
    assert_eq!(held.host_receives(), (request, PeerEnd::Finished));
    // The host answers behind it.
    held.host_sends(&mut engine, &guest, b"HTTP/1.1 204 No Content\r\n\r\n");
    assert!(reported(&reports).is_empty());

    // One that ends it in a body passes on what there is of it, as it does of
    // any stream.
    let (mut engine, reports, _guest, mut held) = held_to_example();
    let part = b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9\r\n\r\nbody";
    held.guest_sends(&mut engine, TcpControl::Psh, part);
    held.guest_sends(&mut engine, TcpControl::Fin, &[]);
    assert_eq!(held.host_receives(), (part.to_vec(), PeerEnd::Finished));
    assert!(reported(&reports).is_empty());
}

#[test]
fn a_later_head_left_unfinished_is_reset() {
    for ends in [true, false] {
        let (mut engine, reports, guest, mut held) = held_to_example();
        held.guest_sends(&mut engine, TcpControl::Psh, ADMITTED);
        assert_eq!(held.host_receives(), (ADMITTED.to_vec(), PeerEnd::Open));
        held.guest_sends(&mut engine, TcpControl::Psh, &REFUSED[..30]);
        let began = std::time::Instant::now();
        match ends {
            true => held.guest_sends(&mut engine, TcpControl::Fin, &[]),
            false => {
                engine.reap(began + tcp::FIRST_BYTES_DEADLINE - Duration::from_secs(1));
                assert_eq!(engine.flows.len(), 1, "the deadline has not fallen due");
                engine.reap(began + tcp::FIRST_BYTES_DEADLINE);
            }
        }
        held.assert_reset(
            &mut engine,
            &guest,
            &reports,
            FlowRefusal::ServerNameUnfinished,
        );
    }
}

#[test]
fn a_connect_is_carried_as_it_stands_once_the_host_accepts_it() {
    let (mut engine, reports, guest, mut held) = held_to_example();
    held.guest_sends(&mut engine, TcpControl::Psh, TUNNEL);
    assert_eq!(held.host_receives(), (TUNNEL.to_vec(), PeerEnd::Open));
    // What the guest sends behind it waits on the host, for as long as that
    // takes, and wakes the pump for nothing.
    held.guest_sends(&mut engine, TcpControl::Psh, SHORT_HELLO);
    assert_eq!(held.host_receives(), (Vec::new(), PeerEnd::Open));
    assert!(!interest(&engine).contains(PollFlags::OUT));
    assert_eq!(deadline(&engine, std::time::Instant::now()), None);

    // Nor does as much as the receive buffer holds, past its end.
    let (mut full, _reports, _guest, mut held_full) = held_to_example();
    held_full.guest_sends(&mut full, TcpControl::Psh, TUNNEL);
    for _ in 0..tcp::BUFFER_SIZE / 1024 {
        held_full.guest_sends(&mut full, TcpControl::Psh, &[b'x'; 1024]);
    }
    assert_eq!(held_full.host_receives(), (TUNNEL.to_vec(), PeerEnd::Open));
    assert!(!interest(&full).contains(PollFlags::OUT));

    // Its credentials are asked for, and it asks again.
    let (mut again, reports_again, guest_again, mut held_again) = held_to_example();
    held_again.guest_sends(&mut again, TcpControl::Psh, TUNNEL);
    held_again.host_sends(
        &mut again,
        &guest_again,
        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 4\r\n\r\nno\r\n",
    );
    held_again.guest_sends(&mut again, TcpControl::Psh, TUNNEL);
    held_again.guest_sends(&mut again, TcpControl::Psh, SHORT_HELLO);
    assert_eq!(
        held_again.host_receives(),
        ([TUNNEL, TUNNEL].concat(), PeerEnd::Open)
    );

    for (engine, reports, guest, held) in [
        (&mut engine, &reports, &guest, &mut held),
        (&mut again, &reports_again, &guest_again, &mut held_again),
    ] {
        held.host_sends(
            engine,
            guest,
            b"HTTP/1.1 200 Connection established\r\n\r\n",
        );
        assert_eq!(held.host_receives(), (SHORT_HELLO.to_vec(), PeerEnd::Open));
        assert!(!engine.flows[0].is_held(), "the tunnel is carried");
        held.guest_sends(engine, TcpControl::Psh, REFUSED);
        assert_eq!(held.host_receives(), (REFUSED.to_vec(), PeerEnd::Open));
        assert!(reported(reports).is_empty());
    }
}

#[test]
fn a_host_that_answers_a_connect_as_any_request_is_still_read() {
    // A server with one answer for every method, which then reads the next
    // request, as Go's does.
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let (mut engine, reports, guest, mut held) = held_to_example();
    held.guest_sends(&mut engine, TcpControl::Psh, TUNNEL);
    held.host_sends(&mut engine, &guest, answer);
    held.guest_sends(&mut engine, TcpControl::Psh, ADMITTED);
    assert_eq!(
        held.host_receives(),
        ([TUNNEL, ADMITTED].concat(), PeerEnd::Open)
    );
    held.guest_sends(&mut engine, TcpControl::Psh, REFUSED);
    held.assert_reset(
        &mut engine,
        &guest,
        &reports,
        FlowRefusal::ServerNameNotAllowed {
            name: "other.example".to_string(),
        },
    );
}

#[test]
fn bytes_behind_a_connect_the_host_never_answers_are_refused() {
    let (mut engine, reports, guest, mut held) = held_to_example();
    held.guest_sends(&mut engine, TcpControl::Psh, TUNNEL);
    assert_eq!(held.host_receives(), (TUNNEL.to_vec(), PeerEnd::Open));
    held.guest_sends(&mut engine, TcpControl::Psh, SHORT_HELLO);
    held.peer
        .shutdown(std::net::Shutdown::Write)
        .expect("the host side ends");
    let patience = std::time::Instant::now() + Duration::from_secs(5);
    while engine.flows[0].refusal.is_none() && !engine.flows[0].dead {
        assert!(
            std::time::Instant::now() < patience,
            "the host's end never arrived"
        );
        engine.flows[0].events = PollFlags::IN | PollFlags::RDHUP;
        engine.service();
    }
    held.assert_reset(
        &mut engine,
        &guest,
        &reports,
        FlowRefusal::ServerNameUnreadable {
            reason: "the stack does not read the host's answer to the request ahead",
        },
    );
}

#[test]
fn a_websocket_is_carried_as_it_stands_once_the_host_begins_it() {
    let frame = b"\x81\x85\x01\x02\x03\x04hello";
    let (mut engine, reports, guest, mut held) = held_to_example();
    held.guest_sends(&mut engine, TcpControl::Psh, WEBSOCKET);
    held.host_sends(
        &mut engine,
        &guest,
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81\x02hi",
    );
    held.guest_sends(&mut engine, TcpControl::Psh, frame);
    assert_eq!(
        held.host_receives(),
        ([WEBSOCKET, frame].concat(), PeerEnd::Open)
    );
    assert!(!engine.flows[0].is_held(), "the WebSocket is carried");
    assert!(reported(&reports).is_empty());

    // A host that answers it as any request reads the next one, and so does
    // the stack.
    let (mut engine, reports, guest, mut held) = held_to_example();
    held.guest_sends(&mut engine, TcpControl::Psh, WEBSOCKET);
    held.host_sends(
        &mut engine,
        &guest,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    );
    held.guest_sends(&mut engine, TcpControl::Psh, ADMITTED);
    assert_eq!(
        held.host_receives(),
        ([WEBSOCKET, ADMITTED].concat(), PeerEnd::Open)
    );
    held.guest_sends(&mut engine, TcpControl::Psh, REFUSED);
    held.assert_reset(
        &mut engine,
        &guest,
        &reports,
        FlowRefusal::ServerNameNotAllowed {
            name: "other.example".to_string(),
        },
    );
}

#[test]
fn a_request_to_upgrade_to_h2c_is_refused() {
    let (mut engine, reports, guest, mut held) = held_to_example();
    held.guest_sends(
        &mut engine,
        TcpControl::Psh,
        b"GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade, HTTP2-Settings\r\n\
          Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
    );
    let sent = payload_of(&held.guest_receives(&mut engine, &guest));
    assert!(
        sent.starts_with(b"HTTP/1.1 400 Bad Request\r\n"),
        "{}",
        sent.escape_ascii()
    );
    assert_eq!(held.host_receives(), (Vec::new(), PeerEnd::Reset));
    assert!(matches!(
        &reported(&reports)[..],
        [NetStackReport::FlowRefused {
            refusal: FlowRefusal::ServerNameUnreadable { reason },
            ..
        }] if reason.contains("h2c")
    ),);
}

#[test]
fn a_flow_admitted_by_a_name_is_held_and_one_by_an_address_is_not() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let address = upstream.local_addr().expect("an address");
    let (tap, _guest) = tap_pair();
    let plan = ruled(&["named.example", "198.51.100.8"], &[], None);
    let (mut engine, _reports) = naming_engine(tap, plan, address);
    resolve(&mut engine, &upstream, "named.example", PINNED);
    let other = Ipv4Addr::new(198, 51, 100, 8);
    resolve(&mut engine, &upstream, "named.example", other);
    engine.consider(classify(&syn_from(GUEST_PORT, to(PINNED, 443))));
    engine.consider(classify(&syn_from(GUEST_PORT, to(other, 443))));
    assert_eq!(engine.flows.len(), 2);
    assert!(engine.flows[0].is_held(), "admitted by its name");
    assert!(!engine.flows[1].is_held(), "admitted by its address");
}
