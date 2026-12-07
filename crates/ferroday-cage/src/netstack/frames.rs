//! What a guest writes to its link, built for the network stack's tests.
//! Each frame goes from the guest's hardware address to the gateway's, and
//! each transport is checksummed for the addresses it travels between.

use std::net::{Ipv4Addr, Ipv6Addr};

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, Icmpv6Packet, Icmpv6Repr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr,
    Ipv6Packet, Ipv6Repr, NdiscRepr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber, UdpPacket,
    UdpRepr,
};

use super::plan::{GATEWAY_MAC, GUEST_MAC};

/// The guest's own IPv4 address under the default plan.
pub(super) const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);

/// The guest's own IPv6 address under the default plan.
pub(super) const GUEST_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x15);

/// The window the guest advertises: small, so a transfer toward it stops
/// well short of the stack's transmit buffer.
pub(super) const GUEST_WINDOW: u16 = 4096;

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
pub(super) fn ipv4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: IpProtocol,
    transport: &[u8],
) -> Vec<u8> {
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

/// An IPv6 packet carrying `transport`, a segment, datagram or message
/// already checksummed for these addresses, at `hop_limit`, and behind a
/// hop-by-hop options header when `hop_by_hop` is set.
pub(super) fn ipv6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    protocol: IpProtocol,
    hop_limit: u8,
    hop_by_hop: bool,
    transport: &[u8],
) -> Vec<u8> {
    // Next header the transport's, a length of zero (eight bytes in all), and
    // one PadN option filling the rest.
    let options = match hop_by_hop {
        true => vec![u8::from(protocol), 0, 1, 4, 0, 0, 0, 0],
        false => Vec::new(),
    };
    let repr = Ipv6Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: match hop_by_hop {
            true => IpProtocol::HopByHop,
            false => protocol,
        },
        payload_len: options.len() + transport.len(),
        hop_limit,
    };
    let mut packet = vec![0u8; repr.buffer_len() + repr.payload_len];
    let mut ip = Ipv6Packet::new_unchecked(&mut packet);
    repr.emit(&mut ip);
    let payload = ip.payload_mut();
    payload[..options.len()].copy_from_slice(&options);
    payload[options.len()..].copy_from_slice(transport);
    ethernet(EthernetProtocol::Ipv6, &packet)
}

/// A UDP datagram from `src` to `dst`, checksummed for their addresses.
pub(super) fn datagram(src: IpEndpoint, dst: IpEndpoint, payload: &[u8]) -> Vec<u8> {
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

/// A TCP segment from `src` to `dst` in the guest's window, checksummed for
/// their addresses.
pub(super) fn segment(
    src: IpEndpoint,
    dst: IpEndpoint,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    let repr = TcpRepr {
        src_port: src.port,
        dst_port: dst.port,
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
        &src.addr,
        &dst.addr,
        &ChecksumCapabilities::default(),
    );
    segment
}

/// An ICMPv6 message from the guest to `dst`, checksummed, at the hop limit
/// neighbor discovery requires, and behind a hop-by-hop options header when
/// `hop_by_hop` is set.
pub(super) fn icmpv6(dst: Ipv6Addr, message: &Icmpv6Repr<'_>, hop_by_hop: bool) -> Vec<u8> {
    let mut icmp = vec![0u8; message.buffer_len()];
    message.emit(
        &GUEST_V6,
        &dst,
        &mut Icmpv6Packet::new_unchecked(&mut icmp),
        &ChecksumCapabilities::default(),
    );
    ipv6(GUEST_V6, dst, IpProtocol::Icmpv6, 255, hop_by_hop, &icmp)
}

/// A neighbor solicitation from the guest for `target`, for [`icmpv6`], and
/// the solicited-node group it goes to.
pub(super) fn solicitation(target: Ipv6Addr) -> (Icmpv6Repr<'static>, Ipv6Addr) {
    let [.., a, b, c] = target.octets();
    let group = Ipv6Addr::new(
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
    (message, group)
}

/// An ARP packet of `operation` from the guest, naming `target` as the
/// address whose hardware address it is about.
pub(super) fn arp(operation: ArpOperation, target: Ipv4Addr) -> Vec<u8> {
    let repr = ArpRepr::EthernetIpv4 {
        operation,
        source_hardware_addr: EthernetAddress(GUEST_MAC),
        source_protocol_addr: GUEST,
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: target,
    };
    let mut packet = vec![0u8; repr.buffer_len()];
    repr.emit(&mut ArpPacket::new_unchecked(&mut packet));
    ethernet(EthernetProtocol::Arp, &packet)
}
