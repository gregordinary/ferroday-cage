//! What a guest writes to its link, built for the network stack's tests.
//! Each frame goes from the guest's hardware address to the gateway's, and
//! each transport is checksummed for the addresses it travels between.

use std::net::Ipv4Addr;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, IpEndpoint, IpProtocol,
    Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr,
};

use super::plan::{GATEWAY_MAC, GUEST_MAC};

/// The guest's own IPv4 address under the default plan.
pub(super) const GUEST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);

/// The window the guest advertises: small, so a transfer toward it stops
/// well short of the stack's transmit buffer.
pub(super) const GUEST_WINDOW: u16 = 4096;

/// Wraps an IP packet in the Ethernet frame the guest would send it in.
pub(super) fn ethernet(protocol: EthernetProtocol, packet: &[u8]) -> Vec<u8> {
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
