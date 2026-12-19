//! Frame classification ahead of the interface.
//!
//! The pump inspects every frame read from the tap before queueing it for
//! the interface, for three reasons. A TCP connection attempt needs a listening
//! socket to exist by the time the interface processes the segment — the
//! same poll that ingests the SYN. A request the interface would answer
//! *on behalf of an address it does not own* has to be withheld from it: the
//! interface accepts any destination (`any_ip`) so that routed traffic reaches
//! the flows' sockets, and that switch also makes it answer address resolution
//! and ICMP echo for the whole address space. Address resolution is an ARP
//! request in IPv4 and a neighbor solicitation in IPv6. Those requests and an
//! echo request are the only frames the interface answers as the address they
//! name, so classifying them is what keeps `any_ip` a receive rule rather than
//! a claim of ownership. Its error replies are not held so: a packet of a
//! protocol the stack does not carry draws ICMP protocol-unreachable, or in
//! IPv6 a parameter problem, from whatever destination it names. That tells
//! the guest no more than that the stack does not carry the protocol, and
//! nothing reaches past the tap for it. And TCP and UDP are carried only from
//! the guest's own address, so every segment and datagram reports its source.
//! The classifier is a pure function over `smoltcp::wire`, with no state and no
//! side effects; it reports what a frame is, and [`pump`](super::pump) decides.
//!
//! Only cleanly parsed, unfragmented frames classify. A packet whose version is
//! not its ethertype's, which the interface discards on reading it, classifies
//! as [`Sniff::Other`]. IP fragmentation is not compiled in, so the interface
//! rejects every fragment before it reaches a socket; classifying one would
//! create state for a frame that is about to be discarded, so an IPv4 fragment
//! classifies as [`Sniff::Other`] here too. IPv6 extension headers are walked
//! exactly as far as the interface walks them: one hop-by-hop options header
//! directly after the fixed header, past which the interface processes the
//! packet as it would without one. Any other extension header, the fragment
//! header among them, ends the interface's processing with a parameter-problem
//! reply, so nothing behind one reaches a socket or is answered, and such a
//! packet classifies as [`Sniff::Other`]. So does a TCP segment of port 0 at
//! either end, or a UDP datagram to port 0, which the interface discards
//! without an answer, a UDP datagram from port 0, which nothing could answer
//! since the interface sends no datagram to port 0, and an ICMP message in the
//! other family's packet, ICMPv6 in IPv4 or ICMP in IPv6, which it answers with
//! an error rather than as itself. Checksums are not verified here; the interface remains the arbiter
//! of validity, and a listener created for a segment the interface then
//! discards ends at the poll that discarded it.

use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetFrame, EthernetProtocol, Icmpv4Message, Icmpv4Packet,
    Icmpv6Message, Icmpv6Packet, IpAddress, IpEndpoint, IpProtocol, Ipv4Packet, Ipv6ExtHeader,
    Ipv6ExtHeaderRepr, Ipv6Packet, TcpPacket, UdpPacket,
};

/// What a frame means to the flow engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sniff {
    /// A TCP connection-opening segment: SYN set, ACK clear.
    TcpSyn {
        /// The guest endpoint originating the connection.
        src: IpEndpoint,
        /// The destination the guest addressed.
        dst: IpEndpoint,
    },
    /// Any other TCP segment: the interface delivers it to the flow it
    /// belongs to, or answers it with a reset.
    TcpSegment {
        /// The address the segment came from.
        src: IpAddress,
    },
    /// A UDP datagram: the interface needs a receive socket bound to its
    /// destination port before it processes the datagram.
    Udp {
        /// The guest endpoint originating the datagram.
        src: IpEndpoint,
        /// The destination the guest addressed.
        dst: IpEndpoint,
    },
    /// An address-resolution request: an ARP request or a neighbor
    /// solicitation, whose answer would assert that this interface holds
    /// `target`.
    Resolve {
        /// The address whose hardware address the guest is asking for.
        target: IpAddress,
    },
    /// An ICMP echo request, whose answer would come back sourced from `dst`.
    Echo {
        /// The destination the guest addressed.
        dst: IpAddress,
    },
    /// Anything else: no per-flow action ahead of the interface.
    Other,
}

/// Classifies one Ethernet frame.
pub(super) fn classify(frame: &[u8]) -> Sniff {
    let Ok(ethernet) = EthernetFrame::new_checked(frame) else {
        return Sniff::Other;
    };
    match ethernet.ethertype() {
        EthernetProtocol::Ipv4 => {
            let Ok(packet) = Ipv4Packet::new_checked(ethernet.payload()) else {
                return Sniff::Other;
            };
            // `new_checked` holds the packet to its lengths alone; the
            // interface reads the version too, and discards a packet whose
            // version is not its ethertype's.
            if packet.version() != 4 {
                return Sniff::Other;
            }
            // Reassembly is not compiled in, so the interface rejects every
            // fragment. A first fragment does carry a transport header and
            // would classify on it; a later one carries the middle of a
            // datagram and would classify on whatever those bytes say. Either
            // way the state raised for it — a flow, a port socket — would serve
            // traffic that never reaches a socket.
            if packet.more_frags() || packet.frag_offset() != 0 {
                return Sniff::Other;
            }
            classify_transport(
                packet.next_header(),
                IpAddress::Ipv4(packet.src_addr()),
                IpAddress::Ipv4(packet.dst_addr()),
                packet.payload(),
            )
        }
        EthernetProtocol::Ipv6 => {
            let Ok(packet) = Ipv6Packet::new_checked(ethernet.payload()) else {
                return Sniff::Other;
            };
            if packet.version() != 6 {
                return Sniff::Other;
            }
            let Some((protocol, payload)) = past_hop_by_hop(packet.next_header(), packet.payload())
            else {
                return Sniff::Other;
            };
            classify_transport(
                protocol,
                IpAddress::Ipv6(packet.src_addr()),
                IpAddress::Ipv6(packet.dst_addr()),
                payload,
            )
        }
        EthernetProtocol::Arp => {
            let Ok(packet) = ArpPacket::new_checked(ethernet.payload()) else {
                return Sniff::Other;
            };
            // Only a request asks the interface to speak for an address. A
            // reply is the guest answering something this stack asked for, and
            // the interface's own use for it — filling the neighbor cache —
            // asserts nothing.
            match ArpRepr::parse(&packet) {
                Ok(ArpRepr::EthernetIpv4 {
                    operation: ArpOperation::Request,
                    target_protocol_addr,
                    ..
                }) => Sniff::Resolve {
                    target: IpAddress::Ipv4(target_protocol_addr),
                },
                _ => Sniff::Other,
            }
        }
        _ => Sniff::Other,
    }
}

/// The protocol and payload the interface processes an IPv6 packet as: what
/// follows a hop-by-hop options header where the packet opens with one, and
/// the packet's own otherwise.
///
/// That header is the one extension header smoltcp walks, and it walks no
/// further, so this is the view the interface acts on. `None` is a hop-by-hop
/// header that does not parse, which the interface discards too.
fn past_hop_by_hop(next_header: IpProtocol, payload: &[u8]) -> Option<(IpProtocol, &[u8])> {
    if next_header != IpProtocol::HopByHop {
        return Some((next_header, payload));
    }
    let header = Ipv6ExtHeader::new_checked(payload).ok()?;
    let repr = Ipv6ExtHeaderRepr::parse(&header).ok()?;
    let rest = payload.get(repr.header_len() + repr.data.len()..)?;
    Some((repr.next_header, rest))
}

/// Classifies a transport payload between the given addresses.
fn classify_transport(
    protocol: IpProtocol,
    src: IpAddress,
    dst: IpAddress,
    payload: &[u8],
) -> Sniff {
    match protocol {
        IpProtocol::Tcp => {
            let Ok(segment) = TcpPacket::new_checked(payload) else {
                return Sniff::Other;
            };
            if segment.src_port() == 0 || segment.dst_port() == 0 {
                return Sniff::Other;
            }
            if segment.syn() && !segment.ack() {
                Sniff::TcpSyn {
                    src: IpEndpoint::new(src, segment.src_port()),
                    dst: IpEndpoint::new(dst, segment.dst_port()),
                }
            } else {
                Sniff::TcpSegment { src }
            }
        }
        IpProtocol::Udp => {
            let Ok(datagram) = UdpPacket::new_checked(payload) else {
                return Sniff::Other;
            };
            if datagram.src_port() == 0 || datagram.dst_port() == 0 {
                return Sniff::Other;
            }
            Sniff::Udp {
                src: IpEndpoint::new(src, datagram.src_port()),
                dst: IpEndpoint::new(dst, datagram.dst_port()),
            }
        }
        // An echo request is one of the two ICMP messages the interface answers
        // by itself. The other is a neighbor solicitation, which smoltcp
        // answers for any target under `any_ip`: its own check compares only
        // the low sixteen bits of the solicited-node group with an address it
        // holds, and then asks whether it holds the target, which `any_ip`
        // answers yes. A solicitation the interface ignores is how the guest
        // learns an address is nobody's, so it is classified by its target.
        // Every other ICMPv6 message is left alone: an advertisement or a
        // router message asserts nothing on the interface's behalf. Each is
        // read in its own family's packet alone: the interface answers ICMP
        // in IPv6, or ICMPv6 in IPv4, with an error, never as itself.
        IpProtocol::Icmp if matches!(dst, IpAddress::Ipv4(_)) => {
            match Icmpv4Packet::new_checked(payload) {
                Ok(message) if message.msg_type() == Icmpv4Message::EchoRequest => {
                    Sniff::Echo { dst }
                }
                _ => Sniff::Other,
            }
        }
        // `new_checked` holds a solicitation to its full fixed length, so the
        // target is there to read.
        IpProtocol::Icmpv6 if matches!(dst, IpAddress::Ipv6(_)) => {
            match Icmpv6Packet::new_checked(payload) {
                Ok(message) if message.msg_type() == Icmpv6Message::EchoRequest => {
                    Sniff::Echo { dst }
                }
                Ok(message) if message.msg_type() == Icmpv6Message::NeighborSolicit => {
                    Sniff::Resolve {
                        target: IpAddress::Ipv6(message.target_addr()),
                    }
                }
                _ => Sniff::Other,
            }
        }
        _ => Sniff::Other,
    }
}

/// Classifies `frame` as the pump does, for a fuzz target: it may not panic,
/// a frame cut short classifies as nothing or as the whole does, a classified
/// frame padded past the lengths its headers state classifies as before, and
/// what a frame classifies as agrees with its bytes, read at the offsets their
/// protocols fix rather than through smoltcp.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(frame: &[u8]) {
    let whole = classify(frame);
    for cut in [0, frame.len() / 2, frame.len().saturating_sub(1)] {
        let part = classify(&frame[..cut]);
        assert!(
            part == Sniff::Other || part == whole,
            "{part:?} at {cut} bytes, then {whole:?}"
        );
    }
    if whole == Sniff::Other {
        return;
    }
    assert_eq!(classify(&[frame, &[0xa5; 16]].concat()), whole, "padded");

    // Only a frame long enough to hold these fields classifies, so each read
    // below is within it.
    let be16 = |bytes: &[u8], at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let v4 = |bytes: &[u8]| IpAddress::Ipv4(<[u8; 4]>::try_from(bytes).expect("four").into());
    let v6 = |bytes: &[u8]| IpAddress::Ipv6(<[u8; 16]>::try_from(bytes).expect("sixteen").into());
    let ethertype = be16(frame, 12);
    let packet = &frame[14..];
    if ethertype == 0x0806 {
        // An ARP request: operation 1, the address asked after at 24.
        assert_eq!(be16(packet, 6), 1, "{whole:?}");
        assert_eq!(
            whole,
            Sniff::Resolve {
                target: v4(&packet[24..28])
            }
        );
        return;
    }
    let (src, dst, protocol, transport) = match ethertype {
        0x0800 => {
            assert_eq!(packet[0] >> 4, 4, "{whole:?}");
            // Neither "more fragments" nor an offset: no fragment classifies.
            assert!(packet[6] & 0x3f == 0 && packet[7] == 0, "{whole:?}");
            let header = usize::from(packet[0] & 0x0f) * 4;
            let (src, dst) = (v4(&packet[12..16]), v4(&packet[16..20]));
            (src, dst, packet[9], &packet[header..])
        }
        0x86dd => {
            assert_eq!(packet[0] >> 4, 6, "{whole:?}");
            // Past one hop-by-hop options header, whose length counts eight
            // bytes beyond its first eight.
            let (protocol, header) = match packet[6] {
                0 => (packet[40], 40 + (usize::from(packet[41]) + 1) * 8),
                protocol => (protocol, 40),
            };
            let (src, dst) = (v6(&packet[8..24]), v6(&packet[24..40]));
            (src, dst, protocol, &packet[header..])
        }
        ethertype => panic!("an ethertype of {ethertype:#06x} classifies as {whole:?}"),
    };
    // The ports, where the transport is TCP or UDP, and TCP's SYN and ACK.
    let (from, to) = (
        IpEndpoint::new(src, be16(transport, 0)),
        IpEndpoint::new(dst, be16(transport, 2)),
    );
    let opens = || transport[13] & 0x12 == 0x02;
    match whole {
        Sniff::TcpSyn { src, dst } => {
            assert!(protocol == 6 && opens(), "{whole:?}");
            assert_eq!((src, dst), (from, to));
            assert!(from.port != 0 && to.port != 0, "{whole:?}");
        }
        Sniff::TcpSegment { src } => {
            assert!(protocol == 6 && !opens(), "{whole:?}");
            assert_eq!(src, from.addr);
            assert!(from.port != 0 && to.port != 0, "{whole:?}");
        }
        Sniff::Udp { src, dst } => {
            assert_eq!(protocol, 17, "{whole:?}");
            assert_eq!((src, dst), (from, to));
            assert_ne!(to.port, 0, "{whole:?}");
        }
        // An echo request is type 8 in ICMP, 128 in ICMPv6, each in its own
        // family's packet.
        Sniff::Echo { dst } => {
            assert!(
                matches!(
                    (ethertype, protocol, transport[0]),
                    (0x0800, 1, 8) | (0x86dd, 58, 128)
                ),
                "{whole:?}"
            );
            assert_eq!(dst, to.addr);
        }
        // A neighbor solicitation, type 135 in an IPv6 packet, names its
        // target at 8.
        Sniff::Resolve { target } => {
            assert_eq!(
                (ethertype, protocol, transport[0]),
                (0x86dd, 58, 135),
                "{whole:?}"
            );
            assert_eq!(target, v6(&transport[8..24]));
        }
        Sniff::Other => unreachable!("returned above"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use smoltcp::wire::{
        ArpOperation, EthernetAddress, EthernetFrame, EthernetProtocol, EthernetRepr, Icmpv6Repr,
        IpAddress, Ipv4Packet, TcpControl,
    };

    use super::super::frames::{self, GUEST, GUEST_V6};
    use super::*;

    /// Builds an Ethernet frame around a TCP segment with the given flags.
    fn tcp_frame(v6: bool, control: TcpControl, ack: Option<u32>) -> Vec<u8> {
        let segment = |src: IpAddress, dst: IpAddress| {
            let (src, dst) = (IpEndpoint::new(src, 41000), IpEndpoint::new(dst, 80));
            frames::segment(src, dst, control, 7, ack, &[])
        };
        if v6 {
            let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
            let segment = segment(GUEST_V6.into(), dst.into());
            frames::ipv6(GUEST_V6, dst, IpProtocol::Tcp, 64, false, &segment)
        } else {
            let dst = Ipv4Addr::new(203, 0, 113, 9);
            frames::ipv4(
                GUEST,
                dst,
                IpProtocol::Tcp,
                &segment(GUEST.into(), dst.into()),
            )
        }
    }

    /// Rewrites an IPv4 frame's fragmentation fields in place: the first
    /// fragment of a datagram when `offset` is zero and `more` is set, a later
    /// one otherwise. The header checksum is refilled so the frame stays
    /// well-formed.
    fn fragment(frame: &mut [u8], offset: u16, more: bool) {
        let mut ethernet = EthernetFrame::new_unchecked(frame);
        let mut packet = Ipv4Packet::new_unchecked(ethernet.payload_mut());
        packet.set_dont_frag(false);
        packet.set_more_frags(more);
        packet.set_frag_offset(offset);
        packet.fill_checksum();
    }

    #[test]
    fn a_fragmented_syn_is_not_a_connection_attempt() {
        // A first fragment does carry a complete TCP header, so it would
        // otherwise classify as a connection attempt — but reassembly is not
        // compiled in, so the interface rejects it and no socket ever sees it.
        // Acting on it would start a real host connect and hold a flow slot to
        // the establish deadline for traffic the guest cannot complete.
        let mut frame = tcp_frame(false, TcpControl::Syn, None);
        fragment(&mut frame, 0, true);
        assert_eq!(classify(&frame), Sniff::Other);
    }

    #[test]
    fn a_later_fragment_is_not_read_as_a_transport_header() {
        // A non-first fragment's payload is the middle of a datagram, not a
        // header; reading ports out of it yields whatever the bytes say.
        let mut frame = tcp_frame(false, TcpControl::Syn, None);
        fragment(&mut frame, 8, false);
        assert_eq!(classify(&frame), Sniff::Other);
    }

    #[test]
    fn an_unfragmented_syn_still_classifies() {
        // The fragmentation check must turn on the fragmentation fields alone:
        // an ordinary datagram sets neither, and clearing "don't fragment"
        // makes a packet fragmentable, not a fragment.
        let mut frame = tcp_frame(false, TcpControl::Syn, None);
        fragment(&mut frame, 0, false);
        assert!(matches!(classify(&frame), Sniff::TcpSyn { .. }));
    }

    #[test]
    fn a_packet_whose_version_is_not_its_ethertypes_is_not_read() {
        // The interface reads the version and discards a packet whose version
        // is not its ethertype's, so a SYN in one opens nothing: acting on it
        // would start a host connect for a segment no socket ever sees.
        let mut v4 = tcp_frame(false, TcpControl::Syn, None);
        v4[14] = 0x60 | (v4[14] & 0x0f);
        let mut v6 = tcp_frame(true, TcpControl::Syn, None);
        v6[14] = 0x40 | (v6[14] & 0x0f);
        for (frame, what) in [
            (v4, "an IPv4 frame stating version 6"),
            (v6, "an IPv6 frame stating version 4"),
        ] {
            assert_eq!(classify(&frame), Sniff::Other, "{what}");
            exercise(&frame);
        }
    }

    #[test]
    fn a_v4_syn_classifies_with_its_endpoints() {
        let frame = tcp_frame(false, TcpControl::Syn, None);
        match classify(&frame) {
            Sniff::TcpSyn { src, dst } => {
                assert_eq!(src.addr, IpAddress::Ipv4(Ipv4Addr::new(10, 0, 2, 15)));
                assert_eq!(src.port, 41000);
                assert_eq!(dst.addr, IpAddress::Ipv4(Ipv4Addr::new(203, 0, 113, 9)));
                assert_eq!(dst.port, 80);
            }
            other => panic!("a SYN must classify as TcpSyn, not {other:?}"),
        }
    }

    #[test]
    fn a_v6_syn_classifies_with_its_endpoints() {
        let frame = tcp_frame(true, TcpControl::Syn, None);
        match classify(&frame) {
            Sniff::TcpSyn { src, dst } => {
                assert_eq!(src.port, 41000);
                assert_eq!(
                    dst.addr,
                    IpAddress::Ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
                );
            }
            other => panic!("a SYN must classify as TcpSyn, not {other:?}"),
        }
    }

    /// The guest's address in the fixtures' IPv4 frames.
    const GUEST_V4: IpAddress = IpAddress::Ipv4(GUEST);

    #[test]
    fn a_syn_ack_is_not_a_connection_attempt() {
        // Still classified by its source, which is what holds every TCP segment
        // to the guest's own address.
        let frame = tcp_frame(false, TcpControl::Syn, Some(3));
        assert_eq!(classify(&frame), Sniff::TcpSegment { src: GUEST_V4 });
    }

    #[test]
    fn a_plain_segment_is_not_a_connection_attempt() {
        let frame = tcp_frame(false, TcpControl::None, Some(3));
        assert_eq!(classify(&frame), Sniff::TcpSegment { src: GUEST_V4 });
    }

    #[test]
    fn garbage_classifies_as_other() {
        assert_eq!(classify(&[]), Sniff::Other);
        assert_eq!(classify(&[0xff; 10]), Sniff::Other);
        assert_eq!(classify(&[0x00; 64]), Sniff::Other);
    }

    #[test]
    fn an_arp_request_classifies_by_the_address_it_asks_after() {
        // What the pump needs to withhold it: an answer would assert that this
        // interface holds the target, which `any_ip` alone would make it do for
        // every address on the guest's link.
        let frame = frames::arp(ArpOperation::Request, Ipv4Addr::new(10, 0, 2, 99));
        assert_eq!(
            classify(&frame),
            Sniff::Resolve {
                target: IpAddress::Ipv4(Ipv4Addr::new(10, 0, 2, 99)),
            },
        );
    }

    #[test]
    fn an_arp_reply_asks_nothing_of_the_interface() {
        // A reply answers something this stack asked for. The interface's use
        // for it is to fill its neighbor cache, which asserts nothing, so
        // withholding one would only cost the stack a lookup it made itself.
        let frame = frames::arp(ArpOperation::Reply, Ipv4Addr::new(10, 0, 2, 2));
        assert_eq!(classify(&frame), Sniff::Other);
    }

    /// Builds an ICMP frame of `message` addressed to `dst`, in whichever
    /// family `dst` names.
    fn icmp_frame(message: u8, dst: IpAddress) -> Vec<u8> {
        // Type, code, and a zero checksum the interface would recompute; the
        // classifier reads the type alone and never verifies a checksum.
        let payload = [message, 0, 0, 0, 0, 0, 0, 0];
        match dst {
            IpAddress::Ipv4(dst) => frames::ipv4(GUEST, dst, IpProtocol::Icmp, &payload),
            IpAddress::Ipv6(dst) => {
                frames::ipv6(GUEST_V6, dst, IpProtocol::Icmpv6, 64, false, &payload)
            }
        }
    }

    #[test]
    fn an_echo_request_classifies_by_the_address_it_would_answer_as() {
        // The reply is sourced from the destination, so answering one for an
        // address the interface does not hold reports that address as up.
        for dst in [
            IpAddress::Ipv4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddress::Ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        ] {
            let message = match dst {
                // Echo request: type 8 in ICMPv4, type 128 in ICMPv6.
                IpAddress::Ipv4(_) => 8,
                IpAddress::Ipv6(_) => 128,
            };
            assert_eq!(classify(&icmp_frame(message, dst)), Sniff::Echo { dst });
        }
    }

    #[test]
    fn icmp_in_the_other_familys_packet_asks_nothing_of_the_interface() {
        // The interface reads ICMP in an IPv4 packet and ICMPv6 in an IPv6
        // one, and answers the other family's message with an error from the
        // destination, protocol unreachable or a parameter problem, never as
        // itself: an echo request or a solicitation in the wrong family is no
        // request of the interface.
        let v4 = Ipv4Addr::new(203, 0, 113, 9);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let echo = [128, 0, 0, 0, 0, 0, 0, 0];
        let (solicitation, _) = frames::solicitation(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, 2));
        let mut solicited = vec![0u8; solicitation.buffer_len()];
        solicitation.emit(
            &GUEST_V6,
            &v6,
            &mut Icmpv6Packet::new_unchecked(&mut solicited[..]),
            &smoltcp::phy::ChecksumCapabilities::default(),
        );
        for (frame, what) in [
            (
                frames::ipv4(GUEST, v4, IpProtocol::Icmpv6, &echo),
                "an ICMPv6 echo request in IPv4",
            ),
            (
                frames::ipv4(GUEST, v4, IpProtocol::Icmpv6, &solicited),
                "a solicitation in IPv4",
            ),
            (
                frames::ipv6(
                    GUEST_V6,
                    v6,
                    IpProtocol::Icmp,
                    64,
                    false,
                    &[8, 0, 0, 0, 0, 0, 0, 0],
                ),
                "an ICMP echo request in IPv6",
            ),
            (
                frames::ipv6(
                    GUEST_V6,
                    v6,
                    IpProtocol::Icmp,
                    64,
                    true,
                    &[8, 0, 0, 0, 0, 0, 0, 0],
                ),
                "an ICMP echo request in IPv6, past a hop-by-hop header",
            ),
        ] {
            assert_eq!(classify(&frame), Sniff::Other, "{what}");
            exercise(&frame);
        }
    }

    #[test]
    fn a_neighbor_solicitation_classifies_by_the_address_it_asks_after() {
        // The IPv6 counterpart of the ARP request above, and withheld for the
        // same reason. smoltcp would answer this one under `any_ip`, since its
        // own check compares only the low sixteen bits of the group, which
        // `::1:2` shares with a gateway at `::2`.
        let target = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, 2);
        let (message, group) = frames::solicitation(target);
        assert_eq!(
            classify(&frames::icmpv6(group, &message, false)),
            Sniff::Resolve {
                target: IpAddress::Ipv6(target),
            },
        );
    }

    #[test]
    fn a_hop_by_hop_header_hides_nothing_the_interface_acts_on() {
        // The interface walks one hop-by-hop options header and then processes
        // the packet as it would without one, so the classifier reads past it
        // too. Otherwise the header would carry a request the interface answers
        // past the rule that withholds it.
        let target = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, 2);
        let (message, group) = frames::solicitation(target);
        assert_eq!(
            classify(&frames::icmpv6(group, &message, true)),
            Sniff::Resolve {
                target: IpAddress::Ipv6(target),
            },
        );

        let dst = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let echo = Icmpv6Repr::EchoRequest {
            ident: 1,
            seq_no: 1,
            data: &[],
        };
        assert_eq!(
            classify(&frames::icmpv6(dst, &echo, true)),
            Sniff::Echo {
                dst: IpAddress::Ipv6(dst),
            },
        );
    }

    #[test]
    fn a_hop_by_hop_header_that_does_not_parse_classifies_as_other() {
        // A length that runs past the packet: the interface discards it too.
        let target = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let (message, group) = frames::solicitation(target);
        let mut frame = frames::icmpv6(group, &message, true);
        let header = EthernetRepr {
            src_addr: EthernetAddress([0; 6]),
            dst_addr: EthernetAddress([0; 6]),
            ethertype: EthernetProtocol::Ipv6,
        }
        .buffer_len()
            + 40;
        frame[header + 1] = 200;
        assert_eq!(classify(&frame), Sniff::Other);
    }

    #[test]
    fn another_extension_header_ends_classification() {
        // The interface walks no header but the hop-by-hop one. Anything behind
        // another is answered with a parameter problem and reaches no socket,
        // so there is nothing to classify.
        let target = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, 2);
        let (message, group) = frames::solicitation(target);
        let mut frame = frames::icmpv6(group, &message, true);
        let next_header = EthernetRepr {
            src_addr: EthernetAddress([0; 6]),
            dst_addr: EthernetAddress([0; 6]),
            ethertype: EthernetProtocol::Ipv6,
        }
        .buffer_len()
            + 6;
        // Destination options in place of hop-by-hop: the same shape, a
        // different header.
        frame[next_header] = 60;
        assert_eq!(classify(&frame), Sniff::Other);
    }

    #[test]
    fn the_fuzz_targets_own_reading_holds_the_tests_frames() {
        // The oracle over a frame of each kind the classifier reports, IPv6
        // behind a hop-by-hop header among them, and some it reports as
        // nothing, so that it is held to what the classifier does as the tests
        // above are.
        let v4 = Ipv4Addr::new(203, 0, 113, 9);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let query = |src: IpAddress, dst: IpAddress| {
            frames::datagram(IpEndpoint::new(src, 5353), IpEndpoint::new(dst, 53), b"q")
        };
        let (solicitation, group) =
            frames::solicitation(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 1, 2));
        let mut fragment_of_a_syn = tcp_frame(false, TcpControl::Syn, None);
        fragment(&mut fragment_of_a_syn, 8, false);
        let each = [
            tcp_frame(false, TcpControl::Syn, None),
            tcp_frame(true, TcpControl::Syn, None),
            tcp_frame(false, TcpControl::Syn, Some(3)),
            tcp_frame(true, TcpControl::None, Some(3)),
            fragment_of_a_syn,
            frames::ipv4(GUEST, v4, IpProtocol::Udp, &query(GUEST.into(), v4.into())),
            frames::ipv6(
                GUEST_V6,
                v6,
                IpProtocol::Udp,
                64,
                false,
                &query(GUEST_V6.into(), v6.into()),
            ),
            frames::ipv6(
                GUEST_V6,
                v6,
                IpProtocol::Udp,
                64,
                true,
                &query(GUEST_V6.into(), v6.into()),
            ),
            frames::arp(ArpOperation::Request, Ipv4Addr::new(10, 0, 2, 99)),
            frames::arp(ArpOperation::Reply, Ipv4Addr::new(10, 0, 2, 2)),
            icmp_frame(8, IpAddress::Ipv4(Ipv4Addr::new(8, 8, 8, 8))),
            icmp_frame(128, IpAddress::Ipv6(v6)),
            frames::icmpv6(group, &solicitation, false),
            frames::icmpv6(group, &solicitation, true),
            vec![0xff; 10],
        ];
        let kinds: std::collections::HashSet<_> = each
            .iter()
            .map(|frame| std::mem::discriminant(&classify(frame)))
            .collect();
        assert_eq!(kinds.len(), 6, "a frame of each kind");
        for frame in &each {
            exercise(frame);
        }
    }
}
