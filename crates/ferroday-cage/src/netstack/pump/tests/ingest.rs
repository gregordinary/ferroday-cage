//! What ingestion withholds from the interface: TCP and UDP from a source other
//! than the guest, and address resolution for an address the stack does not
//! hold.

use super::*;

/// An address nothing on the guest's link holds: the source a guest
/// spoofs.
const STRANGER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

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
    ipv6(src, dst, IpProtocol::Udp, 64, hop_by_hop, &udp)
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
            !engine.passes(classify(&frame)),
            "a stranger's frame passed"
        );
    }
    assert!(engine.flows.is_empty(), "a stranger's SYN opened a flow");
    // Every segment is held to the rule, not only the one that opens a
    // connection.
    assert!(!engine.passes(Sniff::TcpSegment {
        src: STRANGER.into()
    }));

    // The guest's own address is carried as before.
    assert!(engine.passes(classify(&syn_v4(GUEST, GATEWAY, port))));
    assert_eq!(engine.flows.len(), 1, "the guest's SYN opened a flow");
    assert!(engine.passes(Sniff::TcpSegment { src: GUEST.into() }));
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
    assert!(engine.passes(classify(&own)));
    deliver(&mut engine, &own);
    let mut buffer = [0u8; 64];
    let (len, _) = recv_retrying(&socket, &mut buffer).expect("the guest's datagram arrives");
    assert_eq!(&buffer[..len], b"from the guest");

    // A stranger's behind a hop-by-hop header is withheld as one without
    // it is: the classifier reads past that header as the interface does.
    let spoofed = udp_v6(stranger, gateway, port, b"from a stranger", true);
    assert!(
        !engine.passes(classify(&spoofed)),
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

#[test]
fn a_datagram_from_port_0_opens_no_flow_and_asks_no_question() {
    // Nothing can answer a datagram from port 0, since the interface sends
    // none there. The classifier withholds one, and a port socket the guest's
    // own traffic holds open takes one regardless, as it would one behind a
    // header the classifier did not read.
    let (peer, port) = udp_peer();
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let (tap, _guest) = tap_pair();
    let (mut engine, _reports) = naming_engine(
        tap,
        mapping(port),
        upstream.local_addr().expect("an address"),
    );

    // The guest's own datagram and question hold both ports' sockets open.
    guest_sends(&mut engine, &datagram_from(GUEST_PORT, to(GATEWAY, port)));
    let mut buffer = [0u8; 512];
    recv_retrying(&peer, &mut buffer).expect("the guest's datagram arrives");
    resolve(
        &mut engine,
        &upstream,
        "example.com",
        Ipv4Addr::new(198, 51, 100, 7),
    );

    for frame in [
        datagram_from(0, to(GATEWAY, port)),
        query_frame(0, &dns::query(0x0909, "example.org", 1)),
    ] {
        assert_eq!(classify(&frame), Sniff::Other, "classified from port 0");
        deliver(&mut engine, &frame);
    }
    assert_eq!(engine.udp.flow_count(), 1, "a flow opened from port 0");
    for (socket, what) in [(&peer, "a datagram"), (&upstream, "a question")] {
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .expect("the timeout is settable");
        match recv_retrying(socket, &mut buffer) {
            Ok(_) => panic!("{what} from port 0 was carried to the host"),
            Err(error) => assert!(
                matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "{error}",
            ),
        }
    }
}

/// A neighbor solicitation from the guest for `target`, sent to its
/// solicited-node group with the hop limit neighbor discovery requires.
fn solicit(target: StdIpv6Addr) -> Vec<u8> {
    let (message, group) = solicitation(target);
    icmpv6(group, &message, false)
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

/// Has the engine take one batch off the tap and act on it, as an iteration of
/// the pump does.
fn take_batch(engine: &mut Engine) {
    engine
        .ingest_tap()
        .unwrap_or_else(|_| panic!("the tap failed"));
    engine.poll_interface();
    engine.service();
}

/// How many datagrams wait at `peer`, which have all arrived: what the engine
/// sends over the loopback is queued there by the time the send returns.
fn drain(peer: &UdpSocket) -> usize {
    peer.set_nonblocking(true).expect("a non-blocking socket");
    let mut buffer = [0u8; 512];
    std::iter::from_fn(|| recv_retrying(peer, &mut buffer).ok()).count()
}

#[test]
fn a_whole_batch_of_datagrams_to_one_port_is_carried() {
    let (peer, port) = udp_peer();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    for _ in 0..READ_BATCH {
        rustix::io::write(&guest, &datagram_from(40_000, to(GATEWAY, port)))
            .expect("the pump's end takes the frame");
    }
    take_batch(&mut engine);
    assert_eq!(drain(&peer), READ_BATCH);
}

#[test]
fn a_whole_batch_of_queries_goes_upstream() {
    let (upstream, port) = udp_peer();
    let (tap, guest) = tap_pair();
    let plan = NetStack::default().plan;
    let (mut engine, _reports) = naming_engine(tap, plan, (Ipv4Addr::LOCALHOST, port).into());
    for id in 0..READ_BATCH {
        let id = u16::try_from(id).expect("a small count");
        let query = dns::query(id, "example.com", 1);
        rustix::io::write(&guest, &query_frame(5353 + id, &query))
            .expect("the pump's end takes the frame");
    }
    take_batch(&mut engine);
    assert_eq!(drain(&upstream), READ_BATCH);
}
