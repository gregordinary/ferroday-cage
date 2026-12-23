//! UDP flows held to the server each QUIC connection on them asks for: read
//! for it before any of a connection's Initials is forwarded, under a deny name
//! rule.

use super::*;
use crate::netstack::report::FlowRefusal;

/// RFC 9001's sample client Initial, a ClientHello for `example.com`.
const INITIAL: &[u8] = include_bytes!("../../../../tests/fixtures/quic/rfc9001-client-initial.bin");

/// A datagram from the guest's `guest_port` to `destination`, carrying
/// `payload`.
fn quic_from(guest_port: u16, destination: IpEndpoint, payload: &[u8]) -> Vec<u8> {
    let IpAddress::Ipv4(address) = destination.addr else {
        panic!("an IPv4 destination");
    };
    let udp = datagram(from_guest(guest_port), destination, payload);
    ipv4(GUEST, address, IpProtocol::Udp, &udp)
}

/// A host socket on the host's own address, which the stack carries a flow to
/// as a guest's, and the flow's destination; `None` where the host has no
/// such address or the stack refuses it, which the testkit reports.
fn own_peer(plan: &Plan) -> Option<(UdpSocket, IpEndpoint)> {
    use ferroday_cage_testkit::require;
    let own = require::routable_v4()?;
    let peer = UdpSocket::bind((own, 0)).expect("a host socket binds");
    peer.set_read_timeout(Some(PEER_QUIET))
        .expect("a read timeout");
    let destination = to(own, peer.local_addr().expect("an address").port());
    require::TUN
        .holds(
            host_target(Transport::Udp, destination, plan, None).is_ok(),
            format!("the stack refuses the host's own address {own}"),
        )
        .then_some((peer, destination))
}

/// How long the peer waits for a datagram before a test takes it as quiet.
const PEER_QUIET: Duration = Duration::from_millis(250);

/// The datagrams `peer` has received, until it is quiet.
fn peer_receives(peer: &UdpSocket) -> Vec<Vec<u8>> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 2048];
    while let Ok((len, _)) = recv_retrying(peer, &mut buffer) {
        received.push(buffer[..len].to_vec());
    }
    received
}

#[test]
fn a_quic_connection_to_a_denied_server_is_refused_and_answered() {
    let plan = ruled(&[], &["example.com"], None);
    let Some((peer, destination)) = own_peer(&plan) else {
        return;
    };
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    guest_sends(&mut engine, &resolve_gateway());
    let _ = datagrams_to_guest(&guest);

    guest_sends(&mut engine, &quic_from(40_000, destination, INITIAL));
    engine.poll_interface();
    let answers = datagrams_to_guest(&guest);
    let [answer] = &answers[..] else {
        panic!("one answer: {answers:?}");
    };
    // A server Initial of version 1, which the guest's client reads as the
    // server's refusal.
    assert_eq!(answer[0] & 0xb0, 0x80, "a long header, typed Initial");
    assert_eq!(answer[1..5], [0, 0, 0, 1]);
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
            NetStackReport::refused(
                Transport::Udp,
                from_guest(40_000),
                destination,
                None,
                FlowRefusal::ServerNameDenied {
                    name: "example.com".to_string(),
                    rule: "example.com".parse().unwrap(),
                },
            ),
        ]
    );
    // The flow carries what holds no Initial, and drops the refused
    // connection's Initial when the client sends it again, unreported.
    guest_sends(&mut engine, &quic_from(40_000, destination, b"datagram"));
    guest_sends(&mut engine, &quic_from(40_000, destination, INITIAL));
    assert_eq!(peer_receives(&peer), [b"datagram".to_vec()]);
    assert_eq!(reported(&reports), []);
}

#[test]
fn a_quic_connection_to_a_server_no_rule_refuses_is_carried_whole() {
    let plan = ruled(&[], &["other.example"], None);
    let Some((peer, destination)) = own_peer(&plan) else {
        return;
    };
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    guest_sends(&mut engine, &resolve_gateway());
    guest_sends(&mut engine, &quic_from(40_000, destination, INITIAL));
    assert_eq!(peer_receives(&peer), [INITIAL.to_vec()]);
    assert_eq!(
        reported(&reports),
        [carried(destination), asks_for_example(destination)]
    );
}

/// The report that the flow from port 40000 to `destination` is carried.
fn carried(destination: IpEndpoint) -> NetStackReport {
    NetStackReport::admitted(
        Transport::Udp,
        from_guest(40_000),
        destination,
        None,
        FlowAdmission::Default,
    )
}

/// The report that it asks for `example.com`.
fn asks_for_example(destination: IpEndpoint) -> NetStackReport {
    NetStackReport::asked(
        Transport::Udp,
        from_guest(40_000),
        destination,
        None,
        &Host::Name("example.com".to_string()),
        None,
    )
}

#[test]
fn a_quic_connection_is_read_without_rules_only_where_the_plan_asks() {
    for report_servers in [false, true] {
        let mut plan = ruled(&[], &[], None);
        plan.report_servers = report_servers;
        let Some((peer, destination)) = own_peer(&plan) else {
            return;
        };
        let (tap, _guest) = tap_pair();
        let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
        guest_sends(&mut engine, &resolve_gateway());
        // The client sends its Initial again, which is carried again and
        // reported once.
        for _ in 0..2 {
            guest_sends(&mut engine, &quic_from(40_000, destination, INITIAL));
        }
        assert_eq!(peer_receives(&peer), [INITIAL, INITIAL]);
        let mut expected = vec![carried(destination)];
        expected.extend(report_servers.then(|| asks_for_example(destination)));
        assert_eq!(reported(&reports), expected);
    }
}

#[test]
fn a_datagram_read_for_its_report_alone_is_neither_held_nor_refused() {
    use crate::netstack::quic::client;
    use crate::netstack::tcp::FIRST_BYTES_DEADLINE;
    let mut plan = ruled(&[], &[], None);
    plan.report_servers = true;
    let Some((peer, destination)) = own_peer(&plan) else {
        return;
    };
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    guest_sends(&mut engine, &resolve_gateway());
    let _ = datagrams_to_guest(&guest);

    // An Initial no key opens, which a held flow is refused for, and the first
    // of the two datagrams that carry a ClientHello.
    let mut spoiled = INITIAL.to_vec();
    *spoiled.last_mut().expect("an Initial has bytes") ^= 1;
    let record = include_bytes!("../../../../tests/fixtures/client-hello/node-24.18.bin");
    let hello = client::datagrams(&record[5..], 1100, 0);
    for datagram in [&spoiled, &hello[0]] {
        guest_sends(&mut engine, &quic_from(40_000, destination, datagram));
        assert_eq!(peer_receives(&peer), std::slice::from_ref(datagram));
    }
    assert_eq!(reported(&reports), [carried(destination)]);
    // The rest of it finishes the ClientHello.
    guest_sends(&mut engine, &quic_from(40_000, destination, &hello[1]));
    assert_eq!(peer_receives(&peer), [hello[1].clone()]);
    assert_eq!(reported(&reports), [asks_for_example(destination)]);

    // One never finished stops being read at the deadline, and nothing is
    // refused for it.
    let other = client::datagrams(&record[5..], 1100, 1);
    guest_sends(&mut engine, &quic_from(40_001, destination, &other[0]));
    assert_eq!(peer_receives(&peer), [other[0].clone()]);
    let _ = reported(&reports);
    let now = std::time::Instant::now();
    engine.reap(now + FIRST_BYTES_DEADLINE + Duration::from_secs(1));
    assert_eq!(reported(&reports), []);
    engine.poll_interface();
    assert!(
        datagrams_to_guest(&guest).is_empty(),
        "the stack answers nothing"
    );
    // A client that sends it all again is read again.
    for datagram in &other {
        guest_sends(&mut engine, &quic_from(40_001, destination, datagram));
    }
    assert_eq!(peer_receives(&peer), other);
    assert_eq!(reported(&reports).len(), 1);
}

#[test]
fn a_server_is_reported_once_its_initial_is_forwarded() {
    use crate::netstack::quic::{Version, client};
    let plan = ruled(&[], &["another.com"], None);
    let Some((peer, destination)) = own_peer(&plan) else {
        return;
    };
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    guest_sends(&mut engine, &resolve_gateway());

    // One datagram opens a connection to each server, and the second is
    // refused, so neither Initial is forwarded.
    let record = include_bytes!("../../../../tests/fixtures/client-hello/curl-8.5-openssl-3.0.bin");
    let hello = &record[5..];
    let name = hello
        .windows(11)
        .position(|window| window == b"example.com")
        .expect("the ClientHello names its server");
    let mut denied = hello.to_vec();
    denied[name..name + 11].copy_from_slice(b"another.com");
    let [first, second] = [(1, hello), (2, &denied)].map(|(id, hello)| {
        let frames = client::crypto(0, hello);
        client::initial(Version::V1, &[id; 8], &[id; 8], 0, &frames)
    });
    let both = [&first[..], &second].concat();
    guest_sends(&mut engine, &quic_from(40_000, destination, &both));
    assert_eq!(peer_receives(&peer), Vec::<Vec<u8>>::new());
    let told = reported(&reports);
    assert!(
        matches!(
            &told[..],
            [
                NetStackReport::FlowAdmitted { .. },
                NetStackReport::FlowRefused { .. }
            ]
        ),
        "{told:?}"
    );
    // The client sends the first again, alone.
    guest_sends(&mut engine, &quic_from(40_000, destination, &first));
    assert_eq!(peer_receives(&peer), [first]);
    assert_eq!(reported(&reports), [asks_for_example(destination)]);
}

#[test]
fn a_quic_clienthello_unfinished_past_its_deadline_is_refused() {
    use crate::netstack::quic::client;
    use crate::netstack::tcp::FIRST_BYTES_DEADLINE;
    let plan = ruled(&[], &["other.example"], None);
    let Some((peer, destination)) = own_peer(&plan) else {
        return;
    };
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    guest_sends(&mut engine, &resolve_gateway());
    // The first of the two datagrams a ClientHello with a post-quantum key
    // share takes.
    let record = include_bytes!("../../../../tests/fixtures/client-hello/node-24.18.bin");
    let datagrams = client::datagrams(&record[5..], 1100, 0);
    guest_sends(&mut engine, &quic_from(40_000, destination, &datagrams[0]));
    let now = std::time::Instant::now();
    let due = engine
        .udp
        .next_deadline(now)
        .expect("the flow has a deadline");
    assert!(due <= FIRST_BYTES_DEADLINE, "{due:?}");
    let _ = reported(&reports);

    engine.reap(now + FIRST_BYTES_DEADLINE + Duration::from_secs(1));
    assert_eq!(
        reported(&reports),
        [NetStackReport::refused(
            Transport::Udp,
            from_guest(40_000),
            destination,
            None,
            FlowRefusal::ServerNameUnfinished,
        )]
    );
    assert_eq!(
        engine
            .udp
            .next_deadline(now)
            .map(|due| due > FIRST_BYTES_DEADLINE),
        Some(true)
    );
    assert!(
        peer_receives(&peer).is_empty(),
        "the held datagram was dropped"
    );
}
