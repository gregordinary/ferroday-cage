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
        [NetStackReport::admitted(
            Transport::Udp,
            from_guest(40_000),
            destination,
            None,
            FlowAdmission::Default,
        )]
    );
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
