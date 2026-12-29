//! What wakes the pump and what it reads when woken: a stop, a reply the guest
//! cannot take yet, and a flow's host socket, read where the poll reported it.

use super::endings::guest_connects;
use super::*;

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

/// A fork copies the descriptor table, so a process the caller forks while
/// the stack runs, another launch's stage before its sweep among them,
/// holds a copy of whatever the stack's handle holds. The handle's stop
/// reaches the pump all the same.
#[test]
fn a_stop_reaches_the_pump_while_a_copy_of_the_handles_end_lives() {
    let mut driven = Driven::start(NetStack::default().plan, Vec::new());
    let copy = driven.stop.duplicate().expect("a duplicate");
    driven.stop.send();
    let pump = driven.pump.take().expect("the pump runs");
    let stopped =
        ferroday_cage_testkit::wait::within(Duration::from_secs(2), || pump.is_finished());
    drop(copy);
    assert!(matches!(pump.join(), Ok(PumpExit::Clean)));
    assert!(stopped, "the pump ran on past its stop");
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

/// A TCP flow's host socket is read once a poll reports it, until a read finds
/// it dry. What comes after that waits for the next poll, which reports it.
#[test]
fn a_tcp_flow_is_read_where_the_poll_reported_it() {
    use std::io::Write as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    guest_connects(&mut engine, &guest, port);
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    peer.set_nodelay(true).expect("the option is settable");
    assert_connected(&mut engine.flows[0]);
    engine.service();
    let mut sends = |engine: &Engine, bytes: &[u8]| {
        peer.write_all(bytes).expect("the host sends");
        assert_arrived(
            engine.flows[0]
                .host()
                .expect("the flow holds its host socket"),
        );
    };
    let round = |engine: &mut Engine| {
        engine.service();
        engine.poll_interface();
        payload_of(&sent_to_guest(&guest))
    };

    sends(&engine, b"first");
    poll_once(&mut engine);
    assert_eq!(round(&mut engine), b"first");
    sends(&engine, b"second");
    assert_eq!(round(&mut engine), b"", "read unreported");
    poll_once(&mut engine);
    assert_eq!(round(&mut engine), b"second");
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
/// acted on as a reply is: the error is read, which clears it, so no later
/// poll reports it again. The flow lasts, and its host socket with it.
#[test]
fn a_udp_flow_whose_host_socket_reports_an_error_alone_reads_it_and_lasts() {
    let (peer, port) = udp_peer();
    let (tap, _guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    open_udp_flow(&mut engine, 40_000, &peer);
    refuse_next(&peer, engine.udp.host(0));

    poll_once(&mut engine);
    engine.service();
    engine.reap(std::time::Instant::now());
    assert_eq!(engine.udp.flow_count(), 1);
    let mut buffer = [0u8; 8];
    assert_eq!(
        rustix::net::recv(
            engine.udp.host(0),
            &mut buffer,
            rustix::net::RecvFlags::empty()
        ),
        Err(Errno::AGAIN),
        "the error was read"
    );
}
