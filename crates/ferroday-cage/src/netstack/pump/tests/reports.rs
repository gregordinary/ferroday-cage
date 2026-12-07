//! The reports the pump queues: each connection attempt and each UDP flow,
//! once, carried or refused, and the flow or the nameserver's session that
//! serves it.

use super::*;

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
fn a_packet_whose_version_is_not_its_ethertypes_opens_no_flow_and_is_not_decided() {
    // The interface discards it on reading its version, so a SYN in it would
    // start a host connect for a segment no socket ever sees.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());
    let mut frame = syn_from(GUEST_PORT, to(GATEWAY, port));
    frame[14] = 0x60 | (frame[14] & 0x0f);
    assert_eq!(classify(&frame), Sniff::Other);
    guest_sends(&mut engine, &frame);
    assert!(engine.flows.is_empty());
    assert_eq!(reported(&reports), []);
    listener
        .set_nonblocking(true)
        .expect("the listener accepts without waiting");
    assert!(
        listener.accept().is_err(),
        "the host was connected to for a packet the interface discards"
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
