//! Flows decided by name: a flow named and decided by what the stack's
//! nameserver resolved its address to, the aliases it is held to, and the
//! exchanges the nameserver relays.

use super::*;

#[test]
fn a_flow_is_named_by_the_answer_that_resolved_its_address() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let address = upstream.local_addr().expect("an address");
    let (tap, _guest) = tap_pair();
    let (mut engine, reports) = naming_engine(tap, NetStack::default().plan, address);

    let pinned = Ipv4Addr::new(198, 51, 100, 7);
    resolve(&mut engine, &upstream, "named.example", pinned);
    engine.passes(classify(&syn_from(GUEST_PORT, to(pinned, 443))));
    engine.passes(classify(&syn_from(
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
        assert!(engine.passes(classify(&frame)));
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
    let rule: crate::netstack::DestinationRule = "named.example".parse().unwrap();
    // The guest's address resolution teaches the stack its hardware
    // address, which the answers below go to.
    guest_sends(&mut engine, &resolve_gateway());
    let _ = datagrams_to_guest(&guest);

    // A name no rule admits is answered at once, and never asked upstream.
    let refused = dns::query(0x0101, "other.example", 1);
    let frame = query_frame(5354, &refused);
    assert!(engine.passes(classify(&frame)));
    deliver(&mut engine, &frame);
    engine.poll_interface();
    let answers = datagrams_to_guest(&guest);
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert_eq!(answers[0][..2], [0x01, 0x01]);
    assert_eq!(answers[0][3] & 0x0f, 3, "NXDOMAIN");
    // An HTTPS question for an admitted name is answered with no records.
    let https = dns::query(0x0102, "named.example", 65);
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
    engine.passes(classify(&syn_from(GUEST_PORT, to(pinned, 443))));
    engine.passes(classify(&syn_from(GUEST_PORT, to(literal, 443))));
    engine.passes(classify(&datagram_from(40_000, to(pinned, 443))));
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
pub(super) fn guest_connects_to_the_nameserver(engine: &mut Engine, guest: &OwnedFd) -> u32 {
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
pub(super) fn guest_tells_the_nameserver(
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
pub(super) fn sessions(engine: &Engine) -> Vec<IpEndpoint> {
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

/// `query` as a connection carries it, behind the two bytes that state its
/// length.
pub(super) fn framed(query: &[u8]) -> Vec<u8> {
    let length = u16::try_from(query.len()).expect("a query a prefix can state");
    [&length.to_be_bytes()[..], query].concat()
}

/// A resolver that takes a connection and never answers on it, with its
/// address: a query relayed to it stays in flight.
fn silent_upstream() -> (TcpListener, StdSocketAddr) {
    let silent = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let address = silent.local_addr().expect("an address");
    (silent, address)
}

#[test]
fn a_query_on_a_connection_is_taken_once_all_of_it_has_arrived() {
    let query = dns::query(0x0808, "whole.example", 1);
    let framed = framed(&query);
    // Cut within the length, after it, and within the query.
    for cut in [1, 2, 2 + query.len() / 2, framed.len() - 1] {
        let (_silent, upstream) = silent_upstream();
        let (tap, guest) = tap_pair();
        let (mut engine, reports) = naming_engine(tap, NetStack::default().plan, upstream);
        let next = guest_connects_to_the_nameserver(&mut engine, &guest);
        let (first, rest) = framed.split_at(cut);
        guest_tells_the_nameserver(&mut engine, TcpControl::Psh, GUEST_ISN + 1, next, first);
        engine.service();
        engine.poll_interface();
        assert_eq!(reported(&reports), [], "taken {cut} bytes in");
        assert!(
            !sent_to_guest(&guest).iter().any(|segment| segment.rst),
            "reset {cut} bytes in"
        );

        let seq = GUEST_ISN + 1 + u32::try_from(cut).unwrap();
        guest_tells_the_nameserver(&mut engine, TcpControl::Psh, seq, next, rest);
        engine.service();
        assert_eq!(
            reported(&reports),
            [NetStackReport::relayed(
                from_guest(30_000),
                "whole.example",
                1,
                FlowAdmission::Default
            )],
            "cut at {cut}"
        );
    }
}

#[test]
fn queries_that_arrive_together_are_each_taken_and_what_follows_them_waits() {
    let (_silent, upstream) = silent_upstream();
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = naming_engine(tap, NetStack::default().plan, upstream);
    let next = guest_connects_to_the_nameserver(&mut engine, &guest);
    let third = framed(&dns::query(3, "third.example", 1));
    let sent = [
        framed(&dns::query(1, "first.example", 1)),
        framed(&dns::query(2, "second.example", 28)),
        third[..third.len() - 1].to_vec(),
    ]
    .concat();
    guest_tells_the_nameserver(&mut engine, TcpControl::Psh, GUEST_ISN + 1, next, &sent);
    engine.service();
    let relayed = |name, record_type| {
        NetStackReport::relayed(
            from_guest(30_000),
            name,
            record_type,
            FlowAdmission::Default,
        )
    };
    assert_eq!(
        reported(&reports),
        [relayed("first.example", 1), relayed("second.example", 28)]
    );

    // The third's last byte, and it is taken as the two before it were.
    let seq = GUEST_ISN + 1 + u32::try_from(sent.len()).unwrap();
    let last = &third[third.len() - 1..];
    guest_tells_the_nameserver(&mut engine, TcpControl::Psh, seq, next, last);
    engine.service();
    assert_eq!(reported(&reports), [relayed("third.example", 1)]);
}

#[test]
fn a_length_no_query_has_resets_the_connection() {
    let longest = u16::try_from(crate::netstack::dns::MAX_QUERY).expect("a length a prefix states");
    // (the length a connection opens with, whether the nameserver resets it)
    for (length, refused) in [
        (0, true),
        (1, false),
        (longest, false),
        (longest + 1, true),
        (u16::MAX, true),
    ] {
        let (_silent, upstream) = silent_upstream();
        let (tap, guest) = tap_pair();
        let (mut engine, reports) = naming_engine(tap, NetStack::default().plan, upstream);
        let next = guest_connects_to_the_nameserver(&mut engine, &guest);
        let prefix = length.to_be_bytes();
        guest_tells_the_nameserver(&mut engine, TcpControl::Psh, GUEST_ISN + 1, next, &prefix);
        engine.service();
        engine.poll_interface();
        let sent = sent_to_guest(&guest);
        assert_eq!(
            sent.iter().any(|segment| segment.rst),
            refused,
            "a length of {length}: {sent:?}"
        );
        engine.reap(std::time::Instant::now());
        let open = if refused {
            vec![]
        } else {
            vec![from_guest(30_000)]
        };
        assert_eq!(sessions(&engine), open, "a length of {length}");
        assert_eq!(reported(&reports), [], "a length of {length}");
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
pub(super) fn empty_answer(query: &[u8]) -> Vec<u8> {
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
    // Each goes upstream under an id of the stack's, which the upstream's
    // answer repeats, and the guest's answer carries the guest's.
    let queries = [1, 2, 3].map(|id| dns::query(id, "ready.example", 1));
    let mut asked = [0u8; 512];
    let mut ask = |engine: &mut Engine, query: &[u8]| {
        guest_sends(engine, &query_frame(5353, query));
        let (len, from) = recv_retrying(&datagrams, &mut asked).expect("the query went upstream");
        (from, asked[..len].to_vec())
    };
    let (first, first_asked) = ask(&mut engine, &queries[0]);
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
    let (third, third_asked) = ask(&mut engine, &queries[2]);
    engine.poll_interface();
    let _ = datagrams_to_guest(&guest);

    // Nothing had arrived at the poll, so what arrives after it waits for the
    // next.
    poll_once(&mut engine);
    datagrams
        .send_to(&empty_answer(&third_asked), third)
        .expect("the answer goes back");
    assert_answered(&engine, 2);
    assert_eq!(round(&mut engine, &guest), [b""; 0], "served unreported");

    // The next reports that exchange alone.
    poll_once(&mut engine);
    datagrams
        .send_to(&empty_answer(&first_asked), first)
        .expect("the answer goes back");
    assert_answered(&engine, 0);
    assert_eq!(round(&mut engine, &guest), [empty_answer(&queries[2])]);

    // The stream's answer arrives once a poll has reported the other alone.
    poll_once(&mut engine);
    stream
        .write_all(&framed(&empty_answer(&arrived[2..])))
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
    let query = dns::query(0x0606, "refused.example", 1);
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
    let query = dns::query(0x0707, "slow.example", 1);
    let framed = framed(&query);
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
        engine.passes(classify(&syn_from(GUEST_PORT, to(pinned, port))));
    }
    engine.passes(classify(&datagram_from(40_000, to(pinned, 443))));
    let allowed: crate::netstack::DestinationRule = allow[0].parse().unwrap();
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

/// A UDP socket on the host's loopback bound with `SO_REUSEPORT` to `port`, or
/// to a free port for 0, which another socket bound the same way can share.
fn shared_port(port: u16) -> UdpSocket {
    let socket =
        rustix::net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("a host socket");
    rustix::net::sockopt::set_socket_reuseport(&socket, true).expect("the port can be shared");
    rustix::net::bind(&socket, &StdSocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .expect("a host socket binds");
    UdpSocket::from(socket)
}

/// An answer giving `address` to a question for `name`'s A records under
/// `id`, which knowing the id and the name alone writes.
fn answer_giving(id: u16, name: &str, address: Ipv4Addr) -> Vec<u8> {
    let mut answer = dns::query(id, name, 1);
    answer[2] |= 0x80;
    answer[3] = 0x80;
    answer[7] = 1;
    answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
    answer.extend_from_slice(&address.octets());
    answer
}

/// An answer sent from the upstream's own address and port, as any sender can
/// forge one, under the id the guest chose, pins nothing: the query went
/// upstream under an id of the stack's, and the upstream's answer under that
/// id is the one taken, and comes back under the guest's.
#[test]
fn an_answer_under_the_guests_own_id_pins_nothing() {
    let upstream = shared_port(0);
    let address = upstream.local_addr().expect("an address");
    let (tap, guest) = tap_pair();
    let plan = ruled(&["registry.example:443"], &[], None);
    let (mut engine, reports) = naming_engine(tap, plan, address);
    guest_sends(&mut engine, &resolve_gateway());
    let _ = datagrams_to_guest(&guest);

    // The guest asks again under another id where the stack drew the guest's
    // own for the first query, as it does once in 65,536: an answer under it
    // is then the upstream's to give.
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let mut asked = [0u8; 512];
    let (guest_id, id, from) = [0x4141, 0x4242]
        .into_iter()
        .find_map(|guest_id| {
            let frame = query_frame(5353, &dns::query(guest_id, "registry.example", 1));
            assert!(engine.passes(classify(&frame)));
            deliver(&mut engine, &frame);
            let (_, from) = upstream
                .recv_from(&mut asked)
                .expect("the query went upstream");
            let id = u16::from_be_bytes([asked[0], asked[1]]);
            (id != guest_id).then_some((guest_id, id, from))
        })
        .expect("the query goes upstream under an id of the stack's");

    let (planted, resolved) = (
        Ipv4Addr::new(203, 0, 113, 66),
        Ipv4Addr::new(198, 51, 100, 1),
    );
    shared_port(address.port())
        .send_to(&answer_giving(guest_id, "registry.example", planted), from)
        .expect("the forged answer goes");
    upstream
        .send_to(&answer_giving(id, "registry.example", resolved), from)
        .expect("the upstream's answer goes");
    let mut got = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while got.is_empty() {
        assert!(
            std::time::Instant::now() < deadline,
            "no answer reached the guest"
        );
        std::thread::sleep(Duration::from_millis(5));
        poll_once(&mut engine);
        engine.service();
        engine.poll_interface();
        got = datagrams_to_guest(&guest);
    }
    assert_eq!(
        got,
        [answer_giving(guest_id, "registry.example", resolved)],
        "the upstream's answer, under the guest's id"
    );
    let pins = engine.pins().expect("the nameserver's pins");
    assert!(
        pins.names(planted.into()).next().is_none(),
        "nothing pinned"
    );
    assert_eq!(
        pins.names(resolved.into())
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["registry.example"]
    );
    engine.passes(classify(&syn_from(GUEST_PORT, to(planted, 443))));
    assert!(
        reported(&reports).contains(&NetStackReport::refused(
            Transport::Tcp,
            from_guest(GUEST_PORT),
            to(planted, 443),
            None,
            FlowRefusal::NotResolved,
        )),
        "the planted address is one the stack resolved no name to"
    );
}
