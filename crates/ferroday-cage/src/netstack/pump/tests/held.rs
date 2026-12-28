//! Held flows: a TCP flow admitted by a name, whose first bytes and each later
//! request are read for the server they ask for before any of them is
//! forwarded.

use super::*;

// -- First bytes ------------------------------------------------------------

/// The destination the held flows below reach, by a name the stack
/// resolved to it.
const PINNED: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

/// A ClientHello naming `example.com`, in one record of 1,588 bytes: more
/// than one segment carries under the default MTU.
pub(super) const LONG_HELLO: &[u8] =
    include_bytes!("../../../../tests/fixtures/client-hello/node-24.18.bin");

/// A ClientHello naming `example.com`, in one record of 517 bytes.
pub(super) const SHORT_HELLO: &[u8] =
    include_bytes!("../../../../tests/fixtures/client-hello/curl-8.5-openssl-3.0.bin");

/// How long a host side's peer reads on after the last byte or the start,
/// before a test takes it as quiet. Loopback hands a segment, or the reset
/// a closed socket sends, to the peer in the kernel's own time, which
/// under load trails the call that sent it.
const PEER_QUIET: Duration = Duration::from_millis(250);

/// How long a test waits for an end the flow has given its host side.
const PEER_END: Duration = Duration::from_secs(10);

/// How a host side's peer stands after a test has read it.
#[derive(Debug, PartialEq)]
pub(super) enum PeerEnd {
    /// Still open.
    Open,
    /// The flow passed an end of stream on.
    Finished,
    /// The flow reset the host side.
    Reset,
}

/// A flow from the guest to port 443 of [`PINNED`], held to the rules as
/// `hold` says, or watched where it says nothing, its host side a connection to
/// a listener of the test's on the host's loopback, established on both sides
/// with nothing sent.
pub(super) struct HeldFlow {
    /// The host side's peer, the listener's end of the connection.
    peer: std::net::TcpStream,
    /// The sequence number the guest's next byte carries.
    guest_next: u32,
    /// The sequence number the stack's next byte to the guest carries.
    stack_next: u32,
}

/// The report that a [`HeldFlow`] asks for `server`.
pub(super) fn asks_for(server: &str) -> NetStackReport {
    NetStackReport::asked(
        Transport::Tcp,
        from_guest(GUEST_PORT),
        to(PINNED, 443),
        Some("named.example"),
        &Host::Name(server.to_string()),
        None,
    )
}

impl HeldFlow {
    /// Opens the flow, as the engine's admission of a TCP attempt to a
    /// pinned name's address would, with `named.example` the name.
    pub(super) fn open(
        engine: &mut Engine,
        guest: &OwnedFd,
        hold: impl Into<Option<Hold>>,
    ) -> HeldFlow {
        let held = HeldFlow::connecting(engine, guest, hold);
        held.connected(engine);
        held
    }

    /// Opens the flow as [`open`](Self::open) does, its host connect not yet
    /// concluded, so nothing the guest sends is forwarded until
    /// [`connected`](Self::connected).
    fn connecting(engine: &mut Engine, guest: &OwnedFd, hold: impl Into<Option<Hold>>) -> HeldFlow {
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
        let name = Some(Arc::from("named.example"));
        match hold.into() {
            Some(hold) => flow.hold(hold, name),
            None => flow.watch(name),
        }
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
        held
    }

    /// Concludes the host connect, as poll would report it.
    fn connected(&self, engine: &mut Engine) {
        engine.flows[0].events = PollFlags::OUT;
        engine.service();
    }

    /// Sends one segment from the guest, acknowledging everything the
    /// stack has sent, and advances the guest's sequence past it.
    pub(super) fn guest_sends(&mut self, engine: &mut Engine, control: TcpControl, payload: &[u8]) {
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
    pub(super) fn guest_receives(&mut self, engine: &mut Engine, guest: &OwnedFd) -> Vec<Sent> {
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
    pub(super) fn host_receives(&mut self) -> (Vec<u8>, PeerEnd) {
        self.receive_for(Duration::ZERO)
    }

    /// What the host side's peer has received since the last call, up to the
    /// end the flow has given it, which a busy machine may deliver later than
    /// [`PEER_QUIET`]. It is still open only where none came in [`PEER_END`].
    pub(super) fn host_ends(&mut self) -> (Vec<u8>, PeerEnd) {
        self.receive_for(PEER_END)
    }

    /// What the host side's peer receives until it ends, or is quiet for
    /// [`PEER_QUIET`] once `patience` has passed.
    fn receive_for(&mut self, patience: Duration) -> (Vec<u8>, PeerEnd) {
        use std::io::Read as _;

        let until = std::time::Instant::now() + patience;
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
                    if std::time::Instant::now() >= until {
                        return (received, PeerEnd::Open);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {
                    return (received, PeerEnd::Reset);
                }
                Err(err) => panic!("the host side's peer failed: {err}"),
            }
        }
    }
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
    assert_eq!(reported(&reports), [asks_for("example.com")]);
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
        assert_eq!(held.host_ends(), (Vec::new(), PeerEnd::Reset));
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
fn a_hello_behind_an_alert_is_refused_and_nothing_reaches_the_host() {
    // The rules admit `named.example` alone, and the ClientHello names
    // `example.com`. Go's server passes over the warning alert ahead of it
    // and reads the server name it carries.
    let (tap, guest) = tap_pair();
    let plan = ruled(&["named.example"], &[], None);
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    let mut held = HeldFlow::open(&mut engine, &guest, Hold::AllowRules);
    let first_bytes = [&[0x15, 3, 1, 0, 2, 1, 90][..], SHORT_HELLO].concat();
    held.guest_sends(&mut engine, TcpControl::Psh, &first_bytes);
    engine.flows[0].events = PollFlags::OUT;
    engine.service();

    let sent = held.guest_receives(&mut engine, &guest);
    assert_eq!(payload_of(&sent), b"\x15\x03\x03\x00\x02\x02\x32");
    assert!(sent.iter().any(|segment| segment.fin), "{sent:?}");
    assert_eq!(held.host_ends(), (Vec::new(), PeerEnd::Reset));
    assert_eq!(
        reported(&reports),
        [NetStackReport::refused(
            Transport::Tcp,
            from_guest(GUEST_PORT),
            to(PINNED, 443),
            Some("named.example"),
            FlowRefusal::ServerNameUnreadable {
                reason: "its first record is an alert, which no client sends ahead of its \
                         ClientHello",
            },
        )]
    );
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
    assert_arrived(
        engine.flows[0]
            .host()
            .expect("the flow holds its host socket"),
    );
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
    assert_eq!(held.host_ends(), (Vec::new(), PeerEnd::Reset));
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
fn the_deadline_waits_while_cleared_bytes_wait_for_the_host() {
    // A request the rules admit is cleared, and waits on the host connect,
    // and behind it the guest has begun a chunk's size line it cannot see
    // taken. What holds the line up is the host, so its clock starts only
    // once the host has taken what is cleared ahead of it.
    let (tap, guest) = tap_pair();
    let plan = ruled(&["named.example", "example.com"], &[], None);
    let (mut engine, reports) = reporting_engine(tap, plan, Vec::new());
    let mut held = HeldFlow::connecting(&mut engine, &guest, Hold::AllowRules);
    let head = b"PUT / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
    held.guest_sends(&mut engine, TcpControl::Psh, head);
    held.guest_sends(&mut engine, TcpControl::Psh, b"4\r\nbody\r\n1");
    let began = std::time::Instant::now();
    engine.reap(began + tcp::FIRST_BYTES_DEADLINE + Duration::from_secs(1));
    assert_eq!(
        engine.flows.len(),
        1,
        "the host holds the line up, not the guest"
    );
    assert_eq!(reported(&reports), [asks_for("example.com")]);

    held.connected(&mut engine);
    let taken = std::time::Instant::now();
    assert_eq!(
        held.host_receives(),
        ([&head[..], b"4\r\nbody\r\n"].concat(), PeerEnd::Open)
    );
    engine.reap(taken + tcp::FIRST_BYTES_DEADLINE - Duration::from_secs(1));
    assert_eq!(engine.flows.len(), 1, "the deadline has not fallen due");
    engine.reap(std::time::Instant::now() + tcp::FIRST_BYTES_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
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
    assert_eq!(held.host_ends(), (Vec::new(), PeerEnd::Reset));
    assert!(matches!(
        reported(&reports)[..],
        [NetStackReport::FlowRefused {
            refusal: FlowRefusal::ServerNameEnded,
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
    assert_eq!(held.host_ends(), (Vec::new(), PeerEnd::Finished));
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

impl HeldFlow {
    /// The host side's peer sends `bytes`, which reach the guest, and the
    /// guest acknowledges them.
    pub(super) fn host_sends(&mut self, engine: &mut Engine, guest: &OwnedFd, bytes: &[u8]) {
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
    /// host had: both sides are reset, and it is reported behind the server the
    /// request asked for.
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
        assert_eq!(self.host_ends(), (Vec::new(), PeerEnd::Reset));
        engine.reap(std::time::Instant::now());
        assert!(engine.flows.is_empty(), "the refusal ended the flow");
        assert_eq!(
            reported(reports),
            [
                asks_for("example.com"),
                NetStackReport::refused(
                    Transport::Tcp,
                    from_guest(GUEST_PORT),
                    to(PINNED, 443),
                    Some("named.example"),
                    refusal,
                )
            ]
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
    assert_eq!(reported(&reports), [asks_for("example.com")]);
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
    assert_eq!(reported(&reports), [asks_for("example.com")]);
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
                    assert_eq!(reported(&reports), [asks_for("example.com")]);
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
    assert_eq!(reported(&reports), [asks_for("example.com")]);
}

#[test]
fn a_guest_that_ends_its_side_behind_a_body_passes_the_end_on() {
    let (mut engine, reports, guest, mut held) = held_to_example();
    let request = b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\n\r\nbody".to_vec();
    held.guest_sends(&mut engine, TcpControl::Psh, &request[..request.len() - 2]);
    held.guest_sends(&mut engine, TcpControl::Psh, &request[request.len() - 2..]);
    held.guest_sends(&mut engine, TcpControl::Fin, &[]);
    assert_eq!(held.host_ends(), (request, PeerEnd::Finished));
    // The host answers behind it.
    held.host_sends(&mut engine, &guest, b"HTTP/1.1 204 No Content\r\n\r\n");
    assert_eq!(reported(&reports), [asks_for("example.com")]);

    // One that ends it in a body passes on what there is of it, as it does of
    // any stream.
    let (mut engine, reports, _guest, mut held) = held_to_example();
    let part = b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 9\r\n\r\nbody";
    held.guest_sends(&mut engine, TcpControl::Psh, part);
    held.guest_sends(&mut engine, TcpControl::Fin, &[]);
    assert_eq!(held.host_ends(), (part.to_vec(), PeerEnd::Finished));
    assert_eq!(reported(&reports), [asks_for("example.com")]);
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
        let refusal = match ends {
            true => FlowRefusal::ServerNameEnded,
            false => FlowRefusal::ServerNameUnfinished,
        };
        held.assert_reset(&mut engine, &guest, &reports, refusal);
    }
}

#[test]
fn a_trailer_left_unfinished_is_reset_at_its_deadline() {
    // A line of a request's framing is held to the deadline a head is: here
    // a trailer begun behind a chunked body's last chunk, once everything
    // ahead of it is carried.
    let (mut engine, reports, guest, mut held) = held_to_example();
    let carried = b"PUT / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n\
        4\r\nbody\r\n0\r\n";
    held.guest_sends(&mut engine, TcpControl::Psh, carried);
    assert_eq!(held.host_receives(), (carried.to_vec(), PeerEnd::Open));
    held.guest_sends(&mut engine, TcpControl::Psh, b"X-Trailer: y");
    let began = std::time::Instant::now();
    engine.reap(began + tcp::FIRST_BYTES_DEADLINE - Duration::from_secs(1));
    assert_eq!(engine.flows.len(), 1, "the deadline has not fallen due");
    engine.reap(began + tcp::FIRST_BYTES_DEADLINE);
    held.assert_reset(
        &mut engine,
        &guest,
        &reports,
        FlowRefusal::ServerNameUnfinished,
    );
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
        assert_eq!(reported(reports), [asks_for("example.com")]);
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
    assert_eq!(reported(&reports), [asks_for("example.com")]);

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
    assert_eq!(held.host_ends(), (Vec::new(), PeerEnd::Reset));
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
    engine.passes(classify(&syn_from(GUEST_PORT, to(PINNED, 443))));
    engine.passes(classify(&syn_from(GUEST_PORT, to(other, 443))));
    assert_eq!(engine.flows.len(), 2);
    assert!(engine.flows[0].is_held(), "admitted by its name");
    assert!(!engine.flows[1].is_held(), "admitted by its address");
}
