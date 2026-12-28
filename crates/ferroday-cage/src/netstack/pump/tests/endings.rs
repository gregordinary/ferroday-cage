//! How a TCP flow ends: on a deadline, on a reset or an end of stream from the
//! guest, and with bytes still owed to the host.

use super::*;

/// Opens a connection from the guest to the gateway's `port`, which the
/// plan maps onto host loopback, and completes the guest's side of it.
///
/// The guest's handshake completes against the stack's own listener at
/// once, while the host connect runs in parallel. Nothing reports that
/// connect's conclusion to the flow until the test does, so the flow is
/// left established on the guest's side alone. Returns the sequence number
/// the stack's next byte to the guest carries, which the guest's own
/// segments acknowledge.
fn guest_connects(engine: &mut Engine, guest: &OwnedFd, port: u16) -> u32 {
    guest_sends(engine, &resolve_gateway());
    guest_sends(engine, &syn_v4(GUEST, GATEWAY, port));
    let sent = sent_to_guest(guest);
    let syn_ack = sent
        .iter()
        .find(|segment| segment.syn)
        .unwrap_or_else(|| panic!("the stack never answered the guest's SYN: {sent:?}"));
    let next = syn_ack.seq.wrapping_add(1);
    guest_sends(
        engine,
        &segment_v4(
            GUEST,
            GATEWAY,
            port,
            TcpControl::None,
            GUEST_ISN + 1,
            Some(next),
            &[],
        ),
    );
    assert_eq!(
        engine
            .sockets
            .get::<tcp_socket::Socket>(engine.flows[0].handle)
            .state(),
        tcp_socket::State::Established,
        "the guest's side of the connection is established",
    );
    next
}

/// A flow the establish deadline aborts resets the guest, whose side of the
/// connection is already established and would otherwise wait on it for as
/// long as it cares to.
#[test]
fn a_flow_the_establish_deadline_aborts_resets_the_guest() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    guest_connects(&mut engine, &guest, port);
    let now = std::time::Instant::now();
    let flow = &engine.flows[0];
    assert!(
        flow.deadline_in(engine.sockets.get(flow.handle), now)
            .is_some_and(|left| left > Duration::ZERO),
        "the flow waits on its host connect, under the establish deadline",
    );

    engine.reap(now + tcp::ESTABLISH_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
    let sent = sent_to_guest(&guest);
    assert!(
        sent.iter().any(|segment| segment.rst),
        "the guest was never told the connection is gone: {sent:?}",
    );
}

/// A flow the drain deadline reclaims, a guest that never reads behind a
/// host that has finished sending, resets the guest the same way.
#[test]
fn a_flow_the_drain_deadline_reclaims_resets_the_guest() {
    use std::io::Write as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    guest_connects(&mut engine, &guest, port);

    // The host connect concludes, as a poll reports it.
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    engine.flows[0].events = PollFlags::OUT;
    engine.service();

    // The host sends half as much again as the guest's transmit buffer
    // holds and hangs up, so the tail and its end of stream stay queued
    // behind a buffer the guest never drains. Written on a thread of its
    // own, since the kernel buffers only so much while the stack is not
    // reading.
    let writer = std::thread::spawn(move || {
        peer.write_all(&vec![b'x'; tcp::BUFFER_SIZE * 3 / 2])
            .expect("the host writes");
        peer.shutdown(std::net::Shutdown::Write)
            .expect("the host hangs up");
        peer
    });
    let patience = std::time::Instant::now() + Duration::from_secs(10);
    while !writer.is_finished() {
        assert!(
            std::time::Instant::now() < patience,
            "the host never finished writing"
        );
        engine.flows[0].events = PollFlags::IN;
        engine.service();
        engine.poll_interface();
        std::thread::sleep(Duration::from_millis(10));
    }
    let _peer = writer.join().expect("the writer completes");

    // The hangup is reported once it has arrived, the guest is sent what its
    // window takes, and the flow can move nothing more. The stack reads
    // meanwhile: on Linux 6.1 the kernel's default window is smaller than
    // what the host sent, and the end of stream waits behind it.
    let patience = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let host = engine.flows[0]
            .host()
            .expect("the flow holds its host socket");
        let soon = std::time::Instant::now() + Duration::from_millis(10);
        if ferroday_cage_testkit::fd::finished_by(host, soon) {
            break;
        }
        assert!(
            std::time::Instant::now() < patience,
            "the host's end of stream never arrived"
        );
        engine.flows[0].events = PollFlags::IN;
        engine.service();
        engine.poll_interface();
    }
    engine.flows[0].events = PollFlags::IN | PollFlags::RDHUP;
    engine.service();
    engine.poll_interface();
    engine.flows[0].events = PollFlags::empty();
    engine.service();
    let now = std::time::Instant::now();
    let flow = &engine.flows[0];
    assert!(
        flow.deadline_in(engine.sockets.get(flow.handle), now)
            .is_some_and(|left| left > Duration::ZERO),
        "the flow is stalled, under the drain deadline",
    );
    let delivered: usize = sent_to_guest(&guest)
        .iter()
        .map(|segment| segment.data.len())
        .sum();
    assert!(
        delivered > 0 && delivered <= usize::from(GUEST_WINDOW),
        "the guest's window, and no more, was filled: {delivered} bytes",
    );

    engine.reap(now + tcp::DRAIN_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
    let sent = sent_to_guest(&guest);
    assert!(
        sent.iter().any(|segment| segment.rst),
        "the guest was never told the connection is gone: {sent:?}",
    );
}

/// A guest that never acknowledges the tail a finished host left in the
/// transmit buffer is reclaimed at the drain deadline, though the host's
/// whole stream, its end included, fits in the buffer and nothing is left
/// for the flow itself to copy.
///
/// A real guest answering the stack's zero-window probes keeps the guest
/// socket's own idle timeout from firing; this one says nothing at all,
/// and the deadline is reached on the host's clock before that timeout
/// would be on the interface's.
#[test]
fn a_guest_that_never_reads_behind_a_finished_host_is_reclaimed() {
    use std::io::{Read as _, Write as _};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    guest_connects(&mut engine, &guest, port);
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    engine.flows[0].events = PollFlags::OUT;
    engine.service();

    // Twice what the guest's window takes, and the end of stream behind it.
    peer.write_all(&[b'x'; 2 * GUEST_WINDOW as usize])
        .expect("the host writes");
    peer.shutdown(std::net::Shutdown::Write)
        .expect("the host hangs up");
    let patience = std::time::Instant::now() + Duration::from_secs(5);
    let handle = engine.flows[0].handle;
    while engine.sockets.get::<tcp_socket::Socket>(handle).state() != tcp_socket::State::FinWait1 {
        assert!(
            std::time::Instant::now() < patience,
            "the host's end of stream never reached the guest socket"
        );
        engine.flows[0].events = PollFlags::IN | PollFlags::RDHUP;
        engine.service();
        engine.poll_interface();
    }
    assert!(
        engine
            .sockets
            .get::<tcp_socket::Socket>(handle)
            .send_queue()
            > 0,
        "the guest has the host's tail to take",
    );

    // A pass that moves nothing finds the flow stalled.
    engine.flows[0].events = PollFlags::empty();
    engine.service();
    let now = std::time::Instant::now();
    let flow = &engine.flows[0];
    assert!(
        flow.deadline_in(engine.sockets.get(flow.handle), now)
            .is_some_and(|left| left > Duration::ZERO),
        "the flow is stalled, under the drain deadline",
    );

    engine.reap(now + tcp::DRAIN_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
    let sent = sent_to_guest(&guest);
    assert!(
        sent.iter().any(|segment| segment.rst),
        "the guest was never told the connection is gone: {sent:?}",
    );
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout is settable");
    let mut rest = Vec::new();
    let ended = peer.read_to_end(&mut rest);
    assert!(
        matches!(&ended, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
        "the host peer saw {ended:?} where its stream was cut off",
    );
}

/// A host that never reads the bytes a reset guest left queued for it is
/// reclaimed at the drain deadline. The guest is gone, so nothing answers
/// probes on its side, but the host side answers its own keep-alive.
#[test]
fn a_host_that_never_reads_behind_a_finished_guest_is_reclaimed() {
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, NetStack::default().plan, Vec::new());
    let mut published = Published::open(&mut engine, &guest);

    published.upload(&mut engine);
    // The stall begins no earlier than the reset, which bounds the
    // deadline from below whatever the scheduler does between here and
    // the checks.
    let before = std::time::Instant::now();
    published.guest_sends(&mut engine, TcpControl::Rst, &[]);
    let socket = published.socket(&engine);
    assert_eq!(socket.state(), tcp_socket::State::Closed);
    assert!(socket.recv_queue() > 0, "the guest's tail is still queued");

    let now = std::time::Instant::now();
    let flow = &engine.flows[0];
    assert!(
        flow.deadline_in(engine.sockets.get(flow.handle), now)
            .is_some(),
        "the flow is stalled, under the drain deadline",
    );
    engine.reap(before + tcp::DRAIN_DEADLINE - Duration::from_millis(1));
    assert_eq!(engine.flows.len(), 1, "the flow was reclaimed early");
    engine.reap(now + tcp::DRAIN_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
}

/// Resets `peer`'s connection, what it sent ahead of that left for the host
/// socket of `flow` to read, and waits until the reset has reached that socket.
fn reset_peer(peer: std::net::TcpStream, flow: &tcp::TcpFlow) {
    rustix::net::sockopt::set_socket_linger(&peer, Some(Duration::ZERO))
        .expect("the linger is settable");
    drop(peer);
    let host = flow.host().expect("the flow holds its host socket");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    assert!(
        ferroday_cage_testkit::fd::failed_by(host, deadline),
        "the reset never reached the host socket"
    );
}

/// A segment from the guest of [`guest_connects`] to the gateway's `port`: its
/// `payload`, `sent` bytes into its stream, acknowledging up to `ack`.
fn guest_segment(port: u16, sent: usize, ack: u32, payload: &[u8]) -> Vec<u8> {
    let seq = (GUEST_ISN + 1).wrapping_add(u32::try_from(sent).expect("a short upload"));
    let control = TcpControl::None;
    segment_v4(GUEST, GATEWAY, port, control, seq, Some(ack), payload)
}

/// What a server sends ahead of its reset reaches the guest before the reset
/// does, whichever call of the flow's finds the host side failed: the poll, a
/// send of the guest's bytes, or the conclusion of the connect.
///
/// A server that refuses an upload answers, and closes with the rest of the
/// upload unread, which the kernel makes a reset. A client of its own reads the
/// answer, and the guest reads it here.
#[test]
fn what_a_host_sends_ahead_of_its_reset_reaches_the_guest() {
    use std::io::Write as _;

    const ANSWER: &[u8] = b"HTTP/1.1 413 Payload Too Large\r\n\r\n";

    /// Where the flow finds the host side failed.
    #[derive(Debug, PartialEq)]
    enum Found {
        Poll,
        Send,
        Connect,
    }

    for found in [Found::Poll, Found::Send, Found::Connect] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
        let port = listener.local_addr().expect("an address").port();
        let (tap, guest) = tap_pair();
        let mut engine = engine(tap, mapping(port), Vec::new());
        let next = guest_connects(&mut engine, &guest, port);
        let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
        if found != Found::Connect {
            engine.flows[0].events = PollFlags::OUT;
            engine.service();
        }
        peer.write_all(ANSWER).expect("the host answers");
        reset_peer(peer, &engine.flows[0]);

        let mut upload = 0;
        engine.flows[0].events = match found {
            Found::Poll => PollFlags::IN | PollFlags::ERR | PollFlags::HUP | PollFlags::RDHUP,
            Found::Connect => PollFlags::OUT | PollFlags::ERR | PollFlags::HUP,
            Found::Send => {
                upload = 1000;
                guest_sends(&mut engine, &guest_segment(port, 0, next, &[b'u'; 1000]));
                PollFlags::empty()
            }
        };
        engine.service();
        engine.poll_interface();
        engine.reap(std::time::Instant::now());
        let sent = sent_to_guest(&guest);
        assert_eq!(payload_of(&sent), ANSWER, "{found:?}: {sent:?}");
        assert!(
            sent.iter().all(|segment| !segment.rst && !segment.fin),
            "{found:?}: the answer has yet to be acknowledged: {sent:?}",
        );
        assert_eq!(
            engine.flows[0].interest(engine.sockets.get(engine.flows[0].handle)),
            PollFlags::empty(),
            "{found:?}: the failed host side has nothing left to say",
        );

        // The guest goes on with its upload, which is taken and dropped, and
        // acknowledges the answer.
        let ack = next.wrapping_add(u32::try_from(ANSWER.len()).expect("a short answer"));
        guest_sends(
            &mut engine,
            &guest_segment(port, upload, ack, &[b'u'; 1000]),
        );
        engine.poll_interface();
        engine.reap(std::time::Instant::now());
        let sent = sent_to_guest(&guest);
        assert!(
            sent.iter().any(|segment| segment.rst) && sent.iter().all(|segment| !segment.fin),
            "{found:?}: the reset follows the answer: {sent:?}",
        );
        assert!(engine.flows.is_empty(), "{found:?}: the flow is over");
    }
}

/// A server that finishes sending and then resets the connection, as one that
/// closes while the guest still uploads does, has its end of stream passed on
/// ahead of the reset, whether the poll or a send finds the failure.
#[test]
fn an_end_of_stream_ahead_of_a_hosts_reset_reaches_the_guest() {
    use std::io::Write as _;

    for found_by_send in [false, true] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
        let port = listener.local_addr().expect("an address").port();
        let (tap, guest) = tap_pair();
        let mut engine = engine(tap, mapping(port), Vec::new());
        let next = guest_connects(&mut engine, &guest, port);
        let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
        engine.flows[0].events = PollFlags::OUT;
        engine.service();
        peer.write_all(b"done").expect("the host answers");
        peer.shutdown(std::net::Shutdown::Write)
            .expect("the host finishes");
        reset_peer(peer, &engine.flows[0]);

        let mut upload = 0;
        if found_by_send {
            upload = 10;
            guest_sends(&mut engine, &guest_segment(port, 0, next, &[b'u'; 10]));
        } else {
            engine.flows[0].events =
                PollFlags::IN | PollFlags::ERR | PollFlags::HUP | PollFlags::RDHUP;
            engine.service();
        }
        engine.poll_interface();
        engine.reap(std::time::Instant::now());
        let sent = sent_to_guest(&guest);
        assert_eq!(payload_of(&sent), b"done", "{found_by_send}: {sent:?}");
        assert!(
            sent.iter().any(|segment| segment.fin) && sent.iter().all(|segment| !segment.rst),
            "{found_by_send}: the host's end of stream was passed on: {sent:?}",
        );

        // The data alone, and then the end of stream with it.
        for (acknowledged, over) in [(4, false), (5, true)] {
            let ack = next.wrapping_add(acknowledged);
            guest_sends(&mut engine, &guest_segment(port, upload, ack, &[]));
            engine.poll_interface();
            engine.reap(std::time::Instant::now());
            assert_eq!(engine.flows.is_empty(), over, "{found_by_send}");
            assert_eq!(
                sent_to_guest(&guest).iter().any(|segment| segment.rst),
                over,
                "{found_by_send}: the reset waits for the end of stream",
            );
        }
    }
}

/// A guest that never acknowledges what a failed host sent holds its flow to
/// the drain deadline and no longer, however much of its own it goes on
/// sending.
#[test]
fn a_guest_that_never_reads_behind_a_failed_host_is_reclaimed() {
    use std::io::Write as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    let next = guest_connects(&mut engine, &guest, port);
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    engine.flows[0].events = PollFlags::OUT;
    engine.service();
    peer.write_all(b"never read").expect("the host answers");
    reset_peer(peer, &engine.flows[0]);
    engine.flows[0].events = PollFlags::IN | PollFlags::ERR | PollFlags::HUP;
    engine.service();
    engine.poll_interface();

    for pass in 0..4 {
        guest_sends(
            &mut engine,
            &guest_segment(port, pass * 10, next, &[b'u'; 10]),
        );
    }
    let now = std::time::Instant::now();
    let left = deadline(&engine, now).expect("the flow is stalled, under the drain deadline");
    assert!(left <= tcp::DRAIN_DEADLINE, "{left:?}");
    engine.reap(now + tcp::DRAIN_DEADLINE);
    assert!(engine.flows.is_empty(), "the deadline reclaimed the flow");
    let sent = sent_to_guest(&guest);
    assert!(sent.iter().any(|segment| segment.rst), "{sent:?}");
}

/// What the host peer of a guest's upload reads: the bytes, then how the
/// stream ended, `Ok` for an end of stream and the error otherwise.
///
/// The guest connects, sends `UPLOAD`, and ends the connection with
/// `ending`, a FIN or a reset, sequenced after the upload. The flow is
/// then reaped, as the pump's pass ends, and dropped if it is over.
fn upload_ending_in(ending: TcpControl) -> (Vec<u8>, std::io::Result<()>) {
    use std::io::Read as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    let next = guest_connects(&mut engine, &guest, port);
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout is settable");
    engine.flows[0].events = PollFlags::OUT;
    engine.service();

    let after = GUEST_ISN + 1 + u32::try_from(UPLOAD.len()).expect("a short upload");
    guest_sends(
        &mut engine,
        &segment_v4(
            GUEST,
            GATEWAY,
            port,
            TcpControl::Psh,
            GUEST_ISN + 1,
            Some(next),
            UPLOAD,
        ),
    );
    let ack = (ending != TcpControl::Rst).then_some(next);
    guest_sends(
        &mut engine,
        &segment_v4(GUEST, GATEWAY, port, ending, after, ack, &[]),
    );
    engine.reap(std::time::Instant::now());

    let mut received = Vec::new();
    let mut buf = [0u8; 256];
    let ended = loop {
        match peer.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(read) => received.extend_from_slice(&buf[..read]),
            Err(error) => break Err(error),
        }
    };
    (received, ended)
}

/// What [`upload_ending_in`]'s guest sends ahead of its ending.
const UPLOAD: &[u8] = b"the first part of an upload";

/// A reset from the guest reaches the host peer as a reset, after the bytes
/// the guest sent ahead of it. An end of stream in its place would pass the
/// truncated stream off as complete: a server reading an upload to its end
/// takes what arrived as the whole of it.
#[test]
fn a_reset_from_the_guest_resets_the_host_peer() {
    let (received, ended) = upload_ending_in(TcpControl::Rst);
    assert_eq!(received, UPLOAD, "the bytes ahead of the reset arrived");
    assert!(
        matches!(&ended, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
        "the host peer saw {ended:?} where the guest reset the connection",
    );
}

/// The guest's FIN reaches the host peer as an end of stream, after the
/// bytes ahead of it: the orderly close a reset is told apart from.
#[test]
fn a_fin_from_the_guest_ends_the_host_peers_stream() {
    let (received, ended) = upload_ending_in(TcpControl::Fin);
    assert_eq!(received, UPLOAD, "the bytes ahead of the FIN arrived");
    assert!(
        ended.is_ok(),
        "the host peer saw {ended:?} where the guest finished its stream",
    );
}

/// A guest that resets its connection while the host side's connect is in
/// progress, with nothing of its own left for the host, ends the flow there:
/// its slot is free and its host side closed, rather than held to the
/// establish deadline.
#[test]
fn a_reset_from_the_guest_abandons_a_host_connect_in_progress() {
    use std::io::Read as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    let next = guest_connects(&mut engine, &guest, port);
    let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("the timeout is settable");

    let rst = segment_v4(
        GUEST,
        GATEWAY,
        port,
        TcpControl::Rst,
        GUEST_ISN + 1,
        Some(next),
        &[],
    );
    guest_sends(&mut engine, &rst);
    engine.reap(std::time::Instant::now());
    assert!(engine.flows.is_empty(), "the reset ended the flow");
    let ended = peer.read(&mut [0; 1]);
    assert!(
        matches!(&ended, Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset),
        "the host side closed: {ended:?}",
    );
}

/// A guest that has only finished sending, or that sent bytes before it reset
/// the connection, leaves the host connect something to run for: the first
/// still waits for what the host sends, and the second's bytes are owed to the
/// host, which takes them once its connect concludes.
#[test]
fn a_host_connect_the_guest_left_something_for_runs_on() {
    use std::io::Read as _;

    for endings in [
        &[TcpControl::Fin][..],
        &[TcpControl::Rst],
        &[TcpControl::Fin, TcpControl::Rst],
    ] {
        let upload = match endings {
            [TcpControl::Fin] => &b""[..],
            _ => UPLOAD,
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
        let port = listener.local_addr().expect("an address").port();
        let (tap, guest) = tap_pair();
        let mut engine = engine(tap, mapping(port), Vec::new());
        let next = guest_connects(&mut engine, &guest, port);
        let (mut peer, _) = listener.accept().expect("the stack's connect arrives");
        peer.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("the timeout is settable");

        let mut seq = GUEST_ISN + 1;
        let mut send = |control, payload: &[u8]| {
            guest_sends(
                &mut engine,
                &segment_v4(GUEST, GATEWAY, port, control, seq, Some(next), payload),
            );
            let length = u32::try_from(payload.len()).expect("a short upload");
            seq += length + u32::from(control == TcpControl::Fin);
        };
        if !upload.is_empty() {
            send(TcpControl::Psh, upload);
        }
        for &ending in endings {
            send(ending, &[]);
        }
        engine.reap(std::time::Instant::now());
        assert_eq!(engine.flows.len(), 1, "{endings:?}: the connect runs on");

        // The connect concludes, as poll would report it.
        engine.flows[0].events = PollFlags::OUT;
        engine.service();
        engine.reap(std::time::Instant::now());
        let mut received = vec![0; upload.len()];
        peer.read_exact(&mut received)
            .unwrap_or_else(|error| panic!("{endings:?}: the upload never arrived: {error}"));
        assert_eq!(received, upload, "{endings:?}");
        assert_eq!(
            engine.flows.is_empty(),
            endings.contains(&TcpControl::Rst),
            "{endings:?}: a reset ends the flow once its bytes are passed on",
        );
    }
}

/// A published connection the guest has accepted, carried by a flow whose
/// host side takes a few kilobytes and then nothing more until its peer
/// reads.
struct Published {
    /// The guest-facing socket.
    handle: SocketHandle,
    /// The host side's peer, which the test reads as the host would.
    peer: OwnedFd,
    /// The guest's end of the connection, address and port.
    guest_at: (Ipv4Addr, u16),
    /// The stack's end of the connection, address and port.
    stack_at: (Ipv4Addr, u16),
    /// The sequence number the stack's next byte to the guest carries.
    stack_next: u32,
    /// The sequence number the guest's next byte carries.
    guest_next: u32,
}

impl Published {
    /// Opens the connection: the stack connects to the guest, which
    /// accepts.
    fn open(engine: &mut Engine, guest: &OwnedFd) -> Published {
        guest_sends(engine, &resolve_gateway());
        let (host_side, peer) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .expect("a socket pair stands in for the host side");
        rustix::net::sockopt::set_socket_send_buffer_size(&host_side, 4096)
            .expect("the buffer is sizable");
        let (guest_at, stack_at) = ((GUEST, 8000), (GATEWAY, 50_000));
        let guest_end = IpEndpoint::new(GUEST.into(), guest_at.1);
        let stack_end = IpEndpoint::new(GATEWAY.into(), stack_at.1);
        let mut socket = tcp::guest_facing_socket();
        socket
            .connect(engine.iface.context(), guest_end, stack_end)
            .expect("the stack connects to the guest");
        let handle = engine.sockets.add(socket);
        engine.flows.push(TcpFlow::accepted(
            handle,
            guest_end,
            stack_end,
            host_side,
            std::time::Instant::now(),
        ));
        engine.poll_interface();
        let sent = sent_to_guest(guest);
        let syn = sent
            .iter()
            .find(|segment| segment.syn)
            .unwrap_or_else(|| panic!("the stack never connected to the guest: {sent:?}"));
        let mut published = Published {
            handle,
            peer,
            guest_at,
            stack_at,
            stack_next: syn.seq.wrapping_add(1),
            guest_next: 1000,
        };
        published.guest_sends(engine, TcpControl::Syn, &[]);
        published
    }

    /// Sends one segment from the guest, acknowledging everything the
    /// stack has sent, and advances the guest's sequence past it.
    fn guest_sends(&mut self, engine: &mut Engine, control: TcpControl, payload: &[u8]) {
        guest_sends(
            engine,
            &tcp_v4(
                self.guest_at,
                self.stack_at,
                control,
                self.guest_next,
                Some(self.stack_next),
                payload,
            ),
        );
        let flags = u32::from(matches!(control, TcpControl::Syn | TcpControl::Fin));
        let length = u32::try_from(payload.len()).expect("a segment's payload fits");
        self.guest_next = self.guest_next.wrapping_add(length + flags);
    }

    /// Uploads more than the host side takes, and returns what was sent.
    fn upload(&mut self, engine: &mut Engine) -> Vec<u8> {
        let mut uploaded = Vec::new();
        for fill in b'a'..b'q' {
            let chunk = [fill; 1024];
            self.guest_sends(engine, TcpControl::Psh, &chunk);
            uploaded.extend_from_slice(&chunk);
        }
        assert!(
            self.socket(engine).recv_queue() > 0,
            "the host side stopped taking the upload",
        );
        uploaded
    }

    /// The host side finishes without reading, and the stack passes its
    /// end of stream on as a FIN, which the guest's next segment
    /// acknowledges.
    fn host_finishes(&mut self, engine: &mut Engine, guest: &OwnedFd) {
        rustix::net::shutdown(&self.peer, rustix::net::Shutdown::Write).expect("the peer finishes");
        engine.flows[0].events = PollFlags::IN | PollFlags::RDHUP;
        engine.service();
        engine.poll_interface();
        let sent = sent_to_guest(guest);
        let fin = sent
            .iter()
            .find(|segment| segment.fin)
            .unwrap_or_else(|| panic!("the stack never finished its side: {sent:?}"));
        let length = u32::try_from(fin.data.len()).expect("a segment's payload fits");
        self.stack_next = fin.seq.wrapping_add(length + 1);
    }

    /// The guest-facing socket.
    fn socket<'a>(&self, engine: &'a Engine) -> &'a tcp_socket::Socket<'static> {
        engine.sockets.get::<tcp_socket::Socket>(self.handle)
    }

    /// Reads the host side to its end as the host would, servicing the
    /// flow whenever the host has taken what was there, and returns what
    /// arrived.
    fn host_reads(&self, engine: &mut Engine, expected: usize) -> Vec<u8> {
        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        let patience = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                std::time::Instant::now() < patience,
                "the upload never finished arriving: {} of {expected} bytes",
                received.len(),
            );
            match rustix::io::read(&self.peer, &mut buf) {
                Ok(0) => return received,
                Ok(read) => received.extend_from_slice(&buf[..read]),
                Err(Errno::AGAIN) => {
                    if let Some(flow) = engine.flows.first_mut() {
                        flow.events = PollFlags::OUT;
                    }
                    engine.service();
                    engine.reap(std::time::Instant::now());
                }
                Err(errno) => panic!("the host side failed: {errno}"),
            }
        }
    }
}

/// Moves the interface's clock `by` ahead of the host's, as though that
/// much time had passed with nothing to wake the pump.
fn advance_clock(engine: &mut Engine, by: Duration) {
    engine.epoch = engine
        .epoch
        .checked_sub(by)
        .expect("the monotonic clock has run for longer than the advance");
}

/// Bytes the guest sent that the host side has yet to take outlast the
/// guest socket's close: the flow forwards them, then passes the guest's
/// end of stream on.
///
/// An orderly exchange reaches that close while a slow host still has
/// bytes to take. The guest finishes, the host finishes without reading,
/// and the guest acknowledges the stack's FIN, which closes the socket
/// with the guest's tail still queued in it.
#[test]
fn bytes_queued_for_the_host_outlast_the_guests_close() {
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, NetStack::default().plan, Vec::new());
    let mut published = Published::open(&mut engine, &guest);

    let uploaded = published.upload(&mut engine);
    published.guest_sends(&mut engine, TcpControl::Fin, &[]);
    published.host_finishes(&mut engine, &guest);
    published.guest_sends(&mut engine, TcpControl::None, &[]);
    let socket = published.socket(&engine);
    assert_eq!(socket.state(), tcp_socket::State::Closed);
    assert!(socket.recv_queue() > 0, "the guest's tail is still queued");
    engine.reap(std::time::Instant::now());

    let received = published.host_reads(&mut engine, uploaded.len());
    assert!(
        received == uploaded,
        "{} of {} bytes arrived",
        received.len(),
        uploaded.len()
    );
    assert!(engine.flows.is_empty(), "the finished flow was reclaimed");
}

/// Bytes the guest sent with the FIN that answers the host's outlast
/// TIME_WAIT, however long the host takes to read them: the flow takes the
/// guest socket out of TIME_WAIT keeping them, and smoltcp's own expiry of
/// that state, which empties the socket, never comes.
#[test]
fn bytes_queued_for_the_host_outlast_time_wait() {
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, NetStack::default().plan, Vec::new());
    let mut published = Published::open(&mut engine, &guest);

    // The host finishes first, the guest uploads behind the stack's FIN,
    // and its own FIN brings the socket to TIME_WAIT with the upload still
    // queued for a host that has yet to read it.
    published.host_finishes(&mut engine, &guest);
    let uploaded = published.upload(&mut engine);
    published.guest_sends(&mut engine, TcpControl::Fin, &[]);
    let socket = published.socket(&engine);
    assert_eq!(
        socket.state(),
        tcp_socket::State::Closed,
        "the guest socket was left in TIME_WAIT",
    );
    assert!(socket.recv_queue() > 0, "the guest's tail is still queued");

    // The host reads nothing for far longer than smoltcp holds TIME_WAIT,
    // which is ten seconds.
    engine.reap(std::time::Instant::now());
    advance_clock(&mut engine, Duration::from_secs(30));
    engine.poll_interface();
    engine.service();
    engine.reap(std::time::Instant::now());

    let received = published.host_reads(&mut engine, uploaded.len());
    assert!(
        received == uploaded,
        "{} of {} bytes arrived",
        received.len(),
        uploaded.len()
    );
    assert!(engine.flows.is_empty(), "the finished flow was reclaimed");
}

/// A host-closes-first exchange whose host has taken everything ends its
/// flow as the guest's FIN arrives, rather than holding a slot and two
/// buffers through TIME_WAIT.
#[test]
fn a_finished_host_closes_first_exchange_releases_its_flow_at_once() {
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, NetStack::default().plan, Vec::new());
    let mut published = Published::open(&mut engine, &guest);

    published.host_finishes(&mut engine, &guest);
    published.guest_sends(&mut engine, TcpControl::Psh, b"the last word");
    published.guest_sends(&mut engine, TcpControl::Fin, &[]);
    engine.reap(std::time::Instant::now());
    assert!(engine.flows.is_empty(), "the finished flow is still held");
    assert_eq!(published.host_reads(&mut engine, 13), b"the last word");
}

/// Has the guest send `bytes` and then the end of its stream on the connection
/// [`guest_connects`] opened to the gateway's `port`, as frames on the tap that
/// the engine has yet to read. `ack` is what [`guest_connects`] returned.
fn guest_leaves(guest: &OwnedFd, port: u16, ack: u32, bytes: &[u8]) {
    let mut seq = GUEST_ISN + 1;
    let send = |control, seq, payload: &[u8]| {
        let frame = segment_v4(GUEST, GATEWAY, port, control, seq, Some(ack), payload);
        rustix::io::write(guest, &frame).expect("the tap takes the frame");
    };
    for piece in bytes.chunks(1400) {
        send(TcpControl::None, seq, piece);
        seq += u32::try_from(piece.len()).expect("a segment's length");
    }
    send(TcpControl::Fin, seq, &[]);
}

/// Stops `engine` and runs it until it ends, which it is to do in order.
fn stopped(engine: &mut Engine) {
    let (stop, polled) = Stop::new().expect("an eventfd");
    stop.send();
    assert!(matches!(engine.run(&polled), PumpExit::Clean));
    engine.flows.clear();
}

/// The bytes a slow host is sent: more than its socket and the stack's take
/// between them, once [`tighten`] has shrunk them, and less than the stack
/// buffers of a flow.
const LEFT: usize = 60_000;

/// Shrinks what the kernel holds on the way to `listener`, and so to the host
/// each connection to it reaches.
fn tighten(listener: &TcpListener) {
    rustix::net::sockopt::set_socket_recv_buffer_size(listener, 1024)
        .expect("the receive buffer shrinks");
}

/// What a command sent before it exited is on the tap, or in the stack, when
/// the caller stops the stack. The guest was told it arrived, so it goes on.
#[test]
fn what_the_guest_sent_before_a_stop_reaches_the_host() {
    use std::io::Read as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());
    let ack = guest_connects(&mut engine, &guest, port);
    guest_leaves(&guest, port, ack, b"the last of it");
    reported(&reports);
    // Accepted ahead of the stop, and answered: the reply is what a close would
    // turn into a reset, unread as it is.
    let (mut host, _) = listener.accept().expect("the stack's connect arrives");
    std::io::Write::write_all(&mut host, b"welcome").expect("the host writes");
    stopped(&mut engine);

    let mut received = Vec::new();
    host.read_to_end(&mut received)
        .expect("the stream ends in order");
    assert_eq!(received, b"the last of it");
    assert_eq!(reported(&reports), []);
}

/// A host that takes the bytes slowly is waited for.
#[test]
fn a_stop_waits_for_a_host_that_is_slow_to_read() {
    use std::io::Read as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    tighten(&listener);
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let mut engine = engine(tap, mapping(port), Vec::new());
    let ack = guest_connects(&mut engine, &guest, port);
    rustix::net::sockopt::set_socket_send_buffer_size(
        engine.flows[0].host().expect("a host socket"),
        1024,
    )
    .expect("the send buffer shrinks");
    let (mut host, _) = listener.accept().expect("the stack's connect arrives");
    let reader = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        let mut received = Vec::new();
        host.read_to_end(&mut received).map(|_| received)
    });
    guest_leaves(&guest, port, ack, &[b'x'; LEFT]);
    stopped(&mut engine);
    let received = reader.join().expect("the reader ends");
    assert_eq!(received.expect("the stream ends in order").len(), LEFT);
}

/// A host that never takes them is waited for only so long. The loss is said,
/// and the host reads a reset rather than an end.
#[test]
fn a_stop_cuts_a_flow_whose_host_takes_nothing() {
    use std::io::Read as _;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    tighten(&listener);
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());
    engine.wind_up = Duration::from_millis(100);
    let ack = guest_connects(&mut engine, &guest, port);
    rustix::net::sockopt::set_socket_send_buffer_size(
        engine.flows[0].host().expect("a host socket"),
        1024,
    )
    .expect("the send buffer shrinks");
    let (mut host, _) = listener.accept().expect("the stack's connect arrives");
    guest_leaves(&guest, port, ack, &[b'x'; LEFT]);
    reported(&reports);
    stopped(&mut engine);
    assert_eq!(
        reported(&reports),
        [NetStackReport::cut(
            from_guest(GUEST_PORT),
            to(GATEWAY, port),
            None
        )]
    );
    let error = host
        .read_to_end(&mut Vec::new())
        .expect_err("the stream was cut");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
}

/// A flow the guest still has open, with nothing on its way, holds a stop only
/// for as long as something could follow.
#[test]
fn a_stop_does_not_wait_for_a_guest_that_goes_on() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = reporting_engine(tap, mapping(port), Vec::new());
    guest_connects(&mut engine, &guest, port);
    reported(&reports);
    let began = std::time::Instant::now();
    stopped(&mut engine);
    let took = began.elapsed();
    assert!(took < WIND_UP / 2, "the stop took {took:?}");
    assert_eq!(reported(&reports), []);
}
