//! Destinations the stack asks its caller about: what waits for the answer and
//! what the guest and the host hear of it meanwhile, what each answer does, and
//! the bounds on what waits.

use super::super::super::requests::{MAX_OPEN, NetStackRequest, NetStackRequests};
use super::names::{
    empty_answer, framed, guest_connects_to_the_nameserver, guest_tells_the_nameserver, sessions,
};
use super::*;
use std::time::Instant as StdInstant;

/// How long a request waits for its answer in these tests, which advance the
/// time they hand the engine rather than wait.
const WINDOW: Duration = Duration::from_secs(120);

/// An address the stack carries a flow to, which nothing answers at.
const SITE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

/// A plan that asks, waiting `window` for each answer, under `allow` and `deny`
/// rules.
fn asking(allow: &[&str], deny: &[&str], window: Duration) -> Plan {
    let mut builder = NetStack::builder().ask(window);
    for rule in allow {
        builder = builder.allow(rule.parse().unwrap());
    }
    for rule in deny {
        builder = builder.deny(rule.parse().unwrap());
    }
    builder.build().expect("the rules build").plan
}

/// An engine that asks, and everything a test meets it by.
struct Asking {
    engine: Engine,
    reports: Reports<NetStackReport>,
    /// The receiving end of the requests, until a test drops it.
    requests: Option<NetStackRequests>,
    /// The guest's end of the tap.
    guest: OwnedFd,
    /// The resolver the stack's nameserver asks, over UDP.
    upstream: UdpSocket,
}

impl Asking {
    fn new(plan: Plan) -> Asking {
        let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
        upstream.set_nonblocking(true).expect("a nonblocking read");
        let address = upstream.local_addr().expect("an address");
        let (tap, guest) = tap_pair();
        let (reporter, reports) = Reporter::new().expect("a report queue");
        let window = plan.ask.expect("the plan asks");
        let (asked, requests) = Requests::new(window, plan.nameserver).expect("an eventfd");
        let engine = Engine::new(tap, plan, Vec::new(), Some(address), reporter, Some(asked));
        let Ok(mut engine) = engine else {
            panic!("the engine could not gather entropy");
        };
        // The stack learns the guest's hardware address, which what it sends the
        // guest goes to.
        engine.ingest_copy(&resolve_gateway());
        engine.poll_interface();
        Asking {
            engine,
            reports,
            requests: Some(requests),
            guest,
            upstream,
        }
    }

    /// Hands the engine a frame of the guest's as its tap would, and has it act.
    fn send(&mut self, frame: &[u8]) {
        self.engine.ingest_copy(frame);
        self.turn();
    }

    /// Has the engine act on what it holds, as an iteration does past ingestion.
    fn turn(&mut self) {
        self.engine.poll_interface();
        self.engine.service();
        self.engine.poll_interface();
    }

    /// Takes the answers that have come and ends the requests past their time as
    /// of `now`, as an iteration does.
    fn settle_at(&mut self, now: StdInstant) {
        self.engine.settle_requests(now);
        self.turn();
    }

    fn settle(&mut self) {
        self.settle_at(StdInstant::now());
    }

    /// The next request.
    fn request(&self) -> NetStackRequest {
        let requests = self.requests.as_ref().expect("the requests are read");
        requests.try_recv().expect("a request is waiting")
    }

    /// Holds that no request is waiting.
    fn assert_nothing_asked(&self) {
        let requests = self.requests.as_ref().expect("the requests are read");
        let waiting = requests.try_recv();
        assert!(waiting.is_err(), "{waiting:?}");
    }

    /// The guest asks `name`'s records of `record_type` from its `port`.
    fn ask(&mut self, port: u16, name: &str, record_type: u16) {
        let query = dns::query(port, name, record_type);
        self.send(&query_frame(port, &query));
    }

    /// Holds that `count` questions, and no more, have reached the resolver
    /// since the last call. Each is waited for, since the loopback can deliver a
    /// datagram after the send of it returns.
    #[track_caller]
    fn assert_upstream_heard(&self, count: usize) {
        let mut query = [0u8; 512];
        for _ in 0..count {
            assert_arrived(&self.upstream);
            recv_retrying(&self.upstream, &mut query).expect("the question that arrived");
        }
        let past = recv_retrying(&self.upstream, &mut query);
        assert!(past.is_err(), "more than {count} questions went upstream");
    }

    /// The reports since the last call, each as its line.
    fn lines(&self) -> Vec<String> {
        let reports = reported(&self.reports);
        reports.iter().map(ToString::to_string).collect()
    }
}

/// The response code of each DNS message, and whether it is a response.
fn rcodes(messages: &[Vec<u8>]) -> Vec<u8> {
    messages
        .iter()
        .map(|message| {
            assert_eq!(message[2] & 0x80, 0x80, "a response");
            message[3] & 0x0f
        })
        .collect()
}

const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;

/// The report that the stack asks about `destination`.
fn asks(destination: &str, rule: &str) -> String {
    format!("asked about {destination}, which waits for an answer: the rule {rule} would admit it")
}

#[test]
fn a_name_makes_one_request_and_nothing_of_it_leaves_the_host_before_the_answer() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    // Its two address types from one port, its service bindings from another,
    // and the first again as a resolver repeats it.
    for (port, record_type) in [(5353, 1), (5353, 28), (5355, 65), (5353, 1)] {
        asking.ask(port, "new.example", record_type);
    }
    let request = asking.request();
    asking.assert_nothing_asked();
    assert_eq!(request.destination().to_string(), "new.example");
    assert_eq!(request.suggested().to_string(), "new.example");
    let left = request.time_left();
    assert!(left <= WINDOW && left > WINDOW / 2, "{left:?}");
    assert_eq!(asking.lines(), [asks("new.example", "new.example")]);
    asking.assert_upstream_heard(0);
    assert_eq!(datagrams_to_guest(&asking.guest), [b""; 0]);

    request.allow();
    asking.settle();
    asking.assert_upstream_heard(2);
    let granted = "the rule new.example, allowed during the run, admits it";
    assert_eq!(
        asking.lines(),
        [
            format!("relayed the A question for new.example from 10.0.2.15:5353: {granted}"),
            format!("relayed the AAAA question for new.example from 10.0.2.15:5353: {granted}"),
            "answered the HTTPS question for new.example from 10.0.2.15:5355 with no records: \
             the stack withholds them under name rules"
                .to_owned(),
        ]
    );
    // The answer stands: the name is not asked about again, for a type the stack
    // would not have asked about either.
    asking.ask(5356, "new.example", 16);
    asking.assert_nothing_asked();
    asking.assert_upstream_heard(1);
}

#[test]
fn an_answer_about_one_destination_leaves_the_others_waiting() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    asking.ask(5353, "one.example", 1);
    asking.ask(5354, "two.example", 1);
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    let (one, two, flow) = (asking.request(), asking.request(), asking.request());
    asking.lines();

    one.allow();
    asking.settle();
    let admitted = "the rule one.example, allowed during the run, admits it";
    assert_eq!(
        asking.lines(),
        [format!(
            "relayed the A question for one.example from 10.0.2.15:5353: {admitted}"
        )]
    );
    assert_eq!(sent_to_guest(&asking.guest).len(), 0);

    two.refuse();
    asking.settle();
    let refused = "the rule two.example that would admit it was refused during the run";
    assert_eq!(
        asking.lines(),
        [format!(
            "refused the A question for two.example from 10.0.2.15:5354: {refused}"
        )]
    );
    assert_eq!(asking.engine.flows.len(), 0);

    flow.allow();
    asking.settle();
    assert_eq!(asking.engine.flows.len(), 1);
}

#[test]
fn a_question_the_stack_does_not_ask_about_is_refused_at_once() {
    let mut asking = Asking::new(asking(&["known.example"], &["denied.example"], WINDOW));
    asking.ask(5353, "denied.example", 1);
    asking.ask(5354, "other.example", 16);
    asking.assert_nothing_asked();
    let sent = datagrams_to_guest(&asking.guest);
    assert_eq!(rcodes(&sent), [NXDOMAIN, NXDOMAIN]);
    asking.ask(5355, "known.example", 1);
    asking.assert_nothing_asked();
    asking.assert_upstream_heard(1);
}

#[test]
fn a_question_on_a_connection_waits_and_holds_the_connection_open() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    let next = guest_connects_to_the_nameserver(&mut asking.engine, &asking.guest);
    let nameserver = asking.engine.nameserver.as_ref().expect("a nameserver");
    let idles = nameserver.next_deadline(StdInstant::now());
    assert!(idles.is_some(), "a connection that asks nothing idles");
    let query = framed(&dns::query(0x0808, "new.example", 1));
    guest_tells_the_nameserver(
        &mut asking.engine,
        TcpControl::Psh,
        GUEST_ISN + 1,
        next,
        &query,
    );
    asking.turn();
    let request = asking.request();
    assert_eq!(sent_payload(&asking.guest), b"");

    // Longer than an idle connection is kept, and the wait wakes nothing.
    let later = StdInstant::now() + nameserver::SESSION_IDLE * 2;
    asking.engine.reap(later);
    assert_eq!(sessions(&asking.engine), [from_guest(30_000)]);
    let nameserver = asking.engine.nameserver.as_ref().expect("a nameserver");
    assert_eq!(nameserver.next_deadline(later), None);

    // Let go, it has the whole of an idle connection's time from there, which its
    // answer needs to come back in.
    request.allow();
    asking.engine.settle_requests(later);
    asking.engine.reap(later);
    assert_eq!(sessions(&asking.engine), [from_guest(30_000)]);
    let nameserver = asking.engine.nameserver.as_ref().expect("a nameserver");
    assert_eq!(
        nameserver.next_deadline(later),
        Some(nameserver::EXCHANGE_DEADLINE),
        "the query is relayed, and waits for its answer"
    );
    // The query is given up and answered so, and the connection idles from there.
    let given_up = later + nameserver::EXCHANGE_DEADLINE;
    asking.engine.reap(given_up);
    assert_eq!(sessions(&asking.engine), [from_guest(30_000)]);
    asking.engine.reap(given_up + nameserver::SESSION_IDLE);
    assert_eq!(sessions(&asking.engine), []);
}

/// A question whose connection is gone has nowhere for its answer to go, and is
/// not relayed for it.
#[test]
fn a_question_held_for_a_connection_that_ends_goes_with_it() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    let next = guest_connects_to_the_nameserver(&mut asking.engine, &asking.guest);
    let query = framed(&dns::query(0x0808, "new.example", 1));
    let said = u32::try_from(query.len()).unwrap();
    for (control, seq, payload) in [
        (TcpControl::Psh, GUEST_ISN + 1, &query[..]),
        (TcpControl::Rst, GUEST_ISN + 1 + said, &[]),
    ] {
        guest_tells_the_nameserver(&mut asking.engine, control, seq, next, payload);
        asking.turn();
    }
    asking.ask(5353, "new.example", 1);
    asking.engine.reap(StdInstant::now());
    assert_eq!(sessions(&asking.engine), []);
    asking.lines();
    asking.request().allow();
    asking.settle();
    let relayed = asking.lines();
    assert_eq!(relayed.len(), 1, "{relayed:?}");
    assert!(relayed[0].contains("10.0.2.15:5353"), "{relayed:?}");
}

#[test]
fn a_question_refused_on_a_connection_is_answered_there() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    let next = guest_connects_to_the_nameserver(&mut asking.engine, &asking.guest);
    let query = framed(&dns::query(0x0808, "new.example", 1));
    // The guest ends its side behind the question, and is still answered.
    guest_tells_the_nameserver(
        &mut asking.engine,
        TcpControl::Fin,
        GUEST_ISN + 1,
        next,
        &query,
    );
    asking.turn();
    let request = asking.request();
    let sent = sent_to_guest(&asking.guest);
    assert!(!sent.iter().any(|segment| segment.fin), "{sent:?}");
    request.refuse();
    asking.settle();
    let sent = sent_to_guest(&asking.guest);
    let answer: Vec<u8> = sent
        .iter()
        .flat_map(|segment| segment.data.clone())
        .collect();
    assert_eq!(rcodes(&[answer[2..].to_vec()]), [NXDOMAIN]);
    assert!(sent.iter().any(|segment| segment.fin), "{sent:?}");
}

/// The resolver of a guest that waits for the caller's answer waits as long for
/// one lost upstream, so the nameserver asks again for it, once.
#[test]
fn a_question_whose_answer_is_lost_goes_upstream_again() {
    let mut asking = Asking::new(asking(&["known.example"], &[], WINDOW));
    let heard = |asking: &Asking| {
        assert_arrived(&asking.upstream);
        let mut query = [0; 512];
        let (read, from) = asking.upstream.recv_from(&mut query).expect("a question");
        (query[..read].to_vec(), from)
    };
    let start = StdInstant::now();
    asking.ask(5353, "known.example", 1);
    let (first, from) = heard(&asking);
    asking
        .engine
        .reap(start + nameserver::EXCHANGE_DEADLINE / 2);
    asking.assert_upstream_heard(0);

    let lost = StdInstant::now() + nameserver::EXCHANGE_DEADLINE;
    asking.engine.reap(lost);
    asking.turn();
    assert_eq!(
        heard(&asking),
        (first.clone(), from),
        "an answer to either serves"
    );
    assert_eq!(datagrams_to_guest(&asking.guest), [b""; 0]);
    asking
        .upstream
        .send_to(&empty_answer(&first), from)
        .unwrap();
    {
        let nameserver = asking.engine.nameserver.as_ref().expect("a nameserver");
        let (_, host, _) = nameserver.interest().next().expect("a query in flight");
        assert_arrived(host);
    }
    poll_once(&mut asking.engine);
    asking.turn();
    assert_eq!(rcodes(&datagrams_to_guest(&asking.guest)), [0]);
    asking.engine.reap(lost);

    // Lost again, it has failed, and is not asked a third time.
    asking.ask(5354, "known.example", 1);
    heard(&asking);
    let lost = StdInstant::now() + nameserver::EXCHANGE_DEADLINE;
    asking.engine.reap(lost);
    heard(&asking);
    asking.engine.reap(lost + nameserver::EXCHANGE_DEADLINE / 2);
    asking.turn();
    assert_eq!(datagrams_to_guest(&asking.guest), [b""; 0]);
    asking.engine.reap(lost + nameserver::EXCHANGE_DEADLINE);
    asking.turn();
    assert_eq!(rcodes(&datagrams_to_guest(&asking.guest)), [SERVFAIL]);
    asking.assert_upstream_heard(0);
}

/// Where the stack does not ask, the guest's resolver keeps its own time and asks
/// again itself.
#[test]
fn a_question_given_up_without_asking_is_dropped() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    upstream.set_nonblocking(true).expect("a nonblocking read");
    let address = upstream.local_addr().expect("an address");
    let (tap, guest) = tap_pair();
    let (mut engine, _reports) = naming_engine(tap, NetStack::default().plan, address);
    engine.ingest_copy(&resolve_gateway());
    engine.ingest_copy(&query_frame(5353, &dns::query(5353, "lost.example", 1)));
    engine.poll_interface();
    engine.service();
    let mut query = [0; 512];
    assert_arrived(&upstream);
    upstream.recv_from(&mut query).expect("the question");
    engine.reap(StdInstant::now() + nameserver::EXCHANGE_DEADLINE);
    engine.poll_interface();
    engine.service();
    engine.poll_interface();
    assert_eq!(datagrams_to_guest(&guest), [b""; 0]);
    assert!(recv_retrying(&upstream, &mut query).is_err(), "asked again");
    let nameserver = engine.nameserver.as_ref().expect("a nameserver");
    assert_eq!(nameserver.socket_count(), 0);
}

/// A question past those the nameserver relays at once fails, and is reported:
/// the guest's resolver, told to wait for the caller, would wait as long for one
/// dropped.
#[test]
fn a_question_past_those_relayed_at_once_fails() {
    let mut asking = Asking::new(asking(&["known.example"], &[], WINDOW));
    for index in 0..nameserver::MAX_EXCHANGES {
        asking.ask(5_000 + u16::try_from(index).unwrap(), "known.example", 1);
    }
    asking.assert_upstream_heard(nameserver::MAX_EXCHANGES);
    asking.lines();
    assert_eq!(datagrams_to_guest(&asking.guest), [b""; 0]);

    asking.ask(6_000, "known.example", 1);
    assert_eq!(rcodes(&datagrams_to_guest(&asking.guest)), [SERVFAIL]);
    assert_eq!(
        asking.lines(),
        [
            "refused the A question for known.example from 10.0.2.15:6000: the nameserver relays \
             as many questions as it does at once"
        ]
    );
    asking.assert_upstream_heard(0);
}

/// Where the stack does not ask, the guest's resolver asks again soon, so one
/// past the bound is dropped, and nothing is said of it.
#[test]
fn a_question_past_those_relayed_at_once_is_dropped_without_asking() {
    let upstream = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    let address = upstream.local_addr().expect("an address");
    let (tap, guest) = tap_pair();
    let (mut engine, reports) = naming_engine(tap, NetStack::default().plan, address);
    guest_sends(&mut engine, &resolve_gateway());
    datagrams_to_guest(&guest);
    for index in 0..=nameserver::MAX_EXCHANGES {
        let port = 5_000 + u16::try_from(index).unwrap();
        let query = dns::query(port, "known.example", 1);
        guest_sends(&mut engine, &query_frame(port, &query));
    }
    assert_eq!(round(&mut engine, &guest), [b""; 0]);
    assert_eq!(reported(&reports).len(), nameserver::MAX_EXCHANGES);
}

/// The bytes the stack has sent the guest over TCP since the last call.
fn sent_payload(guest: &OwnedFd) -> Vec<u8> {
    let sent = sent_to_guest(guest);
    sent.into_iter().flat_map(|segment| segment.data).collect()
}

#[test]
fn a_connection_waits_unanswered_and_completes_once_it_is_allowed() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    let request = asking.request();
    assert_eq!(request.destination().to_string(), "tcp to 198.51.100.7:443");
    assert_eq!(request.suggested().to_string(), "tcp:198.51.100.7:443");
    // The guest's kernel sends its attempt again meanwhile, and another program
    // tries the same destination.
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    asking.send(&syn_from(GUEST_PORT + 1, to(SITE, 443)));
    asking.assert_nothing_asked();
    assert_eq!(sent_to_guest(&asking.guest).len(), 0, "told of an answer");
    assert!(asking.engine.flows.is_empty(), "connected ahead of it");
    assert_eq!(
        asking.lines(),
        [asks("tcp to 198.51.100.7:443", "tcp:198.51.100.7:443")]
    );

    request.allow();
    asking.settle();
    let sent = sent_to_guest(&asking.guest);
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(sent.iter().all(|segment| segment.syn && !segment.rst));
    assert_eq!(asking.engine.flows.len(), 2);
    let carried = |port| {
        format!(
            "carried tcp from 10.0.2.15:{port} to 198.51.100.7:443: the rule \
             tcp:198.51.100.7:443, allowed during the run, admits it"
        )
    };
    assert_eq!(asking.lines(), [carried(41_000), carried(41_001)]);
}

#[test]
fn a_refused_connection_is_reset_and_not_asked_about_again() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    asking.request().refuse();
    asking.settle();
    let sent = sent_to_guest(&asking.guest);
    assert!(sent.len() == 1 && sent[0].rst, "{sent:?}");
    asking.lines();

    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    asking.assert_nothing_asked();
    let sent = sent_to_guest(&asking.guest);
    assert!(sent.len() == 1 && sent[0].rst, "{sent:?}");
    assert_eq!(
        asking.lines(),
        [
            "refused tcp from 10.0.2.15:41000 to 198.51.100.7:443: the rule \
             tcp:198.51.100.7:443 that would admit it was refused during the run"
        ]
    );
}

/// A guest that gave up on an attempt and makes another from the same port has
/// the new one answered, which is the one its kernel knows.
#[test]
fn the_latest_attempt_of_a_connection_is_the_one_that_goes_on() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    let again = tcp_v4(
        (GUEST, GUEST_PORT),
        (SITE, 443),
        TcpControl::Syn,
        9_000,
        None,
        &[],
    );
    asking.send(&again);
    asking.request().allow();
    asking.settle();
    let flow = &asking.engine.flows[0];
    let handle = flow.handle;
    // Its own sequence number acknowledged establishes it, as the first's
    // would not.
    let syn_ack = &sent_to_guest(&asking.guest)[0];
    let established = tcp_v4(
        (GUEST, GUEST_PORT),
        (SITE, 443),
        TcpControl::None,
        9_001,
        Some(syn_ack.seq.wrapping_add(1)),
        &[],
    );
    asking.send(&established);
    let socket = asking.engine.sockets.get::<tcp_socket::Socket>(handle);
    assert_eq!(socket.state(), tcp_socket::State::Established);
}

#[test]
fn a_datagram_waits_and_reaches_its_peer_once_it_is_allowed() {
    use ferroday_cage_testkit::require;
    let Some(own) = require::routable_v4() else {
        return;
    };
    let peer = UdpSocket::bind((own, 0)).expect("a host socket binds");
    let port = peer.local_addr().expect("an address").port();
    let plan = asking(&[], &[], WINDOW);
    let asked = host_target(Transport::Udp, to(own, port), &plan, None)
        .is_err_and(|refused| refused.ask.is_some());
    if !require::TUN.holds(
        asked,
        format!("the stack always refuses the host's own address {own}"),
    ) {
        return;
    }
    let mut asking = Asking::new(plan);
    let send = |asking: &mut Asking, payload: &[u8]| {
        let udp = datagram(from_guest(40_000), to(own, port), payload);
        asking.send(&ipv4(GUEST, own, IpProtocol::Udp, &udp));
    };
    send(&mut asking, b"first");
    send(&mut asking, b"second");
    let request = asking.request();
    asking.assert_nothing_asked();
    assert_eq!(request.suggested().to_string(), format!("udp:{own}:{port}"));
    let mut received = [0u8; 64];
    peer.set_nonblocking(true).expect("a nonblocking read");
    assert!(peer.recv_from(&mut received).is_err(), "sent ahead of it");

    request.allow();
    asking.settle();
    send(&mut asking, b"third");
    let heard = [(); 2].map(|()| {
        assert_arrived(&peer);
        let (len, _) = recv_retrying(&peer, &mut received).expect("the datagram that arrived");
        received[..len].to_vec()
    });
    assert_eq!(
        heard,
        [&b"first"[..], b"third"],
        "the first is the one kept"
    );
}

/// A refused flow is reported once however many datagrams the guest sends on
/// it, and again where the stack has asked about it since.
#[test]
fn a_datagram_flow_asked_about_again_is_reported_again() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    let other = datagram_from(40_001, to(SITE, 123));
    let sent = datagram_from(40_000, to(SITE, 123));
    let refusals = |asking: &Asking| {
        let lines = asking.lines();
        let refused = lines.iter().filter(|line| line.starts_with("refused"));
        refused.count()
    };
    asking.send(&sent);
    asking.send(&other);
    asking.settle_at(StdInstant::now() + WINDOW);
    assert_eq!(refusals(&asking), 2);
    drop(asking.request());
    asking.settle();

    asking.send(&sent);
    asking.request().refuse();
    asking.settle();
    assert_eq!(refusals(&asking), 1, "the answer to the second request");
    // The answer refuses the other flow too, which was reported refused and has
    // not been asked about since.
    asking.send(&sent);
    asking.send(&other);
    assert_eq!(refusals(&asking), 0);
}

#[test]
fn a_flow_to_a_name_behind_a_local_address_is_asked_about_as_local() {
    let mut asking = Asking::new(asking(&["printer.example"], &[], WINDOW));
    asking
        .upstream
        .set_nonblocking(false)
        .expect("a blocking read");
    let local = Ipv4Addr::new(192, 168, 1, 20);
    resolve(
        &mut asking.engine,
        &asking.upstream,
        "printer.example",
        local,
    );
    asking.send(&syn_from(GUEST_PORT, to(local, 631)));
    let request = asking.request();
    assert_eq!(
        request.destination().to_string(),
        "tcp to 192.168.1.20:631 (printer.example), a local address"
    );
    assert_eq!(request.suggested().to_string(), "tcp:192.168.1.20:631");
}

#[test]
fn what_nobody_answers_is_refused_in_time_and_asked_about_again() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    let start = StdInstant::now();
    asking.ask(5353, "new.example", 1);
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    let (name, flow) = (asking.request(), asking.request());
    asking.lines();
    asking.settle_at(start + WINDOW / 2);
    assert_eq!(asking.lines(), [""; 0], "ended ahead of its time");
    let timeout = asking.engine.poll_timeout().expect("the pump wakes for it");
    assert!(timeout <= Duration::from_secs(120), "{timeout:?}");

    // Both are over once the later one's time is up, and not a moment past it.
    let now = StdInstant::now();
    let requests = asking.engine.requests.as_ref().expect("the stack asks");
    let first = now + requests.next_deadline(now).expect("they are open");
    asking.engine.settle_requests(first);
    let requests = asking.engine.requests.as_ref().expect("the stack asks");
    let left = requests.next_deadline(first).expect("one is open");
    assert!(!left.is_zero(), "a request outlived its time");
    asking.settle_at(first + left);
    let late = "no rule admits it, and no answer about it came in time";
    assert_eq!(
        asking.lines(),
        [
            format!("refused the A question for new.example from 10.0.2.15:5353: {late}"),
            format!("refused tcp from 10.0.2.15:41000 to 198.51.100.7:443: {late}"),
        ]
    );
    // The guest's end is read once for both kinds, so the reset is what is
    // looked for.
    let sent = sent_to_guest(&asking.guest);
    assert!(sent.len() == 1 && sent[0].rst, "{sent:?}");

    // Dropped late, the first says nothing, and the next attempt is asked about.
    drop(name);
    asking.settle();
    asking.ask(5354, "new.example", 1);
    let again = asking.request();
    assert_eq!(again.suggested().to_string(), "new.example");

    // Answered late, the second counts for the attempt after it.
    flow.allow();
    asking.settle();
    asking.send(&syn_from(GUEST_PORT + 1, to(SITE, 443)));
    asking.assert_nothing_asked();
    assert_eq!(asking.engine.flows.len(), 1);
}

/// A late answer settles the request that a later attempt made for the same
/// rule, too.
#[test]
fn a_late_answer_settles_the_request_asked_since() {
    for allowed in [true, false] {
        let mut asking = Asking::new(asking(&[], &[], WINDOW));
        asking.ask(5353, "new.example", 1);
        let first = asking.request();
        asking.settle_at(StdInstant::now() + WINDOW);
        let _ = datagrams_to_guest(&asking.guest);
        asking.ask(5354, "new.example", 1);
        let second = asking.request();
        match allowed {
            true => first.allow(),
            false => first.refuse(),
        }
        asking.settle();
        asking.assert_upstream_heard(usize::from(allowed));
        let sent = datagrams_to_guest(&asking.guest);
        assert_eq!(sent.len(), usize::from(!allowed));
        // Settled, it has nothing left to refuse as it drops.
        drop(second);
        asking.settle();
        asking.ask(5355, "new.example", 1);
        asking.assert_nothing_asked();
        asking.assert_upstream_heard(usize::from(allowed));
    }
}

#[test]
fn a_dropped_request_is_refused() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    asking.ask(5353, "new.example", 1);
    drop(asking.request());
    asking.settle();
    assert_eq!(rcodes(&datagrams_to_guest(&asking.guest)), [NXDOMAIN]);
    asking.ask(5354, "new.example", 1);
    asking.assert_nothing_asked();
    asking.assert_upstream_heard(0);
}

#[test]
fn a_stack_nobody_listens_to_refuses_at_once() {
    let mut asking = Asking::new(asking(&["known.example"], &[], WINDOW));
    asking.ask(5353, "untaken.example", 1);
    asking.ask(5354, "taken.example", 1);
    // One is still in the queue, and drops with it.
    let _untaken_then = asking.request();
    asking.requests = None;
    asking.settle();
    asking.lines();
    for (port, name) in [(5355, "new.example"), (5356, "other.example")] {
        asking.ask(port, name, 1);
        assert_eq!(
            asking.lines(),
            [format!(
                "refused the A question for {name} from 10.0.2.15:{port}: no allow rule admits it"
            )]
        );
    }
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    let sent = sent_to_guest(&asking.guest);
    assert!(sent.iter().any(|segment| segment.rst), "{sent:?}");
    // What the rules admit goes on.
    asking.ask(5357, "known.example", 1);
    asking.assert_upstream_heard(1);
}

#[test]
fn a_broader_rule_goes_past_what_was_asked_and_settles_the_rest() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    for (port, name) in [
        (5353, "a.example.com"),
        (5354, "b.example.com"),
        (5355, "c.example.net"),
    ] {
        asking.ask(port, name, 1);
    }
    let mut first = asking.request();
    let second = asking.request();
    let _third = asking.request();
    let refused = first
        .allow_rule("*".parse().unwrap())
        .expect_err("a rule over every name is refused");
    assert!(refused.to_string().contains("nearly every"), "{refused}");
    first
        .allow_rule("*.example.com".parse().unwrap())
        .expect("the request is still to be answered");
    // Neither the answered request nor the one its answer settles refuses
    // anything as it drops.
    drop(first);
    drop(second);
    asking.settle();
    asking.assert_upstream_heard(2);
    asking.ask(5356, "b.example.com", 28);
    asking.assert_upstream_heard(1);
}

#[test]
fn a_rule_that_does_not_match_leaves_what_was_asked_about_refused() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    asking.ask(5353, "new.example", 1);
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    for mut request in [asking.request(), asking.request()] {
        request
            .allow_rule("other.example".parse().unwrap())
            .expect("a rule the stack can use");
    }
    asking.lines();
    asking.settle();
    let refused = asking.lines();
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert!(
        refused[0].ends_with("no allow rule admits it"),
        "{refused:?}"
    );
    asking.assert_nothing_asked();
    asking.ask(5354, "new.example", 1);
    asking.request().allow();
}

#[test]
fn a_name_rule_answers_nothing_where_the_nameserver_is_off() {
    let plan = NetStack::builder()
        .nameserver(false)
        .ask(WINDOW)
        .build()
        .expect("a stack without a nameserver")
        .plan;
    let mut asking = Asking::new(plan);
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    let mut request = asking.request();
    let refused = request
        .allow_rule("new.example".parse().unwrap())
        .expect_err("a name rule would admit nothing");
    assert!(refused.to_string().contains("nameserver"), "{refused}");
    request.allow();
    asking.settle();
    assert_eq!(asking.engine.flows.len(), 1);
}

/// The refusal of what the stack has no room to ask about.
const TOO_MANY: &str = "no rule admits it, and too many others wait for an answer";

#[test]
fn a_request_past_the_bound_is_not_made_and_the_rest_goes_on() {
    let mut asking = Asking::new(asking(&["known.example"], &[], WINDOW));
    let port = |index: usize| 5_000 + u16::try_from(index).unwrap();
    for index in 0..MAX_OPEN {
        asking.ask(port(index), &format!("n{index}.example"), 1);
    }
    let mut taken: Vec<_> = (0..MAX_OPEN).map(|_| asking.request()).collect();
    asking.lines();
    asking.ask(port(MAX_OPEN), "past.example", 1);
    asking.send(&syn_from(GUEST_PORT, to(SITE, 443)));
    asking.assert_nothing_asked();
    let refused = asking.lines();
    assert_eq!(refused.len(), 2, "{refused:?}");
    assert!(
        refused.iter().all(|line| line.ends_with(TOO_MANY)),
        "{refused:?}"
    );

    // One of a name already asked about waits with it, and an allowed name goes.
    asking.ask(6_000, "n0.example", 28);
    asking.ask(6_001, "known.example", 1);
    asking.assert_upstream_heard(1);
    taken.remove(0).allow();
    asking.settle();
    asking.assert_upstream_heard(2);
    asking.ask(6_002, "past.example", 1);
    assert_eq!(asking.request().suggested().to_string(), "past.example");
}

/// A caller that takes no request leaves them in the queue past their time, and
/// the stack then makes no more.
#[test]
fn requests_nobody_takes_are_bounded_as_the_open_ones_are() {
    let mut asking = Asking::new(asking(&[], &[], Duration::ZERO));
    let requests = format!("{:?}", asking.requests);
    assert_eq!(requests, "Some(NetStackRequests { .. })");
    for index in 0..MAX_OPEN + 2 {
        let port = 5_000 + u16::try_from(index).unwrap();
        asking.ask(port, &format!("n{index}.example"), 1);
        asking.settle();
    }
    let lines = asking.lines();
    let (refused, unanswered): (Vec<&String>, Vec<&String>) = lines
        .iter()
        .filter(|line| line.starts_with("refused"))
        .partition(|line| line.ends_with(TOO_MANY));
    assert_eq!(refused.len(), 2);
    assert_eq!(unanswered.len(), MAX_OPEN);
    // Room again once one is taken.
    drop(asking.request());
    asking.settle();
    asking.lines();
    asking.ask(6_000, "new.example", 1);
    assert_eq!(asking.lines(), [asks("new.example", "new.example")]);
}

#[test]
fn questions_past_the_bound_are_refused_and_the_held_ones_wait_on() {
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    for index in 0..=nameserver::MAX_HELD {
        asking.ask(5_000 + u16::try_from(index).unwrap(), "new.example", 1);
    }
    let lines = asking.lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].ends_with(TOO_MANY), "{lines:?}");
    assert_eq!(rcodes(&datagrams_to_guest(&asking.guest)), [NXDOMAIN]);
    // A held one sent again is held already.
    asking.ask(5_000, "new.example", 1);
    assert_eq!(asking.lines(), [""; 0]);
    asking.request().allow();
    asking.settle();
    asking.assert_upstream_heard(nameserver::MAX_HELD);
}

#[test]
fn frames_past_the_bound_are_refused_and_the_held_ones_wait_on() {
    use super::super::asking::MAX_HELD;
    let mut asking = Asking::new(asking(&[], &[], WINDOW));
    for index in 0..=MAX_HELD {
        let port = 30_000 + u16::try_from(index).unwrap();
        asking.send(&syn_from(port, to(SITE, 443)));
    }
    let lines = asking.lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].ends_with(TOO_MANY), "{lines:?}");
    let sent = sent_to_guest(&asking.guest);
    assert!(sent.len() == 1 && sent[0].rst, "{sent:?}");
    // A held one sent again is held already.
    asking.send(&syn_from(30_000, to(SITE, 443)));
    assert_eq!(asking.lines(), [""; 0]);
    asking.request().allow();
    asking.settle();
    assert_eq!(asking.engine.flows.len(), MAX_HELD);
}

/// A flow the stack has no room to carry is refused without being asked about,
/// since an answer would not make any.
#[test]
fn a_flow_past_the_stacks_budget_is_not_asked_about() {
    let mut asking = Asking::new(asking(&["198.51.100.0/24"], &[], WINDOW));
    for index in 0..tcp::MAX_FLOWS {
        let port = 30_000 + u16::try_from(index).unwrap();
        asking.engine.ingest_copy(&syn_from(port, to(SITE, 443)));
    }
    asking.turn();
    assert_eq!(asking.engine.flows.len(), tcp::MAX_FLOWS);
    asking.send(&syn_from(
        GUEST_PORT,
        to(Ipv4Addr::new(203, 0, 113, 9), 443),
    ));
    asking.assert_nothing_asked();
    let lines = asking.lines();
    let last = lines.last().expect("the refusal is reported");
    assert!(last.ends_with("as it holds at once"), "{last}");
}

/// The pump sleeps while a request waits, and wakes for its answer and for the
/// end of its time.
#[test]
fn the_pump_wakes_for_an_answer_and_for_the_end_of_a_requests_time() {
    let answered_within = |window, answer: fn(NetStackRequest)| {
        let plan = asking(&[], &[], window);
        let (asked, requests) = Requests::new(window, plan.nameserver).expect("an eventfd");
        let driven = Driven::start_asking(plan, Vec::new(), Some(asked));
        driven.send(&resolve_gateway());
        driven.send(&syn_from(GUEST_PORT, to(SITE, 443)));
        let request = requests
            .recv_timeout(Duration::from_secs(5))
            .expect("the stack asks");
        let ticks = driven.ticks_over(Duration::from_millis(300));
        assert!(ticks <= IDLE_TICKS, "the pump spun for {ticks} ticks");
        answer(request);
        let deadline = StdInstant::now() + Duration::from_secs(5);
        loop {
            assert!(
                ferroday_cage_testkit::fd::readable_by(&driven.guest, deadline),
                "the guest never heard of the answer"
            );
            if let Some(sent) = sent_to_guest(&driven.guest).pop() {
                let ticks = driven.ticks_over(Duration::from_millis(300));
                assert!(ticks <= IDLE_TICKS, "an answer taken left {ticks} ticks");
                return sent;
            }
        }
    };
    assert!(answered_within(WINDOW, NetStackRequest::allow).syn);
    assert!(answered_within(WINDOW, NetStackRequest::refuse).rst);
    let ended = answered_within(Duration::from_millis(600), |request| {
        // Kept, so that the time is what ends it.
        std::mem::forget(request);
    });
    assert!(ended.rst);
}

#[test]
fn a_stack_that_asks_forwards_nothing_it_would_ask_about() {
    let stack = NetStack::builder()
        .allow("192.0.2.0/24".parse().unwrap())
        .ask(WINDOW)
        .build()
        .expect("the rules build");
    let forwards = |to: &str| stack.forwards(Transport::Tcp, to.parse().unwrap());
    assert!(forwards("192.0.2.7:443"));
    assert!(!forwards("198.51.100.7:443"));
    let asks_alone = NetStack::builder().ask(WINDOW).build().expect("it builds");
    assert!(!asks_alone.forwards(Transport::Tcp, "192.0.2.7:443".parse().unwrap()));
}
