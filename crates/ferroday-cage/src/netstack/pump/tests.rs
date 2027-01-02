mod asking;
mod endings;
mod held;
mod ingest;
mod names;
mod poll;
mod published;
mod quic;
mod reports;
mod servers;

use std::net::Ipv4Addr;
use std::sync::Arc;

use smoltcp::wire::IpAddress;

use super::super::NetStack;
use super::super::report::FlowAdmission;
use super::super::server_name::Host;
use super::*;
use crate::poll::Stop;

// -- The pump driven over a socket pair ----------------------------------
//
// A sequenced-packet socket pair stands in for the tap: each write is one
// frame, as a tap's is. The test holds the guest's end and writes the
// guest's frames into it, so the policy the pump applies to what arrives
// there is testable without a tap device or a sandbox.

use rustix::net::{AddressFamily, SocketType};
use smoltcp::wire::{
    ArpOperation, EthernetFrame, EthernetProtocol, Icmpv6Message, Icmpv6Packet, IpProtocol,
    Ipv4Packet, Ipv6Packet, TcpControl, TcpPacket, UdpPacket,
};
use std::net::{Ipv6Addr as StdIpv6Addr, SocketAddr as StdSocketAddr, TcpListener, UdpSocket};

use super::super::builder::fixture::ruled;
use super::super::frames::{
    GUEST, GUEST_WINDOW, arp, datagram, icmpv6, ipv4, ipv6, segment, solicitation,
};
use super::super::plan::Publication;
use super::super::policy::Hold;
use super::super::sniff::classify;
use super::super::{PumpExit, listen};
use crate::reports::Reports;
use ferroday_cage_testkit::dns;

/// The gateway's IPv4 address under the default plan.
const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

/// A UDP datagram in an IPv4 frame.
fn udp_v4(src: Ipv4Addr, dst: Ipv4Addr, port: u16, payload: &[u8]) -> Vec<u8> {
    let udp = datagram(
        IpEndpoint::new(src.into(), 40_000),
        IpEndpoint::new(dst.into(), port),
        payload,
    );
    ipv4(src, dst, IpProtocol::Udp, &udp)
}

/// The port the guest's connections leave from.
const GUEST_PORT: u16 = 41_000;

/// The sequence number the guest's connection-opening segment carries.
const GUEST_ISN: u32 = 7;

/// A TCP segment from [`GUEST_PORT`] on `src` to `port` on `dst`, in an
/// IPv4 frame.
fn segment_v4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    port: u16,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    tcp_v4((src, GUEST_PORT), (dst, port), control, seq, ack, payload)
}

/// A TCP segment from `src` to `dst`, address and port, in an IPv4 frame.
fn tcp_v4(
    (src, src_port): (Ipv4Addr, u16),
    (dst, dst_port): (Ipv4Addr, u16),
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    let segment = segment(
        IpEndpoint::new(src.into(), src_port),
        IpEndpoint::new(dst.into(), dst_port),
        control,
        seq,
        ack,
        payload,
    );
    ipv4(src, dst, IpProtocol::Tcp, &segment)
}

/// A connection-opening segment in an IPv4 frame.
fn syn_v4(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Vec<u8> {
    segment_v4(src, dst, port, TcpControl::Syn, GUEST_ISN, None, &[])
}

/// One end of a sequenced-packet pair for the engine, as its tap, and the
/// guest's end for the test.
fn tap_pair() -> (Tap, OwnedFd) {
    let (tap, guest) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )
    .expect("a socket pair stands in for the tap");
    (Tap::new(tap, None), guest)
}

/// An engine over `tap`, for a test that drives it on its own thread. Its
/// reports go nowhere.
fn engine(tap: Tap, plan: Plan, listeners: Vec<Listener>) -> Engine {
    reporting_engine(tap, plan, listeners).0
}

/// An engine over `tap`, and the receiving end of its reports.
fn reporting_engine(
    tap: Tap,
    plan: Plan,
    listeners: Vec<Listener>,
) -> (Engine, Reports<NetStackReport>) {
    let (reporter, reports) = Reporter::new().expect("a report queue");
    match Engine::new(tap, plan, listeners, None, reporter, None) {
        Ok(engine) => (engine, reports),
        Err(_) => panic!("the engine could not gather entropy"),
    }
}

/// A pump running on a thread of its own over a socket pair.
struct Driven {
    /// The guest's end of the pair.
    guest: OwnedFd,
    /// What stops the pump, which dropping the harness sends.
    stop: Stop,
    /// The pump's thread.
    pump: Option<std::thread::JoinHandle<PumpExit>>,
    /// The pump thread's id, for its processor time.
    tid: i32,
}

impl Driven {
    fn start(plan: Plan, listeners: Vec<Listener>) -> Driven {
        Driven::start_asking(plan, listeners, None)
    }

    /// As [`start`](Self::start), the pump making its requests through
    /// `requests`.
    fn start_asking(plan: Plan, listeners: Vec<Listener>, requests: Option<Requests>) -> Driven {
        let (tap, guest) = tap_pair();
        let (stop, polled) = Stop::new().expect("an eventfd");
        let (tid_send, tid_receive) = std::sync::mpsc::channel();
        let pump = std::thread::spawn(move || {
            let _ = tid_send.send(rustix::thread::gettid().as_raw_nonzero().get());
            run(
                tap,
                polled,
                plan,
                listeners,
                None,
                Reporter::new().expect("a report queue").0,
                requests,
            )
        });
        let tid = tid_receive.recv().expect("the pump thread reports its id");
        Driven {
            guest,
            stop,
            pump: Some(pump),
            tid,
        }
    }

    /// Sends one frame as the guest.
    fn send(&self, frame: &[u8]) {
        rustix::io::write(&self.guest, frame).expect("the pump's end takes the frame");
    }

    /// The processor time the pump's thread has used, in clock ticks.
    fn ticks(&self) -> u64 {
        ferroday_cage_testkit::process::thread_ticks(self.tid)
    }

    /// How many ticks the pump's thread uses over `window`.
    fn ticks_over(&self, window: Duration) -> u64 {
        let before = self.ticks();
        std::thread::sleep(window);
        self.ticks() - before
    }
}

impl Drop for Driven {
    /// Stops the pump and holds it to a clean exit: a pump that ended on
    /// its own, on a broken invariant among other causes, fails the test
    /// that drove it, which would otherwise not notice.
    fn drop(&mut self) {
        self.stop.send();
        let Some(pump) = self.pump.take() else {
            return;
        };
        let exit = pump.join();
        if std::thread::panicking() {
            return;
        }
        match exit {
            Ok(PumpExit::Clean) => {}
            Ok(PumpExit::Failed { op, source }) => {
                panic!("the pump failed {op} before it was stopped: {source:?}")
            }
            // The panic hook has already reported it, on the pump's thread.
            Ok(PumpExit::Panicked) | Err(_) => {
                panic!("the pump panicked before it was stopped")
            }
        }
    }
}

/// A pump that sleeps between events uses next to no processor time; one
/// that spins uses a tick every hundredth of a second it is scheduled.
/// The window is one second, so a spinning pump shows close to a hundred
/// and this bound leaves a sleeping one wide margin.
const IDLE_TICKS: u64 = 20;

/// The plan with the gateway's `port` mapped onto host loopback.
fn mapping(port: u16) -> Plan {
    NetStack::builder()
        .host_loopback_port(port)
        .build()
        .expect("a valid configuration")
        .plan
}

impl Engine {
    /// Whether ingestion hands the interface the frame `sniff` was read from.
    fn passes(&mut self, sniff: Sniff) -> bool {
        self.consider(sniff) == Fate::Passed
    }

    /// Ingests `frame` as though it had been read off the tap.
    fn ingest_copy(&mut self, frame: &[u8]) {
        let frame = self.device.copy_of(frame);
        self.ingest(frame);
    }
}

/// Hands `frame` to the engine's interface as ingestion would once
/// `consider` let it through, and lets the interface and the flows act on
/// it.
fn deliver(engine: &mut Engine, frame: &[u8]) {
    let queued = engine.device.copy_of(frame);
    engine.device.enqueue(queued);
    engine.poll_interface();
    engine.service();
}

/// Receives one datagram, retrying a read a signal interrupted: the test
/// binary's other tests deliver signals to this process, and a read with a
/// timeout is not restarted after a handler runs.
fn recv_retrying(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> std::io::Result<(usize, std::net::SocketAddr)> {
    loop {
        match socket.recv_from(buffer) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Polls the engine's descriptors once and records what each reported, as an
/// iteration of the pump begins. A stop sent ahead of the poll makes it return
/// at once, with what is ready by then.
fn poll_once(engine: &mut Engine) {
    let (stop, polled) = Stop::new().expect("an eventfd");
    stop.send();
    assert!(
        matches!(
            engine.wait(Some(&polled), None),
            Ok(Some(Woken { stop: true, .. }))
        ),
        "the stop wakes the poll"
    );
}

/// Services the engine's flows and has the interface send what came of it, as
/// each round of an iteration does, and returns the UDP datagrams the guest
/// received.
fn round(engine: &mut Engine, guest: &OwnedFd) -> Vec<Vec<u8>> {
    engine.service();
    engine.poll_interface();
    datagrams_to_guest(guest)
}

/// A host UDP socket on the loopback for a flow to reach, with its port.
fn udp_peer() -> (UdpSocket, u16) {
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a host socket binds");
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let port = peer.local_addr().expect("an address").port();
    (peer, port)
}

/// Holds that something arrives at `host` to be read.
fn assert_arrived(host: impl std::os::fd::AsFd) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    assert!(
        ferroday_cage_testkit::fd::readable_by(host, deadline),
        "nothing arrived at the host socket"
    );
}

/// Holds that the host connect of `flow` concludes, which the loopback can
/// bring about after the call that started it, and has the flow told, as poll
/// would report it.
fn assert_connected(flow: &mut TcpFlow) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let host = flow.host().expect("the flow holds its host socket");
    assert!(
        ferroday_cage_testkit::fd::writable_by(host, deadline),
        "the host connect never concluded"
    );
    flow.events = PollFlags::OUT;
}

/// Waits until `count` connections wait at `address` to be accepted, since a
/// connect over the loopback can return ahead of that.
fn assert_waiting(address: StdSocketAddr, count: usize) {
    ferroday_cage_testkit::wait::until(
        Duration::from_secs(5),
        "the connections never reached the listener",
        || ferroday_cage_testkit::net::waiting_connections(address) == count,
    );
}

/// Has the host refuse the next datagram `host` sends `peer`, sends one, and
/// waits until the refusal has reached `host`.
///
/// Connecting `peer` elsewhere leaves nothing on its port that takes a datagram
/// from `host`. Closing it would not, where a process another test forked
/// meanwhile holds a copy of it.
fn refuse_next(peer: &UdpSocket, host: &OwnedFd) {
    peer.connect((Ipv4Addr::LOCALHOST, UNMAPPED))
        .expect("the peer turns elsewhere");
    rustix::net::send(host, b"refused", rustix::net::SendFlags::NOSIGNAL).expect("a send");
    assert_arrived(host);
}

/// One TCP segment the stack sent the guest, as much of it as the tests
/// read.
#[derive(Debug)]
struct Sent {
    syn: bool,
    rst: bool,
    fin: bool,
    seq: u32,
    /// The payload's bytes.
    data: Vec<u8>,
}

/// The TCP segments the stack has written to the guest's end of the pair
/// since the last call, in order. Every other frame, an ARP reply say, is
/// passed over.
fn sent_to_guest(guest: &OwnedFd) -> Vec<Sent> {
    let mut sent = Vec::new();
    let mut frame = [0u8; 2048];
    loop {
        let read = match rustix::io::read(guest, &mut frame) {
            Ok(read) => read,
            Err(Errno::AGAIN) => return sent,
            Err(errno) => panic!("the guest's end failed: {errno}"),
        };
        let Ok(ethernet) = EthernetFrame::new_checked(&frame[..read]) else {
            continue;
        };
        if ethernet.ethertype() != EthernetProtocol::Ipv4 {
            continue;
        }
        let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else {
            continue;
        };
        if ip.next_header() != IpProtocol::Tcp {
            continue;
        }
        let Ok(tcp) = TcpPacket::new_checked(ip.payload()) else {
            continue;
        };
        sent.push(Sent {
            syn: tcp.syn(),
            rst: tcp.rst(),
            fin: tcp.fin(),
            seq: u32::from_ne_bytes(tcp.seq_number().0.to_ne_bytes()),
            data: tcp.payload().to_vec(),
        });
    }
}

/// An ARP request from the guest for the gateway's hardware address, which
/// is how the stack learns the guest's own: a guest resolves its gateway
/// before it sends anything through it.
fn resolve_gateway() -> Vec<u8> {
    arp(ArpOperation::Request, GATEWAY)
}

/// Hands `frame` to the engine as ingestion does: classified first, so a
/// connection attempt gets its flow, then delivered.
fn guest_sends(engine: &mut Engine, frame: &[u8]) {
    assert!(
        engine.passes(classify(frame)),
        "the stack withheld the guest's frame"
    );
    deliver(engine, frame);
}

/// The guest's end of a TCP connection, which a test plays: the connection's two
/// ends, and the sequence number the next byte of each side carries.
struct GuestPeer {
    /// The guest's end, address and port.
    at: (Ipv4Addr, u16),
    /// The stack's end, address and port.
    stack_at: (Ipv4Addr, u16),
    /// The sequence number the guest's next byte carries.
    next: u32,
    /// The sequence number the stack's next byte to the guest carries.
    stack_next: u32,
}

impl GuestPeer {
    /// Connects from the guest's `guest_port` to `destination`: the attempt, the
    /// stack's answer to it, and the guest's acknowledgement of that.
    fn connects(
        engine: &mut Engine,
        guest: &OwnedFd,
        guest_port: u16,
        destination: IpEndpoint,
    ) -> GuestPeer {
        let IpAddress::Ipv4(address) = destination.addr else {
            panic!("an IPv4 destination");
        };
        guest_sends(engine, &syn_from(guest_port, destination));
        let sent = sent_to_guest(guest);
        let syn_ack = sent
            .iter()
            .find(|segment| segment.syn)
            .unwrap_or_else(|| panic!("the stack never answered the guest's SYN: {sent:?}"));
        let mut peer = GuestPeer {
            at: (GUEST, guest_port),
            stack_at: (address, destination.port),
            next: GUEST_ISN + 1,
            stack_next: syn_ack.seq.wrapping_add(1),
        };
        peer.sends(engine, TcpControl::None, &[]);
        peer
    }

    /// Sends one segment, acknowledging everything the stack has sent, and
    /// advances the guest's sequence past it.
    fn sends(&mut self, engine: &mut Engine, control: TcpControl, payload: &[u8]) {
        let (next, ack) = (self.next, Some(self.stack_next));
        guest_sends(
            engine,
            &tcp_v4(self.at, self.stack_at, control, next, ack, payload),
        );
        let flags = u32::from(matches!(control, TcpControl::Syn | TcpControl::Fin));
        self.next = next.wrapping_add(length_of(payload) + flags);
    }

    /// Takes `sent`, segments the stack sent the guest, which advances the
    /// stack's sequence past them.
    fn takes(&mut self, sent: &[Sent]) {
        for segment in sent {
            let end = segment
                .seq
                .wrapping_add(length_of(&segment.data) + u32::from(segment.fin));
            if end.wrapping_sub(self.stack_next) < u32::MAX / 2 {
                self.stack_next = end;
            }
        }
    }
}

/// The length of a segment's `payload`, as sequence numbers count it.
fn length_of(payload: &[u8]) -> u32 {
    u32::try_from(payload.len()).expect("a segment's payload fits")
}

// -- Reports -------------------------------------------------------------

/// Every report the engine has queued so far.
fn reported(reports: &Reports<NetStackReport>) -> Vec<NetStackReport> {
    std::iter::from_fn(|| reports.try_recv().ok()).collect()
}

/// The guest's IPv4 endpoint on `port`.
fn from_guest(port: u16) -> IpEndpoint {
    IpEndpoint::new(GUEST.into(), port)
}

/// An IPv4 endpoint.
fn to(address: Ipv4Addr, port: u16) -> IpEndpoint {
    IpEndpoint::new(address.into(), port)
}

/// A connection-opening segment from the guest's `guest_port` to
/// `destination`.
fn syn_from(guest_port: u16, destination: IpEndpoint) -> Vec<u8> {
    let IpAddress::Ipv4(address) = destination.addr else {
        panic!("an IPv4 destination");
    };
    tcp_v4(
        (GUEST, guest_port),
        (address, destination.port),
        TcpControl::Syn,
        GUEST_ISN,
        None,
        &[],
    )
}

/// A datagram from the guest's `guest_port` to `destination`.
fn datagram_from(guest_port: u16, destination: IpEndpoint) -> Vec<u8> {
    let IpAddress::Ipv4(address) = destination.addr else {
        panic!("an IPv4 destination");
    };
    let udp = datagram(from_guest(guest_port), destination, b"datagram");
    ipv4(GUEST, address, IpProtocol::Udp, &udp)
}

/// The gateway's port 9, which no test maps to the host's loopback.
const UNMAPPED: u16 = 9;

/// Hands `frame` to the engine as ingestion does, classified and then
/// queued, without the interface poll that follows a batch.
fn queue(engine: &mut Engine, frame: &[u8]) {
    assert!(
        engine.passes(classify(frame)),
        "the stack withheld the guest's frame"
    );
    let queued = engine.device.copy_of(frame);
    engine.device.enqueue(queued);
}

// -- Names ----------------------------------------------------------------

/// The stack's nameserver under the default plan.
const NAMESERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// The guest's query `query`, from its `guest_port` to the nameserver, as
/// a frame.
fn query_frame(guest_port: u16, query: &[u8]) -> Vec<u8> {
    let udp = datagram(from_guest(guest_port), to(NAMESERVER, 53), query);
    ipv4(GUEST, NAMESERVER, IpProtocol::Udp, &udp)
}

/// An engine over `tap` whose nameserver asks `upstream`, and the
/// receiving end of its reports.
fn naming_engine(
    tap: Tap,
    plan: Plan,
    upstream: StdSocketAddr,
) -> (Engine, Reports<NetStackReport>) {
    let (reporter, reports) = Reporter::new().expect("a report queue");
    match Engine::new(tap, plan, Vec::new(), Some(upstream), reporter, None) {
        Ok(engine) => (engine, reports),
        Err(_) => panic!("the engine could not gather entropy"),
    }
}

/// The payloads of the UDP datagrams the engine has sent the guest.
fn datagrams_to_guest(guest: &OwnedFd) -> Vec<Vec<u8>> {
    let mut sent = Vec::new();
    let mut frame = [0u8; 2048];
    while let Ok(read) = rustix::io::read(guest, &mut frame) {
        let Ok(ethernet) = EthernetFrame::new_checked(&frame[..read]) else {
            continue;
        };
        let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else {
            continue;
        };
        if ethernet.ethertype() == EthernetProtocol::Ipv4
            && ip.next_header() == IpProtocol::Udp
            && let Ok(udp) = UdpPacket::new_checked(ip.payload())
        {
            sent.push(udp.payload().to_vec());
        }
    }
    sent
}

/// Has the guest ask `name` through `engine`, and the test's `upstream`
/// answer it with `address`, then serves the engine until the answer is
/// pinned.
fn resolve(engine: &mut Engine, upstream: &UdpSocket, name: &str, address: Ipv4Addr) {
    resolve_by(engine, upstream, name, None, address);
}

/// As [`resolve`], the answer giving `name` as an alias of `alias`, where that
/// is given, and `address` as that name's.
fn resolve_by(
    engine: &mut Engine,
    upstream: &UdpSocket,
    name: &str,
    alias: Option<&str>,
    address: Ipv4Addr,
) {
    let query = dns::query(0x4242, name, 1);
    let frame = query_frame(5353, &query);
    assert!(engine.passes(classify(&frame)));
    deliver(engine, &frame);
    let mut asked = [0u8; 512];
    upstream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a read timeout");
    let (len, from) = upstream
        .recv_from(&mut asked)
        .expect("the query went upstream");
    assert_eq!(
        asked[2..len],
        query[2..],
        "relayed as the guest sent it, under an id of the stack's"
    );
    // The answer is to what went upstream, as the upstream's always is.
    let mut answer = asked[..len].to_vec();
    answer[2] |= 0x80;
    answer[3] = 0x80;
    answer[7] = 1;
    // The name the address is given for: the question's, or the target of the
    // alias record, whose data is the name a query for it asks about.
    let mut owner = 12;
    if let Some(alias) = alias {
        let asked = dns::query(0, alias, 5);
        let target = &asked[12..asked.len() - 4];
        answer[7] = 2;
        answer.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 1, 0]);
        answer.push(u8::try_from(target.len()).expect("a name's length"));
        owner = u8::try_from(answer.len()).expect("a short answer");
        answer.extend_from_slice(target);
    }
    answer.extend_from_slice(&[0xc0, owner, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
    answer.extend_from_slice(&address.octets());
    upstream
        .send_to(&answer, from)
        .expect("the answer goes back");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while engine
        .pins()
        .is_none_or(|pins| pins.names(address.into()).next().is_none())
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the answer was pinned"
        );
        std::thread::sleep(Duration::from_millis(5));
        poll_once(engine);
        engine.service();
    }
}

/// The payload bytes of `sent`, in order.
fn payload_of(sent: &[Sent]) -> Vec<u8> {
    sent.iter()
        .flat_map(|segment| segment.data.iter().copied())
        .collect()
}

/// How long `engine`'s one flow has until its next deadline.
fn deadline(engine: &Engine, now: std::time::Instant) -> Option<Duration> {
    let flow = &engine.flows[0];
    flow.deadline_in(engine.sockets.get(flow.handle), now)
}
