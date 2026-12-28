//! The pump: the event loop that serves one attachment.
//!
//! One thread owns everything: the tap descriptor, the smoltcp interface
//! that terminates the guest's flows, and the host sockets those flows are
//! forwarded onto. Each iteration sleeps in a single `poll` over the eventfd
//! a [`Stop`](crate::poll::Stop) writes to, the tap, and the host sockets
//! that currently want attention, then ingests tap frames, lets the interface
//! process them, and services the flows until nothing moves — bounded, so a
//! busy connection cannot starve the loop.
//!
//! Ingestion classifies every frame before queueing it for the interface
//! ([`sniff`](super::sniff)): a TCP connection attempt admitted by [`host_target`]
//! creates its listening socket and starts its host connect first, so the
//! interface's processing of that same segment finds the listener already
//! in place. A refused or unadmitted attempt creates nothing, and the
//! interface answers it with a reset.
//!
//! Each decision is reported through the engine's [`Reporter`]: a TCP attempt
//! where ingestion decides it, a refused UDP datagram there too, a carried UDP
//! flow where a service pass opens it, and a question where the nameserver
//! takes it. A flow is decided by its address and by the names the nameserver
//! resolved to it ([`Pins`]). Under name rules what the guest sends on a TCP
//! flow is decided too, by each server it asks for, where a service pass reads
//! it ([`TcpFlow::service`]), and a refusal there is reported where the pass or
//! a deadline takes it. A server the rules admit is reported there too, and
//! where the plan asks for it ([`Plan::report_servers`]) so is each server a
//! flow asks for that no rule holds.
//!
//! Where the stack asks its caller before it refuses a destination, a flow's
//! first frame, or a question, waits for the answer
//! ([`requests`](super::requests)) and the pump goes on serving the rest. The
//! answers wake it as its sockets do.
//!
//! The interface owns the gateway addresses, answers ARP, neighbor
//! discovery, and ICMP echo for them itself, and accepts any destination
//! (`any_ip`) so the sniffed listeners see segments addressed to the wider
//! world. `any_ip` is a receive rule, and holding it to that is ingestion's
//! second job: smoltcp's own `any_ip` also makes the interface answer
//! address resolution and ICMP echo for every address, since the check both
//! answers run is the same "is this addressed to us" the switch overrides.
//! So an ARP request, a neighbor solicitation, or an echo request naming an
//! address the interface does not hold is dropped before the interface sees it
//! ([`Engine::holds`]), and two properties follow. An address on the guest's
//! own subnet other than the gateway is on-link as far as the guest is
//! concerned, so the guest asks for its hardware address, nothing replies, and
//! no segment for it ever reaches the stack — which is why that refusal alone
//! is not a reset, see [`host_target`]. And the interface answers an echo
//! request only for the gateway, rather than in the name of whatever the
//! request named. A sandboxed command cannot send one in the first place: it
//! holds no capability over its network namespace, which `ping` needs.
//!
//! A published port runs the other way. Its host listener sits in the same
//! poll, and each connection it accepts becomes a flow whose guest-facing
//! socket *connects* to the guest, from the gateway address and a port of the
//! stack's choosing, where an outbound flow's socket listens. From there the
//! two kinds are one: the same splice, the same half-closes, and the same
//! deadlines. They differ only in the budget they count against,
//! [`MAX_PUBLISHED_FLOWS`](tcp::MAX_PUBLISHED_FLOWS) rather than
//! [`MAX_FLOWS`](tcp::MAX_FLOWS), so neither kind can crowd out the other.
//!
//! A stop does not end the loop at once. The stack answers the guest's
//! connections itself, so a command can send, close and exit while what it sent
//! is still here, or on the tap. The loop goes on until the host has taken that,
//! for [`WIND_UP`] at most ([`Engine::wound_up`]), and reports each flow it had
//! to cut short.

use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::SocketFlags;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp as tcp_socket, udp as udp_socket};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint};

use super::device::TapDevice;
use super::nameserver::{self, Deciding, Nameserver};
use super::pins::Pins;
use super::plan::{GATEWAY_MAC, Plan};
use super::policy::{Refused, Transport, host_target};
use super::report::{FlowRefusal, NetStackReport, Reporter};
use super::requests::Requests;
use super::sniff::Sniff;
use super::tap::Tap;
use super::tcp::{self, TcpFlow};
use super::udp::{self, UdpTables};
use super::{Listener, PumpExit};
use crate::mechanism::frame::retry_on_intr;
use asking::{Fate, GuestFlow, HeldFrame};
use published::PublishedPorts;

/// The most frames ingested from the tap per loop iteration, so servicing
/// and transmission interleave with heavy receive traffic.
const READ_BATCH: usize = 32;

/// The most service-and-poll rounds per iteration: enough to drain the
/// usual request-response exchanges, bounded so a firehose of traffic
/// still returns to `poll` and the other descriptors.
const SERVICE_ROUNDS: usize = 4;

/// The most connections accepted from one published port per loop iteration,
/// for the reason [`READ_BATCH`] bounds the tap.
const ACCEPT_BATCH: usize = 32;

/// The longest the pump goes on past a stop, for the host to take what the
/// guest sent. What a host still has not taken is lost, and reported.
///
/// Each write of the pump's lands in the host socket's own buffer, which the
/// kernel goes on sending from once the socket is closed, so only a host that
/// lets that fill, or takes this long to accept, reaches the bound.
const WIND_UP: Duration = Duration::from_secs(5);

/// Written out as five seconds in `NetStackHandle::stop`'s documentation and in
/// the guide's userspace-networking chapter.
const _: () = assert!(WIND_UP.as_secs() == 5);

/// How long nothing has to come from the guest past a stop before a flow it has
/// not finished is taken for one it still has open.
///
/// Each flow of a command that has exited finishes on its own: the guest's
/// kernel sends what it holds as the window opens, and then the end of the
/// stream. That passes over one tap, so it follows at once, or where the tap's
/// queue was full and dropped it, when the kernel sends it again, a fifth of a
/// second later. A flow with nothing coming belongs to a command that still
/// runs, and is not waited for.
const QUIET: Duration = Duration::from_millis(250);

/// Written out as a quarter of a second in `NetStackHandle::stop`'s
/// documentation.
const _: () = assert!(QUIET.as_millis() == 250);

/// Runs the pump until `stop`, the descriptor a [`Stop`](crate::poll::Stop)
/// wakes, becomes readable, and then until the host has what the guest sent,
/// [`WIND_UP`] at most. The tap's lifetime is the attachment's:
/// it closes when this returns, as [`Tap`] closes, and so do the published ports' listeners.
///
/// `upstream` is the resolver the stack's nameserver asks, `None` where the
/// configuration turns the nameserver off, `reports` where the pump offers
/// each decision it takes, and `requests` where it asks its caller before it
/// refuses, `None` where it does not ask.
pub(super) fn run(
    tap: Tap,
    stop: OwnedFd,
    plan: Plan,
    listeners: Vec<Listener>,
    upstream: Option<SocketAddr>,
    reports: Reporter,
    requests: Option<Requests>,
) -> PumpExit {
    match Engine::new(tap, plan, listeners, upstream, reports, requests) {
        Ok(mut engine) => engine.run(&stop),
        Err(exit) => exit,
    }
}

/// Who a poll slot belongs to.
///
/// An index is into the table its slot's poll set was made from. The set
/// borrows each table's descriptors until its results are copied out, and they
/// are recorded before any table changes, so an index names the flow or the
/// exchange whose descriptor was polled.
#[derive(Clone, Copy)]
enum SlotOwner {
    /// The descriptor a [`Stop`](crate::poll::Stop) wakes.
    Stop,
    /// The tap descriptor.
    Tap,
    /// What the caller's answers wake.
    Answers,
    /// A TCP flow's host socket, by index.
    Tcp(usize),
    /// A UDP flow's host socket, by index.
    Udp(usize),
    /// A published port's listener, by index.
    Listener(usize),
    /// A socket of the nameserver's toward its upstream, by its exchange's
    /// index.
    Nameserver(usize),
}

/// What a wait of the pump's found, beside what the flows record themselves.
#[derive(Clone, Copy)]
struct Woken {
    /// The stop was sent.
    stop: bool,
    /// The tap has a frame to read.
    tap: bool,
}

/// What one turn of the pump did.
#[derive(Clone, Copy)]
struct Turned {
    /// It took frames from the tap, which may hold more.
    ingested: bool,
    /// It took frames, or a flow moved.
    moved: bool,
}

/// Where the pump is with ending, once it was told to stop.
#[derive(Clone, Copy)]
struct WindingUp {
    /// When it ends, whatever the host has yet to take.
    deadline: std::time::Instant,
    /// When anything last moved.
    moved_at: std::time::Instant,
    /// When there is something to do though no descriptor wakes the pump.
    wake_at: std::time::Instant,
}

/// The engine state: the device, the interface terminating the guest's
/// flows, and the flow tables.
struct Engine {
    device: TapDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    flows: Vec<TcpFlow>,
    udp: UdpTables,
    /// The nameserver, where the configuration serves one.
    nameserver: Option<Nameserver>,
    /// The published ports.
    published: PublishedPorts,
    /// Where each decision about a flow of the guest's is reported.
    reports: Reporter,
    /// The requests made of the caller, where the stack asks before it refuses.
    requests: Option<Requests>,
    /// The flows that wait on one of them, at most [`asking::MAX_HELD`], each by
    /// its first frame.
    held_frames: Vec<HeldFrame>,
    plan: Plan,
    /// The monotonic epoch the interface's clock counts from; wall-clock
    /// jumps must not disturb the stack's timers.
    epoch: std::time::Instant,
    /// The reusable tap read buffer, one frame large.
    read_buf: Vec<u8>,
    /// How many datagrams have been queued for the interface since the port
    /// sockets were last drained. At most [`udp::PACKET_SLOTS`], which is what
    /// one port socket holds: ingestion drains them before it queues another
    /// ([`make_room`](Self::make_room)).
    undrained: usize,
    /// Who each slot of the current iteration's poll set belongs to, in slot
    /// order.
    ///
    /// This and the two lists after it are kept across iterations and emptied
    /// at the start of each, since the loop runs for every batch of frames the
    /// sandbox sends or receives and a list built anew is an allocation each
    /// time. The poll set's descriptor list cannot be kept this way: it borrows
    /// the descriptors it watches, so it lasts one iteration and is the one
    /// list each iteration allocates.
    owners: Vec<SlotOwner>,
    /// What `poll` reported for each slot, copied out of the poll set so the
    /// flows it borrowed can be updated.
    events: Vec<PollFlags>,
    /// The published ports whose listeners are readable, by index.
    accepting: Vec<usize>,
    /// How long the pump goes on past a stop: [`WIND_UP`], but for a test.
    wind_up: Duration,
}

impl Engine {
    fn new(
        tap: Tap,
        plan: Plan,
        listeners: Vec<Listener>,
        upstream: Option<SocketAddr>,
        reports: Reporter,
        requests: Option<Requests>,
    ) -> Result<Engine, PumpExit> {
        // The guest is untrusted, so the TCP initial sequence numbers need
        // real entropy.
        let seed = random_seed().map_err(|errno| PumpExit::Failed {
            op: "gathering entropy",
            source: Some(errno.into()),
        })?;
        let mut device = TapDevice::new(tap, plan.mtu);
        let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(GATEWAY_MAC)));
        config.random_seed = seed;
        let mut iface = Interface::new(config, &mut device, Instant::from_micros(0));
        // The gateway first in each family, then the nameserver: smoltcp
        // takes a source address for what it sends unprompted from the front.
        iface.update_ip_addrs(|addrs| {
            for (address, prefix_len) in plan.held() {
                addrs
                    .push(IpCidr::new(address.into(), prefix_len))
                    .expect("the interface holds a gateway and a nameserver in each family");
            }
        });
        if let Some(v4) = &plan.v4 {
            iface
                .routes_mut()
                .add_default_ipv4_route(v4.gateway)
                .expect("the route table holds one default route per protocol");
        }
        if let Some(v6) = &plan.v6 {
            iface
                .routes_mut()
                .add_default_ipv6_route(v6.gateway)
                .expect("the route table holds one default route per protocol");
        }
        // The guest addresses the wider world through the gateway; the
        // interface must accept those destinations for the flows' sockets
        // to see them.
        iface.set_any_ip(true);

        let published = PublishedPorts::new(listeners, &plan);
        let frame = device.frame_capacity();
        Ok(Engine {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            flows: Vec::new(),
            udp: UdpTables::new(plan.mtu),
            nameserver: upstream.map(|upstream| Nameserver::new(upstream, plan.mtu)),
            published,
            reports,
            requests,
            held_frames: Vec::new(),
            plan,
            epoch: std::time::Instant::now(),
            read_buf: vec![0; frame],
            undrained: 0,
            owners: Vec::new(),
            events: Vec::new(),
            accepting: Vec::new(),
            wind_up: WIND_UP,
        })
    }

    /// The interface's clock: monotonic time since the engine started.
    fn now(&self) -> Instant {
        Instant::from_micros(i64::try_from(self.epoch.elapsed().as_micros()).unwrap_or(i64::MAX))
    }

    /// Serves the attachment until `stop` is sent, and then until the host has
    /// what the guest sent ([`wound_up`](Self::wound_up)).
    fn run(&mut self, stop: &OwnedFd) -> PumpExit {
        let mut winding_up: Option<WindingUp> = None;
        loop {
            let waited = match &winding_up {
                None => self.wait(Some(stop), None),
                Some(winding_up) => self.wait(None, Some(winding_up.wake_at)),
            };
            let turned = waited.and_then(|woken| match woken {
                // The iteration starts again, and takes its timeout afresh from
                // the deadlines.
                None => Ok(None),
                Some(woken) => Ok(Some((woken, self.turn(woken.tap)?))),
            });
            let (woken, turned) = match turned {
                Ok(Some(turned)) => turned,
                Ok(None) => continue,
                Err(exit) => return exit,
            };
            let now = std::time::Instant::now();
            if woken.stop {
                winding_up = Some(WindingUp {
                    deadline: now + self.wind_up,
                    moved_at: now,
                    wake_at: now,
                });
            }
            if let Some(winding_up) = &mut winding_up
                && self.wound_up(winding_up, turned, now)
            {
                self.release_flows();
                return PumpExit::Clean;
            }
        }
    }

    /// Whether the pump, told to stop, has nothing left to do for the guest as
    /// of `now`, after a turn that did `turned`: the tap holds no frame, and the
    /// host has all that each flow brought for it. Where it has, says in
    /// `winding_up` when to look again.
    ///
    /// The guest may have more to send on a flow it has not finished, so one
    /// leaves the pump waiting until nothing has moved for [`QUIET`].
    fn wound_up(
        &self,
        winding_up: &mut WindingUp,
        turned: Turned,
        now: std::time::Instant,
    ) -> bool {
        if turned.moved {
            winding_up.moved_at = now;
        }
        if now >= winding_up.deadline {
            return true;
        }
        let socket = |flow: &TcpFlow| self.sockets.get::<tcp_socket::Socket>(flow.handle);
        let next = if turned.ingested {
            now
        } else if self.flows.iter().any(|flow| flow.owes_host(socket(flow))) {
            winding_up.deadline
        } else if self.flows.iter().any(|flow| flow.is_open(socket(flow))) {
            winding_up.moved_at + QUIET
        } else {
            return true;
        };
        winding_up.wake_at = next.min(winding_up.deadline);
        !turned.ingested && now >= next
    }

    /// Lets go of every flow as the pump ends: one the host has all of ends in
    /// order, any other is reset, and one the host has not taken all of is
    /// reported.
    fn release_flows(&mut self) {
        for mut flow in std::mem::take(&mut self.flows) {
            let socket = self.sockets.get::<tcp_socket::Socket>(flow.handle);
            if flow.owes_host(socket) && !flow.published {
                let name = flow.name.as_deref();
                self.reports
                    .offer(|| NetStackReport::cut(flow.guest, flow.destination, name));
            }
            flow.release_host();
        }
    }

    /// Waits until something the engine serves is ready, or has fallen due, and
    /// records what each descriptor reported where it belongs. `stop` is watched
    /// where it is given, and the wait ends at `until` where that is.
    ///
    /// Answers `None` where a signal ended the wait, with nothing recorded.
    fn wait(
        &mut self,
        stop: Option<&OwnedFd>,
        until: Option<std::time::Instant>,
    ) -> Result<Option<Woken>, PumpExit> {
        // A listener whose backoff has run out is polled again, and stops
        // counting toward the timeout: an elapsed backoff left in place
        // would make every poll return at once.
        self.published.resume(std::time::Instant::now());

        // Assemble the poll set: the stop, the tap, and every
        // flow whose host socket has an interest right now. A flow
        // with nothing to wait for is left out entirely — its hangup
        // or error is discovered when it next has one.
        let mut timeout = self.poll_timeout();
        if let Some(until) = until {
            let left = until.saturating_duration_since(std::time::Instant::now());
            timeout = Some(timeout.map_or(left, |timeout| timeout.min(left)));
        }
        let timeout = timeout.map(crate::poll::timeout);
        let slots = self.poll_slots();
        self.owners.clear();
        self.owners.reserve(slots);
        let mut fds: Vec<PollFd<'_>> = Vec::with_capacity(slots);
        if let Some(stop) = stop {
            self.owners.push(SlotOwner::Stop);
            fds.push(PollFd::new(stop, PollFlags::IN));
        }
        self.owners.push(SlotOwner::Tap);
        fds.push(PollFd::new(self.device.tap(), PollFlags::IN));
        if let Some(requests) = &self.requests {
            self.owners.push(SlotOwner::Answers);
            fds.push(PollFd::new(requests.woken(), PollFlags::IN));
        }
        for (index, flow) in self.flows.iter().enumerate() {
            let socket = self.sockets.get::<tcp_socket::Socket>(flow.handle);
            let interest = flow.interest(socket);
            // A flow whose host descriptor has been released (both
            // half-closes complete) has nothing left to poll; the guest
            // socket finishes its close on the interface's own timers.
            if let Some(host) = flow.host()
                && !interest.is_empty()
            {
                self.owners.push(SlotOwner::Tcp(index));
                fds.push(PollFd::new(host, interest));
            }
        }
        // A UDP host socket is waited on only for replies, and only while
        // its port socket has room for one: a reply that cannot be queued
        // stays on the host socket, which would otherwise stay readable and
        // return every poll at once.
        for (index, host) in self.udp.reply_interest(&self.sockets) {
            self.owners.push(SlotOwner::Udp(index));
            fds.push(PollFd::new(host, PollFlags::IN));
        }
        if let Some(nameserver) = &self.nameserver {
            for (index, host, interest) in nameserver.interest() {
                self.owners.push(SlotOwner::Nameserver(index));
                fds.push(PollFd::new(host, interest));
            }
        }
        // A listener sitting out its backoff is left out, which is what
        // keeps a connection it cannot accept from waking the loop. A pump that
        // was told to stop, which no longer watches for it, takes no more.
        for (index, listener) in self.published.interest().filter(|_| stop.is_some()) {
            self.owners.push(SlotOwner::Listener(index));
            fds.push(PollFd::new(listener, PollFlags::IN));
        }
        debug_assert!(
            fds.len() <= slots,
            "the poll set holds a kind of slot `poll_slots` does not count",
        );

        match rustix::event::poll(&mut fds, timeout.as_ref()) {
            Ok(_) => {}
            // Not retried in place, since the deadlines have moved.
            Err(Errno::INTR) => return Ok(None),
            Err(errno) => {
                return Err(PumpExit::Failed {
                    op: "waiting for the descriptors",
                    source: Some(errno.into()),
                });
            }
        }

        // Copy the results out before touching any flow: the poll
        // entries borrow the descriptors they watch.
        self.events.clear();
        self.events.extend(fds.iter().map(|fd| fd.revents()));
        drop(fds);
        let mut woken = Woken {
            stop: false,
            tap: false,
        };
        self.accepting.clear();
        for flow in &mut self.flows {
            flow.events = PollFlags::empty();
        }
        self.udp.presume_ready();
        for (owner, &revents) in self.owners.iter().zip(&self.events) {
            match owner {
                SlotOwner::Stop => woken.stop = !revents.is_empty(),
                SlotOwner::Tap => woken.tap = !revents.is_empty(),
                SlotOwner::Answers if !revents.is_empty() => {
                    // Before the answers are taken; see `Woken::clear`.
                    if let Some(requests) = &self.requests {
                        requests.woken().clear();
                    }
                }
                SlotOwner::Answers => {}
                SlotOwner::Tcp(index) => self.flows[*index].events = revents,
                SlotOwner::Udp(index) => self.udp.note_polled(*index, !revents.is_empty()),
                SlotOwner::Nameserver(index) => {
                    if let Some(nameserver) = &mut self.nameserver {
                        nameserver.note_polled(*index, !revents.is_empty());
                    }
                }
                SlotOwner::Listener(index) if !revents.is_empty() => {
                    self.accepting.push(*index);
                }
                SlotOwner::Listener(_) => {}
            }
        }
        Ok(Some(woken))
    }

    /// Acts on what the last wait found, `tap_readable` where the tap has a
    /// frame, and on what has fallen due since. Answers what it did.
    fn turn(&mut self, tap_readable: bool) -> Result<Turned, PumpExit> {
        // Ahead of the frames that have come since, which the answers decide.
        self.settle_requests(std::time::Instant::now());
        let mut ingested = false;
        if tap_readable {
            ingested = self.ingest_tap()?;
        }
        // Accepting takes the whole engine, so the list is lent out for
        // the walk and put back with its allocation.
        let accepting = std::mem::take(&mut self.accepting);
        for &index in &accepting {
            self.accept(index);
        }
        self.accepting = accepting;

        // Let the interface process what arrived, then alternate
        // servicing and interface polls until nothing moves.
        self.poll_interface();
        let mut moved = ingested;
        for _ in 0..SERVICE_ROUNDS {
            if !self.service() {
                break;
            }
            moved = true;
            self.poll_interface();
        }

        self.reap(std::time::Instant::now());
        Ok(Turned { ingested, moved })
    }

    /// Has the interface process the frames queued for it and send what is
    /// due, then ends each flow, and each of the nameserver's sessions, the
    /// poll left with a socket bound to no guest endpoint, or to another than
    /// its own ([`TcpFlow::end_if_unbound`], [`Nameserver::end_unbound`]).
    fn poll_interface(&mut self) {
        self.iface
            .poll(self.now(), &mut self.device, &mut self.sockets);
        for flow in &mut self.flows {
            let socket = self.sockets.get_mut::<tcp_socket::Socket>(flow.handle);
            flow.end_if_unbound(socket);
        }
        if let Some(nameserver) = &mut self.nameserver {
            nameserver.end_unbound(&mut self.sockets);
        }
    }

    /// Readies the interface for a new listening socket, of a flow or of a
    /// nameserver session: polls it over the frames queued, where any are.
    ///
    /// A reset among them can return a socket to listening, which the poll
    /// ends, so the SYN the new socket listens for, queued after them, meets
    /// no listener on its destination but that one. With nothing queued, the
    /// last poll left none listening.
    fn settle_before_listening(&mut self) {
        if self.device.has_queued() {
            self.poll_interface();
        }
    }

    /// Has the port sockets hold room for one more datagram, on any port:
    /// where those queued since they were last drained could fill one, polls the
    /// interface over them and drains it.
    ///
    /// A batch off the tap, or the frames an answer releases, can carry more
    /// datagrams to one port than its socket holds, and the interface drops the
    /// rest with nothing said. Draining within the batch keeps the sockets small,
    /// where rings that held a whole batch would cost each port four times the
    /// memory.
    fn make_room(&mut self) {
        if self.undrained >= udp::PACKET_SLOTS {
            self.poll_interface();
            self.service_datagrams(std::time::Instant::now());
        }
    }

    /// The most slots the next poll set can hold, which it is sized to up
    /// front: the stop, the tap, and the caller's answers where the stack asks,
    /// then one for each TCP flow, each UDP flow, each published port, and each of
    /// the nameserver's upstream sockets, whether or not it wants attention this
    /// time.
    fn poll_slots(&self) -> usize {
        2 + usize::from(self.requests.is_some())
            + self.flows.len()
            + self.udp.flow_count()
            + self.published.count()
            + self.nameserver.as_ref().map_or(0, Nameserver::socket_count)
    }

    /// How long the next poll may sleep: bounded by the interface's own
    /// timers, the nearest TCP establish deadline, the nearest UDP idle expiry,
    /// the nameserver's nearest deadline, the nearest end of a published port's
    /// backoff, and the nearest end of a request's time. It does not sleep at all while a
    /// nameserver answer waits for a port socket that has room for it.
    ///
    /// The interface's `poll_delay` already accounts for the TCP sockets'
    /// keep-alive and timeout timers, so an idle established flow's liveness
    /// checks wake the loop through that term; the UDP flows are a separate
    /// table the interface does not know about, so their idle expiry is folded
    /// in explicitly here rather than reaped only on the next unrelated wakeup.
    fn poll_timeout(&mut self) -> Option<Duration> {
        let now = self.now();
        let mut limit: Option<Duration> = self
            .iface
            .poll_delay(now, &self.sockets)
            .map(|delay| Duration::from_micros(delay.total_micros()));
        let now_std = std::time::Instant::now();
        let mut tighten = |remaining: Duration| {
            limit = Some(match limit {
                Some(limit) => limit.min(remaining),
                None => remaining,
            });
        };
        for flow in &self.flows {
            if flow.dead {
                continue;
            }
            let socket = self.sockets.get::<tcp_socket::Socket>(flow.handle);
            if let Some(remaining) = flow.deadline_in(socket, now_std) {
                tighten(remaining);
            }
        }
        if let Some(remaining) = self.udp.next_deadline(now_std) {
            tighten(remaining);
        }
        if let Some(nameserver) = &self.nameserver {
            if let Some(remaining) = nameserver.next_deadline(now_std) {
                tighten(remaining);
            }
            // The answers wait in the nameserver until a service pass hands them
            // to the port socket, which nothing on the interface's side wakes
            // the loop for. Where the socket has no room, its ring drains on
            // the interface's own schedule, which `poll_delay` follows.
            let room = self
                .udp
                .port_socket(nameserver::PORT)
                .is_some_and(|handle| self.sockets.get::<udp_socket::Socket>(handle).can_send());
            if nameserver.has_datagrams() && room {
                tighten(Duration::ZERO);
            }
        }
        if let Some(remaining) = self.published.next_deadline(now_std) {
            tighten(remaining);
        }
        if let Some(requests) = &self.requests
            && let Some(remaining) = requests.next_deadline(now_std)
        {
            tighten(remaining);
        }
        limit
    }

    /// Reads a batch of frames off the tap, classifying each ahead of the
    /// interface. A tap that fails to read — the device was deleted out
    /// from under the attachment — ends the pump; the sandbox itself is
    /// not affected. Returns whether it read any.
    fn ingest_tap(&mut self) -> Result<bool, PumpExit> {
        // Ingesting a frame takes the whole engine, so the buffer is lent out for
        // the batch and put back with its allocation.
        let mut buffer = std::mem::take(&mut self.read_buf);
        let read = self.ingest_batch(&mut buffer);
        self.read_buf = buffer;
        read
    }

    /// Reads a batch of frames off the tap through `buffer`, which holds one.
    /// Returns whether it read any.
    fn ingest_batch(&mut self, buffer: &mut [u8]) -> Result<bool, PumpExit> {
        let mut any = false;
        for _ in 0..READ_BATCH {
            match retry_on_intr!(self.device.read_frame(buffer)) {
                Ok(0) => {
                    return Err(PumpExit::Failed {
                        op: "reading the tap device",
                        source: None,
                    });
                }
                Ok(read) => {
                    any = true;
                    self.ingest(&buffer[..read]);
                }
                Err(Errno::AGAIN) => break,
                Err(errno) => {
                    return Err(PumpExit::Failed {
                        op: "reading the tap device",
                        source: Some(errno.into()),
                    });
                }
            }
        }
        Ok(any)
    }

    /// Acts on one classified frame before the interface sees it, and answers
    /// what is to become of the frame.
    ///
    /// TCP and UDP from any source but the guest's own address are withheld,
    /// for the reason [`Plan::is_guest`] gives. A TCP connection attempt or a
    /// UDP datagram to an admitted destination gets the receive socket the
    /// interface will deliver to. A request the interface would answer on
    /// behalf of an address it does not hold is withheld — the one thing
    /// `any_ip` would otherwise widen beyond receiving. A flow's first frame is
    /// held where the caller is asked about its destination. Everything else
    /// passes through untouched.
    fn consider(&mut self, sniff: Sniff) -> Fate {
        let passes = match sniff {
            Sniff::TcpSyn { src, .. } | Sniff::Udp { src, .. } if !self.plan.is_guest(src.addr) => {
                false
            }
            Sniff::TcpSegment { src } => self.plan.is_guest(src),
            Sniff::TcpSyn { src, dst } => return self.admit_tcp(src, dst),
            Sniff::Udp { src, dst } => return self.admit_udp(src, dst),
            Sniff::Resolve { target } => self.holds(target),
            Sniff::Echo { dst } => self.holds(dst),
            Sniff::Other => true,
        };
        match passes {
            true => Fate::Passed,
            false => Fate::Withheld,
        }
    }

    /// Whether `addr` is an address this interface holds.
    ///
    /// Not [`Interface::has_ip_addr`], which answers `true` for everything
    /// under `any_ip` — that switch is exactly what this question exists to see
    /// past. The interface holds its gateway addresses, and its nameserver's
    /// where it serves one, and nothing else: the guest's own address is the
    /// guest's, and the rest of the guest's subnet is nobody's, which is what
    /// makes it safe to refuse in [`host_target`].
    fn holds(&self, addr: IpAddress) -> bool {
        let addr = IpAddr::from(addr);
        self.plan.held().any(|(held, _)| held == addr)
    }

    /// Admits a TCP connection attempt: a listening socket on the sniffed
    /// destination and a parallel host connect, so the interface's
    /// processing of the same segment lands on the listener. The attempt is
    /// reported, carried or refused, once: a retransmission finds its flow, and
    /// a refused attempt is answered with a reset, which the guest does not
    /// retry. One the caller is asked about is held until the answer, and
    /// reported then.
    ///
    /// A listening socket takes a SYN from any source port, so a flow's, or a
    /// nameserver session's, is made only once the frames queued ahead of
    /// this one are processed ([`settle_before_listening`]). No other socket
    /// listens on the destination when the SYN arrives, so the flow serves
    /// the attempt it was decided and reported for.
    ///
    /// The classifier does not verify checksums, so the host connect is
    /// initiated on a segment the interface has not yet validated. A sandboxed
    /// command holds no capability over the sandbox's network namespace, so
    /// every frame on the tap is one the guest's kernel built, and a segment
    /// with a bad checksum cannot come from it. The bounds stand as defence in
    /// depth: the destination is still policy-checked by [`host_target`] (no
    /// reach past policy), the flow count is bounded by [`MAX_FLOWS`], and a
    /// flow whose SYN the interface drops ends at the poll that dropped it,
    /// its host connect with it.
    ///
    /// [`MAX_FLOWS`]: tcp::MAX_FLOWS
    /// [`settle_before_listening`]: Self::settle_before_listening
    fn admit_tcp(&mut self, src: IpEndpoint, dst: IpEndpoint) -> Fate {
        // A retransmitted attempt already has its flow; the interface
        // routes it to the existing socket. A flow that ended earlier in this
        // batch is no longer one, and is here until the batch's end reaps it.
        if self
            .flows
            .iter()
            .any(|flow| !flow.dead && flow.guest == src && flow.destination == dst)
        {
            return Fate::Passed;
        }
        // A connection to the nameserver is served here rather than forwarded,
        // against a budget of its own.
        if self.plan.serves(dst) {
            if self
                .nameserver
                .as_ref()
                .is_some_and(|nameserver| !nameserver.has_session(src, dst))
            {
                self.settle_before_listening();
            }
            if let Some(nameserver) = &mut self.nameserver {
                nameserver.open_session(&mut self.sockets, src, dst, std::time::Instant::now());
            }
            return Fate::Passed;
        }
        // The destination is decided before the budget, so a refused one is
        // reported for its own reason whatever the stack holds.
        let decided = host_target(Transport::Tcp, dst, &self.plan, self.pins()).and_then(
            |carried| match self.held(false) >= tcp::MAX_FLOWS {
                true => Err(Refused {
                    refusal: FlowRefusal::TooManyFlows,
                    name: carried.name,
                    ask: None,
                }),
                false => Ok(carried),
            },
        );
        let carried = match decided {
            Ok(carried) => carried,
            Err(refused) => {
                let flow = GuestFlow {
                    transport: Transport::Tcp,
                    guest: src,
                    destination: dst,
                };
                return self.ask_or_refuse(flow, refused);
            }
        };
        self.settle_before_listening();
        let mut socket = tcp::guest_facing_socket();
        if socket.listen(dst).is_err() {
            return Fate::Passed;
        }
        let handle = self.sockets.add(socket);
        match TcpFlow::connect(handle, src, dst, carried.target, std::time::Instant::now()) {
            Ok(mut flow) => {
                let hold = self
                    .plan
                    .policy
                    .hold(Transport::Tcp, &carried.admission, dst.port);
                match hold {
                    Some(hold) => flow.hold(hold, carried.name.clone()),
                    None if self.plan.report_servers => flow.watch(carried.name.clone()),
                    None => {}
                }
                self.flows.push(flow);
                self.reports.offer(|| {
                    let name = carried.name.as_deref();
                    NetStackReport::admitted(Transport::Tcp, src, dst, name, carried.admission)
                });
            }
            // The host side could not even start (say, IPv6 without an
            // IPv6 host stack). Withdraw the listener; the interface then
            // answers the attempt with a reset.
            Err(_) => {
                self.sockets.remove(handle);
            }
        }
        Fate::Passed
    }

    /// Accepts the connections waiting on one published port, each becoming a
    /// flow toward the guest.
    ///
    /// A connection past [`MAX_PUBLISHED_FLOWS`](tcp::MAX_PUBLISHED_FLOWS), or
    /// one no local port is free for, is accepted and reset at once, which is
    /// how the host side learns it was refused. A listener cannot refuse a
    /// connection the kernel has already completed, and one left in its queue
    /// is established as far as its peer knows, which then waits on it with
    /// nothing to say why. A reset is the nearest an accepted connection comes
    /// to a closed port's refusal: the peer's first read fails with
    /// `ECONNRESET`, where a plain close would read as an empty reply. A
    /// connection the peer abandoned before it was accepted is passed over.
    fn accept(&mut self, index: usize) {
        for _ in 0..ACCEPT_BATCH {
            let accepted = match retry_on_intr!(rustix::net::accept_with(
                self.published.listener(index),
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            )) {
                Ok(accepted) => accepted,
                Err(Errno::AGAIN) => return,
                Err(Errno::CONNABORTED) => continue,
                Err(_) => {
                    self.published.back_off(index);
                    return;
                }
            };
            let Some((handle, guest, local)) = self.guest_side(index) else {
                tcp::reset_on_close(&accepted);
                continue;
            };
            self.flows.push(TcpFlow::accepted(
                handle,
                guest,
                local,
                accepted,
                std::time::Instant::now(),
            ));
        }
    }

    /// Starts the guest-facing side of a connection accepted on published port
    /// `index`: a socket connecting to the guest's port from a free local port
    /// of the gateway's. Answers the socket's handle and its two ends, or
    /// `None` where the connection is past the published budget or no flow can
    /// be made for it.
    fn guest_side(&mut self, index: usize) -> Option<(SocketHandle, IpEndpoint, IpEndpoint)> {
        if self.held(true) >= tcp::MAX_PUBLISHED_FLOWS {
            return None;
        }
        let (guest, local_addr) = self.published.ends(index);
        let port = self
            .published
            .free_local_port(guest, local_addr, &self.flows)?;
        let local = IpEndpoint::new(local_addr, port);
        let mut socket = tcp::guest_facing_socket();
        socket.connect(self.iface.context(), guest, local).ok()?;
        Some((self.sockets.add(socket), guest, local))
    }

    /// How many flows of one kind are held: those through the published ports,
    /// or those the guest opened. A flow that has ended and waits to be reaped
    /// is not among them.
    fn held(&self, published: bool) -> usize {
        self.flows
            .iter()
            .filter(|flow| !flow.dead && flow.published == published)
            .count()
    }

    /// Admits a UDP datagram by binding a receive socket to its destination
    /// port, if policy allows the destination at all, or if it is addressed to
    /// the nameserver. The flow itself is created lazily when the datagram is
    /// drained, and reported then. A refused datagram is reported here, where
    /// it is decided, as the first of its flow's. One the caller is asked about
    /// is held until the answer.
    ///
    /// A datagram of a flow the stack already carries is not decided again.
    /// The flow was decided when it opened and keeps that decision while it
    /// lasts, as a TCP flow keeps the one taken at its connection attempt, so
    /// a name pinned at its address later, or a pin evicted, changes nothing
    /// for it; its port socket is held while it lasts.
    fn admit_udp(&mut self, src: IpEndpoint, dst: IpEndpoint) -> Fate {
        if self.plan.serves(dst) {
            if self.nameserver.is_some() {
                self.udp.keep_port(dst.port, &mut self.sockets);
            }
            return Fate::Passed;
        }
        if self.udp.carries(src, dst) {
            return Fate::Passed;
        }
        if let Err(refused) = host_target(Transport::Udp, dst, &self.plan, self.pins()) {
            let flow = GuestFlow {
                transport: Transport::Udp,
                guest: src,
                destination: dst,
            };
            return self.ask_or_refuse(flow, refused);
        }
        self.udp.ensure_port(dst.port, &mut self.sockets);
        Fate::Passed
    }

    /// The names the stack's nameserver resolved, by address, where it serves
    /// one.
    fn pins(&self) -> Option<&Pins> {
        self.nameserver.as_ref().map(Nameserver::pins)
    }

    /// Services every flow once, both protocols, and the nameserver. Returns
    /// whether anything moved.
    fn service(&mut self) -> bool {
        let mut progress = false;
        let now = std::time::Instant::now();
        let pins = self.nameserver.as_ref().map(Nameserver::pins);
        for flow in &mut self.flows {
            let socket = self.sockets.get_mut::<tcp_socket::Socket>(flow.handle);
            progress |= flow.service(socket, &self.plan.policy, now);
            report_read(&mut self.reports, flow, pins);
        }
        progress | self.service_datagrams(now)
    }

    /// Services every UDP flow once, and the nameserver, which takes every
    /// datagram the port sockets hold. Returns whether anything moved.
    fn service_datagrams(&mut self, now: std::time::Instant) -> bool {
        let mut deciding = Deciding {
            policy: &self.plan.policy,
            requests: self.requests.as_mut(),
            reports: &mut self.reports,
            now,
        };
        let mut progress = self.udp.service(
            &mut self.sockets,
            &self.plan,
            self.nameserver.as_mut(),
            &mut deciding,
        );
        if !self.device.has_queued() {
            self.undrained = 0;
        }
        if let Some(nameserver) = &mut self.nameserver {
            progress |= nameserver.service(&mut self.sockets, &mut deciding);
            // The answers go out through the port socket their queries came in
            // on, which the first query to the nameserver kept.
            if nameserver.has_datagrams()
                && let Some(handle) = self.udp.port_socket(nameserver::PORT)
            {
                let socket = self.sockets.get_mut::<udp_socket::Socket>(handle);
                progress |= nameserver.send_datagrams(socket);
            }
        }
        progress
    }

    /// Enforces the flows' deadlines as of `now`, then removes finished flows
    /// with their sockets.
    ///
    /// A flow a deadline aborts still has its reset to send. smoltcp emits it
    /// on the socket's next dispatch, and removing the socket first would
    /// discard it. The guest would then never learn of the abort. Its side of
    /// an outbound connection is established before the host's is, since its
    /// handshake completes against the stack's own listener, so it would wait on
    /// a connection that no longer exists for as long as it cares to wait. The
    /// interface is therefore polled between the aborts and the removal. Every
    /// other abort happens while the flows are serviced, and the interface poll
    /// that follows each servicing round sends its reset.
    fn reap(&mut self, now: std::time::Instant) {
        let mut aborted = false;
        let pins = self.nameserver.as_ref().map(Nameserver::pins);
        for flow in &mut self.flows {
            let socket = self.sockets.get_mut::<tcp_socket::Socket>(flow.handle);
            aborted |= flow.enforce_deadline(socket, now);
            report_read(&mut self.reports, flow, pins);
        }
        if let Some(nameserver) = &mut self.nameserver {
            // A reply it writes to a session waits on the interface as an
            // aborted flow's reset does.
            aborted |= nameserver.enforce_deadlines(&mut self.sockets, now);
        }
        if aborted {
            self.poll_interface();
        }
        let mut index = 0;
        while index < self.flows.len() {
            if self.flows[index].dead {
                let flow = self.flows.swap_remove(index);
                self.sockets.remove(flow.handle);
            } else {
                index += 1;
            }
        }
        if let Some(nameserver) = &mut self.nameserver {
            nameserver.reap(&mut self.sockets);
        }
        self.udp.expire(&mut self.sockets, now, &mut self.reports);
    }
}

/// Reports what reading `flow`'s bytes found since the last call: each server
/// it asks for that it had not asked for before, and then its refusal, which
/// nothing is read past. `pins` says whether the server is at its address.
fn report_read(reports: &mut Reporter, flow: &mut TcpFlow, pins: Option<&Pins>) {
    let (guest, destination) = (flow.guest, flow.destination);
    let name = flow.name.as_deref();
    for server in flow.asked.take() {
        reports.offer(|| {
            NetStackReport::asked(Transport::Tcp, guest, destination, name, &server, pins)
        });
    }
    if let Some(refusal) = flow.refusal.take() {
        reports
            .offer(|| NetStackReport::refused(Transport::Tcp, guest, destination, name, refusal));
    }
}

/// Eight bytes of kernel entropy for the interface's seed.
///
/// A failure fails the attachment: the seed is what the guest-facing TCP
/// sockets draw their initial sequence numbers from, and the guest is not
/// trusted to be unable to predict a weak one.
fn random_seed() -> Result<u64, Errno> {
    let mut bytes = [0u8; 8];
    crate::host::fill_random(&mut bytes)?;
    Ok(u64::from_ne_bytes(bytes))
}

mod asking;
mod published;

#[cfg(test)]
mod tests;
