//! The pump: the event loop that serves one attachment.
//!
//! One thread owns everything: the tap descriptor, the smoltcp interface
//! that terminates the guest's flows, and the host sockets those flows are
//! forwarded onto. Each iteration sleeps in a single `poll` over the eventfd
//! a [`Stop`] writes to, the tap, and the host sockets that currently want
//! attention, then ingests tap frames, lets the interface process them, and
//! services the flows until nothing moves — bounded, so a busy connection
//! cannot starve the loop.
//!
//! Ingestion classifies every frame before queueing it for the interface
//! ([`sniff`]): a TCP connection attempt admitted by [`host_target`]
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
//! a deadline takes it.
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

use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::net::SocketFlags;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp as tcp_socket;
use smoltcp::socket::udp as udp_socket;
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, IpEndpoint};

use super::device::TapDevice;
use super::nameserver::{self, Nameserver};
use super::pins::Pins;
use super::policy::Transport;
use super::prefix;
use super::report::{FlowAdmission, FlowRefusal, NetStackReport, Reporter};
use super::sniff::{self, Sniff};
use super::tcp::{self, TcpFlow};
use super::udp::UdpTables;
use super::{GATEWAY_MAC, Listener, Plan, PlanV4, PumpExit};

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

/// How long a published port's listener sits out of the poll after an accept
/// failed for a reason of the host's, descriptor exhaustion the likely one.
///
/// The connection that failed is still queued, so the listener stays readable,
/// and polling it again at once would spin the pump at full CPU until the host
/// recovers. Sitting it out bounds the retries to a few a second.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);

/// The ports a published connection's guest-facing socket connects from: the
/// dynamic range, where no guest service is expected to listen.
const LOCAL_PORTS: std::ops::RangeInclusive<u16> = 49152..=65535;

/// Runs the pump until `stop`, the descriptor a [`Stop`] wakes, becomes
/// readable. The tap descriptor's lifetime is the attachment's: it closes when
/// this returns, and so do the published ports' listeners.
///
/// `upstream` is the resolver the stack's nameserver asks, `None` where the
/// configuration turns the nameserver off, and `reports` where the pump offers
/// each decision it takes.
pub(super) fn run(
    tap: OwnedFd,
    stop: OwnedFd,
    plan: Plan,
    listeners: Vec<Listener>,
    upstream: Option<SocketAddr>,
    reports: Reporter,
) -> PumpExit {
    match Engine::new(tap, plan, listeners, upstream, reports) {
        Ok(mut engine) => engine.run(&stop),
        Err(exit) => exit,
    }
}

/// What stops a pump: an eventfd the pump polls, which its handle writes to.
///
/// The signal is a write rather than the close of the handle's descriptor. A
/// fork copies the caller's whole descriptor table, so a process the caller
/// forks while the stack runs holds a copy of the handle's descriptor: another
/// launch's stage until it sweeps its inherited descriptors, a child of the
/// caller's own until it executes. A close reaches the pump only once every
/// copy has closed, and a stop, or a dropped handle, would wait on the pump for
/// that long. A write reaches it at once. Unlike a write to a pipe whose reader
/// has gone, a write to an eventfd raises no `SIGPIPE` where the pump has
/// already exited on its own.
#[derive(Debug)]
pub(super) struct Stop(OwnedFd);

impl Stop {
    /// A stop, and the descriptor the pump it stops polls.
    pub(super) fn new() -> std::io::Result<(Stop, OwnedFd)> {
        let flags = rustix::event::EventfdFlags::CLOEXEC | rustix::event::EventfdFlags::NONBLOCK;
        let stop = rustix::event::eventfd(0, flags)?;
        let polled = rustix::io::fcntl_dupfd_cloexec(&stop, 0)?;
        Ok((Stop(stop), polled))
    }

    /// Tells the pump to stop. Telling it again, or once it has exited, does
    /// nothing more.
    pub(super) fn send(&self) {
        // The counter the write adds to would take some 2^64 sends to fill,
        // which is the one way the write can fail.
        let _ = rustix::io::write(&self.0, &1u64.to_ne_bytes());
    }
}

/// A published port as the pump serves it.
struct Inbound {
    /// The host listener.
    socket: OwnedFd,
    /// The guest endpoint each accepted connection is carried to.
    guest: IpEndpoint,
    /// The gateway address of the guest's family, which the connection
    /// arrives from.
    local: IpAddress,
    /// When a listener that failed to accept may be polled again.
    retry_at: Option<std::time::Instant>,
}

/// Who a poll slot belongs to.
///
/// An index is into the table its slot's poll set was made from. The set
/// borrows each table's descriptors until its results are copied out, and they
/// are recorded before any table changes, so an index names the flow or the
/// exchange whose descriptor was polled.
#[derive(Clone, Copy)]
enum SlotOwner {
    /// The descriptor a [`Stop`] wakes.
    Stop,
    /// The tap descriptor.
    Tap,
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
    inbound: Vec<Inbound>,
    /// Where each decision about a flow of the guest's is reported.
    reports: Reporter,
    /// Where the search for a free local port for the next published
    /// connection starts, so successive connections spread over the range.
    next_local_port: u16,
    plan: Plan,
    /// The monotonic epoch the interface's clock counts from; wall-clock
    /// jumps must not disturb the stack's timers.
    epoch: std::time::Instant,
    /// The reusable tap read buffer, one frame large.
    read_buf: Vec<u8>,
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
}

impl Engine {
    fn new(
        tap: OwnedFd,
        plan: Plan,
        listeners: Vec<Listener>,
        upstream: Option<SocketAddr>,
        reports: Reporter,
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

        // The build refused a publication whose family is disabled, so each
        // listener finds its guest address here.
        let inbound = listeners
            .into_iter()
            .filter_map(|listener| {
                let (guest, local) = match listener.bound {
                    SocketAddr::V4(_) => {
                        let v4 = plan.v4.as_ref()?;
                        (IpAddress::from(v4.guest), IpAddress::from(v4.gateway))
                    }
                    SocketAddr::V6(_) => {
                        let v6 = plan.v6.as_ref()?;
                        (IpAddress::from(v6.guest), IpAddress::from(v6.gateway))
                    }
                };
                Some(Inbound {
                    socket: listener.socket,
                    guest: IpEndpoint::new(guest, listener.guest_port),
                    local,
                    retry_at: None,
                })
            })
            .collect();

        let frame = device.frame_capacity();
        Ok(Engine {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            flows: Vec::new(),
            udp: UdpTables::new(plan.mtu),
            nameserver: upstream.map(|upstream| Nameserver::new(upstream, plan.mtu)),
            inbound,
            reports,
            next_local_port: *LOCAL_PORTS.start(),
            plan,
            epoch: std::time::Instant::now(),
            read_buf: vec![0; frame],
            owners: Vec::new(),
            events: Vec::new(),
            accepting: Vec::new(),
        })
    }

    /// The interface's clock: monotonic time since the engine started.
    fn now(&self) -> Instant {
        Instant::from_micros(i64::try_from(self.epoch.elapsed().as_micros()).unwrap_or(i64::MAX))
    }

    fn run(&mut self, stop: &OwnedFd) -> PumpExit {
        loop {
            // A listener whose backoff has run out is polled again, and stops
            // counting toward the timeout: an elapsed backoff left in place
            // would make every poll return at once.
            let now_std = std::time::Instant::now();
            for inbound in &mut self.inbound {
                if inbound.retry_at.is_some_and(|at| at <= now_std) {
                    inbound.retry_at = None;
                }
            }

            // Assemble the poll set: the stop, the tap, and every
            // flow whose host socket has an interest right now. A flow
            // with nothing to wait for is left out entirely — its hangup
            // or error is discovered when it next has one.
            let timeout = self.poll_timeout();
            let slots = self.poll_slots();
            self.owners.clear();
            self.owners.reserve(slots);
            let mut fds: Vec<PollFd<'_>> = Vec::with_capacity(slots);
            self.owners.push(SlotOwner::Stop);
            fds.push(PollFd::new(stop, PollFlags::IN));
            self.owners.push(SlotOwner::Tap);
            fds.push(PollFd::new(self.device.tap(), PollFlags::IN));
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
            // keeps a connection it cannot accept from waking the loop.
            for (index, inbound) in self.inbound.iter().enumerate() {
                if inbound.retry_at.is_none() {
                    self.owners.push(SlotOwner::Listener(index));
                    fds.push(PollFd::new(&inbound.socket, PollFlags::IN));
                }
            }
            debug_assert!(
                fds.len() <= slots,
                "the poll set holds a kind of slot `poll_slots` does not count",
            );

            match rustix::event::poll(&mut fds, timeout.as_ref()) {
                Ok(_) => {}
                Err(Errno::INTR) => continue,
                Err(errno) => {
                    return PumpExit::Failed {
                        op: "waiting for the descriptors",
                        source: Some(errno.into()),
                    };
                }
            }

            // Copy the results out before touching any flow: the poll
            // entries borrow the descriptors they watch.
            self.events.clear();
            self.events.extend(fds.iter().map(|fd| fd.revents()));
            drop(fds);
            let mut stop_requested = false;
            let mut tap_readable = false;
            self.accepting.clear();
            for flow in &mut self.flows {
                flow.events = PollFlags::empty();
            }
            self.udp.presume_ready();
            for (owner, &revents) in self.owners.iter().zip(&self.events) {
                match owner {
                    SlotOwner::Stop => stop_requested = !revents.is_empty(),
                    SlotOwner::Tap => tap_readable = !revents.is_empty(),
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
            if stop_requested {
                return PumpExit::Clean;
            }

            if tap_readable && let Err(exit) = self.ingest_tap() {
                return exit;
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
            for _ in 0..SERVICE_ROUNDS {
                if !self.service() {
                    break;
                }
                self.poll_interface();
            }

            self.reap(std::time::Instant::now());
        }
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

    /// The most slots the next poll set can hold, which it is sized to up
    /// front: the stop and the tap, then one for each TCP flow, each UDP flow,
    /// each published port, and each of the nameserver's upstream sockets,
    /// whether or not it wants attention this time.
    fn poll_slots(&self) -> usize {
        2 + self.flows.len()
            + self.udp.flow_count()
            + self.inbound.len()
            + self.nameserver.as_ref().map_or(0, Nameserver::socket_count)
    }

    /// How long the next poll may sleep: bounded by the interface's own
    /// timers, the nearest TCP establish deadline, the nearest UDP idle expiry,
    /// and the nameserver's nearest deadline. It does not sleep at all while a
    /// nameserver answer waits for a port socket that has room for it.
    ///
    /// The interface's `poll_delay` already accounts for the TCP sockets'
    /// keep-alive and timeout timers, so an idle established flow's liveness
    /// checks wake the loop through that term; the UDP flows are a separate
    /// table the interface does not know about, so their idle expiry is folded
    /// in explicitly here rather than reaped only on the next unrelated wakeup.
    fn poll_timeout(&mut self) -> Option<Timespec> {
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
        for inbound in &self.inbound {
            if let Some(at) = inbound.retry_at {
                tighten(at.saturating_duration_since(now_std));
            }
        }
        limit.map(crate::poll::timeout)
    }

    /// Reads a batch of frames off the tap, classifying each ahead of the
    /// interface. A tap that fails to read — the device was deleted out
    /// from under the attachment — ends the pump; the sandbox itself is
    /// not affected.
    fn ingest_tap(&mut self) -> Result<(), PumpExit> {
        for _ in 0..READ_BATCH {
            match self.device.read_frame(&mut self.read_buf) {
                Ok(0) => {
                    return Err(PumpExit::Failed {
                        op: "reading the tap device",
                        source: None,
                    });
                }
                Ok(read) => {
                    // Classified from the read buffer, before a queue buffer is
                    // taken: a frame the interface must not answer is withheld
                    // rather than queued and then regretted.
                    if !self.consider(sniff::classify(&self.read_buf[..read])) {
                        continue;
                    }
                    // The queued frame is its own buffer, since the interface
                    // consumes it after this batch rather than during it. It
                    // comes from the device's free list, so a steady stream of
                    // traffic circulates a handful of buffers instead of
                    // allocating one per frame.
                    let mut frame = self.device.take_buffer();
                    frame.extend_from_slice(&self.read_buf[..read]);
                    self.device.enqueue(frame);
                }
                Err(Errno::AGAIN) => break,
                Err(Errno::INTR) => continue,
                Err(errno) => {
                    return Err(PumpExit::Failed {
                        op: "reading the tap device",
                        source: Some(errno.into()),
                    });
                }
            }
        }
        Ok(())
    }

    /// Acts on one classified frame before the interface sees it, and reports
    /// whether the interface may have it.
    ///
    /// TCP and UDP from any source but the guest's own address are withheld,
    /// for the reason [`Plan::is_guest`] gives. A TCP connection attempt or a
    /// UDP datagram to an admitted destination gets the receive socket the
    /// interface will deliver to. A request the interface would answer on
    /// behalf of an address it does not hold is withheld — the one thing
    /// `any_ip` would otherwise widen beyond receiving. Everything else passes
    /// through untouched.
    fn consider(&mut self, sniff: Sniff) -> bool {
        match sniff {
            Sniff::TcpSyn { src, .. } | Sniff::Udp { src, .. } if !self.plan.is_guest(src.addr) => {
                return false;
            }
            Sniff::TcpSegment { src } => return self.plan.is_guest(src),
            Sniff::TcpSyn { src, dst } => self.admit_tcp(src, dst),
            Sniff::Udp { src, dst } => self.admit_udp(src, dst),
            Sniff::Resolve { target } => return self.holds(target),
            Sniff::Echo { dst } => return self.holds(dst),
            Sniff::Other => {}
        }
        true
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
    /// retry.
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
    fn admit_tcp(&mut self, src: IpEndpoint, dst: IpEndpoint) {
        // A retransmitted attempt already has its flow; the interface
        // routes it to the existing socket. A flow that ended earlier in this
        // batch is no longer one, and is here until the batch's end reaps it.
        if self
            .flows
            .iter()
            .any(|flow| !flow.dead && flow.guest == src && flow.destination == dst)
        {
            return;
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
            return;
        }
        // The destination is decided before the budget, so a refused one is
        // reported for its own reason whatever the stack holds.
        let decided = host_target(Transport::Tcp, dst, &self.plan, self.pins()).and_then(
            |carried| match self.held(false) >= tcp::MAX_FLOWS {
                true => Err(Refused {
                    refusal: FlowRefusal::TooManyFlows,
                    name: carried.name,
                }),
                false => Ok(carried),
            },
        );
        let carried = match decided {
            Ok(carried) => carried,
            Err(refused) => {
                self.reports.offer(|| {
                    let name = refused.name.as_deref();
                    NetStackReport::refused(Transport::Tcp, src, dst, name, refused.refusal)
                });
                return;
            }
        };
        self.settle_before_listening();
        let mut socket = tcp::guest_facing_socket();
        if socket.listen(dst).is_err() {
            return;
        }
        let handle = self.sockets.add(socket);
        match TcpFlow::connect(handle, src, dst, carried.target, std::time::Instant::now()) {
            Ok(mut flow) => {
                if let Some(hold) = self.plan.policy.hold(&carried.admission, dst.port) {
                    flow.hold(hold, carried.name.clone());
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
            let accepted = match rustix::net::accept_with(
                &self.inbound[index].socket,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            ) {
                Ok(accepted) => accepted,
                Err(Errno::AGAIN) => return,
                Err(Errno::INTR | Errno::CONNABORTED) => continue,
                Err(_) => {
                    self.inbound[index].retry_at =
                        std::time::Instant::now().checked_add(ACCEPT_BACKOFF);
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
        let (guest, local_addr) = (self.inbound[index].guest, self.inbound[index].local);
        let local = IpEndpoint::new(local_addr, self.free_local_port(guest, local_addr)?);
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

    /// A local port on `local` that no flow toward `guest` is using, searched
    /// from where the last search stopped.
    fn free_local_port(&mut self, guest: IpEndpoint, local: IpAddress) -> Option<u16> {
        let span = usize::from(LOCAL_PORTS.end() - LOCAL_PORTS.start()) + 1;
        for _ in 0..span {
            let port = self.next_local_port;
            self.next_local_port = if port == *LOCAL_PORTS.end() {
                *LOCAL_PORTS.start()
            } else {
                port + 1
            };
            let taken = self.flows.iter().any(|flow| {
                flow.guest == guest && flow.destination == IpEndpoint::new(local, port)
            });
            if !taken {
                return Some(port);
            }
        }
        None
    }

    /// Admits a UDP datagram by binding a receive socket to its destination
    /// port, if policy allows the destination at all, or if it is addressed to
    /// the nameserver. The flow itself is created lazily when the datagram is
    /// drained, and reported then. A refused datagram is reported here, where
    /// it is decided, as the first of its flow's.
    ///
    /// A datagram of a flow the stack already carries is not decided again.
    /// The flow was decided when it opened and keeps that decision while it
    /// lasts, as a TCP flow keeps the one taken at its connection attempt, so
    /// a name pinned at its address later, or a pin evicted, changes nothing
    /// for it; its port socket is held while it lasts.
    fn admit_udp(&mut self, src: IpEndpoint, dst: IpEndpoint) {
        if self.plan.serves(dst) {
            if self.nameserver.is_some() {
                self.udp.keep_port(dst.port, &mut self.sockets);
            }
            return;
        }
        if self.udp.carries(src, dst) {
            return;
        }
        if let Err(refused) = host_target(Transport::Udp, dst, &self.plan, self.pins()) {
            let now = std::time::Instant::now();
            self.udp.refuse(src, dst, refused, now, &mut self.reports);
            return;
        }
        self.udp.ensure_port(dst.port, &mut self.sockets);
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
        for flow in &mut self.flows {
            let socket = self.sockets.get_mut::<tcp_socket::Socket>(flow.handle);
            progress |= flow.service(socket, &self.plan.policy, now);
            report_refusal(&mut self.reports, flow);
        }
        progress |= self.udp.service(
            &mut self.sockets,
            &self.plan,
            self.nameserver.as_mut(),
            &mut self.reports,
            now,
        );
        if let Some(nameserver) = &mut self.nameserver {
            progress |=
                nameserver.service(&mut self.sockets, &self.plan.policy, &mut self.reports, now);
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
        for flow in &mut self.flows {
            let socket = self.sockets.get_mut::<tcp_socket::Socket>(flow.handle);
            aborted |= flow.enforce_deadline(socket, now);
            report_refusal(&mut self.reports, flow);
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
        self.udp.expire(&mut self.sockets, now);
    }
}

/// Reports the refusal of `flow`'s bytes that it holds, if it holds one.
fn report_refusal(reports: &mut Reporter, flow: &mut TcpFlow) {
    if let Some(refused) = flow.refusal.take() {
        reports.offer(|| {
            let name = refused.name.as_deref();
            NetStackReport::refused(
                Transport::Tcp,
                flow.guest,
                flow.destination,
                name,
                refused.refusal,
            )
        });
    }
}

/// Applies the forwarding policy to a guest-addressed destination over
/// `transport`: where the stack carries the flow and what admitted it, or why
/// the stack refuses it (the interface answers a refused connection with a
/// reset).
///
/// This is an egress NAT: an accepted destination is reached from the host's
/// own network position and source IP, so without destination rules the
/// sandbox can reach whatever the host can, an SSRF-style egress that is by
/// design.
///
/// The refusals no configuration lifts are:
///
/// - Multicast, broadcast, unspecified, loopback, and link-local destinations,
///   in both families. Refusing loopback specifically shields host services
///   bound to `127.0.0.1` or `::1`. Link-local covers the IPv4 cloud metadata
///   services at `169.254.169.254`.
/// - The clouds' IPv6 instance services, AWS's `fd00:ec2::/32` and the
///   metadata servers of Google Cloud and Oracle Cloud; see
///   [`INSTANCE_SERVICES`].
/// - The whole IPv4 `0.0.0.0/8` "this network" block and the IPv6 addresses that
///   embed an IPv4 one — the mapped `::ffff:a.b.c.d` and the deprecated
///   compatible `::a.b.c.d` alike — so an IPv4 refusal cannot be re-expressed in
///   the other family.
/// - An address under NAT64's well-known prefix, `64:ff9b::/96`, whose embedded
///   IPv4 address the IPv4 rules refuse, for that address's reason; see
///   [`prefix::nat64_embedded`].
/// - The guest's own subnet, which is a private link between the guest and this
///   stack. Forwarding it would send the guest's on-link traffic to the host's
///   view of those addresses instead, colliding with a real LAN wherever the two
///   overlap. This subsumes the subnet's broadcast address.
///
/// A destination past those is then held to the caller's destination rules
/// ([`Policy::decide`](super::policy::Policy::decide)), which refuse what a
/// deny rule matches, and what no allow rule admits where there are allow
/// rules. A name rule matches the names `pins` holds at the destination's
/// address, the ones the stack's nameserver resolved to it, and a deny name
/// rule the aliases it resolved them through as well; `None` holds neither.
/// Without rules the refusals above are the whole policy.
///
/// The answer names the destination by the name a name rule matched where one
/// decided, and otherwise by the name most recently resolved to its address,
/// for the flow's report.
///
/// A destination in a special-purpose block that falls in the guest's subnet
/// too, as a subnet the caller configures may make one, is refused for its
/// block.
///
/// Every refusal but the guest's own subnet is answered with a reset: the guest
/// routes those destinations through the gateway, so its segment arrives, finds
/// no listener waiting for it, and the interface resets it. The subnet is
/// different in kind. Those addresses are on-link from the guest's point of
/// view, so it resolves a hardware address before sending anything, and the
/// interface answers ARP and neighbor discovery only for the addresses it owns
/// — the gateway. Nothing replies, and the connection fails when the guest's
/// own address resolution gives up. That property is [held by
/// ingestion](self), not by the interface: under `any_ip` smoltcp would answer
/// for every on-link address, and a stack that did would be claiming to be
/// each of them and then resetting.
///
/// Without rules, the refusals do not shield a host service bound to a
/// wildcard address (`0.0.0.0` or `::`): that service is reachable through the
/// host's own routable IP, which is an ordinary accepted destination, and RFC
/// 1918 LAN peers are reachable too, as is a metadata service at any routable
/// address but AWS's. A deny rule over them, or allow rules that leave them
/// out, is how a caller bounds that. The gateway address is the one special
/// case, outside the rules: on a port `host_loopback` or `host_loopback_port`
/// admits, a connection to it maps to the host's loopback, port preserved, and
/// on any other port it is refused.
pub(super) fn host_target(
    transport: Transport,
    dst: IpEndpoint,
    plan: &Plan,
    pins: Option<&Pins>,
) -> Result<Carried, Refused> {
    let address = IpAddr::from(dst.addr);
    let names = pins.into_iter().flat_map(move |pins| pins.names(address));
    let aliases = pins.into_iter().flat_map(move |pins| pins.aliases(address));
    let latest = names.clone().next();
    let refused = |refusal| Refused {
        refusal,
        name: latest.cloned(),
    };
    let fixed = match address {
        IpAddr::V4(addr) => {
            let v4 = plan
                .v4
                .as_ref()
                .ok_or_else(|| refused(FlowRefusal::ProtocolDisabled))?;
            if addr == v4.gateway {
                let loopback = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, dst.port));
                return gateway(plan, loopback, latest).map_err(refused);
            }
            refusal_v4(addr, Some(v4))
        }
        IpAddr::V6(addr) => {
            let v6 = plan
                .v6
                .as_ref()
                .ok_or_else(|| refused(FlowRefusal::ProtocolDisabled))?;
            if addr == v6.gateway {
                let loopback = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, dst.port));
                return gateway(plan, loopback, latest).map_err(refused);
            }
            if addr.is_unspecified() {
                Some(FlowRefusal::Unspecified)
            } else if addr.is_multicast() {
                Some(FlowRefusal::Multicast)
            } else if addr.is_loopback() {
                Some(FlowRefusal::Loopback)
            } else if addr.is_unicast_link_local() {
                Some(FlowRefusal::LinkLocal)
            } else if addr.to_ipv4().is_some() {
                // Both IPv4-in-IPv6 forms: mapped and the deprecated
                // compatible. `to_ipv4` accepts either, where `to_ipv4_mapped`
                // would let `::a.b.c.d` through.
                Some(FlowRefusal::EmbeddedIpv4)
            } else if let Some(embedded) = prefix::nat64_embedded(addr)
                && let Some(refusal) = refusal_v4(embedded, plan.v4.as_ref())
            {
                Some(refusal)
            } else if let Some(cloud) = instance_services(addr) {
                Some(FlowRefusal::InstanceServices { cloud })
            } else if prefix::contains(IpAddr::V6(v6.gateway), v6.prefix_len, address) {
                Some(FlowRefusal::GuestNetwork)
            } else {
                None
            }
        }
    };
    if let Some(refusal) = fixed {
        return Err(refused(refusal));
    }
    let (decision, matched) =
        plan.policy
            .decide(transport, address, dst.port, names.clone(), aliases);
    let name = matched.or(latest).cloned();
    match decision {
        Ok(admission) => Ok(Carried {
            target: SocketAddr::new(address, dst.port),
            admission,
            name,
        }),
        Err(refusal) => Err(Refused { refusal, name }),
    }
}

/// Where the stack carries a flow it admits, what admitted it, and the name
/// resolved to its destination: [`host_target`]'s answer for a destination it
/// does not refuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Carried {
    /// The host socket address the flow is carried to.
    pub(super) target: SocketAddr,
    /// What admitted the flow, for its report.
    pub(super) admission: FlowAdmission,
    /// The name the flow's report names its destination by.
    pub(super) name: Option<Arc<str>>,
}

/// Why the stack refuses a flow, and the name resolved to its destination:
/// [`host_target`]'s answer for a destination it refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Refused {
    /// Why, for the flow's report.
    pub(super) refusal: FlowRefusal,
    /// The name the flow's report names its destination by.
    pub(super) name: Option<Arc<str>>,
}

/// The gateway's answer: carried to `loopback`, the host's loopback on the
/// port the guest addressed, where the plan maps that port, and refused on any
/// other. `name` is the name resolved to the gateway's address, if any.
fn gateway(
    plan: &Plan,
    loopback: SocketAddr,
    name: Option<&Arc<str>>,
) -> Result<Carried, FlowRefusal> {
    if !plan.host_loopback.admits(loopback.port()) {
        return Err(FlowRefusal::GatewayUnmapped);
    }
    Ok(Carried {
        target: loopback,
        admission: FlowAdmission::HostLoopback,
        name: name.cloned(),
    })
}

/// Why the IPv4 rules refuse `addr`, other than as the gateway, or `None`
/// where they do not: the special-purpose blocks, and the guest's own subnet
/// where the plan has an IPv4 side.
///
/// The gateway is the caller's to settle first, since a connection to it may
/// map to host loopback. Reached through NAT64 it is just an address on the
/// guest's subnet, and refused as one.
fn refusal_v4(addr: std::net::Ipv4Addr, v4: Option<&PlanV4>) -> Option<FlowRefusal> {
    let on_link = v4.is_some_and(|v4| {
        prefix::contains(IpAddr::V4(v4.gateway), v4.prefix_len, IpAddr::V4(addr))
    });
    // 0.0.0.0/8: `is_unspecified` covers only 0.0.0.0 itself, and the rest of
    // the block is no more routable.
    if addr.octets()[0] == 0 {
        Some(FlowRefusal::Unspecified)
    } else if addr.is_multicast() {
        Some(FlowRefusal::Multicast)
    } else if addr.is_broadcast() {
        Some(FlowRefusal::Broadcast)
    } else if addr.is_loopback() {
        Some(FlowRefusal::Loopback)
    } else if addr.is_link_local() {
        Some(FlowRefusal::LinkLocal)
    } else if on_link {
        Some(FlowRefusal::GuestNetwork)
    } else {
        None
    }
}

/// The IPv6 addresses clouds serve an instance's own services at: each block,
/// its prefix length, and the cloud, as a [`FlowRefusal::InstanceServices`]
/// names it.
///
/// Their IPv4 counterparts sit in `169.254.0.0/16` and are refused as
/// link-local. These are unique local addresses instead, which the host routes
/// like any other, so nothing about the address marks them as the host's own.
/// A metadata service answers anything on the instance that asks, with the
/// instance's credentials among what it serves, so reaching one from the guest
/// would hand the guest the host's cloud identity.
///
/// - AWS reserves `fd00:ec2::/32` for them: the metadata service at
///   `fd00:ec2::254`, the DNS resolver at `fd00:ec2::253`, and the time
///   service at `fd00:ec2::123`. The whole block is refused, the resolver and
///   the time service with it, as their IPv4 counterparts are.
/// - Google Cloud serves the metadata server at `fd20:ce::254` to an instance
///   with only IPv6. Its internal networks take their ranges from `fd20::/20`,
///   so the address alone is refused.
/// - Oracle Cloud serves the metadata service at `fd00:c1::a9fe:a9fe`, which
///   cloud-init's Oracle datasource reads. A network of its customers' may take
///   its range from anywhere in `fd00::/8`, so the address alone is refused.
const INSTANCE_SERVICES: [(std::net::Ipv6Addr, u8, &str); 3] = [
    (
        std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0),
        32,
        "AWS",
    ),
    (
        std::net::Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
        128,
        "Google Cloud",
    ),
    (
        std::net::Ipv6Addr::new(0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe),
        128,
        "Oracle Cloud",
    ),
];

/// The cloud whose instance services `addr` is among, of
/// [`INSTANCE_SERVICES`].
fn instance_services(addr: std::net::Ipv6Addr) -> Option<&'static str> {
    INSTANCE_SERVICES
        .iter()
        .find(|(block, length, _)| prefix::contains(IpAddr::V6(*block), *length, IpAddr::V6(addr)))
        .map(|(_, _, cloud)| *cloud)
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

#[cfg(test)]
mod tests;
