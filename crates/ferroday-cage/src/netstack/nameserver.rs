//! The stack's nameserver: the guest's DNS, answered by the host's resolver.
//!
//! The nameserver answers on port 53 of host 3 of each network the stack
//! configures, `10.0.2.3` and `fd00::3` by default, over UDP and TCP. It asks
//! one resolver of the host's on the guest's behalf: the first nameserver the
//! host's `resolv.conf` names, read when the stack attaches, or the one the
//! configuration names. The stack's sockets are the host's, so a resolver on
//! the host's loopback is reached as any other: systemd-resolved's stub at
//! `127.0.0.53` is the common one, and an address the stack refuses as a guest
//! destination.
//!
//! It works in messages rather than as a port mapped onto the resolver. A query
//! is read, relayed, and its answer read back. Each query goes upstream on a
//! host socket of its own, connected to the resolver, under a transaction id
//! the stack draws for it and with its CD bit clear, and otherwise as the guest
//! sent it ([`dns::upstream_query`]). The connected socket takes datagrams from
//! the resolver's address alone, which a sender can forge, so the id is what
//! tells the answer from a forgery, and the guest, which knows the id it chose,
//! does not know this one. The answer goes back under the guest's id and CD
//! bit. A query goes over the transport the guest asked on: a datagram for a
//! datagram, a connection of its own for a query from a TCP connection. A
//! guest's resolver moves to TCP itself when an answer comes back truncated, as
//! it does from any resolver.
//!
//! One limit is the stack's own. It does not fragment, so a datagram answer
//! longer than one packet cannot reach the guest, whatever size the guest's
//! query offered. Such an answer is replaced with a truncated one, its question
//! and flags with no records and the TC bit set, which sends the guest's
//! resolver to TCP for the whole answer.
//!
//! Everything is bounded: [`MAX_EXCHANGES`] queries in flight, each given up
//! after [`EXCHANGE_DEADLINE`]; [`MAX_SESSIONS`] guest TCP connections, each
//! closed after [`SESSION_IDLE`] with no query and no answer moving, and each
//! holding at most [`SESSION_HELD`] bytes of answers; and [`dns::MAX_QUERY`]
//! bytes a query. A datagram past the queries in flight, or given up, is
//! dropped, as a lossy network would drop it, and the guest's resolver asks
//! again. Where the stack asks its caller, that resolver waits far longer
//! before it does
//! ([`CageBuilder::resolver_wait`](crate::CageBuilder::resolver_wait)), so one
//! past the queries in flight is answered with SERVFAIL, and for one given up
//! the nameserver asks the upstream a second time in its place, and only then
//! answers SERVFAIL. A query on a TCP connection is answered with SERVFAIL
//! instead, since its resolver waits on the connection rather than asking
//! again. Over either transport, a query the resolver refuses, or one the stack
//! cannot open a socket toward the resolver for, is answered with SERVFAIL, so
//! the guest learns of it at once.
//!
//! The destination rules decide each question before it is relayed
//! ([`Policy::decide_question`]). A name they refuse is answered NXDOMAIN, with
//! the reason as an Extended DNS Error where the guest's resolver reads EDNS,
//! and nothing is relayed. Under name rules a question for a name's HTTPS or
//! SVCB records is answered with none, since those records carry the keys a
//! client would encrypt its server name with. So is a question whose answer
//! would hold them beside others: one for every type, or for a zone. Each
//! question is reported, as it is relayed, refused or answered with no records.
//!
//! Where the stack asks its caller before it refuses
//! ([`requests`](super::requests)), a question whose name nothing decides yet is
//! held instead of answered, at most [`MAX_HELD`] of them, and nothing about it
//! goes upstream. Once its request ends it is decided again, and relayed or
//! refused as any other.
//!
//! That spares a client a refusal rather than standing in for it: on a flow the
//! stack reads, a ClientHello encrypted with the keys is refused however the
//! client came by them ([`server_name`](super::server_name)). An answer to any
//! other question is therefore relayed as it stands, and its sections are not
//! searched for such a record, which a client takes from the answer to a
//! question for it.
//!
//! The deny rules decide an answer too, by the aliases it passes through
//! ([`Policy::decide_aliases`]). One that passes through a name whose own
//! question a deny rule refuses is answered as that question is, whatever the
//! type asked for and whether or not the answer gives an address. It is
//! reported refused, after the report that relayed its question. A name's
//! records are then refused under every name that leads to them, and the
//! questions for a name's IPv4 and IPv6 addresses are answered alike.
//!
//! Each other answer the upstream gives, under any rules or none, is read for
//! the addresses it gives the asked name in records of the type asked for, A
//! or AAAA, and each is pinned to that name ([`Pins`]) before the answer goes
//! back, so the guest's first connection to an address finds its name there.
//! A pin names a flow's destination in its report, and is what a name rule
//! admits a flow by.
//!
//! A response that does not repeat the guest's question is no answer to it,
//! and glibc's resolver discards one. It is answered SERVFAIL in its place, so
//! no record whose question is not known reaches the guest past the rules.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::event::PollFlags;
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags};
use smoltcp::iface::{SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::wire::IpEndpoint;

use super::dns::{self, Query, Rcode, Refusal};
use super::pins::Pins;
use super::policy::Policy;
use super::report::{FlowAdmission, FlowRefusal, NetStackReport, Reporter};
use super::requests::{Ended, RequestId, RequestedDestination, Requests, Unasked};
use super::tcp::{lost_its_guest, start_connect};
use super::udp::{connect_host, deliverable};
use crate::mechanism::frame::retry_on_intr;

/// The port the nameserver answers on, and the one it asks its upstream on
/// where `resolv.conf` names the upstream, which names no port.
pub(super) const PORT: u16 = 53;

/// The most queries the nameserver relays at once, over both transports. What
/// becomes of one past it is [`relay`](Nameserver::relay)'s to say.
pub(super) const MAX_EXCHANGES: usize = 64;

/// Written out as 64 in `FlowRefusal::TooManyQuestions`' documentation and in
/// the guide's userspace-networking chapter.
const _: () = assert!(MAX_EXCHANGES == 64);

/// The most questions held at once for the caller's answer, each of at most
/// [`dns::MAX_QUERY`] bytes. One past it is refused.
pub(super) const MAX_HELD: usize = 64;

/// Written out as 64 in `NetStackBuilder::ask`'s and
/// `FlowRefusal::TooManyAsked`'s documentation.
const _: () = assert!(MAX_HELD == 64);

/// How long a relayed query waits for its answer before what [`Overdue`] says
/// becomes of it.
///
/// The guest's resolver has its own timeout and asks again past it: five
/// seconds a try for glibc, with tries a second apart for musl. A query outlives
/// the first of those, so a slow answer still reaches the resolver that is
/// waiting for it.
pub(super) const EXCHANGE_DEADLINE: Duration = Duration::from_secs(5);

/// The most guest TCP connections the nameserver serves at once. A connection
/// past it is refused with a reset.
pub(super) const MAX_SESSIONS: usize = 16;

/// How long a guest TCP connection may sit with no query and no answer moving
/// before the nameserver closes it, as RFC 7766 lets a server close an idle
/// connection.
pub(super) const SESSION_IDLE: Duration = Duration::from_secs(30);

/// The most queries one guest TCP connection has in flight at once, which it
/// has while none of its answers waits for the guest to read it. Past it, the
/// connection's further queries wait in its receive buffer, and the guest's
/// sends then wait on its window.
const SESSION_IN_FLIGHT: usize = 8;

/// The longest answer a guest TCP connection is sent, with its length prefix.
const FRAMED_ANSWER: usize = 2 + MAX_MESSAGE;

/// The most answer bytes one guest TCP connection holds: those waiting for room
/// in its transmit buffer, and the longest answer each of its queries in flight
/// can bring. A query is read only where its own answer at the longest fits
/// beside them ([`has_room_for_a_query`]), so a guest that sends and never reads
/// holds this much at most, and one that reads keeps [`SESSION_IN_FLIGHT`]
/// queries in flight.
const SESSION_HELD: usize = SESSION_IN_FLIGHT * FRAMED_ANSWER;

/// A guest TCP connection's receive buffer: one query of the longest the
/// nameserver takes, with its length prefix.
const SESSION_RX: usize = 2 + dns::MAX_QUERY;

/// A guest TCP connection's transmit buffer. An answer longer than it waits in
/// the connection's backlog and goes as the guest reads.
const SESSION_TX: usize = 16 * 1024;

/// The most datagram answers waiting for room in the port socket's transmit
/// ring. An answer past it is dropped.
const MAX_OUTBOX: usize = 64;

/// The most datagrams one pass reads from an exchange's socket in search of its
/// answer. One is the answer, and any other is the upstream's, for another
/// query; without a bound, an upstream that sends those faster than they are
/// read would keep the pump reading them and nothing else. What is left is
/// read on the next pass, which the socket wakes the pump for.
const ANSWER_BATCH: usize = 8;

/// The longest message a DNS length prefix can state, and so the longest
/// answer the nameserver reads.
const MAX_MESSAGE: usize = u16::MAX as usize;

/// The resolver the host itself asks: the first nameserver its `resolv.conf`
/// names, on [`PORT`], or `127.0.0.1` where it names none, as glibc and musl
/// take a file that names none.
///
/// The file is read as bytes, as the C libraries read it. A comment or a
/// search domain can hold bytes that are not UTF-8, and a file read as text
/// would then name no nameserver at all.
pub(super) fn host_upstream() -> SocketAddr {
    let named = std::fs::read("/etc/resolv.conf")
        .ok()
        .and_then(|contents| first_nameserver(&contents));
    SocketAddr::new(named.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)), PORT)
}

/// The first nameserver `contents`, a `resolv.conf`, names that reads as an
/// address.
///
/// A `nameserver` line is the keyword, a space or a tab, and the address. The
/// address is read as musl reads it, as far as the next byte C's `isspace`
/// counts, which is `is_ascii_whitespace`'s and a vertical tab. glibc ends it at
/// a space or a tab alone. In a file whose lines end in a carriage return and a
/// line feed it reads no address, and asks `127.0.0.1`, where the resolver the
/// file was written to name is the one worth asking.
///
/// A line that runs the keyword into its value names nothing to either, so it
/// names nothing here. An address with a scope, `fe80::1%eth0`, names an
/// interface by name, which this does not resolve, so the line is passed over
/// for the next, as is one whose address is not text, and one in a short form
/// `inet_aton` expands, `192.0.2` say.
pub(super) fn first_nameserver(contents: &[u8]) -> Option<IpAddr> {
    let space = |byte: &u8| byte.is_ascii_whitespace() || *byte == b'\x0b';
    contents.split(|&byte| byte == b'\n').find_map(|line| {
        let value = line.strip_prefix(b"nameserver")?;
        if !matches!(value.first(), Some(b' ' | b'\t')) {
            return None;
        }
        let address = value.split(space).find(|word| !word.is_empty())?;
        std::str::from_utf8(address).ok()?.parse().ok()
    })
}

/// What a question is decided by, and where what becomes of it is told.
pub(super) struct Deciding<'a> {
    /// The destination rules, and the caller's answers.
    pub(super) policy: &'a Policy,
    /// The requests made of the caller, where the stack asks.
    pub(super) requests: Option<&'a mut Requests>,
    pub(super) reports: &'a mut Reporter,
    pub(super) now: Instant,
}

/// What the rules have the nameserver do with a question, before anything is
/// asked of the caller or of the resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Fate {
    /// Answered NXDOMAIN, unless the stack asks its caller about the name
    /// first ([`Policy::suggest_question`]).
    Refused(FlowRefusal),
    /// Answered with no records: the question asks for service bindings, which
    /// name an address a name rule could not hold a flow to.
    Withheld,
    /// Relayed to the resolver.
    Relayed(FlowAdmission),
}

impl Fate {
    /// What `policy` has the nameserver do with a question for `name`'s
    /// records of `record_type`.
    ///
    /// The nameserver decides each question it takes by this, and the
    /// explanation of a destination asks it before any launch.
    pub(super) fn of(policy: &Policy, name: &str, record_type: u16) -> Fate {
        match policy.decide_question(name) {
            Err(refusal) => Fate::Refused(refusal),
            Ok(_) if policy.has_names() && dns::asks_for_service_bindings(record_type) => {
                Fate::Withheld
            }
            Ok(admission) => Fate::Relayed(admission),
        }
    }
}

/// Where a relayed query came from, and so where its answer goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// A datagram from `guest` to the nameserver at `server`, which the answer
    /// goes back from.
    Datagram {
        guest: IpEndpoint,
        server: IpEndpoint,
    },
    /// A query on the guest TCP connection with this [`Session::id`].
    ///
    /// Not its socket's handle: smoltcp gives a removed socket's slot to the
    /// next one added, so a connection reaped while its queries were in flight
    /// would hand their answers, and its count of them, to the next.
    Session(u64),
}

/// What became of a query the nameserver was to relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Relayed {
    /// It went upstream.
    Upstream,
    /// It was answered SERVFAIL, past [`MAX_EXCHANGES`].
    Full,
    /// It did not go for another reason, which is not reported: a datagram
    /// dropped past the bound, or a socket that could not be made.
    Unsent,
}

/// What becomes of a query whose answer has not come by its deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Overdue {
    /// It is dropped, and the guest's resolver asks again in its own time.
    Drop,
    /// It goes upstream a second time, and fails where that brings no answer
    /// either.
    ///
    /// A guest whose resolver is told to wait for the caller's answer waits as
    /// long for one lost upstream. A failure at once is no substitute: a resolver
    /// that asks for a name's IPv4 and IPv6 addresses together can take the
    /// failure of one as the name having none.
    Repeat,
    /// It is answered SERVFAIL.
    Fail,
}

/// One query relayed to the upstream, and its socket there.
struct Exchange {
    origin: Origin,
    /// The guest's end of the query, which a report names.
    guest: IpEndpoint,
    /// The query as the guest sent it, which a reply the nameserver writes
    /// itself repeats the question of, and whose header the answer is given
    /// back ([`dns::restore_header`]).
    query: Vec<u8>,
    /// The name the query asks about, which the answer's addresses are pinned
    /// to.
    name: Arc<str>,
    /// The transaction id the query went upstream under, the stack's own,
    /// which its answer carries.
    id: u16,
    /// The socket connected to the upstream, nonblocking.
    host: OwnedFd,
    /// The stream state of a query relayed over TCP; `None` for a datagram.
    stream: Option<Stream>,
    /// When the query is overdue.
    deadline: Instant,
    /// What becomes of it then.
    overdue: Overdue,
    /// Whether the socket may take or hold something, as far as the pump's last
    /// poll and the sends and reads since say; see
    /// [`Nameserver::note_polled`].
    ready: bool,
    /// The exchange is over, answered or failed; it is reaped.
    done: bool,
}

impl Exchange {
    /// Sends the query upstream again, under the id it went by, so an answer to
    /// either is taken. Answers whether it went.
    fn repeat(&self) -> bool {
        dns::read_query(&self.query).is_ok_and(|query| {
            let sent = dns::upstream_query(&query, self.id);
            rustix::net::send(&self.host, &sent, SendFlags::NOSIGNAL).is_ok()
        })
    }
}

/// One query held for the caller's answer about its name.
struct HeldQuestion {
    /// The request it waits on.
    request: RequestId,
    origin: Origin,
    /// The guest's end of the query, which a report names.
    guest: IpEndpoint,
    /// The query as the guest sent it.
    query: Vec<u8>,
}

/// The upstream side of a query relayed over TCP.
struct Stream {
    /// The query with its length prefix.
    out: Vec<u8>,
    /// How much of `out` the socket has taken.
    written: usize,
    /// The answer as it arrives, its length prefix first.
    inbound: Vec<u8>,
}

/// One guest TCP connection to the nameserver.
struct Session {
    /// The connection's own number, which no other connection of this
    /// nameserver is given; see [`Origin::Session`].
    id: u64,
    /// The guest-facing smoltcp socket.
    handle: SocketHandle,
    /// The guest endpoint and the nameserver endpoint it connected to, the
    /// connection's identity.
    guest: IpEndpoint,
    server: IpEndpoint,
    /// Answers, each with its length prefix, waiting for room in the socket's
    /// transmit buffer.
    backlog: Vec<u8>,
    /// When a query or an answer last moved.
    last_active: Instant,
    /// The guest has finished sending and nothing is left to answer, so the
    /// socket has been closed from this side.
    closing: bool,
    /// The connection is over; the pump reaps it with its socket.
    dead: bool,
}

/// A datagram answer waiting for room in the port socket's transmit ring.
struct Datagram {
    guest: IpEndpoint,
    server: IpEndpoint,
    message: Vec<u8>,
}

/// The nameserver's state: the queries in flight, the guest TCP connections,
/// and the datagram answers waiting to go.
pub(super) struct Nameserver {
    upstream: SocketAddr,
    /// The interface MTU, which bounds a datagram answer; see
    /// [`deliverable`].
    mtu: usize,
    exchanges: Vec<Exchange>,
    /// The questions that wait for the caller's answer, at most [`MAX_HELD`] of
    /// them.
    held: Vec<HeldQuestion>,
    sessions: Vec<Session>,
    /// The next connection's [`Session::id`].
    next_session: u64,
    outbox: VecDeque<Datagram>,
    /// The names the upstream's answers resolved, by address.
    pins: Pins,
    /// The buffer every read copies through, allocated once.
    scratch: Box<[u8]>,
}

impl Nameserver {
    /// A nameserver that asks `upstream`, for an interface of `mtu`.
    pub(super) fn new(upstream: SocketAddr, mtu: u16) -> Nameserver {
        Nameserver {
            upstream,
            mtu: usize::from(mtu),
            exchanges: Vec::new(),
            held: Vec::new(),
            sessions: Vec::new(),
            next_session: 0,
            outbox: VecDeque::new(),
            pins: Pins::default(),
            scratch: vec![0; MAX_MESSAGE].into_boxed_slice(),
        }
    }

    /// The names the upstream's answers resolved, by the addresses they gave.
    pub(super) fn pins(&self) -> &Pins {
        &self.pins
    }

    /// Takes a datagram the guest at `guest` sent to the nameserver at
    /// `server`: decides a query as `deciding` has it, and relays, answers or
    /// holds it; answers a message that is not a query it relays; and drops
    /// anything else.
    pub(super) fn query_datagram(
        &mut self,
        guest: IpEndpoint,
        server: IpEndpoint,
        message: &[u8],
        deciding: &mut Deciding<'_>,
    ) {
        let origin = Origin::Datagram { guest, server };
        match dns::read_query(message) {
            Ok(query) => self.take(origin, guest, query, deciding),
            Err(Refusal::Unanswerable) => {}
            Err(Refusal::Answer(rcode)) => {
                if let Some(reply) = dns::refusal(message, rcode) {
                    self.deliver(origin, reply);
                }
            }
        }
    }

    /// Decides `query`, from the guest at `guest` by way of `origin`, as
    /// `deciding` has it: answers it NXDOMAIN where the rules refuse its name,
    /// with no records where name rules withhold the records it asks for, and
    /// relays it otherwise. Where the stack asks its caller about the name
    /// first, holds it until the request ends. Reports what became of it.
    fn take(
        &mut self,
        origin: Origin,
        guest: IpEndpoint,
        query: Query<'_>,
        deciding: &mut Deciding<'_>,
    ) {
        let name: Arc<str> = query.name().into();
        let record_type = query.record_type();
        match Fate::of(deciding.policy, &name, record_type) {
            Fate::Refused(refusal) => {
                let refusal = match self.hold(origin, guest, &query, &refusal, deciding) {
                    Some(Ok(())) => return,
                    Some(Err(unasked)) => unasked.refusal(refusal),
                    None => refusal,
                };
                self.refuse(origin, guest, &query, refusal, deciding.reports);
            }
            Fate::Withheld => {
                self.deliver(origin, dns::no_records(&query));
                deciding
                    .reports
                    .offer(|| NetStackReport::withheld(guest, &name, record_type));
            }
            Fate::Relayed(admission) => {
                match self.relay(origin, guest, query, Arc::clone(&name), deciding) {
                    Relayed::Upstream => deciding
                        .reports
                        .offer(|| NetStackReport::relayed(guest, &name, record_type, admission)),
                    Relayed::Full => deciding.reports.offer(|| {
                        let refusal = FlowRefusal::TooManyQuestions;
                        NetStackReport::question_refused(guest, &name, record_type, refusal)
                    }),
                    Relayed::Unsent => {}
                }
            }
        }
    }

    /// Answers `query` NXDOMAIN, with `refusal` as the reason, and reports it
    /// refused.
    fn refuse(
        &mut self,
        origin: Origin,
        guest: IpEndpoint,
        query: &Query<'_>,
        refusal: FlowRefusal,
        reports: &mut Reporter,
    ) {
        self.deliver(origin, dns::blocked(query, &refusal.to_string()));
        reports.offer(|| {
            NetStackReport::question_refused(guest, &query.name(), query.record_type(), refusal)
        });
    }

    /// Holds `query`, which the rules refuse with `refusal`, for the caller's
    /// answer about its name. `None` where the stack does not ask about it, and
    /// an error where it would and cannot.
    ///
    /// A resolver sends its datagram again while it waits, and one copy is held:
    /// one answer is all that the resolver takes. A TCP connection's queries are
    /// each held, since each is answered.
    fn hold(
        &mut self,
        origin: Origin,
        guest: IpEndpoint,
        query: &Query<'_>,
        refusal: &FlowRefusal,
        deciding: &mut Deciding<'_>,
    ) -> Option<Result<(), Unasked>> {
        let requests = deciding.requests.as_deref_mut()?;
        let name = query.name();
        let rule = deciding
            .policy
            .suggest_question(&name, query.record_type(), refusal)?;
        let repeated = matches!(origin, Origin::Datagram { .. })
            && self
                .held
                .iter()
                .any(|held| held.origin == origin && held.query == query.message());
        if repeated {
            return Some(Ok(()));
        }
        if self.held.len() >= MAX_HELD {
            return Some(Err(Unasked::TooMany));
        }
        let destination = || RequestedDestination::Name { name };
        let asked = requests.ask(rule, destination, deciding.reports, deciding.now);
        Some(asked.map(|request| {
            self.held.push(HeldQuestion {
                request,
                origin,
                guest,
                query: query.message().to_vec(),
            });
        }))
    }

    /// Decides the held questions again as `deciding` has it, once requests have
    /// `ended`: each goes on as the rules and the answers now say, and one the
    /// stack would still ask about waits on while its request is open, and is
    /// refused where that has ended.
    pub(super) fn settle(&mut self, ended: &Ended, deciding: &mut Deciding<'_>) {
        for held in std::mem::take(&mut self.held) {
            // Read as a query when it was held.
            let Ok(query) = dns::read_query(&held.query) else {
                continue;
            };
            let policy = deciding.policy;
            let undecided = policy
                .decide_question(&query.name())
                .err()
                .filter(|refusal| {
                    let asked =
                        policy.suggest_question(&query.name(), query.record_type(), refusal);
                    asked.is_some()
                });
            let refused = match &undecided {
                Some(refusal) => match ended.refusal(held.request, refusal) {
                    None => {
                        self.held.push(held);
                        continue;
                    }
                    refused => refused,
                },
                None => None,
            };
            if let Origin::Session(id) = held.origin
                && let Some(session) = self.sessions.iter_mut().find(|session| session.id == id)
            {
                // It did not idle while it waited, and has the whole of its
                // time from here.
                session.last_active = deciding.now;
            }
            match refused {
                Some(refusal) => {
                    self.refuse(held.origin, held.guest, &query, refusal, deciding.reports);
                }
                None => self.take(held.origin, held.guest, query, deciding),
            }
        }
    }

    /// Opens a guest TCP connection to the nameserver at `server`: a listening
    /// socket the interface's processing of the connection's SYN lands on.
    ///
    /// Answers whether one is listening, a retransmitted SYN's included. Where
    /// none is, past [`MAX_SESSIONS`], the interface answers the SYN with a
    /// reset.
    pub(super) fn open_session(
        &mut self,
        sockets: &mut SocketSet<'static>,
        guest: IpEndpoint,
        server: IpEndpoint,
        now: Instant,
    ) -> bool {
        if self.has_session(guest, server) {
            return true;
        }
        if self.sessions.iter().filter(|session| !session.dead).count() >= MAX_SESSIONS {
            return false;
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; SESSION_RX]),
            tcp::SocketBuffer::new(vec![0; SESSION_TX]),
        );
        if socket.listen(server).is_err() {
            return false;
        }
        let id = self.next_session;
        self.next_session += 1;
        self.sessions.push(Session {
            id,
            handle: sockets.add(socket),
            guest,
            server,
            backlog: Vec::new(),
            last_active: now,
            closing: false,
            dead: false,
        });
        true
    }

    /// Whether a live session serves `guest`'s connection to `server`, which a
    /// retransmitted SYN of the connection reaches.
    pub(super) fn has_session(&self, guest: IpEndpoint, server: IpEndpoint) -> bool {
        self.sessions
            .iter()
            .any(|session| session.guest == guest && session.server == server && !session.dead)
    }

    /// Ends each session whose socket an interface poll left bound to no
    /// guest endpoint, or to another than the session's, as a flow is ended
    /// ([`lost_its_guest`]). Such a session's reports would name another
    /// connection's queries by its own port.
    pub(super) fn end_unbound(&mut self, sockets: &mut SocketSet<'static>) {
        for session in &mut self.sessions {
            let socket = sockets.get_mut::<tcp::Socket>(session.handle);
            if !session.dead && lost_its_guest(socket, session.guest) {
                socket.abort();
                session.dead = true;
            }
        }
    }

    /// Each live session's guest endpoint, and the endpoint its socket is
    /// bound to, if any.
    #[cfg(test)]
    pub(super) fn session_ends(
        &self,
        sockets: &SocketSet<'static>,
    ) -> Vec<(IpEndpoint, Option<IpEndpoint>)> {
        self.sessions
            .iter()
            .filter(|session| !session.dead)
            .map(|session| {
                let socket = sockets.get::<tcp::Socket>(session.handle);
                (session.guest, socket.remote_endpoint())
            })
            .collect()
    }

    /// Relays `query`, already read as one and asking about `name`, from the
    /// guest at `guest` by way of `origin`: a socket of its own toward the
    /// upstream, over the transport `origin` asked on, and a transaction id of
    /// its own drawn from the kernel's randomness ([`dns::upstream_query`]).
    /// Answers what became of it.
    ///
    /// A datagram past [`MAX_EXCHANGES`] is dropped, as a lossy network drops
    /// one, and the guest's resolver asks again. A query on a TCP connection
    /// past it is answered with SERVFAIL instead: its resolver waits on the
    /// connection rather than retrying a lost datagram. So is a datagram where
    /// the stack asks its caller, since the guest's resolver then waits as long
    /// as the caller may take before it asks again. So is a query whose socket
    /// cannot be made, or whose id cannot be drawn.
    fn relay(
        &mut self,
        origin: Origin,
        guest: IpEndpoint,
        query: Query<'_>,
        name: Arc<str>,
        deciding: &Deciding<'_>,
    ) -> Relayed {
        let stream = matches!(origin, Origin::Session(_));
        let overdue = match stream {
            true => Overdue::Fail,
            false if deciding.requests.is_some() => Overdue::Repeat,
            false => Overdue::Drop,
        };
        let full = self
            .exchanges
            .iter()
            .filter(|exchange| !exchange.done)
            .count()
            >= MAX_EXCHANGES;
        if full && overdue == Overdue::Drop {
            return Relayed::Unsent;
        }
        if full {
            self.deliver(origin, dns::failure(&query, Rcode::ServerFailure));
            return Relayed::Full;
        }
        let mut id = [0; 2];
        let opened = crate::host::fill_random(&mut id).and_then(|()| {
            let sent = dns::upstream_query(&query, u16::from_be_bytes(id));
            let host = match stream {
                true => start_connect(self.upstream)?.0,
                false => open_datagram(self.upstream, &sent)?,
            };
            Ok((host, sent))
        });
        let (host, sent) = match opened {
            Ok(opened) => opened,
            Err(_) => {
                self.deliver(origin, dns::failure(&query, Rcode::ServerFailure));
                return Relayed::Unsent;
            }
        };
        let stream = stream.then(|| {
            let mut out = Vec::with_capacity(2 + sent.len());
            // The query is at most `dns::MAX_QUERY` bytes, which a prefix holds.
            out.extend_from_slice(&u16::try_from(sent.len()).unwrap_or(u16::MAX).to_be_bytes());
            out.extend_from_slice(&sent);
            Stream {
                out,
                written: 0,
                inbound: Vec::new(),
            }
        });
        self.exchanges.push(Exchange {
            origin,
            guest,
            query: query.message().to_vec(),
            name,
            id: u16::from_be_bytes(id),
            host,
            stream,
            deadline: deciding.now + EXCHANGE_DEADLINE,
            overdue,
            ready: true,
            done: false,
        });
        Relayed::Upstream
    }

    /// How many of the TCP connection `id`'s queries are yet to be answered:
    /// those in flight upstream, and those held for the caller's answer.
    fn unanswered(&self, id: u64) -> usize {
        let of = Origin::Session(id);
        let in_flight = self
            .exchanges
            .iter()
            .filter(|exchange| !exchange.done && exchange.origin == of);
        let held = self.held.iter().filter(|held| held.origin == of);
        in_flight.count() + held.count()
    }

    /// When `session` is closed for idleness, or `None` while a question of its
    /// waits for the caller's answer.
    fn idle_at(&self, session: &Session) -> Option<Instant> {
        let of = Origin::Session(session.id);
        let held = self.held.iter().any(|held| held.origin == of);
        (!held).then(|| session.last_active + SESSION_IDLE)
    }

    /// Sends `message` toward `origin`: into the outbox for a datagram, which
    /// one past [`MAX_OUTBOX`] is dropped from, or into its TCP connection's
    /// backlog, with its length prefix. A message for a connection that has
    /// ended goes nowhere.
    fn deliver(&mut self, origin: Origin, message: Vec<u8>) {
        match origin {
            Origin::Datagram { guest, server } => {
                if self.outbox.len() < MAX_OUTBOX {
                    self.outbox.push_back(Datagram {
                        guest,
                        server,
                        message,
                    });
                }
            }
            Origin::Session(id) => {
                let Some(session) = self
                    .sessions
                    .iter_mut()
                    .find(|session| session.id == id && !session.dead)
                else {
                    return;
                };
                // A message here is a query's answer or a reply of the
                // nameserver's own, at most `MAX_MESSAGE` bytes either way.
                let length = u16::try_from(message.len()).unwrap_or(u16::MAX);
                session.backlog.extend_from_slice(&length.to_be_bytes());
                session.backlog.extend_from_slice(&message);
            }
        }
    }

    /// The upstream sockets to wait on, with what each waits for: a stream
    /// still sending its query waits to write, and everything else to read.
    /// Each comes with the index [`note_polled`](Self::note_polled) takes what
    /// `poll` reports of it by.
    pub(super) fn interest(&self) -> impl Iterator<Item = (usize, &OwnedFd, PollFlags)> {
        self.exchanges
            .iter()
            .enumerate()
            .filter(|(_, exchange)| !exchange.done)
            .map(|(index, exchange)| {
                let writing = exchange
                    .stream
                    .as_ref()
                    .is_some_and(|stream| stream.written < stream.out.len());
                let interest = if writing {
                    PollFlags::OUT
                } else {
                    PollFlags::IN
                };
                (index, &exchange.host, interest)
            })
    }

    /// Records whether a poll reported anything at the upstream socket
    /// [`interest`](Self::interest) gave `index` for.
    ///
    /// An exchange is served only while its socket is ready, until a send or a
    /// read there would block, so a pass makes no call for one whose upstream
    /// is quiet. A new exchange's socket is ready until then, since no poll has
    /// watched it. An exchange keeps no whole answer between passes, so beside
    /// its socket it waits on its deadline alone.
    pub(super) fn note_polled(&mut self, index: usize, ready: bool) {
        self.exchanges[index].ready = ready;
    }

    /// How many upstream sockets [`interest`](Self::interest) can yield.
    pub(super) fn socket_count(&self) -> usize {
        self.exchanges.len()
    }

    /// Moves everything: the guest TCP connections' queries in, decided and
    /// reported as `deciding` has it, and their answers out, and every exchange's
    /// query up and answer back, the answer decided and reported the same way.
    /// Returns whether anything moved.
    pub(super) fn service(
        &mut self,
        sockets: &mut SocketSet<'static>,
        deciding: &mut Deciding<'_>,
    ) -> bool {
        let mut progress = self.serve_sessions(sockets, deciding);
        progress |= self.serve_exchanges(deciding.policy, deciding.reports);
        // The answers just delivered to sessions go out on this pass rather
        // than waiting on the next.
        progress |= self.flush_sessions(sockets, deciding.now);
        progress
    }

    /// Reads each session's complete queries and takes them as a datagram's
    /// are taken.
    fn serve_sessions(
        &mut self,
        sockets: &mut SocketSet<'static>,
        deciding: &mut Deciding<'_>,
    ) -> bool {
        let mut progress = false;
        let mut index = 0;
        while index < self.sessions.len() {
            let (id, guest) = (self.sessions[index].id, self.sessions[index].guest);
            while let Some(query) = self.next_query(index, sockets) {
                progress = true;
                self.sessions[index].last_active = deciding.now;
                let origin = Origin::Session(id);
                match dns::read_query(&query) {
                    Ok(read) => self.take(origin, guest, read, deciding),
                    // A response, or a fragment of a header, has nothing to
                    // repeat and is passed over, as a datagram's is.
                    Err(Refusal::Unanswerable) => {}
                    Err(Refusal::Answer(rcode)) => {
                        if let Some(reply) = dns::refusal(&query, rcode) {
                            self.deliver(origin, reply);
                        }
                    }
                }
            }
            index += 1;
        }
        progress
    }

    /// The next complete query on session `index`, dequeued, or `None` where
    /// none has arrived whole or the session holds as much as it may.
    ///
    /// A length prefix of zero, or past [`dns::MAX_QUERY`], names no query the
    /// nameserver takes, and the connection is reset.
    fn next_query(&mut self, index: usize, sockets: &mut SocketSet<'static>) -> Option<Vec<u8>> {
        let unanswered = self.unanswered(self.sessions[index].id);
        let session = &mut self.sessions[index];
        if session.dead
            || session.closing
            || !has_room_for_a_query(session.backlog.len(), unanswered)
        {
            return None;
        }
        let socket = sockets.get_mut::<tcp::Socket>(session.handle);
        let length = match framed(announced(socket), socket.recv_queue()) {
            Framed::Incomplete => return None,
            Framed::Refused => {
                socket.abort();
                session.dead = true;
                return None;
            }
            Framed::Whole(length) => length,
        };
        let mut framed = vec![0; 2 + length];
        let read = socket.recv_slice(&mut framed).ok()?;
        debug_assert_eq!(read, framed.len(), "the queue held the whole query");
        framed.drain(..2);
        Some(framed)
    }

    /// Writes each session's backlog into its socket as far as there is room,
    /// and closes a session whose guest has finished sending once every query
    /// it sent is answered and the answers are out.
    fn flush_sessions(&mut self, sockets: &mut SocketSet<'static>, now: Instant) -> bool {
        let mut progress = false;
        for index in 0..self.sessions.len() {
            let unanswered = self.unanswered(self.sessions[index].id);
            let session = &mut self.sessions[index];
            if session.dead {
                continue;
            }
            let socket = sockets.get_mut::<tcp::Socket>(session.handle);
            if !session.backlog.is_empty()
                && let Ok(sent) = socket.send_slice(&session.backlog)
                && sent > 0
            {
                session.backlog.drain(..sent);
                session.last_active = now;
                progress = true;
            }
            // The guest's FIN has arrived and every whole query before it has
            // been read: it will ask nothing more, and one the FIN cut short
            // has no more to come. CLOSE-WAIT is the one state that says so,
            // since this side closes only after the guest has. Asking whether
            // the socket may still receive would not do: it may not before its
            // handshake completes either.
            let whole = announced(socket).is_some_and(|length| socket.recv_queue() >= 2 + length);
            let finished = socket.state() == tcp::State::CloseWait && !whole;
            if finished && !session.closing && unanswered == 0 && session.backlog.is_empty() {
                socket.close();
                session.closing = true;
                progress = true;
            }
        }
        progress
    }

    /// Moves every exchange that is ready: a stream's query up, and any answer
    /// back. An answer `policy` refuses is reported to `reports`, and its refusal goes
    /// back in its place.
    fn serve_exchanges(&mut self, policy: &Policy, reports: &mut Reporter) -> bool {
        let mut progress = false;
        let mut finished = Vec::new();
        for (index, exchange) in self.exchanges.iter_mut().enumerate() {
            if exchange.done || !exchange.ready {
                continue;
            }
            let outcome = match &mut exchange.stream {
                None => read_datagram(&exchange.host, exchange.id, &mut self.scratch),
                Some(stream) => {
                    advance_stream(&exchange.host, stream, exchange.id, &mut self.scratch)
                }
            };
            match outcome {
                Outcome::Waiting { moved } => {
                    exchange.ready = false;
                    progress |= moved;
                }
                Outcome::Unfinished => {}
                Outcome::Answered(answer) => {
                    progress = true;
                    exchange.done = true;
                    finished.push((index, Some(answer)));
                }
                Outcome::Failed => {
                    progress = true;
                    exchange.done = true;
                    finished.push((index, None));
                }
            }
        }
        for (index, answer) in finished {
            let exchange = &self.exchanges[index];
            let origin = exchange.origin;
            let Ok(query) = dns::read_query(&exchange.query) else {
                continue;
            };
            let Some(mut answer) = answer else {
                let failure = dns::failure(&query, Rcode::ServerFailure);
                self.deliver(origin, failure);
                continue;
            };
            dns::restore_header(&query, &mut answer);
            // A response that does not repeat the question is no answer to
            // it: what its records are records of is not known, so no rule
            // was shown them and nothing is pinned from them. The guest is told
            // the resolution failed, as it is where the upstream gave none.
            let Some(read) = dns::read_answer(&query, &answer) else {
                self.deliver(origin, dns::failure(&query, Rcode::ServerFailure));
                continue;
            };
            // An answer that passes through more than was read may pass
            // through a name a deny rule matches, which no rule was shown. It
            // is no answer to give under one. The guest is told the resolution
            // failed, as it is where the upstream gave none, or sent to TCP
            // where the upstream cut the answer to fit its datagram, which is
            // what left a record of it unread.
            if read.cut_short && policy.denies_names() {
                let cut_to_fit =
                    matches!(origin, Origin::Datagram { .. }) && dns::is_truncated(&answer);
                let reply = match cut_to_fit {
                    true => dns::truncated(&query, &answer),
                    false => dns::failure(&query, Rcode::ServerFailure),
                };
                self.deliver(origin, reply);
                continue;
            }
            let message = match policy.decide_aliases(&read.aliases) {
                Err((refusal, alias)) => {
                    let reason = format!("{refusal}, by way of its alias {alias}");
                    let (guest, name) = (exchange.guest, &exchange.name);
                    reports.offer(|| {
                        NetStackReport::question_refused(guest, name, query.record_type(), refusal)
                    });
                    dns::blocked(&query, &reason)
                }
                Ok(denied) => {
                    // Pinned before the answer goes, so the guest's first
                    // connection to an address it gives finds the name there.
                    for address in read.addresses {
                        self.pins.pin(address, &exchange.name, &denied);
                    }
                    match origin {
                        Origin::Datagram { server, .. }
                            if answer.len() > deliverable(self.mtu, &server) =>
                        {
                            dns::truncated(&query, &answer)
                        }
                        _ => answer,
                    }
                }
            };
            self.deliver(origin, message);
        }
        progress
    }

    /// Sends the datagram answers waiting in the outbox through the port
    /// socket the nameserver's queries arrived on, as far as its transmit ring
    /// has room. Returns whether any left the outbox, sent, or dropped for an
    /// endpoint no datagram can be sent to.
    pub(super) fn send_datagrams(&mut self, socket: &mut udp::Socket<'_>) -> bool {
        let mut progress = false;
        while socket.can_send() {
            let Some(datagram) = self.outbox.pop_front() else {
                break;
            };
            let meta = udp::UdpMetadata {
                endpoint: datagram.guest,
                local_address: Some(datagram.server.addr),
                meta: Default::default(),
            };
            match socket.send_slice(&datagram.message, meta) {
                Ok(()) => progress = true,
                // The ring had a metadata slot but not the payload bytes. It
                // drains on the next interface poll, so the answer waits.
                Err(udp::SendError::BufferFull) => {
                    self.outbox.push_front(datagram);
                    break;
                }
                // An endpoint no datagram can be sent to never becomes one,
                // and an answer kept for it would hold up every answer behind
                // it.
                Err(udp::SendError::Unaddressable) => progress = true,
            }
        }
        progress
    }

    /// Whether answers wait in the outbox, which only the port socket can
    /// send.
    pub(super) fn has_datagrams(&self) -> bool {
        !self.outbox.is_empty()
    }

    /// The time until the nearest exchange is given up or session closed for
    /// idleness, for the pump's poll timeout.
    pub(super) fn next_deadline(&self, now: Instant) -> Option<Duration> {
        let exchanges = self
            .exchanges
            .iter()
            .filter(|exchange| !exchange.done)
            .map(|exchange| exchange.deadline.saturating_duration_since(now));
        let sessions = self
            .sessions
            .iter()
            .filter(|session| !session.dead)
            .filter_map(|session| self.idle_at(session))
            .map(|idle_at| idle_at.saturating_duration_since(now));
        exchanges.chain(sessions).min()
    }

    /// Deals with the exchanges past their deadline as [`Overdue`] has it, and
    /// resets the sessions idle past
    /// [`SESSION_IDLE`] or whose socket has ended. Returns whether any socket
    /// was written to or aborted, since what it sends then waits on the
    /// interface's next dispatch.
    pub(super) fn enforce_deadlines(
        &mut self,
        sockets: &mut SocketSet<'static>,
        now: Instant,
    ) -> bool {
        let mut failed = Vec::new();
        for exchange in &mut self.exchanges {
            if exchange.done || now < exchange.deadline {
                continue;
            }
            if exchange.overdue == Overdue::Repeat {
                exchange.overdue = Overdue::Fail;
                if exchange.repeat() {
                    exchange.deadline = now + EXCHANGE_DEADLINE;
                    continue;
                }
            }
            exchange.done = true;
            if exchange.overdue == Overdue::Fail
                && let Ok(query) = dns::read_query(&exchange.query)
            {
                failed.push((exchange.origin, dns::failure(&query, Rcode::ServerFailure)));
            }
        }
        let mut unsent = false;
        if !failed.is_empty() {
            for (origin, reply) in failed {
                self.deliver(origin, reply);
            }
            // Nothing else would wake the pump to write the replies out.
            unsent |= self.flush_sessions(sockets, now);
        }
        for index in 0..self.sessions.len() {
            let idle_at = self.idle_at(&self.sessions[index]);
            let session = &mut self.sessions[index];
            if session.dead {
                continue;
            }
            let socket = sockets.get_mut::<tcp::Socket>(session.handle);
            match socket.state() {
                // Closed by both sides, or reset by the guest.
                tcp::State::Closed => session.dead = true,
                // Closed from this side first. The wait guards against a late
                // segment on a path that has none, as a flow's does; see
                // `TcpFlow::leave_time_wait`.
                tcp::State::TimeWait => {
                    socket.abort();
                    session.dead = true;
                }
                _ if idle_at.is_some_and(|idle_at| now >= idle_at) => {
                    socket.abort();
                    session.dead = true;
                    unsent = true;
                }
                _ => {}
            }
        }
        unsent
    }

    /// Removes the finished exchanges, and the ended sessions with their
    /// sockets and the exchanges and held questions whose answers were theirs,
    /// which have nowhere left to go.
    pub(super) fn reap(&mut self, sockets: &mut SocketSet<'static>) {
        self.sessions.retain(|session| {
            if session.dead {
                sockets.remove(session.handle);
            }
            !session.dead
        });
        let sessions = &self.sessions;
        let wanted = |origin| match origin {
            Origin::Session(id) => sessions.iter().any(|session| session.id == id),
            Origin::Datagram { .. } => true,
        };
        self.exchanges
            .retain(|exchange| !exchange.done && wanted(exchange.origin));
        self.held.retain(|held| wanted(held.origin));
    }
}

/// Whether a guest TCP connection holding `backlog` answer bytes, with
/// `unanswered` queries upstream or held, has room for the answer to one more
/// query.
///
/// Each of those is counted at the longest answer it can bring, so what
/// the connection holds stays within [`SESSION_HELD`] whatever the answers turn
/// out to be. Every query read is answered once, by the upstream or by the
/// nameserver itself, and that answer takes the room its query was read into.
fn has_room_for_a_query(backlog: usize, unanswered: usize) -> bool {
    backlog + (unanswered + 1) * FRAMED_ANSWER <= SESSION_HELD
}

/// The length of the query that a guest TCP connection's receive buffer begins
/// with, as its prefix states it and however much of the query has arrived, or
/// `None` where the prefix itself has not.
fn announced(socket: &mut tcp::Socket<'_>) -> Option<usize> {
    let mut prefix = [0u8; 2];
    let read = socket.peek_slice(&mut prefix).ok()?;
    stated(&prefix[..read.min(prefix.len())])
}

/// The length the first bytes of a stream of DNS messages state for the
/// message they begin: over TCP two bytes go before each message, its length
/// in network order (RFC 1035, section 4.2.2). `None` where fewer than the two
/// have arrived.
fn stated(head: &[u8]) -> Option<usize> {
    let prefix = head.first_chunk::<2>()?;
    Some(usize::from(u16::from_be_bytes(*prefix)))
}

/// What a guest TCP connection's receive queue says of the query at its head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framed {
    /// The query's length, or the query it states, has not arrived whole.
    Incomplete,
    /// The length is one no query the nameserver takes has: zero, or past
    /// [`dns::MAX_QUERY`].
    Refused,
    /// A whole query of this many bytes, after the two that state its length.
    Whole(usize),
}

/// Reads the head of a guest TCP connection's receive queue, which holds
/// `queued` bytes and begins with a query of the length `announced`, where its
/// length has arrived.
///
/// A length is judged as soon as it has arrived, before the query it states
/// has, so a connection is not waited on for a query that would be refused
/// once whole.
fn framed(announced: Option<usize>, queued: usize) -> Framed {
    let Some(length) = announced else {
        return Framed::Incomplete;
    };
    if length == 0 || length > dns::MAX_QUERY {
        return Framed::Refused;
    }
    if queued < 2 + length {
        return Framed::Incomplete;
    }
    Framed::Whole(length)
}

/// What a pass over one exchange came to.
enum Outcome {
    /// No answer yet, and the socket would block; `moved` says whether any byte
    /// went either way.
    Waiting { moved: bool },
    /// No answer among the datagrams one pass reads, and the socket may hold
    /// more.
    Unfinished,
    /// The answer, whole.
    Answered(Vec<u8>),
    /// The upstream refused the query, or its connection failed.
    Failed,
}

/// Opens a datagram socket connected to `upstream` and sends it `query`.
fn open_datagram(upstream: SocketAddr, query: &[u8]) -> Result<OwnedFd, Errno> {
    let host = connect_host(upstream)?;
    rustix::net::send(&host, query, SendFlags::NOSIGNAL)?;
    Ok(host)
}

/// Reads a datagram exchange's socket for the answer to the query sent under
/// `id`, at most [`ANSWER_BATCH`] datagrams of it.
///
/// A datagram that is not that answer, one under another id, is passed over:
/// the socket is connected, so it came from the upstream's address, as an
/// answer to something the upstream took for this query or as a forgery of
/// one, and the id is the stack's own, which no other sender has seen. A
/// refusal from the upstream's host (`ECONNREFUSED`, from an ICMP
/// port-unreachable) or any other error fails the exchange.
fn read_datagram(host: &OwnedFd, id: u16, scratch: &mut [u8]) -> Outcome {
    for _ in 0..ANSWER_BATCH {
        match retry_on_intr!(rustix::net::recv(host, &mut *scratch, RecvFlags::empty())) {
            Ok((len, _)) => {
                let answer = &scratch[..len.min(scratch.len())];
                if dns::answers(answer, id) {
                    return Outcome::Answered(answer.to_vec());
                }
            }
            Err(Errno::AGAIN) => return Outcome::Waiting { moved: false },
            Err(_) => return Outcome::Failed,
        }
    }
    Outcome::Unfinished
}

/// Moves a stream exchange on: the rest of its query up, then as much of its
/// answer as has arrived.
///
/// A send that would block is a connect still in progress or a full buffer,
/// and both are waited on. A connection that fails, ends before the whole
/// answer, or answers with no bytes or under another id fails the exchange.
fn advance_stream(host: &OwnedFd, stream: &mut Stream, id: u16, scratch: &mut [u8]) -> Outcome {
    let mut moved = false;
    while stream.written < stream.out.len() {
        match retry_on_intr!(rustix::net::send(
            host,
            &stream.out[stream.written..],
            SendFlags::NOSIGNAL
        )) {
            Ok(sent) => {
                stream.written += sent;
                moved = true;
            }
            Err(Errno::AGAIN) => return Outcome::Waiting { moved },
            Err(_) => return Outcome::Failed,
        }
    }
    loop {
        // Read no further than the answer's own end, which its prefix states
        // once two bytes are in. A prefix of zero states an answer of no
        // bytes, which nothing follows.
        let wanted = match stated(&stream.inbound) {
            Some(0) => return Outcome::Failed,
            Some(length) => 2 + length,
            None => 2,
        };
        if stream.inbound.len() >= wanted && wanted > 2 {
            let answer = stream.inbound.split_off(2);
            return if dns::answers(&answer, id) {
                Outcome::Answered(answer)
            } else {
                Outcome::Failed
            };
        }
        let room = (wanted - stream.inbound.len()).min(scratch.len());
        match retry_on_intr!(rustix::net::recv(
            host,
            &mut scratch[..room],
            RecvFlags::empty()
        )) {
            // An end of stream before the answer is whole.
            Ok((0, _)) => return Outcome::Failed,
            Ok((len, _)) => {
                stream.inbound.extend_from_slice(&scratch[..len.min(room)]);
                moved = true;
            }
            Err(Errno::AGAIN) => return Outcome::Waiting { moved },
            Err(_) => return Outcome::Failed,
        }
    }
}

/// Reads `input` as one guest TCP connection's receive queue meets it, for a
/// fuzz target. The first byte sizes the segments the rest arrives in, each as
/// far as the queue's [`SESSION_RX`] bytes have room, and after each the
/// queries at the queue's head are taken as
/// [`next_query`](Nameserver::next_query) takes them, through [`stated`] and
/// [`framed`].
///
/// The queries taken, and whether the connection is refused, do not depend on
/// the segments. Read apart from [`stated`], each query follows the two bytes
/// that state its length, from the stream's start on, and is one the
/// nameserver takes; what is left of the stream is a refused length, or less
/// than a whole query. And a full queue always holds a query or a refusal, so
/// no connection waits on a query its queue cannot hold.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(input: &[u8]) {
    let Some((&segment, stream)) = input.split_first() else {
        return;
    };
    let given = take_queries(stream, usize::from(segment).max(1));
    let whole = take_queries(stream, SESSION_RX);
    assert_eq!(
        given,
        whole,
        "{} in segments of {segment}",
        stream.escape_ascii()
    );
    let (queries, refused) = whole;
    let mut end = 0;
    for query in queries {
        let length = usize::from(u16::from_be_bytes([stream[end], stream[end + 1]]));
        assert_eq!(query, end + 2..end + 2 + length);
        assert!((1..=dns::MAX_QUERY).contains(&length), "{length}");
        end = query.end;
    }
    match stream[end..] {
        [high, low, ..] => {
            let length = usize::from(u16::from_be_bytes([high, low]));
            let takes = (1..=dns::MAX_QUERY).contains(&length);
            assert_eq!(refused, !takes, "a length of {length}");
            assert!(refused || stream.len() - end < 2 + length, "{length}");
        }
        _ => assert!(!refused, "refused with no length left"),
    }
}

/// The queries [`exercise`] takes from `stream` arriving in segments of
/// `segment` bytes, as the spans of the stream they occupy, and whether the
/// connection is refused.
#[cfg(any(test, fuzzing))]
fn take_queries(stream: &[u8], segment: usize) -> (Vec<std::ops::Range<usize>>, bool) {
    // The receive queue, which begins `taken` bytes into the stream and ends
    // `arrived` bytes into it.
    let mut queue = Vec::with_capacity(SESSION_RX);
    let (mut taken, mut arrived) = (0, 0);
    let mut queries = Vec::new();
    loop {
        loop {
            match framed(stated(&queue[..queue.len().min(2)]), queue.len()) {
                Framed::Incomplete => break,
                Framed::Refused => return (queries, true),
                Framed::Whole(length) => {
                    queue.drain(..2 + length);
                    queries.push(taken + 2..taken + 2 + length);
                    taken += 2 + length;
                }
            }
        }
        if arrived == stream.len() {
            return (queries, false);
        }
        let room = SESSION_RX - queue.len();
        assert!(room > 0, "a full queue of {} bytes waits", queue.len());
        let next = &stream[arrived..stream.len().min(arrived + segment.min(room))];
        queue.extend_from_slice(next);
        arrived += next.len();
    }
}

#[cfg(test)]
mod tests {
    use rustix::net::{SocketFlags, SocketType};

    use super::super::report::FlowRefusal;
    use super::*;

    #[test]
    fn the_first_nameserver_line_that_reads_is_the_upstream() {
        let contents =
            b"# generated\nsearch example.com\nnameserver 127.0.0.53\nnameserver 9.9.9.9\n";
        assert_eq!(
            first_nameserver(contents),
            Some(IpAddr::from([127, 0, 0, 53]))
        );
        // Trailing text after the address is the C libraries' to ignore.
        assert_eq!(
            first_nameserver(b"nameserver\t2001:db8::53  # the resolver\n"),
            Some("2001:db8::53".parse().unwrap()),
        );
        // As is a carriage return, which musl reads the address up to.
        assert_eq!(
            first_nameserver(b"search example.com\r\nnameserver 192.0.2.53\r\n"),
            Some(IpAddr::from([192, 0, 2, 53])),
        );
        // The keyword run into its value names nothing; a scoped address names
        // an interface this does not look up.
        assert_eq!(
            first_nameserver(
                b"nameserver8.8.8.8\nnameserver fe80::1%eth0\nnameserver 192.0.2.53\n"
            ),
            Some(IpAddr::from([192, 0, 2, 53])),
        );
        assert_eq!(first_nameserver(b"options edns0\n"), None);
        assert_eq!(first_nameserver(b""), None);
    }

    /// A `resolv.conf` is bytes: what is not UTF-8 elsewhere in the file
    /// leaves its nameserver read, and an address that is not names nothing.
    #[test]
    fn a_file_of_bytes_names_its_nameserver() {
        assert_eq!(
            first_nameserver(
                b"search \xfe.example\nnameserver 192.0.2.\xff\nnameserver 192.0.2.53\n"
            ),
            Some(IpAddr::from([192, 0, 2, 53])),
        );
        // A vertical tab ends the address, as any whitespace `isspace` counts.
        assert_eq!(
            first_nameserver(b"nameserver 192.0.2.53\x0b# the resolver\n"),
            Some(IpAddr::from([192, 0, 2, 53])),
        );
    }

    /// Set, in a rerun of
    /// [`the_host_s_resolver_is_read_from_a_file_that_is_not_utf8`], to the
    /// file the rerun binds over `/etc/resolv.conf` before it asks
    /// [`host_upstream`].
    const RESOLV_CONF: &str = "FERRODAY_CAGE_TEST_RESOLV_CONF";

    /// The host's resolver is read from a `resolv.conf` holding bytes that are
    /// not UTF-8, as a comment or a search domain can, rather than taken for a
    /// file that names none. The rerun binds a scratch file over
    /// `/etc/resolv.conf` in a user and a mount namespace of its own, as the
    /// host's `unshare` makes them.
    #[test]
    fn the_host_s_resolver_is_read_from_a_file_that_is_not_utf8() {
        use std::process::{Command, Stdio};

        if let Some(file) = std::env::var_os(RESOLV_CONF) {
            rustix::mount::mount_bind(std::path::Path::new(&file), "/etc/resolv.conf")
                .expect("the scratch file binds over the host's");
            assert_eq!(
                host_upstream(),
                SocketAddr::new(IpAddr::from([192, 0, 2, 53]), PORT)
            );
            return;
        }
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("resolv-conf-not-utf8");
        let file = scratch.join("resolv.conf");
        std::fs::write(
            &file,
            b"# written by \xff\nsearch \xfe.example\nnameserver 192.0.2.53\n",
        )
        .expect("the scratch file is written");
        let mut command = Command::new("unshare");
        command
            .args(["--user", "--map-root-user", "--mount", "--"])
            .arg(std::env::current_exe().expect("the test binary has a path"))
            .args(ferroday_cage_testkit::process::rerun_args(
                &ferroday_cage_testkit::test_name!(
                    the_host_s_resolver_is_read_from_a_file_that_is_not_utf8
                ),
            ))
            .env(RESOLV_CONF, &file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = ferroday_cage_testkit::process::run_bounded(
            &mut command,
            std::time::Duration::from_secs(60),
        );
        assert!(
            output.status.success(),
            "the rerun read otherwise:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// A connected pair of nonblocking sockets of `kind`: the first stands in
    /// for an exchange's upstream socket, the second plays the upstream.
    fn upstream_pair(kind: SocketType) -> (OwnedFd, OwnedFd) {
        rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            kind,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair stands in for the upstream")
    }

    /// The guest's end of a query from its `port`.
    fn guest(port: u16) -> IpEndpoint {
        IpEndpoint::new(smoltcp::wire::IpAddress::v4(10, 0, 2, 15), port)
    }

    /// The nameserver's end of a query.
    fn server() -> IpEndpoint {
        IpEndpoint::new(smoltcp::wire::IpAddress::v4(10, 0, 2, 3), PORT)
    }

    /// A query for `example.com`, type A, under `id`.
    fn query_under(id: u16) -> Vec<u8> {
        ferroday_cage_testkit::dns::query(id, "example.com", 1)
    }

    /// The answer to `query`: the same message with QR set and `extra` bytes
    /// appended.
    fn answer_to(query: &[u8], extra: usize) -> Vec<u8> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        answer.resize(query.len() + extra, 0);
        answer
    }

    #[test]
    fn a_datagram_exchange_takes_its_answer_and_passes_over_others() {
        let (host, upstream) = upstream_pair(SocketType::DGRAM);
        let query = query_under(0x4242);
        let mut scratch = vec![0; MAX_MESSAGE];
        assert!(matches!(
            read_datagram(&host, 0x4242, &mut scratch),
            Outcome::Waiting { moved: false }
        ));
        rustix::net::send(
            &upstream,
            &answer_to(&query_under(0x4243), 0),
            SendFlags::empty(),
        )
        .unwrap();
        let answer = answer_to(&query, 16);
        rustix::net::send(&upstream, &answer, SendFlags::empty()).unwrap();
        match read_datagram(&host, 0x4242, &mut scratch) {
            Outcome::Answered(got) => assert_eq!(got, answer),
            _ => panic!("the answer under the query's id is taken"),
        }
    }

    #[test]
    fn a_pass_reads_a_bounded_number_of_datagrams_in_search_of_its_answer() {
        let (host, upstream) = upstream_pair(SocketType::DGRAM);
        let query = query_under(0x4242);
        let mut scratch = vec![0; MAX_MESSAGE];
        let stray = answer_to(&query_under(0x4243), 0);
        for _ in 0..ANSWER_BATCH {
            rustix::net::send(&upstream, &stray, SendFlags::empty()).unwrap();
        }
        rustix::net::send(&upstream, &answer_to(&query, 0), SendFlags::empty()).unwrap();
        assert!(matches!(
            read_datagram(&host, 0x4242, &mut scratch),
            Outcome::Unfinished
        ));
        assert!(matches!(
            read_datagram(&host, 0x4242, &mut scratch),
            Outcome::Answered(_)
        ));
    }

    /// A nameserver with one exchange in flight over `host`, for a query
    /// under id 9, and whether a poll reported its socket `ready`.
    fn exchanging(host: OwnedFd, ready: bool) -> Nameserver {
        let mut nameserver = Nameserver::new("127.0.0.1:53".parse().unwrap(), 1500);
        nameserver.exchanges.push(Exchange {
            origin: Origin::Datagram {
                guest: guest(40000),
                server: server(),
            },
            guest: guest(40000),
            query: query_under(9),
            name: Arc::from("example.com"),
            id: 9,
            host,
            stream: None,
            deadline: Instant::now() + EXCHANGE_DEADLINE,
            overdue: Overdue::Drop,
            ready,
            done: false,
        });
        nameserver
    }

    #[test]
    fn an_exchange_a_pass_leaves_unfinished_is_served_by_the_next() {
        let (host, upstream) = upstream_pair(SocketType::DGRAM);
        let stray = answer_to(&query_under(0x4243), 0);
        for _ in 0..ANSWER_BATCH {
            rustix::net::send(&upstream, &stray, SendFlags::empty()).unwrap();
        }
        rustix::net::send(
            &upstream,
            &answer_to(&query_under(9), 0),
            SendFlags::empty(),
        )
        .unwrap();
        let mut nameserver = exchanging(host, true);
        let (mut reports, _reports) = Reporter::new().expect("a report queue");
        assert!(!nameserver.serve_exchanges(&Policy::default(), &mut reports));
        // With no poll between the two.
        assert!(nameserver.serve_exchanges(&Policy::default(), &mut reports));
        assert_eq!(nameserver.outbox.len(), 1, "the answer goes back");
    }

    #[test]
    fn an_exchange_that_would_block_waits_for_the_next_poll() {
        for kind in [SocketType::DGRAM, SocketType::STREAM] {
            let (host, upstream) = upstream_pair(kind);
            let mut nameserver = exchanging(host, true);
            let answer = answer_to(&query_under(9), 0);
            let mut framed = answer.clone();
            if kind == SocketType::STREAM {
                nameserver.exchanges[0].stream = Some(Stream {
                    out: Vec::new(),
                    written: 0,
                    inbound: Vec::new(),
                });
                framed = [&(answer.len() as u16).to_be_bytes()[..], &answer].concat();
            }
            let (mut reports, _reports) = Reporter::new().expect("a report queue");
            assert!(!nameserver.serve_exchanges(&Policy::default(), &mut reports));
            rustix::net::send(&upstream, &framed, SendFlags::empty()).unwrap();
            assert!(!nameserver.serve_exchanges(&Policy::default(), &mut reports));
            nameserver.note_polled(0, true);
            assert!(nameserver.serve_exchanges(&Policy::default(), &mut reports));
            assert_eq!(nameserver.outbox.len(), 1, "the answer goes back");
        }
    }

    #[test]
    fn an_exchange_the_poll_passed_over_is_given_up_at_its_deadline() {
        let (host, _upstream) = upstream_pair(SocketType::DGRAM);
        let mut nameserver = exchanging(host, false);
        let due = nameserver.exchanges[0].deadline;
        nameserver.enforce_deadlines(&mut SocketSet::new(Vec::new()), due);
        assert!(nameserver.exchanges[0].done);
    }

    #[test]
    fn a_new_exchange_is_served_before_any_poll_has_watched_it() {
        use std::os::fd::AsFd as _;

        let upstream = std::net::UdpSocket::bind("127.0.0.1:0").expect("a loopback socket");
        let address = upstream.local_addr().expect("an address");
        let mut nameserver = Nameserver::new(address, 1500);
        let (mut reports, _reports) = Reporter::new().expect("a report queue");
        let query = query_under(9);
        nameserver.query_datagram(
            guest(40000),
            server(),
            &query,
            &mut Deciding {
                policy: &Policy::default(),
                requests: None,
                reports: &mut reports,
                now: Instant::now(),
            },
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let arrives = |socket: std::os::fd::BorrowedFd<'_>| {
            assert!(ferroday_cage_testkit::fd::readable_by(socket, deadline));
        };
        arrives(upstream.as_fd());
        let mut asked = [0u8; 512];
        let (len, from) = upstream.recv_from(&mut asked).expect("the query is sent");
        upstream
            .send_to(&answer_to(&asked[..len], 0), from)
            .expect("the answer is sent");
        arrives(nameserver.exchanges[0].host.as_fd());
        assert!(nameserver.serve_exchanges(&Policy::default(), &mut reports));
        assert_eq!(nameserver.outbox.len(), 1, "the answer goes back");
    }

    #[test]
    fn an_answer_is_taken_under_the_stacks_id_alone_and_given_the_guests() {
        let (host, upstream) = upstream_pair(SocketType::DGRAM);
        let mut nameserver = exchanging(host, true);
        nameserver.exchanges[0].id = 0x4242;
        let query = query_under(9);
        let (mut reports, _reports) = Reporter::new().expect("a report queue");
        // An answer under the guest's own id, which a forger would know, and
        // then the upstream's under the stack's.
        let mut under_stacks = answer_to(&query, 0);
        under_stacks[..2].copy_from_slice(&[0x42, 0x42]);
        for answer in [answer_to(&query, 0), under_stacks] {
            rustix::net::send(&upstream, &answer, SendFlags::empty()).unwrap();
        }
        assert!(nameserver.serve_exchanges(&Policy::default(), &mut reports));
        let sent = nameserver.outbox.pop_front().expect("an answer goes back");
        assert_eq!(sent.message, answer_to(&query, 0), "under the guest's id");
        assert!(nameserver.outbox.is_empty(), "the forgery is passed over");
    }

    #[test]
    fn a_stream_exchange_sends_the_framed_query_and_reads_the_framed_answer() {
        let (host, upstream) = upstream_pair(SocketType::STREAM);
        let query = query_under(7);
        let mut stream = Stream {
            out: [&(query.len() as u16).to_be_bytes()[..], &query].concat(),
            written: 0,
            inbound: Vec::new(),
        };
        let mut scratch = vec![0; MAX_MESSAGE];
        assert!(matches!(
            advance_stream(&host, &mut stream, 7, &mut scratch),
            Outcome::Waiting { moved: true }
        ));
        let mut sent = vec![0; 2 + query.len()];
        let (len, _) = rustix::net::recv(&upstream, &mut sent[..], RecvFlags::empty()).unwrap();
        assert_eq!(&sent[..len], &stream.out[..]);

        // The answer arrives in two pieces, split inside its length prefix.
        let answer = answer_to(&query, 300);
        let framed = [&(answer.len() as u16).to_be_bytes()[..], &answer].concat();
        rustix::net::send(&upstream, &framed[..1], SendFlags::empty()).unwrap();
        assert!(matches!(
            advance_stream(&host, &mut stream, 7, &mut scratch),
            Outcome::Waiting { .. }
        ));
        rustix::net::send(&upstream, &framed[1..], SendFlags::empty()).unwrap();
        match advance_stream(&host, &mut stream, 7, &mut scratch) {
            Outcome::Answered(got) => assert_eq!(got, answer),
            _ => panic!("the whole answer is read"),
        }
    }

    #[test]
    fn a_stream_that_ends_early_fails_the_exchange() {
        for sent in [&[][..], &[0, 40, 1, 2][..], &[0, 0][..]] {
            let (host, upstream) = upstream_pair(SocketType::STREAM);
            let mut stream = Stream {
                out: Vec::new(),
                written: 0,
                inbound: Vec::new(),
            };
            rustix::net::send(&upstream, sent, SendFlags::empty()).unwrap();
            // The shutdown ends the stream, not the close: a process another
            // test forks meanwhile holds a copy of the descriptor.
            rustix::net::shutdown(&upstream, rustix::net::Shutdown::Write).unwrap();
            let mut scratch = vec![0; MAX_MESSAGE];
            assert!(
                matches!(
                    advance_stream(&host, &mut stream, 7, &mut scratch),
                    Outcome::Failed
                ),
                "{sent:?}",
            );
        }
    }

    #[test]
    fn an_answer_of_no_bytes_fails_the_exchange_while_its_stream_is_open() {
        let (host, upstream) = upstream_pair(SocketType::STREAM);
        let mut stream = Stream {
            out: Vec::new(),
            written: 0,
            inbound: Vec::new(),
        };
        rustix::net::send(&upstream, &[0, 0], SendFlags::empty()).unwrap();
        let mut scratch = vec![0; MAX_MESSAGE];
        assert!(matches!(
            advance_stream(&host, &mut stream, 7, &mut scratch),
            Outcome::Failed
        ));
    }

    #[test]
    fn an_upstream_that_refuses_the_query_fails_the_exchange() {
        // A loopback port nothing listens on: its refusal comes back as an
        // ICMP port-unreachable, which the connected socket reports.
        let closed = {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a loopback socket");
            socket.local_addr().expect("the socket has an address")
        };
        let host = open_datagram(closed, &query_under(3)).expect("the query is sent");
        let mut scratch = vec![0; MAX_MESSAGE];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match read_datagram(&host, 3, &mut scratch) {
                Outcome::Failed => break,
                Outcome::Waiting { .. } if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => panic!("the refusal fails the exchange"),
            }
        }
    }

    #[test]
    fn a_tcp_query_given_up_is_answered_with_servfail() {
        // A session over a socket that never connected: the reply stays in
        // its backlog, where it can be read.
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 64]),
            tcp::SocketBuffer::new(vec![0; 64]),
        ));
        let mut nameserver = Nameserver::new("127.0.0.1:53".parse().unwrap(), 1500);
        nameserver.sessions.push(Session {
            id: 0,
            handle,
            guest: guest(40000),
            server: server(),
            backlog: Vec::new(),
            last_active: Instant::now(),
            closing: false,
            dead: false,
        });
        let (host, _upstream) = upstream_pair(SocketType::STREAM);
        let query = query_under(11);
        let now = Instant::now();
        nameserver.exchanges.push(Exchange {
            origin: Origin::Session(0),
            guest: guest(40000),
            query: query.clone(),
            name: Arc::from("example.com"),
            id: 11,
            host,
            stream: Some(Stream {
                out: Vec::new(),
                written: 0,
                inbound: Vec::new(),
            }),
            deadline: now,
            overdue: Overdue::Fail,
            ready: true,
            done: false,
        });
        assert_eq!(nameserver.unanswered(0), 1);
        assert_eq!(nameserver.unanswered(1), 0, "it is another connection's");
        nameserver.enforce_deadlines(&mut sockets, now);
        let backlog = &nameserver.sessions[0].backlog;
        let length = usize::from(u16::from_be_bytes([backlog[0], backlog[1]]));
        assert_eq!(backlog.len(), 2 + length, "one framed reply");
        assert_eq!(backlog[2..4], query[..2], "under the query's id");
        assert_eq!(backlog[5] & 0x0f, Rcode::ServerFailure as u8);
        assert_eq!(
            nameserver.unanswered(0),
            0,
            "the query is no longer in flight"
        );
    }

    #[test]
    fn a_connection_that_never_reads_holds_no_more_than_its_bound() {
        // Each query read waits for an answer of the longest kind, which then
        // waits for a guest that never reads it. Whichever order the reads and
        // answers come in, what the connection holds stays within its bound.
        let holds = |backlog: usize, in_flight: usize| backlog + in_flight * FRAMED_ANSWER;
        for answers_first in [false, true] {
            let (mut backlog, mut in_flight, mut read) = (0, 0, 0);
            loop {
                if answers_first && in_flight > 0 {
                    in_flight -= 1;
                    backlog += FRAMED_ANSWER;
                } else if has_room_for_a_query(backlog, in_flight) {
                    in_flight += 1;
                    read += 1;
                } else if in_flight > 0 {
                    in_flight -= 1;
                    backlog += FRAMED_ANSWER;
                } else {
                    break;
                }
                assert!(holds(backlog, in_flight) <= SESSION_HELD);
            }
            assert_eq!(backlog, SESSION_HELD, "it fills to its bound and stops");
            assert_eq!(read, SESSION_IN_FLIGHT);
        }

        // A guest that reads its answers keeps its queries in flight.
        assert!(has_room_for_a_query(0, SESSION_IN_FLIGHT - 1));
        assert!(!has_room_for_a_query(0, SESSION_IN_FLIGHT));
        // An answer that waits takes its query's room, and short ones less.
        assert!(!has_room_for_a_query(1, SESSION_IN_FLIGHT - 1));
        assert!(has_room_for_a_query(512, SESSION_IN_FLIGHT - 2));
    }

    #[test]
    fn an_answer_no_datagram_can_carry_holds_up_none_behind_it() {
        let mut socket = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]),
        );
        socket.bind(PORT).expect("the port binds");
        let mut nameserver = Nameserver::new("127.0.0.1:53".parse().unwrap(), 1500);
        let answer = answer_to(&query_under(7), 0);
        for port in [0, 40000] {
            nameserver.outbox.push_back(Datagram {
                guest: guest(port),
                server: server(),
                message: answer.clone(),
            });
        }
        assert!(nameserver.send_datagrams(&mut socket));
        assert!(!nameserver.has_datagrams(), "an answer still waits");
        assert_eq!(
            socket.send_queue(),
            answer.len(),
            "the answer behind it went, and it did not"
        );
    }

    #[test]
    fn a_reaped_session_s_queries_are_not_the_next_one_s() {
        // smoltcp gives a removed socket's slot to the next socket added, so a
        // connection keyed by its handle would inherit the queries, and the
        // answers, of the one reaped before it.
        let mut sockets = SocketSet::new(Vec::new());
        let mut nameserver = Nameserver::new("127.0.0.1:53".parse().unwrap(), 1500);
        let now = Instant::now();
        assert!(nameserver.open_session(&mut sockets, guest(40000), server(), now));
        let (first, first_handle) = (nameserver.sessions[0].id, nameserver.sessions[0].handle);
        let (host, _upstream) = upstream_pair(SocketType::STREAM);
        nameserver.exchanges.push(Exchange {
            origin: Origin::Session(first),
            guest: guest(40000),
            query: query_under(5),
            name: Arc::from("example.com"),
            id: 5,
            host,
            stream: Some(Stream {
                out: Vec::new(),
                written: 0,
                inbound: Vec::new(),
            }),
            deadline: now + std::time::Duration::from_secs(10),
            overdue: Overdue::Fail,
            ready: true,
            done: false,
        });
        nameserver.sessions[0].dead = true;
        nameserver.reap(&mut sockets);
        assert!(
            nameserver.exchanges.is_empty(),
            "its queries went with it, having nowhere to answer"
        );

        assert!(nameserver.open_session(&mut sockets, guest(40001), server(), now));
        let second = nameserver.sessions[0].id;
        assert_eq!(
            nameserver.sessions[0].handle, first_handle,
            "the slot is reused"
        );
        assert_ne!(second, first);
        assert_eq!(nameserver.unanswered(second), 0);
        nameserver.deliver(Origin::Session(first), vec![0; 12]);
        assert!(
            nameserver.sessions[0].backlog.is_empty(),
            "an answer for the reaped connection reached the next"
        );
    }

    /// The answer to `query_under(id)` that aliases `example.com` to
    /// `edge.tracker.example`, with that name's address 198.51.100.7 where
    /// `addressed`.
    fn aliased_answer(id: u16, addressed: bool) -> Vec<u8> {
        let mut answer = answer_to(&query_under(id), 0);
        answer[7] = 1 + u8::from(addressed);
        // The alias's record, its owner the question's name.
        answer.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 22]);
        let alias = u8::try_from(answer.len()).unwrap();
        answer.extend_from_slice(b"\x04edge\x07tracker\x07example\x00");
        if addressed {
            answer.extend_from_slice(&[0xc0, alias, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            answer.extend_from_slice(&[198, 51, 100, 7]);
        }
        answer
    }

    /// What became of the answer `aliased_answer(id, addressed)` to a query
    /// asked on `stream` or not, under deny rules of `deny`: the message the
    /// guest gets, the reports, and the names and the aliases pinned at the
    /// answer's address.
    fn answered_through_an_alias(
        deny: &str,
        stream: bool,
        addressed: bool,
    ) -> (Vec<u8>, Vec<NetStackReport>, Vec<String>, Vec<String>) {
        answered(deny, stream, aliased_answer(9, addressed))
    }

    /// What became of `answer`, an upstream's to `query_under(9)` asked on
    /// `stream` or not, under deny rules of `deny`: the message the guest
    /// gets, the reports, and the names and the aliases pinned at
    /// 198.51.100.7.
    fn answered(
        deny: &str,
        stream: bool,
        answer: Vec<u8>,
    ) -> (Vec<u8>, Vec<NetStackReport>, Vec<String>, Vec<String>) {
        let policy = Policy {
            deny: vec![deny.parse().unwrap()],
            ..Policy::default()
        };
        let mut sockets = SocketSet::new(Vec::new());
        let mut nameserver = Nameserver::new("127.0.0.1:53".parse().unwrap(), 1500);
        let now = Instant::now();
        assert!(nameserver.open_session(&mut sockets, guest(40000), server(), now));
        let kind = match stream {
            true => SocketType::STREAM,
            false => SocketType::DGRAM,
        };
        let (host, upstream) = upstream_pair(kind);
        let origin = match stream {
            true => Origin::Session(nameserver.sessions[0].id),
            false => Origin::Datagram {
                guest: guest(40000),
                server: server(),
            },
        };
        // The query carries an OPT record, so its resolver reads EDNS.
        let mut query = query_under(9);
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 0]);
        nameserver.exchanges.push(Exchange {
            origin,
            guest: guest(40000),
            query,
            name: Arc::from("example.com"),
            id: 9,
            host,
            stream: stream.then(|| Stream {
                out: Vec::new(),
                written: 0,
                inbound: Vec::new(),
            }),
            deadline: now + EXCHANGE_DEADLINE,
            overdue: Overdue::Drop,
            ready: true,
            done: false,
        });
        let framed = match stream {
            true => [&(answer.len() as u16).to_be_bytes()[..], &answer].concat(),
            false => answer,
        };
        rustix::net::send(&upstream, &framed, SendFlags::empty()).unwrap();
        let (mut reporter, reports) = Reporter::new().expect("a report queue");
        assert!(nameserver.serve_exchanges(&policy, &mut reporter));
        let message = match stream {
            true => nameserver.sessions[0].backlog.split_off(2),
            false => nameserver.outbox.pop_front().expect("an answer").message,
        };
        let address: IpAddr = "198.51.100.7".parse().unwrap();
        let text = |names: Vec<&Arc<str>>| names.iter().map(ToString::to_string).collect();
        (
            message,
            std::iter::from_fn(|| reports.try_recv().ok()).collect(),
            text(nameserver.pins().names(address).collect()),
            text(nameserver.pins().aliases(address).collect()),
        )
    }

    #[test]
    fn an_answer_through_an_alias_a_deny_rule_matches_is_refused() {
        for stream in [false, true] {
            for addressed in [true, false] {
                let (message, reports, names, aliases) =
                    answered_through_an_alias("*.tracker.example", stream, addressed);
                assert_eq!(message[..2], [0, 9], "under the query's id");
                assert_eq!(message[3] & 0x0f, Rcode::NameError as u8);
                assert_eq!(message[6..8], [0, 0], "no records");
                let reason = b"the deny rule *.tracker.example refuses it, by way of its \
                               alias edge.tracker.example";
                assert!(message.ends_with(reason), "{}", message.escape_ascii());
                assert_eq!(
                    reports,
                    [NetStackReport::question_refused(
                        guest(40000),
                        "example.com",
                        1,
                        FlowRefusal::Denied {
                            rule: "*.tracker.example".parse().unwrap()
                        }
                    )]
                );
                assert!(names.is_empty() && aliases.is_empty(), "nothing is pinned");
            }
        }
    }

    #[test]
    fn an_error_at_the_end_of_an_alias_a_deny_rule_matches_is_refused() {
        // The denied name does not exist, and the upstream says so by way of the
        // alias to it.
        for stream in [false, true] {
            let mut answer = aliased_answer(9, false);
            answer[3] |= Rcode::NameError as u8;
            let (message, reports, _, _) = answered("*.tracker.example", stream, answer);
            assert_eq!(message[6..8], [0, 0], "no records");
            assert!(message.ends_with(b"alias edge.tracker.example"));
            assert_eq!(reports.len(), 1, "{reports:?}");
        }
    }

    #[test]
    fn a_response_that_does_not_repeat_the_question_is_answered_servfail() {
        // The records of an answer through an alias a deny rule matches, after
        // a header that states no question, each owner written out.
        let mut answer = answer_to(&query_under(9), 0)[..12].to_vec();
        answer[4..8].copy_from_slice(&[0, 0, 0, 2]);
        answer.extend_from_slice(b"\x07example\x03com\x00");
        answer.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60, 0, 22]);
        answer.extend_from_slice(b"\x04edge\x07tracker\x07example\x00");
        answer.extend_from_slice(b"\x04edge\x07tracker\x07example\x00");
        answer.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7]);
        for deny in ["*.tracker.example", "192.0.2.0/24"] {
            for stream in [false, true] {
                let (message, reports, names, aliases) = answered(deny, stream, answer.clone());
                assert_eq!(message[..2], [0, 9], "under the query's id");
                assert_eq!(message[3] & 0x0f, Rcode::ServerFailure as u8);
                assert_eq!(message[6..8], [0, 0], "no records");
                assert!(reports.is_empty(), "{reports:?}");
                assert!(names.is_empty() && aliases.is_empty(), "nothing is pinned");
            }
        }
    }

    #[test]
    fn an_answer_cut_short_is_no_answer_under_a_deny_name_rule() {
        // The answer states one record more than it holds, so what that
        // record says, an alias a rule matches perhaps, was never read.
        let cut_short = || {
            let mut answer = aliased_answer(9, true);
            answer[7] += 1;
            answer
        };
        for stream in [false, true] {
            let (message, reports, names, aliases) =
                answered("*.blocked.example", stream, cut_short());
            assert_eq!(message[..2], [0, 9], "under the query's id");
            assert_eq!(message[3] & 0x0f, Rcode::ServerFailure as u8);
            assert_eq!(message[6..8], [0, 0], "no records");
            assert!(reports.is_empty(), "{reports:?}");
            assert!(names.is_empty() && aliases.is_empty(), "nothing is pinned");

            // No rule has a name to hold an alias to, so the answer is the
            // guest's as the upstream gave it.
            let (message, _, names, _) = answered("192.0.2.0/24", stream, cut_short());
            assert_eq!(message[3] & 0x0f, Rcode::NoError as u8);
            assert_eq!(message, cut_short());
            assert_eq!(names, ["example.com"]);
        }
        // Where the upstream says it cut the answer to fit its datagram, the
        // guest asks again over TCP. Over TCP nothing is cut to fit.
        for stream in [false, true] {
            let mut answer = cut_short();
            answer[2] |= 0x02;
            let (message, _, names, _) = answered("*.blocked.example", stream, answer);
            assert_eq!(message[6..8], [0, 0], "no records");
            assert_eq!(dns::is_truncated(&message), !stream);
            let rcode = match stream {
                true => Rcode::ServerFailure,
                false => Rcode::NoError,
            };
            assert_eq!(message[3] & 0x0f, rcode as u8);
            assert!(names.is_empty(), "nothing is pinned");
        }
    }

    #[test]
    fn an_answer_through_an_alias_denied_on_some_ports_keeps_the_alias_with_its_pin() {
        for stream in [false, true] {
            let (message, reports, names, aliases) =
                answered_through_an_alias("edge.tracker.example:443", stream, true);
            assert_eq!(message, aliased_answer(9, true), "the answer as it stands");
            assert_eq!(reports, []);
            assert_eq!(names, ["example.com"]);
            assert_eq!(aliases, ["edge.tracker.example"]);
        }
        // An alias no deny rule matches is not kept.
        let (_, _, names, aliases) = answered_through_an_alias("other.example", false, true);
        assert_eq!(names, ["example.com"]);
        assert!(aliases.is_empty());
    }

    /// What the nameserver makes of a question for `example.com`'s records of
    /// `record_type` under `policy`, from a TCP connection where `stream`: the
    /// reply it writes itself, if it writes one, how many queries it then has
    /// upstream, and the reports.
    fn asked(
        policy: &Policy,
        record_type: u16,
        stream: bool,
    ) -> (Option<Vec<u8>>, usize, Vec<NetStackReport>) {
        let datagrams = std::net::UdpSocket::bind("127.0.0.1:0").expect("a loopback socket");
        let streams = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let upstream = match stream {
            true => streams.local_addr(),
            false => datagrams.local_addr(),
        };
        let mut sockets = SocketSet::new(Vec::new());
        let mut nameserver = Nameserver::new(upstream.expect("an address"), 1500);
        let now = Instant::now();
        assert!(nameserver.open_session(&mut sockets, guest(40000), server(), now));
        let origin = match stream {
            true => Origin::Session(nameserver.sessions[0].id),
            false => Origin::Datagram {
                guest: guest(40000),
                server: server(),
            },
        };
        let mut query = query_under(3);
        let end = query.len();
        query[end - 4..end - 2].copy_from_slice(&record_type.to_be_bytes());
        let read = dns::read_query(&query).expect("a query");
        let (mut reporter, reports) = Reporter::new().expect("a report queue");
        let mut deciding = Deciding {
            policy,
            requests: None,
            reports: &mut reporter,
            now,
        };
        nameserver.take(origin, guest(40000), read, &mut deciding);
        let reply = match stream {
            true => Some(nameserver.sessions[0].backlog.split_off(0))
                .filter(|backlog| !backlog.is_empty())
                .map(|mut backlog| backlog.split_off(2)),
            false => nameserver.outbox.pop_front().map(|sent| sent.message),
        };
        (
            reply,
            nameserver.exchanges.len(),
            std::iter::from_fn(|| reports.try_recv().ok()).collect(),
        )
    }

    #[test]
    fn a_question_whose_answer_could_hold_a_service_binding_is_answered_with_none() {
        let named = Policy {
            deny: vec!["other.example".parse().unwrap()],
            ..Policy::default()
        };
        for stream in [false, true] {
            // SVCB, HTTPS, the two zone transfers, and every type.
            for record_type in [64, 65, 251, 252, 255] {
                let (reply, upstream, reports) = asked(&named, record_type, stream);
                let reply = reply.expect("a reply of the nameserver's own");
                assert_eq!(reply[3] & 0x0f, Rcode::NoError as u8, "{record_type}");
                assert_eq!(reply[6..8], [0, 0], "{record_type}: no records");
                assert_eq!(upstream, 0, "{record_type}: nothing is asked upstream");
                assert_eq!(
                    reports,
                    [NetStackReport::withheld(
                        guest(40000),
                        "example.com",
                        record_type
                    )]
                );
            }
            // Another type is relayed, and so is each of those without a name
            // rule.
            let (reply, upstream, _) = asked(&named, 16, stream);
            assert_eq!((reply, upstream), (None, 1));
            let addresses = Policy {
                deny: vec!["192.0.2.0/24".parse().unwrap()],
                ..Policy::default()
            };
            let (reply, upstream, _) = asked(&addresses, 255, stream);
            assert_eq!((reply, upstream), (None, 1));
        }
    }

    #[test]
    fn a_datagram_answer_too_long_for_one_packet_is_truncated() {
        let (host, upstream) = upstream_pair(SocketType::DGRAM);
        let mut nameserver = Nameserver::new("127.0.0.1:53".parse().unwrap(), 1500);
        let query = query_under(9);
        let (guest, server) = (guest(40000), server());
        nameserver.exchanges.push(Exchange {
            origin: Origin::Datagram { guest, server },
            guest,
            query: query.clone(),
            name: Arc::from("example.com"),
            id: 9,
            host,
            stream: None,
            deadline: Instant::now() + EXCHANGE_DEADLINE,
            overdue: Overdue::Drop,
            ready: true,
            done: false,
        });
        // One byte past what an IPv4 packet of 1500 carries as a UDP payload.
        let long = answer_to(&query, 1473 - query.len());
        rustix::net::send(&upstream, &long, SendFlags::empty()).unwrap();
        let (mut reports, _reports) = Reporter::new().expect("a report queue");
        assert!(nameserver.serve_exchanges(&Policy::default(), &mut reports));
        let sent = nameserver.outbox.pop_front().expect("an answer goes back");
        assert_eq!(sent.message.len(), query.len(), "header and question only");
        assert_eq!(sent.message[2] & 0x02, 0x02, "TC is set");
        assert_eq!(sent.message[..2], query[..2]);
    }

    #[test]
    fn the_fuzz_targets_own_reading_holds_streams_of_each_ending() {
        // The oracle over streams that end in each way, in segments of each
        // size, so that it is held to what the nameserver takes as the rest is;
        // and each stream comes to the queries and the ending stated for it.
        let frame = |length: u16, body: usize| [&length.to_be_bytes()[..], &vec![7; body]].concat();
        let longest = u16::try_from(dns::MAX_QUERY).expect("a length a prefix states");
        let streams: [(Vec<u8>, usize, bool); 9] = [
            (Vec::new(), 0, false),
            (vec![0], 0, false),
            (frame(1, 1), 1, false),
            ([frame(5, 5), frame(3, 3), frame(4, 3)].concat(), 2, false),
            // The longest query fills the queue, and is taken whole.
            (
                [frame(longest, dns::MAX_QUERY), frame(2, 2)].concat(),
                2,
                false,
            ),
            ([frame(2, 2), frame(0, 0)].concat(), 1, true),
            (frame(longest + 1, 3), 0, true),
            ([frame(1, 1), frame(u16::MAX, 0)].concat(), 1, true),
            // A length past the longest is refused before its query arrives.
            ([frame(longest + 1, 1), frame(1, 1)].concat(), 0, true),
        ];
        for (stream, queries, refused) in &streams {
            let (taken, was_refused) = take_queries(stream, 1);
            assert_eq!((taken.len(), was_refused), (*queries, *refused));
            for segment in [0, 1, 2, 5, 255] {
                exercise(&[&[segment], &stream[..]].concat());
            }
        }
    }
}
