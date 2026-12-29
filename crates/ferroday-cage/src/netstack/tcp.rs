//! TCP flow forwarding: one guest connection spliced onto one host socket.
//!
//! A flow is created when the pump sniffs a connection-opening segment: a
//! smoltcp socket is put in listening state on the sniffed destination
//! endpoint — so the interface's processing of that same segment lands on
//! it — and a nonblocking host connect toward the policy-mapped target
//! starts in parallel. After both sides establish, servicing copies bytes
//! directly between the smoltcp socket's buffers and the host socket, with
//! no intermediate staging: guest-to-host reads out of the socket's
//! receive buffer straight into `send` on the host descriptor, and
//! host-to-guest reads from the host descriptor straight into the socket's
//! transmit buffer.
//!
//! Each direction half-closes independently. A guest FIN, once the receive
//! buffer drains, becomes a write shutdown on the host socket; end of
//! stream from the host, once copied out, becomes a close of the smoltcp
//! socket, which sends the guest a FIN after the in-flight data. Where the
//! host closed first the guest's answering FIN leaves the smoltcp socket in
//! TIME_WAIT, which the flow takes it out of at once, keeping whatever is still
//! queued for the host (see [`TcpFlow::leave_time_wait`]). A failure on either
//! side — a failed or refused host connect, a host socket error, a reset from
//! the guest — aborts the other side, and an abort is a reset on both: the
//! guest's socket sends one, and the host socket is closed with a zero linger,
//! so neither peer takes a cut-off stream for a finished one. What a side sent
//! ahead of its reset reaches the other first, in both directions: a server
//! that answers a request it has not finished reading, and closes, resets a
//! connection its answer is still queued on (see [`TcpFlow::deliver`]). A flow
//! that has not established both sides within [`ESTABLISH_DEADLINE`] is
//! aborted, which bounds what a connection flood can pin.
//!
//! Under name rules a flow may be held ([`Hold`]): nothing the guest sends is
//! forwarded until the server it asks for, a TLS server name or an HTTP host,
//! has been read and held to the rules, while the host connect proceeds and
//! whatever the host sends reaches the guest. A flow whose first bytes are a
//! ClientHello, or neither, is released once they are admitted. One whose first
//! bytes are an HTTP/1 request stays held for as long as it lasts, since each
//! request behind it asks for a server again: the bytes of a request's body are
//! forwarded as they come, and each later head waits to be read and decided
//! ([`HeldStream`]). A flow refused at its first bytes answers the guest in
//! its own protocol, resets the host side, takes nothing more from the guest,
//! and closes. One refused at a later request is reset on both sides, since the
//! host may still be answering the requests before it, and an answer of the
//! stack's own would land in the middle of the host's. See
//! [`TcpFlow::read_held`].
//!
//! A flow nothing holds may be watched ([`TcpFlow::watch`]): what the guest
//! sends is forwarded as on any flow, and read for the servers it asks for once
//! the host has taken it ([`WatchedStream`]). Both kinds note each server the
//! flow asks for ([`Asked`]), for the pump to report.
//!
//! An established flow whose guest stops reading fills the transmit buffer, so
//! no forwarding is possible until the guest reads again. Such a flow stays
//! watched for the host erroring or hanging up. Neither ends the flow where it
//! is reported, while unread bytes are still queued both in the receive buffer
//! and in the transmit buffer. The kernel reports the host's FIN the moment it
//! arrives, so forwarding continues as the buffer reopens and it is the eventual
//! read of zero — not the hangup — that ends the stream. An error ends what the
//! guest sends at once, and the flow once the guest has what the host sent ahead
//! of it. A side that has finished sending, the host by its hangup or a failure
//! or the guest by its FIN or a reset, leaves the flow draining what it sent
//! toward the other, and a draining flow that moves nothing for
//! [`DRAIN_DEADLINE`] is
//! reclaimed: a guest that never reads behind a host that has finished, and a
//! host that never reads behind a guest that has. Neither the error watch nor
//! the drain deadline covers a peer that dies silently on an otherwise idle
//! flow, so both sides carry keep-alive: the guest-facing smoltcp socket has a
//! [`KEEP_ALIVE_INTERVAL`] keep-alive and an [`IDLE_TIMEOUT`], and the host
//! kernel socket is tuned to the same cadence. A peer that crashes without a
//! FIN or RST is then probed and, when it does not answer, the flow is aborted
//! and its slot, buffers, and host descriptor released. A flow both of whose
//! ends stay alive but idle is held until one side closes it or the sandbox
//! ends, bounded by its budget: [`MAX_FLOWS`] for the connections the guest
//! opens, and [`MAX_PUBLISHED_FLOWS`] for those arriving through its published
//! ports. The caps are per attachment: they bound a single guest's flows, not
//! the caller process's total. The pump and every host socket run in the
//! caller's process, so several attachments in one process share one
//! descriptor table and one heap; the per-guest caps are a guest's own budget,
//! not a guarantee against a co-resident guest exhausting the process. The
//! process-shared resource model is set out in `userspace-networking.md`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use std::os::fd::OwnedFd;

use rustix::event::PollFlags;
use rustix::io::Errno;
use rustix::net::{RecvFlags, SendFlags, SocketFlags, SocketType, sockopt};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp;
use smoltcp::wire::IpEndpoint;

use super::asked::Asked;
use super::held_stream::{HeldStream, Standing, WatchedStream};
use super::policy::{Hold, Policy, Transport};
use super::report::FlowRefusal;
use super::server_name::{self, Host, Protocol};
use crate::mechanism::frame::retry_on_intr;
use crate::mechanism::netns::socket_for;

/// The most TCP connections of the guest's own opening served at once. A
/// connection attempt past the cap is answered with a reset.
pub(super) const MAX_FLOWS: usize = 128;

/// Written out as 128 in `FlowRefusal::TooManyFlows`' documentation and in the
/// guide's userspace-networking chapter.
const _: () = assert!(MAX_FLOWS == 128);

/// The most connections through the published ports served at once. A
/// connection accepted past the cap is reset at once.
///
/// A budget of its own rather than a share of [`MAX_FLOWS`]. Anyone who can
/// reach a published port's host address, which for a wildcard address is the
/// network, could otherwise deny the guest every outbound connection by
/// holding enough idle ones open. And a guest opening its full budget could
/// otherwise refuse every published connection.
pub(super) const MAX_PUBLISHED_FLOWS: usize = 128;

/// Written out as 128 in `NetStackBuilder::publish`'s documentation and in the
/// guide's userspace-networking chapter.
const _: () = assert!(MAX_PUBLISHED_FLOWS == 128);

/// Each smoltcp socket's receive and transmit buffer size. The receive
/// buffer also bounds how much a guest can send toward a slow host peer
/// before its window closes.
pub(super) const BUFFER_SIZE: usize = 64 * 1024;

/// How long a flow may sit with either side unestablished before it is
/// aborted.
pub(super) const ESTABLISH_DEADLINE: Duration = Duration::from_secs(30);

/// How long a guest has to finish what it has begun of a TLS ClientHello, of an
/// HTTP request head, or of a line of a request's framing, where the destination
/// rules hold it. A flow still unfinished then is reset, and refused as
/// [`FlowRefusal::ServerNameUnfinished`].
///
/// The clock starts at the first byte of what is unfinished, not at the
/// connection: a client that connects and waits for the server to speak first
/// sends nothing and is held to nothing, and so is one that waits between two
/// requests. Nor does it run while bytes the stack has cleared wait ahead of the
/// unfinished ones for the host to take: those hold the receive buffer, and the
/// window the guest sees closes behind them, so what holds the guest up then is
/// the host. The clock starts once the host has taken the last of them; until
/// then the flow waits as any flow does on a host slow to take what the guest
/// sent, its connect held to the [`ESTABLISH_DEADLINE`].
///
/// Ten seconds is far past what a client takes to write a ClientHello or a
/// request head it has begun, and short beside the [`ESTABLISH_DEADLINE`] a
/// flow that never finishes would otherwise hold its slot for.
pub(super) const FIRST_BYTES_DEADLINE: Duration = Duration::from_secs(10);

/// Written out as ten seconds in the documentation above, in
/// `FlowRefusal::ServerNameUnfinished`'s and its message, and in the guide's
/// userspace-networking chapter.
const _: () = assert!(FIRST_BYTES_DEADLINE.as_millis() == 10_000);

/// How long a flow refused at its first bytes waits for the guest to take the
/// answer and close its side before the flow is reset.
const ANSWER_DEADLINE: Duration = Duration::from_secs(10);

/// Seconds between keep-alive probes on an idle established flow. Held well
/// below [`IDLE_TIMEOUT`] so a live peer's answer to a probe resets the idle
/// clock inside the timeout window.
const KEEP_ALIVE_SECS: u64 = 25;

/// How often an idle established flow probes each peer for liveness.
///
/// The guest-facing smoltcp socket sends a keep-alive at this interval when
/// idle, and the host kernel socket is tuned to the same cadence. A live but
/// idle peer answers the probes, which resets the flow's idle clock and leaves
/// it alone; a peer that has crashed without a FIN or RST does not answer, and
/// after [`KEEP_ALIVE_COUNT`] unanswered probes the flow is reclaimed near
/// [`IDLE_TIMEOUT`].
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(KEEP_ALIVE_SECS);

/// Unanswered keep-alive probes tolerated before a flow's peer is declared
/// dead. Used directly as the host socket's `TCP_KEEPCNT`; the guest-facing
/// smoltcp socket has no probe counter of its own, so [`IDLE_TIMEOUT`]
/// expresses the same budget as a single duration.
const KEEP_ALIVE_COUNT: u32 = 3;

/// How long an established flow tolerates silence from its peer before it is
/// aborted.
///
/// smoltcp measures this from the last segment *received* from the peer, not
/// from when probing begins, so it must exceed [`KEEP_ALIVE_INTERVAL`] for
/// keep-alive to function at all: a probe has to be sent, and answered by a
/// live peer, inside the window, or the timeout aborts the flow before any
/// probe goes out. Set to one interval past the last tolerated probe
/// (`KEEP_ALIVE_INTERVAL * (KEEP_ALIVE_COUNT + 1)`), so the guest-facing
/// timeout and the host socket's `TCP_KEEPIDLE + KEEP_ALIVE_COUNT *
/// TCP_KEEPINTVL` detection both land at the same point.
const IDLE_TIMEOUT: Duration = Duration::from_secs(KEEP_ALIVE_SECS * (KEEP_ALIVE_COUNT as u64 + 1));

/// Keep-alive must fire, and be answerable, strictly before the idle timeout,
/// or the timeout aborts every idle flow before a single probe is sent. This
/// invariant is what keeps an idle-but-live flow alive, per the module
/// contract above.
const _: () = assert!(KEEP_ALIVE_INTERVAL.as_secs() < IDLE_TIMEOUT.as_secs());

/// How long a draining flow may go without moving a byte before it is
/// reclaimed.
///
/// A flow is draining once one side has finished sending and what it sent still
/// waits on the other side: the host has hung up or failed and the guest has yet
/// to take the bytes ahead of that, or the guest's FIN or reset has arrived and
/// the host has yet to take the bytes ahead of it. The finish says nothing on
/// its own about whether those bytes are wanted: a bulk transfer ending in a
/// prompt close is exactly that shape, and its tail is still being acknowledged
/// when the FIN arrives. What it bounds is patience. A peer that never reads
/// holds the bytes queued toward it indefinitely while answering keep-alive
/// probes, and a guest answers zero-window probes too, so [`IDLE_TIMEOUT`]
/// never fires; this deadline is what releases the slot, its buffers, and the
/// host descriptor. Measured from the last byte moved, by a copy or by the
/// guest acknowledging what was sent to it, so a flow that is draining, however
/// slowly, is left alone; the budget is the idle timeout's, for one silence
/// tolerance across the module.
pub(super) const DRAIN_DEADLINE: Duration = IDLE_TIMEOUT;

/// The most a flow reads and drops of what its host sent, as the pump ends.
/// Above the largest receive buffer the kernel grows a socket's to by default,
/// 6 MiB (`tcp_rmem`), so it takes all that had arrived.
const UNREAD_LIMIT: usize = 8 * 1024 * 1024;

/// A guest-facing socket for a flow: [`BUFFER_SIZE`] buffers each way, the
/// liveness watch every flow's guest side carries, and no delay of small
/// segments.
///
/// The socket probes an idle guest every [`KEEP_ALIVE_INTERVAL`] and aborts the
/// flow at [`IDLE_TIMEOUT`] if the guest stops answering: a guest that
/// establishes a flow and then vanishes without a FIN or RST would otherwise
/// pin its slot and buffers until the sandbox ends. A live but idle guest
/// answers the keep-alive and is left alone. smoltcp folds these timers into
/// its poll delay, so the pump wakes to enforce them.
///
/// Each side of a flow forwards what it has at once, and so does its [host
/// socket](tune_host). Nagle's algorithm is the sender's, the guest's kernel or
/// the host peer's, which has run it already where its program left it on. Run
/// again here, it would hold the second of two small writes until the first is
/// acknowledged, and the receiver delays that acknowledgement.
pub(super) fn guest_facing_socket() -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
        tcp::SocketBuffer::new(vec![0; BUFFER_SIZE]),
    );
    socket.set_keep_alive(Some(KEEP_ALIVE_INTERVAL.into()));
    socket.set_timeout(Some(IDLE_TIMEOUT.into()));
    socket.set_nagle_enabled(false);
    socket
}

/// What became of one servicing pass.
enum Copy {
    /// Bytes moved.
    Moved(usize),
    /// The descriptor would block.
    Blocked,
    /// End of stream.
    Finished,
    /// The descriptor failed.
    Failed(Failure),
}

/// How a failed host side's end is told, once what it sent is read.
///
/// The kernel queues what the peer sent ahead of its reset, and gives it to
/// reads before the error, or before the end of stream where the peer finished
/// sending first. It gives the error to one call alone.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The read past the last byte tells: an end of stream where the peer
    /// finished sending, and the error otherwise.
    Unread,
    /// A send, or the connect's conclusion, took the error, so the read past the
    /// last byte is an end of stream that the peer never sent.
    Taken,
}

impl Failure {
    /// The failure a call other than a read reported as `errno`.
    ///
    /// The kernel fails a connection whose peer had finished sending with
    /// `EPIPE`, and any other with an error of its own, `ECONNRESET` at a reset.
    fn reported(errno: Errno) -> Failure {
        match errno {
            Errno::PIPE => Failure::Unread,
            _ => Failure::Taken,
        }
    }
}

/// One guest connection and its host side.
pub(super) struct TcpFlow {
    /// The guest-side smoltcp socket.
    pub(super) handle: SocketHandle,
    /// The guest endpoint, half of the flow's identity.
    pub(super) guest: IpEndpoint,
    /// The stack's end of the guest connection, the other half: the
    /// destination the guest addressed for an outbound flow, and the gateway
    /// endpoint the stack connects from for a published one.
    pub(super) destination: IpEndpoint,
    /// The host-side socket, nonblocking from creation. Dropped once both
    /// half-closes complete, or once a failed one is read to its end, so the
    /// descriptor is released the moment the host side is done rather than held
    /// while the guest socket finishes its own close.
    host: Option<OwnedFd>,
    /// Whether the host connect has completed.
    connected: bool,
    /// The host poll events of the current pump iteration, less the
    /// readability a read has since used up.
    pub(super) events: PollFlags,
    /// The host delivered end of stream.
    host_eof: bool,
    /// Poll reported the host's hangup. The descriptor stays readable from
    /// then on — data, then end of stream — so the watch for it is retired
    /// and reads no longer wait on a readability report.
    host_hangup: bool,
    /// The host side has failed: the flow takes nothing more to it, and ends
    /// once the guest has what it sent. See [`deliver`](TcpFlow::deliver).
    failed: Option<Failure>,
    /// The guest's end of stream has been passed on as a host write
    /// shutdown.
    host_shutdown: bool,
    /// The host's end of stream has been passed on as a socket close.
    guest_closed: bool,
    /// When to give up on a flow that has not established both sides.
    deadline: Instant,
    /// When the flow last moved a byte while draining; `None` whenever it is
    /// not draining or the last pass moved one. Bounds a peer that never takes
    /// what the other side left, per [`DRAIN_DEADLINE`].
    stalled_since: Option<Instant>,
    /// The bytes the guest's transmit buffer held at the end of the last pass,
    /// so a pass can tell the guest acknowledging them, which moves nothing of
    /// the flow's own, from a guest taking nothing.
    unacknowledged: usize,
    /// The flow is finished; the pump reaps it and its socket.
    pub(super) dead: bool,
    /// The flow arrived through a published port, which decides the budget
    /// it counts against: [`MAX_PUBLISHED_FLOWS`] rather than [`MAX_FLOWS`].
    pub(super) published: bool,
    /// What holds what the guest sends, where the destination rules hold it;
    /// `None` once the stream is released to be carried as it stands, and for a
    /// flow the rules do not hold. What the guest sends is forwarded only as it
    /// is cleared while it is held.
    held: Option<Held>,
    /// What reads the guest's stream as it is forwarded, where the flow is
    /// watched; `None` once there is no more to read, and for any other flow.
    watched: Option<WatchedStream>,
    /// The servers the flow has asked for, and those the pump has yet to
    /// report.
    pub(super) asked: Asked,
    /// The name the reports of a held or a watched flow name its destination
    /// by.
    pub(super) name: Option<Arc<str>>,
    /// When the flow was refused at its first bytes. From then it takes
    /// nothing more from the guest, and ends once the guest closes its side.
    refused_at: Option<Instant>,
    /// A refusal of the flow's bytes the pump has yet to report.
    pub(super) refusal: Option<FlowRefusal>,
}

/// What holds a flow's bytes.
struct Held {
    /// What the destination rules hold them to.
    hold: Hold,
    /// The guest's stream, read past the bytes that are cleared.
    stream: HeldStream,
    /// How many bytes at the front of the receive buffer are cleared, and wait
    /// for the host to take them.
    cleared: usize,
    /// When the guest began what it has not finished, or where cleared bytes
    /// lay ahead of it, when the host took the last of them: what starts the
    /// [`FIRST_BYTES_DEADLINE`]. `None` while cleared bytes wait for the host.
    began: Option<Instant>,
    /// How many bytes the receive buffer held at the last read, less what has
    /// been forwarded since, so a pass that brought nothing new reads nothing
    /// again; `None` where the last read left some of them to read once what is
    /// cleared ahead of them is forwarded, and where the host has since
    /// answered what they waited on.
    read: Option<usize>,
}

impl Held {
    /// Whether the bytes left in `socket`'s receive buffer wait on the guest's
    /// next ones, or on the host's answer, rather than on the host to take
    /// them.
    fn waits(&self, socket: &tcp::Socket) -> bool {
        self.cleared == 0 && self.read == Some(socket.recv_queue())
    }

    /// Reads `bytes`, the next from the host as they pass to the guest, and an
    /// end of the host's stream where there are none, for an answer bytes of
    /// the guest's wait on. Those bytes are read again where it has come.
    fn observe(&mut self, bytes: &[u8]) {
        let answered = match bytes {
            [] => self.stream.host_ended(),
            bytes => self.stream.observe(bytes),
        };
        if answered {
            self.read = None;
        }
    }
}

impl TcpFlow {
    /// Starts the host side of a flow: a nonblocking socket whose connect
    /// is initiated but typically not yet complete.
    pub(super) fn connect(
        handle: SocketHandle,
        guest: IpEndpoint,
        destination: IpEndpoint,
        target: SocketAddr,
        now: Instant,
    ) -> Result<TcpFlow, Errno> {
        let (host, connected) = start_connect(target)?;
        Ok(TcpFlow::new(
            handle,
            (guest, destination),
            host,
            connected,
            false,
            now,
        ))
    }

    /// Starts a flow for a connection accepted on a published port: the host
    /// side is already connected, and the guest-facing `handle` has just begun
    /// connecting to the guest.
    ///
    /// Until the guest answers, the flow is unestablished exactly as an
    /// outbound one is while its host connect runs, so the same
    /// [`ESTABLISH_DEADLINE`] bounds a guest that never does.
    pub(super) fn accepted(
        handle: SocketHandle,
        guest: IpEndpoint,
        local: IpEndpoint,
        host: OwnedFd,
        now: Instant,
    ) -> TcpFlow {
        TcpFlow::new(handle, (guest, local), host, true, true, now)
    }

    /// A flow at its start, either kind: the guest endpoint and the stack's
    /// end of the guest connection, a host side this [tunes](tune_host),
    /// whether that side is connected yet, and whether the flow arrived
    /// through a published port.
    fn new(
        handle: SocketHandle,
        (guest, destination): (IpEndpoint, IpEndpoint),
        host: OwnedFd,
        connected: bool,
        published: bool,
        now: Instant,
    ) -> TcpFlow {
        tune_host(&host);
        TcpFlow {
            handle,
            guest,
            destination,
            host: Some(host),
            connected,
            events: PollFlags::empty(),
            host_eof: false,
            host_hangup: false,
            failed: None,
            host_shutdown: false,
            guest_closed: false,
            deadline: now + ESTABLISH_DEADLINE,
            stalled_since: None,
            unacknowledged: 0,
            dead: false,
            published,
            held: None,
            watched: None,
            asked: Asked::default(),
            name: None,
            refused_at: None,
            refusal: None,
        }
    }

    /// Whether what the guest sends on the flow is held.
    #[cfg(test)]
    pub(super) fn is_held(&self) -> bool {
        self.held.is_some()
    }

    /// Holds what the guest sends on the flow to `hold`. `name` is the name the
    /// flow's reports name its destination by.
    pub(super) fn hold(&mut self, hold: Hold, name: Option<Arc<str>>) {
        self.held = Some(Held {
            hold,
            stream: HeldStream::new(),
            cleared: 0,
            began: None,
            read: None,
        });
        self.name = name;
    }

    /// Reads what the guest sends on the flow for the servers it asks for,
    /// holding none of it. `name` is the name the flow's reports name its
    /// destination by.
    pub(super) fn watch(&mut self, name: Option<Arc<str>>) {
        self.watched = Some(WatchedStream::new());
        self.name = name;
    }

    /// Reads what the guest has sent on a held flow past the bytes already
    /// cleared, as far as it has arrived: clears what may be forwarded, and
    /// settles the hold where the stream is released or refused. Returns whether
    /// it cleared any or settled it.
    ///
    /// First bytes that ask for a server the rules refuse, or that the stack
    /// does not read, are answered in their own protocol, a TLS alert or an HTTP
    /// response, by [`refuse`](Self::refuse), and a later request is refused by
    /// a reset of both sides. So is a guest that ends its side of the flow with
    /// a ClientHello, a head, or a line of its framing unfinished.
    ///
    /// The bytes are read where they wait, in the receive buffer of the flow's
    /// own socket, so the window the guest sees is what the host has taken, as
    /// it is on any flow. The buffer is a ring, and what it holds may lie in two
    /// pieces. The first is read, and the second once the first has been
    /// forwarded and the ring has come round to it. Only bytes that begin
    /// something unfinished at the first piece's end need both: they are never
    /// more than [`MAX_HEAD`](server_name::MAX_HEAD), and are copied out to be
    /// read once nothing cleared is left ahead of them.
    fn read_held(&mut self, socket: &mut tcp::Socket, policy: &Policy, now: Instant) -> bool {
        let Some(held) = &mut self.held else {
            return false;
        };
        let queued = socket.recv_queue();
        let finished = guest_finished(socket);
        // A guest that has sent nothing new has nothing to read, and one that
        // has sent nothing at all is held to no deadline.
        if queued == 0 || (held.read == Some(queued) && !finished) {
            return false;
        }
        let (hold, destination) = (held.hold, self.destination);
        let decide = |hosts: &[Host]| {
            let address = destination.addr.into();
            policy.decide_servers(Transport::Tcp, hold, address, destination.port, hosts)
        };
        let asked = &mut self.asked;
        let mut note = |hosts: &[Host]| asked.note(hosts);
        let Ok(piece) = socket.peek(queued) else {
            return false;
        };
        let mut whole = piece.len() == queued;
        let unread = piece.get(held.cleared..).unwrap_or_default();
        let (mut cleared, mut standing) = held.stream.read(unread, decide, &mut note);
        if !whole && held.cleared + cleared == 0 && standing == Standing::Unfinished {
            let mut joined = vec![0; queued.min(server_name::MAX_HEAD)];
            let length = socket.peek_slice(&mut joined).unwrap_or_default();
            whole = length == queued;
            (cleared, standing) = held.stream.read(&joined[..length], decide, &mut note);
        }
        held.cleared += cleared;
        // With nothing cleared the bytes wait on something else than the host
        // to take them, however they lie.
        held.read = (whole || held.cleared == 0).then_some(queued);
        let unfinished = whole && standing == Standing::Unfinished;
        // Bytes cleared ahead of the unfinished ones wait on the host, and the
        // guest's window with them, so the clock waits too.
        let behind_cleared = held.cleared > 0;
        if behind_cleared || !unfinished {
            held.began = None;
        }
        match standing {
            Standing::Released => {
                self.held = None;
                true
            }
            Standing::Refused { answer, refusal } => {
                self.refuse(socket, answer, refusal, now);
                true
            }
            _ if unfinished && finished => {
                self.refuse(socket, None, FlowRefusal::ServerNameEnded, now);
                true
            }
            _ => {
                if unfinished && !behind_cleared {
                    held.began.get_or_insert(now);
                }
                cleared > 0
            }
        }
    }

    /// Refuses a held flow, for `refusal`, and records the refusal for the pump
    /// to report.
    ///
    /// Where `answer` names the protocol the stream's first bytes begin, the
    /// host side has taken nothing of the guest's and is reset. The guest is
    /// answered in that protocol ([`server_name::answer`]) and its side is
    /// closed after the answer: a refusal the client reads as the server's,
    /// where a reset alone would read as a broken server. Bytes left unfinished
    /// have no answer in their protocol, and the answers to the requests before
    /// a later one may still be on their way, so both sides are reset there.
    fn refuse(
        &mut self,
        socket: &mut tcp::Socket,
        answer: Option<Protocol>,
        refusal: FlowRefusal,
        now: Instant,
    ) {
        self.held = None;
        if let Some(host) = self.host.take() {
            reset_on_close(&host);
        }
        match answer {
            Some(protocol) => {
                // The answer is a few hundred bytes at most. Only a host that
                // spoke first and filled the transmit buffer leaves it too
                // little room, and the guest then has what fits before the
                // close.
                let _ = socket.send_slice(&server_name::answer(protocol, &refusal));
                socket.close();
                self.refused_at = Some(now);
            }
            None => {
                socket.abort();
                self.dead = true;
            }
        }
        self.refusal = Some(refusal);
    }

    /// Moves a flow refused at its first bytes toward its end: whatever the
    /// guest sends is taken and dropped, and the flow ends once the guest's
    /// side has closed behind the answer. Returns whether anything moved.
    fn wind_down(&mut self, socket: &mut tcp::Socket) -> bool {
        let mut progress = discard_received(socket);
        Self::leave_time_wait(socket);
        if socket.state() == tcp::State::Closed {
            self.dead = true;
            progress = true;
        }
        progress
    }

    /// Records that the host side has failed. Nothing more goes to it, so what
    /// the guest sends is held to nothing, and read for nothing.
    fn fail(&mut self, failure: Failure) {
        self.failed = Some(failure);
        self.held = None;
        self.watched = None;
    }

    /// Moves a flow whose host side has failed toward its end: what the host
    /// sent ahead of the failure goes to the guest, and the reset once the guest
    /// has acknowledged all of it. Returns whether anything moved.
    ///
    /// A server that answers a request early and closes, refusing an upload say,
    /// resets the connection with its answer still queued, and a client of its
    /// own reads the answer and then the reset. An abort discards what the
    /// guest-facing socket has yet to deliver, so the reset waits for it. An end
    /// of stream ahead of the reset is passed on the same way.
    ///
    /// What the guest sends meanwhile is taken and dropped, as the host's kernel
    /// drops it: a guest that writes its whole request before it reads would
    /// otherwise wait on a window that never opens. A guest that never takes the
    /// answer is reclaimed at the [`DRAIN_DEADLINE`], and one that has yet to
    /// finish its handshake at the [`ESTABLISH_DEADLINE`].
    fn deliver(&mut self, socket: &mut tcp::Socket, failure: Failure, now: Instant) -> bool {
        let dropped = discard_received(socket);
        if self.host_eof {
            self.host = None;
        }
        // Taken before the reads refill the buffer that the guest's
        // acknowledgement has drained.
        let mut moved = socket.send_queue() < self.unacknowledged;
        while let Some(host) = self.host.as_ref() {
            if !socket.can_send() {
                // A guest yet to finish its handshake waits for what the host
                // sent, and for nothing else.
                if !self.established(socket) && !has_unread(host) {
                    self.host = None;
                }
                break;
            }
            let outcome = socket.send(|buf| {
                match retry_on_intr!(rustix::net::recv(host, &mut buf[..], RecvFlags::empty())) {
                    Ok((0, _)) => (0, Copy::Finished),
                    Ok((read, _)) => (read, Copy::Moved(read)),
                    Err(_) => (0, Copy::Failed(Failure::Taken)),
                }
            });
            match outcome {
                Ok(Copy::Moved(_)) => moved = true,
                Ok(Copy::Finished) if failure == Failure::Unread => {
                    self.host_eof = true;
                    self.host = None;
                }
                Ok(_) => self.host = None,
                Err(tcp::SendError::InvalidState) => break,
            }
        }
        if self.host_eof && !self.guest_closed {
            socket.close();
            self.guest_closed = true;
            moved = true;
        }
        self.unacknowledged = socket.send_queue();
        self.note_stall(true, moved, now);

        // The states a FIN of the stack's waits for its acknowledgement in.
        let fin_waits = matches!(
            socket.state(),
            tcp::State::FinWait1 | tcp::State::Closing | tcp::State::LastAck
        );
        let delivered = self.host.is_none() && socket.send_queue() == 0 && !fin_waits;
        if delivered {
            socket.abort();
        }
        self.dead = delivered || socket.state() == tcp::State::Closed;
        dropped || moved || self.dead
    }

    /// The host descriptor, for the pump's poll set. `None` once it has been
    /// released: both half-closes have completed, or a failed host side has been
    /// read to its end.
    pub(super) fn host(&self) -> Option<&OwnedFd> {
        self.host.as_ref()
    }

    /// How long until this flow's next deadline, for the pump's poll timeout.
    ///
    /// Before both sides establish that is the establish deadline; afterwards
    /// it is the drain deadline of a flow stalled against a peer that takes
    /// nothing. `None` when neither applies, which is the ordinary case: a live
    /// flow is woken by its descriptors, not by a timer.
    pub(super) fn deadline_in(&self, socket: &tcp::Socket, now: Instant) -> Option<Duration> {
        if self.dead {
            return None;
        }
        self.due(socket)
            .map(|due| due.saturating_duration_since(now))
    }

    /// When this flow's nearest deadline falls due, if it has one: the
    /// [`ANSWER_DEADLINE`] of a flow refused at its first bytes, and otherwise
    /// the nearer of the [`FIRST_BYTES_DEADLINE`] of bytes begun and held, and
    /// the establish deadline before both sides are up or the drain deadline of
    /// a stall after.
    fn due(&self, socket: &tcp::Socket) -> Option<Instant> {
        if let Some(refused_at) = self.refused_at {
            return Some(refused_at + ANSWER_DEADLINE);
        }
        let flow = match self.established(socket) {
            true => self.stalled_since.map(|since| since + DRAIN_DEADLINE),
            false => Some(self.deadline),
        };
        match (flow, self.unfinished_due()) {
            (Some(flow), Some(unfinished)) => Some(flow.min(unfinished)),
            (flow, unfinished) => flow.or(unfinished),
        }
    }

    /// When what the guest has begun on a held flow and not finished falls due,
    /// at the [`FIRST_BYTES_DEADLINE`]; `None` where it has begun nothing, and
    /// where nothing holds it.
    fn unfinished_due(&self) -> Option<Instant> {
        self.held
            .as_ref()
            .and_then(|held| held.began)
            .map(|began| began + FIRST_BYTES_DEADLINE)
    }

    /// The poll interest of the host descriptor right now, judged against
    /// the guest socket's state.
    pub(super) fn interest(&self, socket: &tcp::Socket) -> PollFlags {
        if self.dead {
            return PollFlags::empty();
        }
        if self.failed.is_some() {
            // Everything the host will ever send is queued already, and waits on
            // the guest. A failed descriptor reports its hangup at every poll it
            // is in.
            return PollFlags::empty();
        }
        if !self.connected {
            // A completing connect reports writability (or an error).
            return PollFlags::OUT;
        }
        let mut interest = PollFlags::empty();
        if !self.host_eof && socket.can_send() {
            interest |= PollFlags::IN;
        }
        let waits = self.held.as_ref().is_some_and(|held| held.waits(socket));
        if !self.host_shutdown && socket.can_recv() && !waits {
            // Guest bytes are waiting because an earlier host send did not
            // take them; wake when the host can. Bytes held for reading wait
            // on the guest's next ones, or on the host's answer, instead.
            interest |= PollFlags::OUT;
        }
        // Watch for the host closing or resetting even when the guest has
        // stopped draining the transmit buffer, so `can_send()` is false and
        // no IN interest is set above. Without this the flow would leave the
        // poll set entirely and a dead host side would never be noticed.
        // RDHUP reports the peer's FIN; POLLERR and POLLHUP are reported
        // whenever the descriptor is in the set at all. Once the hangup has
        // been reported the watch has nothing left to say, and keeping it would
        // wake the pump on every pass — RDHUP is level-triggered — for a flow
        // that cannot move until the guest reads. The remaining bytes are
        // drained by the read path and the stall is bounded by
        // [`DRAIN_DEADLINE`], which the pump folds into its poll timeout.
        if !self.host_eof && !self.host_hangup {
            interest |= PollFlags::RDHUP;
        }
        interest
    }

    /// Moves the flow forward: the reading of held bytes, connect completion,
    /// both copy directions, and shutdown propagation. Returns whether anything
    /// moved.
    ///
    /// Held bytes are read whether or not the host connect has concluded, so a
    /// refusal does not wait on a host that is slow to answer.
    pub(super) fn service(
        &mut self,
        socket: &mut tcp::Socket,
        policy: &Policy,
        now: Instant,
    ) -> bool {
        if self.dead {
            return false;
        }
        if self.refused_at.is_some() {
            return self.wind_down(socket);
        }
        if let Some(failure) = self.failed {
            return self.deliver(socket, failure, now);
        }
        let mut progress = self.read_held(socket, policy, now);
        if self.dead || self.refused_at.is_some() {
            return true;
        }

        if !self.connected {
            if !self
                .events
                .intersects(PollFlags::OUT | PollFlags::ERR | PollFlags::HUP)
            {
                return progress | self.end_if_abandoned(socket);
            }
            // Writability on a connecting socket means the connect
            // concluded; SO_ERROR says how. The host descriptor is always
            // present here — it is released only after both half-closes, well
            // past the connect.
            let socket_error = match self.host.as_ref() {
                Some(host) => sockopt::socket_error(host),
                None => Ok(Err(Errno::NOTCONN)),
            };
            match socket_error {
                Ok(Ok(())) => {
                    self.connected = true;
                    progress = true;
                }
                Ok(Err(errno)) | Err(errno) => {
                    // The destination is unreachable or refused, and the guest
                    // learns through a reset. Or it accepted, answered and reset
                    // the connection before this pass, and its answer is queued.
                    self.connected = true;
                    self.fail(Failure::reported(errno));
                }
            }
        }

        // A poll error is terminal: the host socket has failed, and nothing more
        // goes to it. What it sent ahead of the failure is still queued.
        if !self.host_eof && self.failed.is_none() && self.events.contains(PollFlags::ERR) {
            self.fail(Failure::Unread);
        }
        if let Some(failure) = self.failed {
            self.deliver(socket, failure, now);
            return true;
        }
        // A hangup is not terminal. It is reported the moment the host's FIN
        // arrives, with data still queued in the receive buffer and in the
        // guest's transmit buffer, so the read path below carries on until
        // `recv` returns zero and turns *that* into the guest's FIN. Recording
        // the hangup retires the RDHUP watch and makes the host descriptor
        // worth reading without a readability report, since from here it is
        // permanently readable.
        if !self.host_eof && self.events.intersects(PollFlags::HUP | PollFlags::RDHUP) {
            self.host_hangup = true;
        }

        // Taken before the copy toward the guest refills the buffer that a
        // guest's acknowledgement has drained.
        let acknowledged = socket.send_queue() < self.unacknowledged;
        progress |= self.guest_to_host(socket, policy, now);
        if self.dead || self.refused_at.is_some() {
            return true;
        }
        if self.failed.is_none() {
            progress |= self.host_to_guest(socket);
        }
        if let Some(failure) = self.failed {
            self.deliver(socket, failure, now);
            return true;
        }
        self.unacknowledged = socket.send_queue();

        let draining = self.draining(socket);
        self.note_stall(draining, progress || acknowledged, now);

        // Both directions have half-closed: the host socket is done both ways,
        // so release its descriptor now rather than hold it while the guest
        // socket works through its own close.
        if self.host_eof && self.host_shutdown && self.host.is_some() {
            self.host = None;
            progress = true;
        }

        Self::leave_time_wait(socket);

        // A fully closed guest socket ends the flow once nothing it received
        // is still queued for the host, which takes those bytes whether the
        // guest ended with a FIN or a reset: the guest was told they arrived.
        // Dropping the host descriptor with the flow releases the host side.
        if socket.state() == tcp::State::Closed && !socket.can_recv() {
            self.dead = true;
            progress = true;
        }
        progress
    }

    /// Takes the guest-facing socket out of TIME_WAIT on the pass that finds it
    /// there.
    ///
    /// TIME_WAIT is where a host-closes-first exchange ends — `Connection:
    /// close` HTTP and most short request/response protocols — because the
    /// stack sends the first FIN and the guest answers it. smoltcp would hold the
    /// socket there for ten seconds and then reset it, and neither suits a flow.
    ///
    /// - **The hold.** The flow would go on counting against its budget and
    ///   pinning its two [`BUFFER_SIZE`] buffers, so a sustained rate above
    ///   [`MAX_FLOWS`] per ten seconds would fill the table with remnants and see
    ///   every further connection refused.
    /// - **The reset.** smoltcp leaves TIME_WAIT by resetting the socket, which
    ///   empties its receive buffer and forgets the guest's FIN. A guest that
    ///   sends its last bytes with its FIN reaches TIME_WAIT with those bytes
    ///   still queued for the host, and a host that took longer than ten seconds
    ///   to accept them would lose them, and then be reset by the flow's end.
    ///
    /// An abort answers both. It moves the socket to CLOSED and keeps the
    /// receive buffer and the guest's FIN, so a flow with bytes still queued
    /// forwards them and then half-closes the host, as it does for a socket that
    /// closed from LAST_ACK with bytes queued, and a flow with nothing queued
    /// ends on this pass. smoltcp's TIME_WAIT timer never runs on a flow's
    /// socket: a socket enters TIME_WAIT only on a segment from the guest, and
    /// the pump services every flow after each interface poll that ingests the
    /// guest's segments.
    ///
    /// Leaving TIME_WAIT early is safe because of what this link is. TIME_WAIT
    /// absorbs delayed duplicates from an earlier incarnation of the connection
    /// and covers the loss of the final acknowledgement. Neither can happen
    /// between a guest kernel, one tap queue, and this pump: the path is
    /// single-hop and in order, so no segment can arrive late, and the guest's
    /// kernel finishes its own close on its own schedule. The abort emits at most
    /// a reset, which arrives at a socket the guest has already closed and is
    /// discarded.
    fn leave_time_wait(socket: &mut tcp::Socket) {
        if socket.state() == tcp::State::TimeWait {
            socket.abort();
        }
    }

    /// Whether the host has yet to take something the guest sent, as far as the
    /// stack has it: bytes that wait for the host, or an end of stream it has
    /// not been told. `socket` is the flow's guest-facing one.
    ///
    /// Bytes held until the guest sends the rest of what it began are not among
    /// them, since they wait on the guest. Neither is the end of a stream that
    /// carried nothing while the host is still being connected.
    pub(super) fn owes_host(&self, socket: &tcp::Socket) -> bool {
        let ended = self.failed.is_some() || self.refused_at.is_some() || self.host_shutdown;
        if self.dead || ended {
            return false;
        }
        let waits = self.held.as_ref().is_some_and(|held| held.waits(socket));
        (socket.can_recv() && !waits) || (guest_finished(socket) && self.connected)
    }

    /// Whether the guest can still send on the flow, whose guest-facing socket is
    /// `socket`.
    pub(super) fn is_open(&self, socket: &tcp::Socket) -> bool {
        !self.dead && self.refused_at.is_none() && !guest_finished(socket)
    }

    /// Lets go of the host side as the pump ends. Where the host has been told
    /// the end of what the guest sent, the stream is whole, and the kernel
    /// delivers what of it is still on its way. Any other flow is reset as it
    /// drops.
    ///
    /// What the host sent back has nobody left to read it, and is dropped first:
    /// the kernel answers a close over unread bytes with a reset, which would
    /// discard what the host has yet to receive. A host that sends faster than
    /// that is read [`UNREAD_LIMIT`] at most, so it cannot hold the pump.
    pub(super) fn release_host(&mut self) {
        if !self.host_shutdown || self.failed.is_some() {
            return;
        }
        if let Some(host) = self.host.take() {
            let mut dropped = vec![0u8; BUFFER_SIZE];
            let mut left = UNREAD_LIMIT;
            while left > 0
                && let Ok((read, _)) =
                    retry_on_intr!(rustix::net::recv(&host, &mut dropped, RecvFlags::empty()))
                && read > 0
            {
                left = left.saturating_sub(read);
            }
        }
    }

    /// Whether both sides are past their handshakes.
    fn established(&self, socket: &tcp::Socket) -> bool {
        self.connected
            && !matches!(
                socket.state(),
                tcp::State::Listen | tcp::State::SynSent | tcp::State::SynReceived
            )
    }

    /// Ends the flow where `socket`, its guest-facing socket, has
    /// [lost the guest](lost_its_guest), its host side with it. Returns whether
    /// it ended it.
    pub(super) fn end_if_unbound(&mut self, socket: &mut tcp::Socket) -> bool {
        if self.dead || !lost_its_guest(socket, self.guest) {
            return false;
        }
        socket.abort();
        if let Some(host) = self.host.take() {
            reset_on_close(&host);
        }
        self.dead = true;
        true
    }

    /// Ends a flow the guest has reset before the host connect concluded, where
    /// it left nothing for the host. Returns whether it ended it.
    ///
    /// The guest's handshake completes against the stack's own listener, so a
    /// guest can give up on a connection whose host side is still being
    /// connected. Nothing is left to carry, so the connect is abandoned, and the
    /// flow's slot with it, rather than run to the [`ESTABLISH_DEADLINE`]. Bytes
    /// the guest sent ahead of the reset are owed to the host, as they are on an
    /// established flow, and the connect they wait for runs on. A guest that
    /// has only finished sending still waits for what the host sends.
    fn end_if_abandoned(&mut self, socket: &tcp::Socket) -> bool {
        if socket.state() == tcp::State::Closed && !socket.can_recv() {
            self.dead = true;
        }
        self.dead
    }

    /// Aborts the flow if it has run out of time, by the nearest of the
    /// deadlines [`due`](Self::due) names. Returns whether it did, since the
    /// guest's reset then waits on the socket's next dispatch.
    ///
    /// Held bytes begun and unfinished at their deadline are refused as
    /// [`FlowRefusal::ServerNameUnfinished`], recorded for the pump to report.
    pub(super) fn enforce_deadline(&mut self, socket: &mut tcp::Socket, now: Instant) -> bool {
        if self.dead || self.due(socket).is_none_or(|due| now < due) {
            return false;
        }
        if self.unfinished_due().is_some_and(|due| now >= due) {
            self.held = None;
            self.refusal = Some(FlowRefusal::ServerNameUnfinished);
        }
        socket.abort();
        self.dead = true;
        true
    }

    /// Whether one side has finished sending and what it sent still waits on
    /// the other, the shape [`DRAIN_DEADLINE`] bounds.
    ///
    /// The host has finished once it has hung up. What it sent waits on the
    /// guest while the transmit buffer has no room for the rest of it, its end
    /// of stream included, and once that end has been read, while the buffer
    /// holds bytes the guest has yet to acknowledge. The guest has finished once
    /// its FIN or a reset has arrived, which leaves the socket in one of the
    /// states past it. What it sent waits on the host while the receive buffer
    /// holds any of it.
    fn draining(&self, socket: &tcp::Socket) -> bool {
        let host_finished = self.host_hangup || self.host_eof;
        let toward_guest = if self.host_eof {
            socket.send_queue() > 0
        } else {
            !socket.can_send()
        };
        let toward_host = !self.host_shutdown && socket.can_recv();
        (host_finished && toward_guest) || (guest_finished(socket) && toward_host)
    }

    /// Records whether the pass that just ran left the flow stalled, which is
    /// what [`enforce_deadline`](Self::enforce_deadline) reclaims a flow on: it
    /// was [`draining`](Self::draining) and `moved` nothing.
    ///
    /// A draining flow that moves nothing is waiting on a peer to read. That is
    /// ordinary mid-transfer and resolves itself; a peer that never reads at all
    /// does not, and keep-alive will not reclaim it because it answers the
    /// probes.
    ///
    /// The clock runs from the last pass that moved the flow rather than from
    /// the moment the flow began to drain, which is what [`DRAIN_DEADLINE`]
    /// states and what `moved` is here for. A guest reading steadily but slower
    /// than the host queued would otherwise never clear it: the check runs after
    /// both copy directions, and a pass that drains a little and refills the
    /// buffer completely ends with no room and bytes having moved. Timing that
    /// as a stall reclaims a flow that is draining, which is the one thing this
    /// deadline exists not to do.
    fn note_stall(&mut self, draining: bool, moved: bool, now: Instant) {
        if draining && !moved {
            self.stalled_since.get_or_insert(now);
        } else {
            self.stalled_since = None;
        }
    }

    /// Copies guest bytes to the host and propagates the guest's end of
    /// stream. Returns whether anything moved.
    ///
    /// The end of stream passed on is the guest's FIN, once every byte ahead of
    /// it has been: smoltcp reports exactly that as
    /// [`RecvError::Finished`](tcp::RecvError::Finished), the case its own
    /// documentation guarantees received data complete in. Every other way a
    /// guest socket stops receiving reports
    /// [`InvalidState`](tcp::RecvError::InvalidState) instead. Before both
    /// handshakes, the guest has yet to say anything rather than finished
    /// saying it, and shutting the host write side down there would answer a
    /// request the guest has not sent with an end of stream. After a reset, or
    /// smoltcp's own timeout, the stream ended without a FIN and may be
    /// truncated, and the flow's end resets the host side instead; see the
    /// [`Drop`] implementation.
    ///
    /// On a held flow only the bytes that are cleared are copied. What follows
    /// them waits where it is to be read, the end of stream behind it too.
    fn guest_to_host(&mut self, socket: &mut tcp::Socket, policy: &Policy, now: Instant) -> bool {
        let mut progress = false;
        while !self.host_shutdown {
            progress |= self.read_held(socket, policy, now);
            if self.dead || self.refused_at.is_some() {
                return true;
            }
            let cleared = match &self.held {
                Some(held) if held.cleared == 0 && socket.can_recv() => break,
                // The end of the guest's stream, with nothing ahead of it.
                Some(held) => held.cleared,
                None => usize::MAX,
            };
            // The descriptor is released only after both half-closes, at which
            // point `host_shutdown` is already set and this does nothing.
            let Some(host) = self.host.as_ref() else {
                break;
            };
            let outcome = socket.recv(|buf| {
                let buf = &buf[..buf.len().min(cleared)];
                // Nothing queued while the guest's stream is open.
                if buf.is_empty() {
                    return (0, Copy::Blocked);
                }
                match retry_on_intr!(rustix::net::send(host, buf, SendFlags::NOSIGNAL)) {
                    Ok(sent) => {
                        read_watched(&mut self.watched, |stream| {
                            stream.read(&buf[..sent], |hosts| self.asked.note(hosts))
                        });
                        (sent, Copy::Moved(sent))
                    }
                    Err(Errno::AGAIN) => (0, Copy::Blocked),
                    Err(errno) => (0, Copy::Failed(Failure::reported(errno))),
                }
            });
            match outcome {
                Ok(Copy::Moved(0)) | Ok(Copy::Blocked) => break,
                Ok(Copy::Moved(sent)) => {
                    progress = true;
                    if let Some(held) = &mut self.held {
                        held.cleared -= sent;
                        // Once nothing cleared is left, what follows is read
                        // again: bytes left unfinished there start their clock.
                        held.read = match held.cleared {
                            0 => None,
                            _ => held.read.map(|read| read - sent),
                        };
                    }
                }
                Ok(Copy::Failed(failure)) => {
                    self.fail(failure);
                    return true;
                }
                Ok(Copy::Finished) => unreachable!("a socket read does not produce Finished"),
                // The guest's FIN, with everything it sent passed on:
                // half-close the host side, once.
                Err(tcp::RecvError::Finished) => {
                    let _ = rustix::net::shutdown(host, rustix::net::Shutdown::Write);
                    self.host_shutdown = true;
                    progress = true;
                }
                Err(tcp::RecvError::InvalidState) => break,
            }
        }
        progress
    }

    /// Copies host bytes to the guest and propagates the host's end of
    /// stream. Returns whether anything moved.
    fn host_to_guest(&mut self, socket: &mut tcp::Socket) -> bool {
        // Released only after both half-closes, by which point `host_eof` is
        // set and this does nothing.
        let Some(host) = self.host.as_ref() else {
            return false;
        };
        let mut progress = false;
        // A hung-up host descriptor is readable from then on — the queued data,
        // then end of stream — so it is read whether or not this pass polled
        // for readability. That matters when the transmit buffer was full at
        // the last poll: the flow then asked for nothing, and the room the
        // guest has since made would otherwise go unused for a whole iteration.
        while !self.host_eof
            && socket.can_send()
            && (self.host_hangup || self.events.contains(PollFlags::IN))
        {
            let mut held = self.held.as_mut();
            let mut observe = |bytes: &[u8]| {
                if let Some(held) = &mut held {
                    held.observe(bytes);
                }
                read_watched(&mut self.watched, |stream| {
                    stream.observe(bytes, |hosts| self.asked.note(hosts))
                });
            };
            let outcome = socket.send(|buf| {
                match retry_on_intr!(rustix::net::recv(host, &mut buf[..], RecvFlags::empty())) {
                    Ok((0, _)) => {
                        observe(&[]);
                        (0, Copy::Finished)
                    }
                    Ok((read, _)) => {
                        observe(&buf[..read]);
                        (read, Copy::Moved(read))
                    }
                    Err(Errno::AGAIN) => (0, Copy::Blocked),
                    // The bytes queued ahead of an error are read before it.
                    Err(_) => (0, Copy::Failed(Failure::Taken)),
                }
            });
            match outcome {
                Ok(Copy::Moved(_)) => progress = true,
                // Nothing more to read until a poll reports it, which the next
                // one does of whatever comes from here on.
                Ok(Copy::Blocked) => {
                    self.events.remove(PollFlags::IN);
                    break;
                }
                Ok(Copy::Finished) => {
                    self.host_eof = true;
                    progress = true;
                }
                Ok(Copy::Failed(failure)) => {
                    self.fail(failure);
                    return true;
                }
                Err(tcp::SendError::InvalidState) => break,
            }
        }
        // Everything the host sent has been handed to the guest socket:
        // close it once, which sends a FIN after the in-flight data.
        if self.host_eof && !self.guest_closed {
            socket.close();
            self.guest_closed = true;
            progress = true;
        }
        progress
    }
}

impl Drop for TcpFlow {
    /// Resets the host side of a flow that did not end in order.
    ///
    /// An orderly end releases the host descriptor as soon as both half-closes
    /// are through, before the guest socket finishes its own close. A flow
    /// that still holds the descriptor when it goes ended some other way: the
    /// guest reset it or went silent, a deadline reclaimed it, the host side
    /// failed, or the pump stopped ahead of the end of what the guest sent
    /// ([`release_host`](TcpFlow::release_host)). Closing the descriptor plainly
    /// would hand the host peer an end of stream, and a peer reading to the end
    /// would take a truncated stream for a complete one. A zero linger makes
    /// the close a reset instead.
    fn drop(&mut self) {
        if let Some(host) = self.host.take() {
            reset_on_close(&host);
        }
    }
}

/// Has `read` read on through the stream of a flow that is `watched`, which is
/// watched no more once that finds nothing more to read.
fn read_watched(
    watched: &mut Option<WatchedStream>,
    read: impl FnOnce(&mut WatchedStream) -> bool,
) {
    if let Some(stream) = watched
        && !read(stream)
    {
        *watched = None;
    }
}

/// Whether `socket`, opened for a connection of `guest`'s, is bound to no guest
/// endpoint or to another than that one, as an interface poll can leave it.
/// What it serves is ended there, a flow or a session of the nameserver's.
///
/// The socket listens until a SYN reaches it, and takes one from any source
/// port. One that listens after the poll that processed the connection's SYN has
/// lost the attempt it was opened for: the interface dropped the SYN, or the
/// guest reset the attempt, which smoltcp answers by listening again. Left
/// listening, it would take the next SYN to the destination from any port,
/// carried under the decision made for this connection and reported by this
/// one's port. A closed socket has ended its connection and is passed over.
pub(super) fn lost_its_guest(socket: &tcp::Socket, guest: IpEndpoint) -> bool {
    socket.state() != tcp::State::Closed && socket.remote_endpoint() != Some(guest)
}

/// Starts a connect to `target` on a nonblocking host socket, and answers the
/// socket with whether it is connected yet, which it typically is not.
pub(super) fn start_connect(target: SocketAddr) -> Result<(OwnedFd, bool), Errno> {
    let host = socket_for(
        &target,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
    )?;
    match rustix::net::connect(&host, &target) {
        Ok(()) => Ok((host, true)),
        Err(Errno::INPROGRESS) => Ok((host, false)),
        Err(errno) => Err(errno),
    }
}

/// Whether the guest has finished sending on `socket`: its FIN or a reset has
/// arrived, which leaves the socket in one of the states past it.
fn guest_finished(socket: &tcp::Socket) -> bool {
    matches!(
        socket.state(),
        tcp::State::CloseWait
            | tcp::State::LastAck
            | tcp::State::Closing
            | tcp::State::TimeWait
            | tcp::State::Closed
    )
}

/// Takes whatever `socket` has received and drops it, which opens the window the
/// guest sees. Returns whether there was any.
fn discard_received(socket: &mut tcp::Socket) -> bool {
    let mut any = false;
    while let Ok(taken) = socket.recv(|bytes| (bytes.len(), bytes.len()))
        && taken > 0
    {
        any = true;
    }
    any
}

/// Whether `host` holds bytes to read, which are left there.
fn has_unread(host: &OwnedFd) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        retry_on_intr!(rustix::net::recv(host, &mut byte, RecvFlags::PEEK)),
        Ok((read, _)) if read > 0
    )
}

/// Makes the close of a host socket a reset rather than an end of stream, by a
/// zero linger.
///
/// Best-effort: the option's value is a constant the kernel accepts on every
/// socket, so the one way it fails is a descriptor that is not a socket, which
/// no host side is.
pub(super) fn reset_on_close(host: &OwnedFd) {
    let _ = sockopt::set_socket_linger(host, Some(Duration::ZERO));
}

/// Has a flow's host socket send what it is given at once, as
/// [`guest_facing_socket`] says, and enables keep-alive on it, tuned to the
/// cadence of the guest-facing side.
///
/// A host peer that dies without a FIN or RST on an otherwise idle flow is then
/// probed by the kernel and surfaced as a poll error, which reclaims the flow
/// rather than holding its descriptor open indefinitely.
///
/// Best-effort, and a refusal costs differently at each call. A refused tuning
/// knob leaves the kernel's own, much longer cadence, so the flow is still
/// reclaimed, late. A refused enable leaves no probing at all: the guest answers
/// the probes its own side of the flow sends, so [`IDLE_TIMEOUT`] does not fire
/// either, and the flow is held until the guest closes it or the sandbox ends,
/// bounded only by its budget. Neither is reachable through the kernel, since
/// every value here is a constant inside the range it accepts, and neither is a
/// reason to refuse to forward the guest's traffic.
fn tune_host(host: &OwnedFd) {
    let _ = sockopt::set_tcp_nodelay(host, true);
    let _ = sockopt::set_socket_keepalive(host, true);
    let _ = sockopt::set_tcp_keepidle(host, KEEP_ALIVE_INTERVAL);
    let _ = sockopt::set_tcp_keepintvl(host, KEEP_ALIVE_INTERVAL);
    let _ = sockopt::set_tcp_keepcnt(host, KEEP_ALIVE_COUNT);
}

#[cfg(test)]
mod tests {
    use rustix::net::AddressFamily;
    use smoltcp::iface::SocketSet;
    use smoltcp::wire::IpAddress;

    use super::*;

    /// A socket set holding one guest-facing TCP socket, with its handle.
    ///
    /// The socket starts Closed; a test that wants a half-open guest calls
    /// `listen` on it. Reaching Established needs a peer and an interface, so
    /// the copy loops themselves are the integration suite's to cover; what is
    /// here is the bookkeeping around them.
    fn guest_socket() -> (SocketSet<'static>, SocketHandle) {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 1024]),
            tcp::SocketBuffer::new(vec![0; 1024]),
        ));
        (sockets, handle)
    }

    /// A flow whose host side is one end of a connected socket pair, with the
    /// other end returned so a test can observe what the flow does to it.
    ///
    /// The pair stands in for a connected host socket: it carries bytes and
    /// honours a write shutdown, which is all the flow asks of it.
    fn connected_flow(handle: SocketHandle) -> (TcpFlow, OwnedFd) {
        let (host, peer) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair stands in for the host side");
        let endpoint = |port| IpEndpoint::new(IpAddress::v4(10, 0, 2, 15), port);
        let flow = TcpFlow::new(
            handle,
            (endpoint(40_000), endpoint(80)),
            host,
            true,
            false,
            Instant::now(),
        );
        (flow, peer)
    }

    /// A socket set whose socket is listening, the state a flow's guest side
    /// occupies from the sniffed connection attempt until the guest's ACK is
    /// ingested. Distinct from a fresh socket's Closed, which counts as past
    /// the handshake.
    fn listening_socket() -> (SocketSet<'static>, SocketHandle) {
        let (mut sockets, handle) = guest_socket();
        sockets
            .get_mut::<tcp::Socket>(handle)
            .listen(IpEndpoint::new(IpAddress::v4(10, 0, 2, 15), 80))
            .expect("a fresh socket listens");
        (sockets, handle)
    }

    /// Whether the peer end of the flow's host pair has reached end of stream,
    /// which is how the flow's write shutdown shows up from outside.
    fn peer_at_eof(peer: &OwnedFd) -> bool {
        let mut buf = [0u8; 1];
        matches!(
            rustix::net::recv(peer, &mut buf, RecvFlags::empty()),
            Ok((0, _))
        )
    }

    #[test]
    fn a_dead_flow_asks_for_nothing() {
        // A dead flow's descriptor is about to be released; leaving it in the
        // poll set with an interest would wake the pump for nothing.
        let (mut sockets, handle) = guest_socket();
        let (mut flow, _peer) = connected_flow(handle);
        flow.dead = true;
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(flow.interest(socket), PollFlags::empty());
    }

    #[test]
    fn a_connecting_flow_waits_for_writability() {
        // A connect in progress concludes as writability, whatever the guest
        // side is doing; nothing else is worth waking for until it does.
        let (mut sockets, handle) = guest_socket();
        let (mut flow, _peer) = connected_flow(handle);
        flow.connected = false;
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(flow.interest(socket), PollFlags::OUT);
    }

    #[test]
    fn a_stalled_flow_still_watches_for_the_host_hanging_up() {
        // The guest is not draining, so the transmit buffer is full and no
        // forwarding is possible. Without the RDHUP interest the flow would
        // leave the poll set and a host side that died would never be noticed.
        let (mut sockets, handle) = listening_socket();
        let (mut flow, _peer) = connected_flow(handle);
        {
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            assert!(
                !socket.can_send() && !socket.can_recv(),
                "neither direction"
            );
            assert_eq!(flow.interest(socket), PollFlags::RDHUP);
        }

        // Once the host has delivered its end of stream there is nothing left
        // to hear from it, and the watch is dropped with the interest.
        flow.host_eof = true;
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(flow.interest(socket), PollFlags::empty());
    }

    #[test]
    fn a_guest_socket_closed_without_a_fin_is_no_end_of_stream() {
        // A guest socket closes without the guest's FIN when it is reset or
        // times out. What the guest sent may be cut short, so the host peer
        // must not be handed an end of stream for it: the flow ends without the
        // half-close, and its drop resets the host side. The orderly half-close
        // after a FIN is the pump's tests', which drive a real guest.
        let (mut sockets, handle) = guest_socket();
        let (mut flow, peer) = connected_flow(handle);
        let socket = sockets.get_mut::<tcp::Socket>(handle);

        assert!(
            flow.service(socket, &Policy::default(), Instant::now()),
            "the end is progress"
        );
        assert!(!flow.host_shutdown, "no end of stream was passed on");
        assert!(!peer_at_eof(&peer), "the host peer sees no end of stream");
        // A closed guest socket ends the flow; the pump reaps it next pass.
        assert!(flow.dead);
    }

    #[test]
    fn the_host_write_side_waits_for_the_guests_handshake() {
        // A guest still handshaking has not finished sending — it has not
        // started. Reading its "may not receive" as end of stream would shut
        // the host write side down before the request, which the host answers
        // with an immediate EOF, and would permanently disable the
        // guest-to-host copy so the request could never be forwarded.
        let (mut sockets, handle) = listening_socket();
        let (mut flow, peer) = connected_flow(handle);
        let socket = sockets.get_mut::<tcp::Socket>(handle);

        flow.service(socket, &Policy::default(), Instant::now());
        assert!(!flow.host_shutdown, "the guest has yet to say anything");
        assert!(!peer_at_eof(&peer), "the host peer sees no end of stream");
        assert!(!flow.dead);
    }

    #[test]
    fn a_stalled_flow_survives_the_host_hanging_up() {
        // The hangup is reported the instant the host's FIN arrives, with the
        // transfer's tail still queued in both buffers. Aborting there resets
        // the guest and destroys every buffered byte, so the flow keeps its
        // descriptor and starts the clock that bounds a guest which never
        // drains instead.
        let (mut sockets, handle) = listening_socket();
        let (mut flow, _peer) = connected_flow(handle);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        flow.events = PollFlags::RDHUP;
        let now = Instant::now();

        flow.service(socket, &Policy::default(), now);
        assert!(!flow.dead, "a hangup alone destroys nothing");
        assert!(flow.host_hangup, "the hangup is remembered");
        assert_eq!(flow.stalled_since, Some(now), "the stall clock is running");
        // The watch has said all it has to say, and RDHUP is level-triggered:
        // holding it would wake the pump on every pass for a flow that cannot
        // move until the guest reads.
        assert_eq!(flow.interest(socket), PollFlags::empty());
    }

    #[test]
    fn a_host_error_with_nothing_sent_ahead_of_it_aborts_the_flow_at_once() {
        // Unlike a hangup, an error carries no end of stream to wait for. With
        // nothing the host sent left to deliver, the guest learns through a
        // reset rather than waiting out the drain deadline. The pump's tests
        // cover what a host sends ahead of its failure.
        let (mut sockets, handle) = listening_socket();
        let (mut flow, _peer) = connected_flow(handle);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        flow.events = PollFlags::ERR;

        assert!(flow.service(socket, &Policy::default(), Instant::now()));
        assert!(flow.dead, "a failed host side is not worth draining");
    }

    #[test]
    fn the_stall_clock_runs_from_the_last_pass_that_moved_the_flow() {
        // A guest draining slower than the host queued ends every pass with a
        // full transmit buffer and bytes having moved into it. Timing that from
        // the moment the buffer first filled reclaims the flow at the deadline
        // while it is still draining, which is what the deadline is written not
        // to do.
        let (_sockets, handle) = guest_socket();
        let (mut flow, _peer) = connected_flow(handle);
        flow.host_hangup = true;
        let started = Instant::now();
        let later = started + Duration::from_secs(1);

        // Draining and nothing moved: the flow is stuck, and the clock starts.
        flow.note_stall(true, false, started);
        assert_eq!(flow.stalled_since, Some(started));
        // Still draining, but the pass moved bytes: the peer is reading.
        flow.note_stall(true, true, later);
        assert_eq!(
            flow.stalled_since, None,
            "a flow moving bytes is not stalled"
        );
        // Nothing left waiting clears it too, whether or not this pass moved
        // anything.
        flow.note_stall(true, false, started);
        flow.note_stall(false, false, later);
        assert_eq!(flow.stalled_since, None);
        // A clock already running is not restarted by a later stalled pass, or
        // a flow that never moves would never reach the deadline.
        flow.note_stall(true, false, started);
        flow.note_stall(true, false, later);
        assert_eq!(flow.stalled_since, Some(started));
    }

    #[test]
    fn a_guest_that_never_drains_is_reclaimed_at_the_drain_deadline() {
        // Keep-alive cannot reclaim this flow: the guest is alive and answers
        // the probes, it simply never reads. The deadline is what releases the
        // slot, its buffers, and the host descriptor.
        let (mut sockets, handle) = guest_socket();
        let (mut flow, _peer) = connected_flow(handle);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        let stalled_at = Instant::now();
        flow.host_hangup = true;
        flow.stalled_since = Some(stalled_at);

        // The pump sleeps no longer than what is left of the deadline, since a
        // stalled flow is out of the poll set entirely.
        assert_eq!(flow.deadline_in(socket, stalled_at), Some(DRAIN_DEADLINE));
        flow.enforce_deadline(socket, stalled_at + DRAIN_DEADLINE - Duration::from_secs(1));
        assert!(!flow.dead, "the deadline has not fallen due");
        flow.enforce_deadline(socket, stalled_at + DRAIN_DEADLINE);
        assert!(flow.dead);
    }

    #[test]
    fn an_unestablished_flow_reports_the_time_left_and_then_zero() {
        // The pump takes the smallest deadline as its poll timeout, so an
        // elapsed deadline must report zero rather than underflow.
        let (mut sockets, handle) = listening_socket();
        let (mut flow, _peer) = connected_flow(handle);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        let start = flow.deadline - ESTABLISH_DEADLINE;

        assert_eq!(flow.deadline_in(socket, start), Some(ESTABLISH_DEADLINE));
        assert_eq!(
            flow.deadline_in(socket, flow.deadline + Duration::from_secs(1)),
            Some(Duration::ZERO)
        );

        // A dead flow has no deadline either: it is about to be reaped.
        flow.dead = true;
        assert_eq!(flow.deadline_in(socket, start), None);
    }

    #[test]
    fn the_deadline_aborts_only_a_flow_that_never_established() {
        let (mut sockets, handle) = listening_socket();
        let (mut flow, _peer) = connected_flow(handle);
        let expired = flow.deadline + Duration::from_secs(1);
        {
            // Still listening: the guest never completed its handshake, so the
            // flow is aborted and its slot released.
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            assert_eq!(
                flow.deadline_in(socket, flow.deadline),
                Some(Duration::ZERO)
            );
            flow.enforce_deadline(socket, expired);
            assert!(flow.dead);
        }

        // A flow past both handshakes carries no deadline at all, so the same
        // instant leaves it alone.
        let (mut sockets, handle) = guest_socket();
        let (mut flow, _peer) = connected_flow(handle);
        let socket = sockets.get_mut::<tcp::Socket>(handle);
        assert_eq!(flow.deadline_in(socket, expired), None);
        flow.enforce_deadline(socket, expired);
        assert!(!flow.dead, "an established flow outlives the deadline");
    }

    #[test]
    fn neither_side_of_a_flow_delays_small_segments() {
        assert!(!guest_facing_socket().nagle_enabled());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener binds");
        let (_sockets, handle) = guest_socket();
        let endpoint = IpEndpoint::new(IpAddress::v4(10, 0, 2, 15), 40_000);
        let target = listener.local_addr().expect("an address");
        let flow = TcpFlow::connect(handle, endpoint, endpoint, target, Instant::now())
            .expect("the connect starts");
        let host = flow.host().expect("a host side");
        assert_eq!(sockopt::tcp_nodelay(host), Ok(true));
    }

    #[test]
    fn keep_alive_probes_fit_inside_the_idle_timeout() {
        // smoltcp measures the idle timeout from the last segment received,
        // not from when probing starts, so the budget has to hold every
        // tolerated probe and leave room for the answer. The `const` assertion
        // above pins the inequality; this pins the arithmetic behind it.
        assert_eq!(
            IDLE_TIMEOUT,
            KEEP_ALIVE_INTERVAL * (KEEP_ALIVE_COUNT + 1),
            "the idle budget is one interval past the last tolerated probe"
        );
    }
}
