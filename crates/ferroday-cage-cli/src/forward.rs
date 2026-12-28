//! `--forward-loopback`: a port on the sandbox's loopback whose connections
//! arrive at a target on the host.
//!
//! The library makes the listener: [`Pending::listen`] creates it in the
//! sandbox's network namespace and hands it to `fcage`, which accepts the
//! connections the command makes and carries each one to the target. Nothing
//! of `fcage`'s runs inside the sandbox. The copy is this module's, over the
//! public API, and the library offers none.
//!
//! # One thread a forward
//!
//! A forward is one thread, however many connections the command makes. The
//! thread waits in one `poll` on the stop pipe, the listener, each connection
//! to the target still being made, and each connection being carried. Every
//! socket it holds is non-blocking, so nothing it does waits on a peer, and
//! closing the stop pipe reaches it at its next wakeup, whatever the target or
//! the command's end of a connection is doing.
//!
//! The run's end ends every forwarded connection, but not at once. A command can
//! send, close and exit while what it sent is still in a socket's queue, or its
//! connection in the listener's. So the thread goes on past the stop until the
//! target has taken that, for [`WIND_UP`] at most, and reports what it had to
//! cut short. Ending it then closes the listener, which keeps the sandbox's
//! network namespace alive, and every connection it holds.
//!
//! # Reports
//!
//! A forward reports on standard error, and never waits on it to: its thread
//! carries every connection, and a reader that stops taking standard error
//! must not stall them. Its lines go through a [`Reporter`] to the one thread
//! every report of a run goes through, the network stack's included, which
//! writes them, and drops and counts any past what it holds; see
//! [`output`](crate::output). The run's end waits for that thread to write what
//! it holds before `fcage` writes its own last lines.
//!
//! # A unix target
//!
//! A unix target is reached through its directory, which the forward opens as
//! it starts, before the command runs, and holds for as long as it runs. Each
//! connection looks the socket's name up in that directory again, so a target
//! made again there is found, and connects to the entry the lookup found
//! through its own descriptor. A symbolic link at the name is not followed, and
//! anything but a socket there is refused as a failed connect.
//!
//! The command may be able to write where the target is named, through a bind
//! of a tree the target sits in. Holding the directory keeps a directory the
//! command renames, or replaces by a link, from moving the target, and refusing
//! a link at the name keeps the command from naming another of the user's
//! sockets there for `fcage` to connect to on its behalf, which reaches past
//! every restriction the sandbox has. A directory made again at the target's
//! path is not followed either: the forward keeps the one it started with.
//!
//! # Bounds
//!
//! - A forward holds at most [`MAX_CONNECTIONS`] connections at once, counting
//!   those whose connection to the target is still being made. A connection
//!   accepted past that is reset at once. The first one is reported on
//!   standard error, naming the bound, and the rest are not, so a command that
//!   keeps connecting does not flood standard error.
//! - A connection to the target not made within [`ESTABLISH_DEADLINE`] is
//!   abandoned: the command's connection is reset, and the failure reported,
//!   as a target that refuses is. Only the first failure of a run of them is
//!   reported, until a connection to the target is made again, so a command
//!   that keeps connecting to a target that is down does not flood standard
//!   error either. A TCP connect runs in the background and
//!   reports its end as writability. A unix socket whose accept queue is full
//!   answers a non-blocking connect with `EAGAIN` at once instead, and leaves
//!   nothing to wait on, so the connect is made again every [`CONNECT_RETRY`].
//! - Each direction of a carried connection holds at most [`BUFFER_SIZE`]
//!   bytes. A side is read only while its direction has room, and written only
//!   while its direction holds something, so a peer that stops reading stalls
//!   the direction toward it, with no more than that held for it.
//! - A connection holding what a side that has finished sending sent, while
//!   nothing of the connection moves for [`DRAIN_DEADLINE`], is reset. A side
//!   has finished sending once its end of stream has been read, or its hangup
//!   has been seen while its direction has no room to read up to that end.
//!
//! # Half-close
//!
//! Each direction ends on its own. The end of one side's input is passed on as
//! a shutdown of the other side's sending half once everything read before it
//! has been written, and the other direction carries on: a command that sends
//! a request and shuts down its sending half still receives the reply. A
//! connection is closed once both directions have ended.
//!
//! A side whose end has been passed on may be sent something for as long as
//! the other side lives, and an idle connection is held for as long as both do:
//! a command may wait on a reply for as long as the target takes to make one.
//! What ends it is either side's going:
//!
//! - A side that has reset the connection, and a unix target that has closed
//!   its socket, are reported by `poll` as a hangup. The side takes nothing
//!   more, and the other has had the whole of what it sent, so the connection
//!   ends in order.
//! - A TCP peer that shut its sending half and then closed its socket says
//!   nothing more, and neither does one that died. Every TCP socket the forward
//!   carries has keep-alive probes for that, at the network stack's cadence: a
//!   peer that is alive answers them, however idle, and one that is not is
//!   reported as a hangup. The kernel answers for a socket closed after its
//!   sending half for a minute, so the probe after that is the one that tells.
//!
//! # A connection that does not end in order ends in a reset
//!
//! A connection ends in order only where both directions have ended, or where
//! one has and the side it came from has gone. Every other end resets each side
//! the forward holds: a failure of either side, a target that refuses the
//! connection or does not take it in time, a side that does not take what the
//! other finished sending, and the forward's own end with the connection still
//! open. Closing those plainly would hand each peer an end of stream after
//! whatever arrived, and a peer reading to the end would take a cut-off stream
//! for a complete one. A zero linger makes the close a reset instead, as the
//! library's network stack does for a flow. A unix socket has no reset to send,
//! so a unix target reads an end of stream all the same.
//!
//! At the forward's own end, a target that has been told the end of what the
//! command sent has a complete stream, so its side closes in order, and only the
//! command's is reset.
//!
//! A target can reset a connection before the forward has found it made. A TCP
//! connect reports its end as writability, and `SO_ERROR` then says how it
//! ended: `ECONNREFUSED` where the target refused the connection, and
//! `ECONNRESET`, or `EPIPE` behind an end of stream, where it took the
//! connection and then reset it. The kernel answers `SO_ERROR` once, and the
//! reads after it return what the target sent before the reset and then an
//! end of stream, as though the connection had ended in order. Such a
//! connection is carried like any other, and the end of what the target sent
//! is taken for the reset it was, so the command is reset behind those bytes
//! exactly as it is where the reset arrives later. Neither is reported: the
//! reset is the target's own answer, and it reaches the command.
//!
//! A connection past the budget is reset as well, as the network stack resets
//! one past a published port's budget. The listener cannot turn away a
//! connection the kernel has already completed, and one left in its queue is
//! established as far as the command knows, which then waits on it with nothing
//! to say why. A reset is the nearest an accepted connection comes to the
//! refusal a closed port answers: the command's first read fails with
//! `ECONNRESET`, where a plain close would read as an empty reply. The
//! listener is always TCP, so the reset always reaches the command.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ferroday_cage::{ErrorChain, Pending};
use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::io::Errno;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, Shutdown, SocketFlags, SocketType, sockopt,
};
use rustix::pipe::{self, PipeFlags};

use crate::exit::Failure;
use crate::output::Reporter;
use crate::session;

/// The most connections one forward holds at once, counting those whose
/// connection to the target is still being made. A connection accepted past it
/// is reset at once.
///
/// The figure is the network stack's budget for the connections through its
/// published ports, which answer the same question from the other side. That
/// budget is the library's own and private to it, and a forward is `fcage`'s,
/// built over the public API, so it states its own.
const MAX_CONNECTIONS: usize = 128;

/// Written out as 128 in the guide's userspace-networking chapter, which gives
/// a forward the network stack's bound for a published port.
const _: () = assert!(MAX_CONNECTIONS == 128);

/// How long a connection to the target may take to be made before it is
/// abandoned and the command's connection closed.
///
/// The network stack's deadline for establishing a flow, for the reason
/// [`MAX_CONNECTIONS`] gives: a connection a target never takes holds a place
/// in the budget, and this bounds how long.
const ESTABLISH_DEADLINE: Duration = Duration::from_secs(30);

/// How often a connection to a unix socket whose accept queue was full is made
/// again, until [`ESTABLISH_DEADLINE`].
///
/// A non-blocking connect to such a socket fails with `EAGAIN` rather than
/// completing later, and the socket polls as ready at once, so there is nothing
/// to wait on but time.
const CONNECT_RETRY: Duration = Duration::from_millis(50);

/// How long a connection may go without moving a byte while it holds what a
/// side that has finished sending sent, before it is reset.
///
/// A side that does not read holds such bytes for as long as it lives, and the
/// side that sent them may be gone, which a TCP peer that closed its socket
/// after its sending half does not say. Measured from the last byte moved
/// either way, so a side that reads, however slowly, is left alone. The network
/// stack's drain deadline, for the reason [`MAX_CONNECTIONS`] gives.
const DRAIN_DEADLINE: Duration = Duration::from_secs(100);

/// Written out as 100 seconds in the guide's userspace-networking chapter.
const _: () = assert!(DRAIN_DEADLINE.as_secs() == 100);

/// How often an idle TCP connection probes its peer for liveness, and how long
/// it waits between the probes of one that does not answer.
///
/// The network stack's figure, for the reason [`MAX_CONNECTIONS`] gives, and so
/// is [`KEEP_ALIVE_COUNT`].
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(25);

/// Unanswered keep-alive probes after which a peer is taken for gone.
const KEEP_ALIVE_COUNT: u32 = 3;

/// The bytes each direction of a carried connection holds on their way across.
///
/// The size of the network stack's per-socket buffers, for the reason
/// [`MAX_CONNECTIONS`] gives.
const BUFFER_SIZE: usize = 64 * 1024;

/// The most connections accepted from the listener on one wakeup, so the
/// connections already carried are served between them.
///
/// The network stack's figure for a published port, for the reason
/// [`MAX_CONNECTIONS`] gives.
const ACCEPT_BATCH: usize = 32;

/// How long the listener sits out of the poll after an accept failed for a
/// reason of the host's, descriptor exhaustion the likely one.
///
/// The connection that failed is still queued, so the listener stays readable,
/// and polling it again at once would spin the thread until the host recovers.
/// The network stack's figure for a published port, for the reason
/// [`MAX_CONNECTIONS`] gives.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(250);

/// The longest a forward goes on past its stop, for the target to take what the
/// command sent. What a target still has not taken is lost, and reported.
///
/// The network stack's figure for its own flows, for the reason
/// [`MAX_CONNECTIONS`] gives.
const WIND_UP: Duration = Duration::from_secs(5);

/// Written out as five seconds in the guide's userspace-networking chapter.
const _: () = assert!(WIND_UP.as_secs() == 5);

/// How long nothing has to come from the command past the stop before a
/// connection it has not finished is taken for one it still has open.
///
/// What a command that has exited left on a connection is in the kernel's
/// queues for the sandbox's loopback, which hand it on as they are read, the
/// end of the stream last.
const QUIET: Duration = Duration::from_millis(50);

/// The most a connection reads and drops of what the target sent, as the
/// forward ends: the network stack's figure, which is above the largest receive
/// buffer the kernel grows a TCP socket's to by default.
const UNREAD_LIMIT: usize = 8 * 1024 * 1024;

/// Where a forwarded connection goes on the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// A unix socket, named by its absolute path.
    Unix(PathBuf),
    /// A TCP address.
    Tcp(SocketAddr),
}

impl Target {
    /// Parses a target as `--forward-loopback` takes it: an absolute path names
    /// a unix socket, and anything else is an `ADDRESS:PORT`.
    pub(crate) fn parse(flag: &str, value: &str) -> Result<Target, String> {
        if value.starts_with('/') {
            if session::place(Path::new(value)).is_none() {
                return Err(format!(
                    "{flag}: {value} names no socket; give the directory and the socket's name \
                     in it"
                ));
            }
            return Ok(Target::Unix(PathBuf::from(value)));
        }
        value.parse::<SocketAddr>().map(Target::Tcp).map_err(|_| {
            format!(
                "{flag} expects an absolute path to a unix socket or an ADDRESS:PORT for the \
                 target, not {value:?}"
            )
        })
    }

    /// The target as a forward holds it from its start: a unix socket's
    /// directory opened, and held from here on; see [the module
    /// documentation](self#a-unix-target).
    fn hold(self) -> io::Result<Held> {
        match self {
            Target::Unix(path) => {
                let (parent, name) = session::place(&path).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "the path names no socket")
                })?;
                let name = name.to_os_string();
                let directory = session::open_directory(parent)?;
                Ok(Held::Unix {
                    path,
                    directory,
                    name,
                })
            }
            Target::Tcp(address) => Ok(Held::Tcp(address)),
        }
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Unix(path) => write!(f, "{}", path.display()),
            Target::Tcp(address) => write!(f, "{address}"),
        }
    }
}

/// A target as a running forward holds it.
enum Held {
    /// A unix socket, reached through its directory.
    Unix {
        /// The path, as `--forward-loopback` named it, for reports.
        path: PathBuf,
        /// The directory the socket is named in, opened as the forward started.
        directory: OwnedFd,
        /// The socket's name in the directory, looked up for each connection.
        name: OsString,
    },
    /// A TCP address.
    Tcp(SocketAddr),
}

impl Held {
    /// Opens a non-blocking socket and starts a connection to the target on
    /// it, without waiting for the connection to be made.
    fn connect(&self) -> io::Result<(OwnedFd, Attempt)> {
        let family = match self {
            Held::Unix { .. } => AddressFamily::UNIX,
            Held::Tcp(SocketAddr::V4(_)) => AddressFamily::INET,
            Held::Tcp(SocketAddr::V6(_)) => AddressFamily::INET6,
        };
        let socket = rustix::net::socket_with(
            family,
            SocketType::STREAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        let attempt = self.connect_on(&socket)?;
        Ok((socket, attempt))
    }

    /// Asks `socket` to connect to the target, and says how far that got.
    ///
    /// A unix target's name is looked up in its directory for each connect,
    /// so a target made again there is found.
    fn connect_on(&self, socket: &OwnedFd) -> io::Result<Attempt> {
        let asked = match self {
            Held::Unix {
                directory, name, ..
            } => {
                let (_entry, address) = session::socket_in(directory, name)?;
                rustix::net::connect(socket, &address)
            }
            Held::Tcp(address) => rustix::net::connect(socket, address),
        };
        match asked {
            Ok(()) => Ok(Attempt::Connected),
            Err(Errno::INPROGRESS) => Ok(Attempt::InProgress),
            Err(Errno::AGAIN) => Ok(Attempt::Busy),
            Err(errno) => Err(errno.into()),
        }
    }
}

impl std::fmt::Display for Held {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Held::Unix { path, .. } => write!(f, "{}", path.display()),
            Held::Tcp(address) => write!(f, "{address}"),
        }
    }
}

/// How far a non-blocking connect got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attempt {
    /// The connection is made.
    Connected,
    /// A TCP connect is under way, and reports its end as writability.
    InProgress,
    /// The target's accept queue is full, and the connect is to be made again.
    Busy,
}

/// A run's forwards.
pub(crate) struct Forwards {
    /// Each forward, running.
    running: Vec<Forward>,
}

impl Forwards {
    /// Starts a forward for each of `wanted` on the pending sandbox's
    /// loopback, each reporting through `reporter`.
    ///
    /// A failure stops what had started, and is the run's.
    pub(crate) fn start(
        pending: &Pending<'_>,
        wanted: Vec<(SocketAddr, Target)>,
        reporter: &Reporter,
    ) -> Result<Forwards, Failure> {
        let mut forwards = Forwards {
            running: Vec::with_capacity(wanted.len()),
        };
        for (address, target) in wanted {
            match Forward::start(pending, address, target, reporter.clone()) {
                Ok(forward) => forwards.running.push(forward),
                Err(failure) => {
                    forwards.stop();
                    return Err(failure);
                }
            }
        }
        Ok(forwards)
    }

    /// Ends every forward, all at the same time, so they take no longer than one
    /// does. What they reported is written by the run's reports thread, which
    /// the run finishes once everything that reports through it has stopped.
    pub(crate) fn stop(self) {
        let threads: Vec<_> = self.running.into_iter().map(Forward::stop).collect();
        for thread in threads {
            let _ = thread.join();
        }
    }
}

/// A running forward: its thread, and the pipe that stops it.
pub(crate) struct Forward {
    /// The forward's thread.
    thread: JoinHandle<()>,
    /// The write end of the stop pipe; closing it ends the thread.
    stop: OwnedFd,
}

impl Forward {
    /// Makes the listener at `address` on the pending sandbox's loopback and
    /// starts carrying each connection made to it to `target`.
    ///
    /// The listener is the library's, so a failure to make it is the library's
    /// error. A failure to start the forward around it is `fcage`'s own, and
    /// leaves nothing behind: a thread that does not start drops what it was
    /// handed, the listener and the stop pipe's read end with it.
    fn start(
        pending: &Pending<'_>,
        address: SocketAddr,
        target: Target,
        reporter: Reporter,
    ) -> Result<Forward, Failure> {
        let listener = pending.listen(address)?;
        let own = |op: &str, err: io::Error| {
            Failure::Fcage(
                format!(
                    "forwarding the sandbox's {address} to {target}: {op}: {}",
                    ErrorChain::new(&err)
                )
                .into(),
            )
        };
        let held = target
            .clone()
            .hold()
            .map_err(|err| own("opening the directory the socket is named in", err))?;
        let (stop_read, stop) = pipe::pipe_with(PipeFlags::CLOEXEC)
            .map_err(|errno| own("creating the stop pipe", errno.into()))?;
        let relay = Relay::new(listener, stop_read, address, held, reporter)
            .map_err(|err| own("making the listener non-blocking", err))?;
        let thread = std::thread::Builder::new()
            .name("fcage-forward".to_string())
            .spawn(move || relay.run())
            .map_err(|err| own("starting its thread", err))?;
        Ok(Forward { thread, stop })
    }

    /// Tells the forward to end, and returns its thread, which ends once the
    /// target has taken what the command sent, and within [`WIND_UP`] whatever
    /// the target or the command's end of a connection is doing. The listener,
    /// each connection to the target still being made, and each connection being
    /// carried are closed by then.
    ///
    /// The stop is the close of a pipe's write end. A fork copies that end,
    /// and the close reaches the thread only once every copy has closed, which
    /// is why the library stops its own threads by writing an eventfd instead;
    /// that stop is not part of its API. Here the close is as prompt. Every
    /// fork `fcage` makes is the library's, whose children sweep the
    /// descriptors they inherit as they start, before they run anything of the
    /// caller's, so no copy of the write end outlives the start of a child.
    fn stop(self) -> JoinHandle<()> {
        drop(self.stop);
        self.thread
    }
}

/// A forward's thread: the listener, and every connection it holds.
struct Relay {
    /// The sandbox's listener, non-blocking.
    listener: TcpListener,
    /// The read end of the stop pipe, which reports its writer gone.
    stop: OwnedFd,
    /// The listener's address, for reports.
    address: SocketAddr,
    /// Where each connection goes.
    target: Held,
    /// Where its reports go.
    reporter: Reporter,
    /// Whether the last poll found the listener readable.
    listener_ready: bool,
    /// When a listener sitting out an accept failure is polled again; `None`
    /// while it is polled.
    listener_resumes: Option<Instant>,
    /// Whether an accept has failed since the last one succeeded. Only the
    /// first failure of a run of them is reported.
    accept_failing: bool,
    /// Whether a connection past the budget has been reset. Only the first is
    /// reported.
    refused: bool,
    /// Whether a connection to the target has failed since the last one was
    /// made. Only the first failure of a run of them is reported.
    connect_failing: bool,
    /// The connections whose connection to the target is still being made.
    connecting: Vec<Connecting>,
    /// The connections being carried.
    carried: Vec<Carried>,
    /// How long the relay goes on past its stop: [`WIND_UP`], but for a test.
    wind_up: Duration,
}

/// What a slot of the relay's poll set belongs to.
#[derive(Debug, Clone, Copy)]
enum Slot {
    /// The stop pipe.
    Stop,
    /// The listener.
    Listener,
    /// The socket of a connection to the target still being made, by its
    /// index among them.
    Connecting(usize),
    /// A side of a connection being carried, by its index among them.
    Carried(usize, Side),
}

/// A side of a forwarded connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The command's.
    Inbound,
    /// The target's.
    Outbound,
}

impl Relay {
    /// A relay carrying what arrives at `listener` to `target`, until `stop`
    /// reports its writer gone. Makes the listener non-blocking, so a
    /// connection gone between the poll and the accept does not hold the
    /// thread.
    fn new(
        listener: TcpListener,
        stop: OwnedFd,
        address: SocketAddr,
        target: Held,
        reporter: Reporter,
    ) -> io::Result<Relay> {
        listener.set_nonblocking(true)?;
        Ok(Relay {
            listener,
            stop,
            address,
            target,
            reporter,
            listener_ready: false,
            listener_resumes: None,
            accept_failing: false,
            refused: false,
            connect_failing: false,
            connecting: Vec::new(),
            carried: Vec::new(),
            wind_up: WIND_UP,
        })
    }

    /// Carries connections until the stop pipe reports its writer gone, and then
    /// until the target has what the command sent, and drops everything the
    /// relay holds.
    ///
    /// A `poll` that fails ends the forward, and is reported; nothing it holds
    /// can be served without one.
    fn run(mut self) {
        if let Err(errno) = self.serve().and_then(|()| self.wind_up()) {
            self.say_failed("waiting on its connections", &errno.into());
        }
    }

    /// Carries connections until the stop pipe reports its writer gone.
    fn serve(&mut self) -> Result<(), Errno> {
        while !self.wait(None)? {
            self.step(Instant::now());
        }
        Ok(())
    }

    /// Carries what the command sent before the stop to the target, and lets go
    /// of each connection: the target's side in order where it has been told the
    /// end of that. Connections whose target has yet to take it all, once
    /// [`WIND_UP`] has passed, are cut, and reported.
    fn wind_up(&mut self) -> Result<(), Errno> {
        let began = Instant::now();
        let deadline = began + self.wind_up;
        // The command may have connected since the last wait.
        self.listener_ready = true;
        loop {
            let now = Instant::now();
            self.step(now);
            let until = self.owed_until(began, deadline);
            match until {
                Some(until) if now < until => self.wait(Some(until))?,
                _ => break,
            };
        }
        let cut = self
            .connecting
            .iter()
            .map(|connecting| connecting.owes_target())
            .chain(self.carried.iter().map(Carried::owes_target))
            .filter(|&owes| owes)
            .count();
        if cut > 0 {
            self.report(format_args!(
                "the run ended before the target took everything the command sent: \
                 connections cut short: {cut}"
            ));
        }
        for carried in &mut self.carried {
            carried.release();
        }
        Ok(())
    }

    /// Until when a relay told to stop at `began` goes on, `deadline` at the
    /// latest, where there is something the command sent that the target may have
    /// yet to take; `None` where there is not.
    fn owed_until(&self, began: Instant, deadline: Instant) -> Option<Instant> {
        // More may wait on the listener, now or once its backoff is over.
        let accepting = self.listener_ready || self.listener_resumes.is_some();
        let connecting = self.connecting.iter().any(Connecting::owes_target);
        if accepting || connecting {
            return Some(deadline);
        }
        self.carried
            .iter()
            .filter_map(|carried| match carried.owes_target() {
                true => Some(deadline),
                false if carried.upstream.passed => None,
                false => Some(carried.moved_at.unwrap_or(began).max(began) + QUIET),
            })
            .max()
            .map(|until| until.min(deadline))
    }

    /// Waits until something the relay holds is ready, or its next deadline,
    /// and marks what is ready. Answers whether the stop pipe reported its
    /// writer gone. A relay that is stopped already waits `until` a time at the
    /// latest, and leaves the pipe out.
    fn wait(&mut self, until: Option<Instant>) -> Result<bool, Errno> {
        // The library states a `poll` timeout with its own `poll::timeout`,
        // which is private to it. Over the public API, a remainder a
        // `Timespec` cannot hold is no timeout at all, as the agent-tools
        // example reads one; every remainder here is of a constant of this
        // module's, so none comes near it.
        let timeout = self
            .next_deadline()
            .into_iter()
            .chain(until)
            .min()
            .map(|at| at.saturating_duration_since(Instant::now()))
            .and_then(|left| Timespec::try_from(left).ok());
        let mut slots = Vec::new();
        let mut fds = Vec::new();
        if until.is_none() {
            slots.push(Slot::Stop);
            fds.push(PollFd::new(&self.stop, PollFlags::IN));
        }
        if self.listener_resumes.is_none() {
            slots.push(Slot::Listener);
            fds.push(PollFd::new(&self.listener, PollFlags::IN));
        }
        // A connect waiting out a full queue is left out: its socket polls as
        // ready at once, and there is nothing to wait on but its retry.
        for (index, connecting) in self.connecting.iter().enumerate() {
            if connecting.wait == Wait::Writable {
                slots.push(Slot::Connecting(index));
                fds.push(PollFd::new(&connecting.sides.outbound, PollFlags::OUT));
            }
        }
        // A side whose going would change nothing is left out, as the library's
        // poll loops leave out a channel they are finished with: `poll` reports
        // a hangup whatever was asked, so a side whose peer has gone would
        // otherwise be ready on every pass. A connection being carried always
        // has at least one side in the set until it ends.
        for (index, carried) in self.carried.iter().enumerate() {
            for side in [Side::Inbound, Side::Outbound] {
                if let Some(interest) = carried.interest(side) {
                    slots.push(Slot::Carried(index, side));
                    fds.push(PollFd::new(carried.sides.of(side), interest));
                }
            }
        }
        match rustix::event::poll(&mut fds, timeout.as_ref()) {
            Ok(_) => {}
            Err(Errno::INTR) => return Ok(false),
            Err(errno) => return Err(errno),
        }
        let ready: Vec<(Slot, PollFlags)> = slots
            .into_iter()
            .zip(&fds)
            .map(|(slot, fd)| (slot, fd.revents()))
            .filter(|(_, revents)| !revents.is_empty())
            .collect();
        drop(fds);
        for (slot, revents) in ready {
            match slot {
                Slot::Stop => return Ok(true),
                Slot::Listener => self.listener_ready = true,
                Slot::Connecting(index) => self.connecting[index].ready = true,
                Slot::Carried(index, side) => self.carried[index].woken(side, revents),
            }
        }
        Ok(false)
    }

    /// The earliest time the relay has something to do without a descriptor
    /// waking it: a connect to make again, a deadline, or the listener's
    /// return to the poll.
    fn next_deadline(&self) -> Option<Instant> {
        self.connecting
            .iter()
            .flat_map(|connecting| [connecting.retry_at(), connecting.deadline])
            .flatten()
            .chain(self.carried.iter().filter_map(Carried::drained_by))
            .chain(self.listener_resumes)
            .min()
    }

    /// Serves what the last wait found ready, and what `now` has made due.
    ///
    /// Carried connections go first, so those that have ended give their place
    /// in the budget back before the listener is served.
    fn step(&mut self, now: Instant) {
        self.carried.retain_mut(|carried| {
            let carries_on = !std::mem::take(&mut carried.ready) || carried.carry(now);
            carries_on && carried.drained_by().is_none_or(|at| now < at)
        });
        self.advance(now);
        if self.listener_resumes.is_some_and(|at| now >= at) {
            self.listener_resumes = None;
        }
        if std::mem::take(&mut self.listener_ready) {
            self.accept(now);
        }
    }

    /// Moves each connection to the target still being made along. One whose
    /// connect has ended is carried, or reported and reset. One waiting out a
    /// full accept queue is connected again once its retry is due. One past its
    /// deadline is abandoned, reported, and reset.
    fn advance(&mut self, now: Instant) {
        for mut connecting in std::mem::take(&mut self.connecting) {
            match connecting.advance(&self.target, now) {
                Ok(Some(made)) => self.carry(connecting.sides, made),
                Ok(None) => self.connecting.push(connecting),
                Err(err) => self.connect_failed(&err),
            }
        }
    }

    /// Accepts the connections waiting on the listener, each starting a
    /// connection to the target, or reset at once past the budget. Leaves the
    /// listener marked as ready where it stops ahead of the last of them.
    fn accept(&mut self, now: Instant) {
        for _ in 0..ACCEPT_BATCH {
            let inbound = match rustix::net::accept_with(
                &self.listener,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            ) {
                Ok(inbound) => inbound,
                Err(Errno::AGAIN) => return,
                // A signal, or a connection abandoned before it was accepted:
                // the next one is still there to take.
                Err(Errno::INTR | Errno::CONNABORTED) => continue,
                Err(errno) => {
                    self.listener_resumes = now.checked_add(ACCEPT_BACKOFF);
                    if !std::mem::replace(&mut self.accept_failing, true) {
                        self.say_failed("accepting a connection", &errno.into());
                    }
                    return;
                }
            };
            self.accept_failing = false;
            if self.connecting.len() + self.carried.len() >= MAX_CONNECTIONS {
                // Dropping it resets it, which is how the command learns.
                reset_on_close(&inbound);
                if !std::mem::replace(&mut self.refused, true) {
                    self.report(format_args!(
                        "reset a connection past the budget of {MAX_CONNECTIONS} open at \
                         once; any further one is reset without a report"
                    ));
                }
                continue;
            }
            self.connect(inbound, now);
        }
        self.listener_ready = true;
    }

    /// Starts the connection to the target for `inbound`. A target that
    /// refuses it at once resets `inbound`, and is reported.
    fn connect(&mut self, inbound: OwnedFd, now: Instant) {
        let (outbound, attempt) = match self.target.connect() {
            Ok(started) => started,
            Err(err) => {
                reset_on_close(&inbound);
                self.connect_failed(&err);
                return;
            }
        };
        let sides = Sides {
            inbound,
            outbound,
            finished: false,
        };
        let wait = match attempt {
            Attempt::Connected => {
                self.carry(sides, Made::Open);
                return;
            }
            Attempt::InProgress => Wait::Writable,
            Attempt::Busy => Wait::Retry(now.checked_add(CONNECT_RETRY)),
        };
        self.connecting.push(Connecting {
            sides,
            wait,
            deadline: now.checked_add(ESTABLISH_DEADLINE),
            ready: false,
        });
    }

    /// Starts carrying a connection whose connection to the target is made,
    /// which ends a run of failures to make one, whether or not the target
    /// has reset it since.
    fn carry(&mut self, sides: Sides, made: Made) {
        self.connect_failing = false;
        tune(&sides.inbound);
        if let Held::Tcp(_) = self.target {
            tune(&sides.outbound);
        }
        self.carried.push(Carried::new(sides, made));
    }

    /// Reports a failure to make a connection to the target, where it is the
    /// first of a run of them.
    fn connect_failed(&mut self, err: &io::Error) {
        if !std::mem::replace(&mut self.connect_failing, true) {
            self.say_failed("connecting to the target", err);
        }
    }

    /// Reports a failure of the forward on standard error.
    fn say_failed(&self, op: &str, err: &io::Error) {
        self.report(format_args!("{op}: {}", ErrorChain::new(err)));
    }

    /// Reports a line about the forward on standard error, naming it, without
    /// waiting on standard error's reader.
    fn report(&self, line: fmt::Arguments<'_>) {
        self.reporter.report(format_args!(
            "fcage: forwarding the sandbox's {} to {}: {line}",
            self.address, self.target
        ));
    }
}

/// The two sides of a forwarded connection: the command's, and the target's.
///
/// Each side is reset as it closes unless the connection ended in order; see
/// [the module documentation](self).
struct Sides {
    /// The command's side.
    inbound: OwnedFd,
    /// The target's side, connected or still connecting.
    outbound: OwnedFd,
    /// Both directions have ended in order, so closing each side is an end of
    /// stream rather than a reset.
    finished: bool,
}

impl Sides {
    /// The socket of `side`.
    fn of(&self, side: Side) -> &OwnedFd {
        match side {
            Side::Inbound => &self.inbound,
            Side::Outbound => &self.outbound,
        }
    }
}

impl Drop for Sides {
    fn drop(&mut self) {
        if !self.finished {
            reset_on_close(&self.inbound);
            reset_on_close(&self.outbound);
        }
    }
}

/// Makes the close of `socket` a reset rather than an end of stream, by a zero
/// linger. A unix socket takes the option and has no reset to send.
///
/// Best-effort: the option's value is a constant the kernel accepts on every
/// socket, so the one way it fails is a descriptor that is not a socket, which
/// neither side is.
fn reset_on_close(socket: &OwnedFd) {
    let _ = sockopt::set_socket_linger(socket, Some(Duration::ZERO));
}

/// Sets up a TCP socket the forward carries, as the network stack does a
/// flow's.
///
/// The kernel probes `socket`'s peer while the connection is idle, so a peer
/// that is gone without saying so is reported as a hangup.
///
/// What is written goes out at once, without Nagle's algorithm. That is the
/// sender's, whose own kernel has run it already where its program left it on.
/// Run again here, it would hold the second of two small writes until the first
/// is acknowledged, and the receiver delays that acknowledgement by up to 40
/// milliseconds.
///
/// Best-effort: every value is a constant the kernel accepts on a TCP socket,
/// which is the one kind this is given.
fn tune(socket: &OwnedFd) {
    let _ = sockopt::set_tcp_nodelay(socket, true);
    let _ = sockopt::set_socket_keepalive(socket, true);
    let _ = sockopt::set_tcp_keepidle(socket, KEEP_ALIVE_INTERVAL);
    let _ = sockopt::set_tcp_keepintvl(socket, KEEP_ALIVE_INTERVAL);
    let _ = sockopt::set_tcp_keepcnt(socket, KEEP_ALIVE_COUNT);
}

/// A connection the command made whose connection to the target is still being
/// made.
struct Connecting {
    /// The command's connection, accepted and not yet read, and the socket
    /// connecting to the target.
    sides: Sides,
    /// What the connect waits on.
    wait: Wait,
    /// When the connect is abandoned; `None` where the clock cannot express it,
    /// which is no deadline at all.
    deadline: Option<Instant>,
    /// Whether the last poll found the target's side ready.
    ready: bool,
}

/// How a connection to the target stood when the relay found it made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Made {
    /// Open, as far as the relay knows.
    Open,
    /// Reset by the target already, which `SO_ERROR` reported in place of the
    /// connect's success; see [the module documentation](self).
    Reset,
}

/// What a connect to the target waits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wait {
    /// A TCP connect under way, which reports its end as writability.
    Writable,
    /// A full accept queue: the connect is made again at this time, or never
    /// where the clock cannot express it.
    Retry(Option<Instant>),
}

impl Connecting {
    /// When the connect is to be made again, if it waits out a full queue.
    fn retry_at(&self) -> Option<Instant> {
        match self.wait {
            Wait::Retry(at) => at,
            Wait::Writable => None,
        }
    }

    /// Whether the command sent something the target has yet to take, all of
    /// which still waits on the command's side.
    fn owes_target(&self) -> bool {
        let mut first = [0u8; 1];
        let peeked = rustix::net::recv(&self.sides.inbound, &mut first, RecvFlags::PEEK);
        matches!(peeked, Ok((read, _)) if read > 0)
    }

    /// Moves the connect along: answers how the connection stands once it is
    /// made, `None` while it is still being made, and the failure that ends it
    /// otherwise, its deadline passing included.
    fn advance(&mut self, target: &Held, now: Instant) -> io::Result<Option<Made>> {
        match self.wait {
            // Writability, or an error, means the connect ended; `SO_ERROR`
            // says how. A reset, or an `EPIPE` for a reset behind an end of
            // stream, is the target's answer to a connection it had taken.
            Wait::Writable if std::mem::take(&mut self.ready) => {
                return match sockopt::socket_error(&self.sides.outbound)? {
                    Ok(()) => Ok(Some(Made::Open)),
                    Err(Errno::CONNRESET | Errno::PIPE) => Ok(Some(Made::Reset)),
                    Err(errno) => Err(errno.into()),
                };
            }
            Wait::Retry(Some(at)) if now >= at => match target.connect_on(&self.sides.outbound)? {
                Attempt::Connected => return Ok(Some(Made::Open)),
                Attempt::InProgress => self.wait = Wait::Writable,
                Attempt::Busy => self.wait = Wait::Retry(now.checked_add(CONNECT_RETRY)),
            },
            Wait::Writable | Wait::Retry(_) => {}
        }
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("not connected within {ESTABLISH_DEADLINE:?}"),
            ));
        }
        Ok(None)
    }
}

/// A connection being carried: the command's side, the target's, and a
/// direction each way between them.
struct Carried {
    /// The command's side and the target's.
    sides: Sides,
    /// What the command sends, on its way to the target.
    upstream: Direction,
    /// What the target sends, on its way to the command.
    downstream: Direction,
    /// Whether the last poll found either side ready.
    ready: bool,
    /// A side whose end has been passed on has gone, so the connection is over.
    gone: bool,
    /// While the connection holds what a side that has finished sending sent,
    /// when a byte of the connection last moved, or the side finished where
    /// none has since. [`DRAIN_DEADLINE`] runs from it.
    still_since: Option<Instant>,
    /// When a byte of the connection last moved.
    moved_at: Option<Instant>,
}

impl Carried {
    /// A connection whose two sides are both connected, the target's as `made`
    /// says.
    fn new(sides: Sides, made: Made) -> Carried {
        let mut downstream = Direction::new();
        downstream.reset = made == Made::Reset;
        Carried {
            sides,
            upstream: Direction::new(),
            downstream,
            ready: false,
            gone: false,
            still_since: None,
            moved_at: None,
        }
    }

    /// Whether the target has yet to take something the command sent, as far as
    /// the relay has read: bytes it holds, or an end it has not passed on.
    fn owes_target(&self) -> bool {
        let upstream = &self.upstream;
        upstream.holds() || ((upstream.ended || upstream.hung_up) && !upstream.passed)
    }

    /// Lets go of the target's side in order as the forward ends, where the
    /// target has been told the end of what the command sent, and resets the
    /// command's. Any other connection has both reset as it drops.
    ///
    /// What the target sent back has nobody left to read it, and is dropped
    /// first: the kernel answers a close over unread bytes with a reset, which
    /// would discard what the target has yet to receive.
    fn release(&mut self) {
        if !self.upstream.passed {
            return;
        }
        let mut dropped = vec![0u8; BUFFER_SIZE];
        let mut left = UNREAD_LIMIT;
        while left > 0
            && let Ok((read, _)) =
                rustix::net::recv(&self.sides.outbound, &mut dropped, RecvFlags::empty())
            && read > 0
        {
            left = left.saturating_sub(read);
        }
        reset_on_close(&self.sides.inbound);
        self.sides.finished = true;
    }

    /// The direction from `side`, and the one to it.
    fn directions(&self, side: Side) -> (&Direction, &Direction) {
        match side {
            Side::Inbound => (&self.upstream, &self.downstream),
            Side::Outbound => (&self.downstream, &self.upstream),
        }
    }

    /// What `poll` is asked of `side`: to read where the direction from it has
    /// room, to write where the direction to it holds something, and to say it
    /// has finished sending, once, where the direction from it has no room to
    /// read that far. A side whose end has been passed on and that may still be
    /// sent something is watched for its going, which `poll` reports whatever
    /// was asked. `None` leaves the side out of the poll.
    fn interest(&self, side: Side) -> Option<PollFlags> {
        let (from, to) = self.directions(side);
        let mut interest = PollFlags::empty();
        if from.wants_input() {
            interest |= PollFlags::IN;
        } else if !from.ended && !from.hung_up {
            interest |= PollFlags::RDHUP;
        }
        if to.holds() {
            interest |= PollFlags::OUT;
        }
        let watched = from.passed && !to.passed;
        (watched || !interest.is_empty()).then_some(interest)
    }

    /// Marks what the poll found of `side`.
    fn woken(&mut self, side: Side, revents: PollFlags) {
        self.ready = true;
        if !revents.intersects(PollFlags::HUP | PollFlags::ERR | PollFlags::RDHUP) {
            return;
        }
        let (from, to) = match side {
            Side::Inbound => (&mut self.upstream, &self.downstream),
            Side::Outbound => (&mut self.downstream, &self.upstream),
        };
        // Where something is held for the side, writing it says how it went.
        if from.passed && !to.passed && !to.holds() {
            self.gone = true;
        }
        if !from.ended && !from.wants_input() {
            from.hung_up = true;
        }
    }

    /// Moves what each direction can without waiting. Answers whether the
    /// connection carries on: not once both directions have ended, or one has
    /// and the side it came from has gone, and dropping it then closes both
    /// sides, nor once either side has failed, and dropping it then resets
    /// both.
    fn carry(&mut self, now: Instant) -> bool {
        if self.gone {
            self.sides.finished = true;
            return false;
        }
        let Sides {
            inbound, outbound, ..
        } = &self.sides;
        let upstream = self.upstream.carry(inbound, outbound);
        let downstream = self.downstream.carry(outbound, inbound);
        let (Ok(upstream), Ok(downstream)) = (upstream, downstream) else {
            return false;
        };
        let moved = upstream || downstream;
        if moved {
            self.moved_at = Some(now);
        }
        if !self.upstream.drains() && !self.downstream.drains() {
            self.still_since = None;
        } else if moved || self.still_since.is_none() {
            self.still_since = Some(now);
        }
        self.sides.finished = self.upstream.passed && self.downstream.passed;
        !self.sides.finished
    }

    /// When the connection is reset for holding what a side that has finished
    /// sending sent, where it holds any and nothing moves before then.
    fn drained_by(&self) -> Option<Instant> {
        self.still_since?.checked_add(DRAIN_DEADLINE)
    }
}

/// One direction of a carried connection: what has been read from one side and
/// not yet written to the other, and how far its end has got.
struct Direction {
    /// [`BUFFER_SIZE`] bytes, of which `start..end` are waiting to be written.
    buffer: Box<[u8]>,
    /// Where the bytes waiting to be written begin.
    start: usize,
    /// Where they end.
    end: usize,
    /// The side read from has ended its input.
    ended: bool,
    /// The side read from has finished sending, which its hangup said while
    /// there was no room to read up to the end of its input.
    hung_up: bool,
    /// The end has been passed on, as a shutdown of the sending half of the
    /// side written to.
    passed: bool,
    /// The side read from was reset before the relay found it connected, so
    /// the end of its input is that reset rather than an end to pass on.
    reset: bool,
}

impl Direction {
    /// An empty direction, with its input still open.
    fn new() -> Direction {
        Direction {
            buffer: vec![0; BUFFER_SIZE].into_boxed_slice(),
            start: 0,
            end: 0,
            ended: false,
            hung_up: false,
            passed: false,
            reset: false,
        }
    }

    /// Whether the side read from is to be read: its input has not ended, and
    /// there is room for more.
    fn wants_input(&self) -> bool {
        !self.ended && (self.end < self.buffer.len() || self.start > 0)
    }

    /// Whether the direction holds bytes waiting to be written.
    fn holds(&self) -> bool {
        self.start < self.end
    }

    /// Whether the direction holds what a side that has finished sending sent.
    fn drains(&self) -> bool {
        (self.ended || self.hung_up) && self.holds()
    }

    /// Moves what it can from `from` to `to` without waiting, and passes the
    /// end of `from`'s input on once everything before it has been written.
    /// Answers whether a byte moved, or the failure of either side, a reset of
    /// `from` that ended its input included, once everything before it has been
    /// written.
    fn carry(&mut self, from: &OwnedFd, to: &OwnedFd) -> Result<bool, Errno> {
        let mut moved = self.write(to)?;
        if self.wants_input() {
            if self.end == self.buffer.len() {
                self.buffer.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            match rustix::net::recv(from, &mut self.buffer[self.end..], RecvFlags::empty()) {
                Ok((0, _)) => self.ended = true,
                Ok((read, _)) => {
                    self.end += read;
                    moved = true;
                }
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(errno) => return Err(errno),
            }
            moved |= self.write(to)?;
        }
        if self.ended && !self.holds() && self.reset {
            return Err(Errno::CONNRESET);
        }
        if self.ended && !self.holds() && !self.passed {
            // A side already gone cannot take the end; the other direction
            // finds that out as a failure of its own.
            let _ = rustix::net::shutdown(to, Shutdown::Write);
            self.passed = true;
        }
        Ok(moved)
    }

    /// Writes what the direction holds to `to`, as much as it takes without
    /// waiting, and answers whether it took any.
    ///
    /// Sent with `MSG_NOSIGNAL`, so a side whose peer has gone answers `EPIPE`
    /// rather than raising `SIGPIPE`, whatever `fcage`'s disposition of it.
    fn write(&mut self, to: &OwnedFd) -> Result<bool, Errno> {
        if !self.holds() {
            return Ok(false);
        }
        match rustix::net::send(to, &self.buffer[self.start..self.end], SendFlags::NOSIGNAL) {
            Ok(written) => {
                self.start += written;
                if self.start == self.end {
                    self.start = 0;
                    self.end = 0;
                }
                Ok(true)
            }
            Err(Errno::AGAIN | Errno::INTR) => Ok(false),
            Err(errno) => Err(errno),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::os::fd::AsRawFd as _;
    use std::os::unix::net::UnixListener;

    use super::*;
    use crate::output::tests::Kept;
    use crate::output::{Destination, Reports};

    /// A relay over a listener of the host's own, standing in for the
    /// sandbox's, the listener's address, the write end of its stop pipe, and
    /// what it reports.
    fn relay(target: &TcpListener) -> (Relay, SocketAddr, OwnedFd, Heard) {
        relay_to(target.local_addr().expect("the target has an address"))
    }

    /// [`relay`], toward `target` whether or not anything listens there.
    fn relay_to(target: SocketAddr) -> (Relay, SocketAddr, OwnedFd, Heard) {
        let heard = Heard::new();
        let (relay, address, stop) = relay_reporting(target, heard.reports.reporter());
        (relay, address, stop, heard)
    }

    /// [`relay_to`], reporting to `reporter`.
    fn relay_reporting(target: SocketAddr, reporter: Reporter) -> (Relay, SocketAddr, OwnedFd) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("the listener binds");
        let address = listener.local_addr().expect("the listener has an address");
        let (stop_read, stop) = pipe::pipe_with(PipeFlags::CLOEXEC).expect("the stop pipe opens");
        let relay = Relay::new(listener, stop_read, address, Held::Tcp(target), reporter)
            .expect("the relay is made");
        (relay, address, stop)
    }

    /// What a relay under test reports, kept in memory.
    struct Heard {
        /// The thread writing the reports.
        reports: Reports,
        /// What it has written.
        written: Kept,
    }

    impl Heard {
        fn new() -> Heard {
            let written = Kept::default();
            let reports = Reports::start_to(Destination::Lines(Box::new(written.clone())))
                .expect("the reports thread starts");
            Heard { reports, written }
        }

        /// The lines reported, each without the prefix naming the forward.
        /// The relay must be gone, since the lines are complete only once
        /// every reporter is.
        fn lines(self) -> Vec<String> {
            self.reports.finish();
            self.written
                .text()
                .lines()
                .map(|line| line.splitn(3, ": ").nth(2).unwrap_or(line).to_owned())
                .collect()
        }
    }

    /// How a connection read to its end ended.
    #[derive(Debug, PartialEq, Eq)]
    enum Ending {
        /// An end of stream.
        Closed,
        /// A reset.
        Reset,
    }

    /// Reads from `connection` until it ends, failing the test if it has not
    /// within ten seconds, and returns what arrived and how it ended.
    fn read_to_end(mut connection: TcpStream) -> (Vec<u8>, Ending) {
        connection
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("the read can be bounded");
        let mut received = Vec::new();
        match connection.read_to_end(&mut received) {
            Ok(_) => (received, Ending::Closed),
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {
                (received, Ending::Reset)
            }
            Err(error) => panic!("the connection did not end: {error}"),
        }
    }

    /// Waits for `thread` to end, failing the test past `within`.
    fn joined_within(thread: &JoinHandle<()>, within: Duration, what: &str) {
        ferroday_cage_testkit::wait::until(within, format_args!("{what} did not end"), || {
            thread.is_finished()
        });
    }

    #[test]
    fn a_connection_the_target_has_not_taken_by_its_deadline_is_reset() {
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, _stop, heard) = relay(&target);
        let command = TcpStream::connect(address).expect("the command connects");

        // Accepted, with its connect to the target under way: a non-blocking
        // TCP connect answers `EINPROGRESS`, and nothing here polls for its
        // end, so only the clock can move it along.
        let accepted = Instant::now();
        relay.accept(accepted);
        assert_eq!(relay.connecting.len(), 1);
        assert_eq!(relay.connecting[0].wait, Wait::Writable);

        relay.advance(accepted + ESTABLISH_DEADLINE - Duration::from_millis(1));
        assert_eq!(relay.connecting.len(), 1, "abandoned before its deadline");
        relay.advance(accepted + ESTABLISH_DEADLINE);
        assert!(relay.connecting.is_empty(), "held past its deadline");
        assert!(relay.carried.is_empty());
        assert_eq!(read_to_end(command), (Vec::new(), Ending::Reset));
        drop(relay);
        assert_eq!(
            heard.lines(),
            ["connecting to the target: not connected within 30s"]
        );
    }

    #[test]
    fn a_connection_the_target_refuses_is_reset() {
        // Nothing listens at the target's address once its listener is gone,
        // so the target refuses the connection, at once or as the connect's
        // end; the command's connection is reset either way.
        let address = TcpListener::bind("127.0.0.1:0")
            .and_then(|gone| gone.local_addr())
            .expect("an address nothing listens at");
        let (relay, listening, stop, _heard) = relay_to(address);
        let thread = std::thread::spawn(move || relay.run());
        let command = TcpStream::connect(listening).expect("the command connects");
        assert_eq!(read_to_end(command), (Vec::new(), Ending::Reset));
        drop(stop);
        joined_within(&thread, Duration::from_secs(5), "the relay");
    }

    #[test]
    fn a_connection_made_ends_a_run_of_failures_to_make_one() {
        // A target that comes back after a run of failures has its next
        // failure reported again, so the report says when it went down anew.
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, _stop, _heard) = relay(&target);
        relay.connect_failing = true;
        let _command = TcpStream::connect(address).expect("the command connects");
        relay.accept(Instant::now());
        serve_until(&mut relay, "the target's connection was made", |relay| {
            !relay.carried.is_empty()
        });
        assert!(
            !relay.connect_failing,
            "a connection made left the run going"
        );
    }

    #[test]
    fn a_target_that_resets_mid_reply_resets_the_command() {
        // The command reads to the end of the connection, so an end of stream
        // where the target reset would pass the cut-off reply off as whole.
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (relay, address, stop, _heard) = relay(&target);
        let thread = std::thread::spawn(move || relay.run());
        let mut command = TcpStream::connect(address).expect("the command connects");
        let (mut connection, _) = target.accept().expect("the relay connects to the target");
        connection
            .write_all(b"the first part of a reply")
            .expect("the target replies");
        // The part is read before the target resets, so the reset arrives
        // on a connection the relay carries; one that arrives before the
        // relay has found the connection made is the next tests'.
        command
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("the read can be bounded");
        let mut part = [0; 25];
        command.read_exact(&mut part).expect("the part arrives");
        assert_eq!(&part, b"the first part of a reply");
        let connection = OwnedFd::from(connection);
        reset_on_close(&connection);
        drop(connection);

        assert_eq!(read_to_end(command), (Vec::new(), Ending::Reset));
        drop(stop);
        joined_within(&thread, Duration::from_secs(5), "the relay");
    }

    /// Serves the relay until `done` holds of it, failing the test past ten
    /// seconds.
    ///
    /// The listener sits out each wait for at most a tick, which bounds the
    /// wait, so a relay with nothing ready returns to the check rather than
    /// waiting forever. Every test that serves this way has already accepted
    /// what it connects.
    fn serve_until(relay: &mut Relay, what: &str, done: impl Fn(&Relay) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done(relay) {
            assert!(
                Instant::now() < deadline,
                "waited ten seconds for this: {what}"
            );
            relay.listener_resumes = Instant::now().checked_add(Duration::from_millis(20));
            relay.wait(None).expect("the relay waits");
            relay.step(Instant::now());
        }
    }

    /// Accepts the command's connection on the relay, and answers the
    /// connection to the target, still being made as far as the relay knows,
    /// as the target's side takes it.
    fn accepted_at_the_target(
        relay: &mut Relay,
        target: &TcpListener,
        address: SocketAddr,
    ) -> (TcpStream, TcpStream) {
        let command = TcpStream::connect(address).expect("the command connects");
        relay.accept(Instant::now());
        assert_eq!(relay.connecting.len(), 1, "the connect is under way");
        let (connection, _) = target.accept().expect("the target takes the connection");
        (command, connection)
    }

    /// Waits until `poll` reports the relay's connect to the target in error,
    /// without reading `SO_ERROR`, which would take the error from the relay.
    fn await_error(relay: &Relay) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut fds = [PollFd::new(
                &relay.connecting[0].sides.outbound,
                PollFlags::OUT,
            )];
            rustix::event::poll(&mut fds, None).expect("the connect can be polled");
            if fds[0].revents().contains(PollFlags::ERR) {
                return;
            }
            assert!(Instant::now() < deadline, "the reset never arrived");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_target_that_refuses_is_reported_as_a_connect_that_failed() {
        // `ECONNREFUSED` from `SO_ERROR`, or from the connect itself: the
        // target never took the connection.
        let address = TcpListener::bind("127.0.0.1:0")
            .and_then(|gone| gone.local_addr())
            .expect("an address nothing listens at");
        let (mut relay, listening, _stop, heard) = relay_to(address);
        let command = TcpStream::connect(listening).expect("the command connects");
        relay.accept(Instant::now());
        serve_until(&mut relay, "the connect ended", |relay| {
            relay.connecting.is_empty()
        });
        assert!(relay.carried.is_empty(), "a refused connection was carried");
        assert!(
            relay.connect_failing,
            "the refusal began no run of failures"
        );
        assert_eq!(read_to_end(command), (Vec::new(), Ending::Reset));
        drop(relay);
        assert_eq!(
            heard.lines(),
            ["connecting to the target: Connection refused (os error 111)"]
        );
    }

    #[test]
    fn a_target_that_resets_before_the_connect_is_seen_resets_the_command_behind_its_bytes() {
        // The target takes the connection, sends a part of a reply and resets
        // it, all before the relay has found its connect ended: `SO_ERROR`
        // answers `ECONNRESET` in place of the connect's success.
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, _stop, heard) = relay(&target);
        relay.connect_failing = true;
        let (command, mut connection) = accepted_at_the_target(&mut relay, &target, address);
        connection
            .write_all(b"the first part of a reply")
            .expect("the target replies");
        let connection = OwnedFd::from(connection);
        reset_on_close(&connection);
        drop(connection);
        await_error(&relay);

        serve_until(&mut relay, "the connection was carried", |relay| {
            relay.connecting.is_empty()
        });
        assert!(
            !relay.connect_failing,
            "a connection made and reset was taken for a failure to make one"
        );
        serve_until(&mut relay, "the connection ended", |relay| {
            relay.carried.is_empty()
        });
        assert_eq!(
            read_to_end(command),
            (b"the first part of a reply".to_vec(), Ending::Reset)
        );
        drop(relay);
        assert!(heard.lines().is_empty(), "the target's reset was reported");
    }

    #[test]
    fn a_target_that_ends_before_the_connect_is_seen_is_carried_to_its_end() {
        // The target takes the connection, replies and closes it before the
        // relay has found its connect ended: `SO_ERROR` answers the connect's
        // success, and the reply and its end reach the command in order.
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, _stop, heard) = relay(&target);
        let (command, mut connection) = accepted_at_the_target(&mut relay, &target, address);
        connection
            .write_all(b"a reply")
            .expect("the target replies");
        drop(connection);
        command
            .shutdown(std::net::Shutdown::Write)
            .expect("the command ends its request");

        serve_until(&mut relay, "the connection ended", |relay| {
            relay.connecting.is_empty() && relay.carried.is_empty()
        });
        assert!(
            !relay.connect_failing,
            "the connection began a run of failures"
        );
        assert_eq!(read_to_end(command), (b"a reply".to_vec(), Ending::Closed));
        drop(relay);
        assert!(heard.lines().is_empty(), "the connection was reported");
    }

    #[test]
    fn a_connection_past_the_budget_is_reset_at_once() {
        // Nothing here polls, so a connect to the target that the kernel has
        // made is still one the relay is making: the budget counts both.
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, _stop, heard) = relay(&target);
        let held: Vec<TcpStream> = (0..MAX_CONNECTIONS)
            .map(|_| {
                let command = TcpStream::connect(address).expect("the command connects");
                relay.accept(Instant::now());
                command
            })
            .collect();
        assert_eq!(
            relay.connecting.len() + relay.carried.len(),
            MAX_CONNECTIONS
        );
        assert!(!relay.refused);

        let past = TcpStream::connect(address).expect("the command connects");
        relay.accept(Instant::now());
        assert_eq!(
            relay.connecting.len() + relay.carried.len(),
            MAX_CONNECTIONS
        );
        assert!(relay.refused);
        assert_eq!(read_to_end(past), (Vec::new(), Ending::Reset));
        let again = TcpStream::connect(address).expect("the command connects");
        relay.accept(Instant::now());
        assert_eq!(read_to_end(again), (Vec::new(), Ending::Reset));
        drop((held, relay));
        assert_eq!(
            heard.lines(),
            [format!(
                "reset a connection past the budget of {MAX_CONNECTIONS} open at once; any \
                 further one is reset without a report"
            )]
        );
    }

    #[test]
    fn reports_standard_error_does_not_take_never_stall_a_connection() {
        // Standard error is a pipe already full, which nobody reads until the
        // end. A target that refuses the first connection is reported, and
        // the second connection, to a target that has come up since, is
        // carried all the same.
        let address = TcpListener::bind("127.0.0.1:0")
            .and_then(|gone| gone.local_addr())
            .expect("an address nothing listens at yet");
        let (unread, stderr) = io::pipe().expect("a pipe stands in for standard error");
        rustix::io::ioctl_fionbio(&stderr, true).expect("the pipe can be filled");
        let mut filled = 0;
        loop {
            match (&stderr).write(&[0x2e; 4096]) {
                Ok(written) => filled += written,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("the pipe cannot be filled: {error}"),
            }
        }
        while (&stderr).write(b".").is_ok() {
            filled += 1;
        }
        rustix::io::ioctl_fionbio(&stderr, false).expect("the pipe blocks again");
        let reports = Reports::start_to(Destination::Lines(Box::new(stderr)))
            .expect("the reports thread starts");
        let (relay, listening, stop) = relay_reporting(address, reports.reporter());
        let thread = std::thread::spawn(move || relay.run());

        let refused = TcpStream::connect(listening).expect("the command connects");
        assert_eq!(read_to_end(refused), (Vec::new(), Ending::Reset));
        let target = TcpListener::bind(address).expect("the target comes up at its address");
        let answered = std::thread::spawn(move || {
            let (mut connection, _) = target.accept().expect("the relay connects");
            connection
                .write_all(b"carried")
                .expect("the target replies");
        });
        let carried = TcpStream::connect(listening).expect("the command connects");
        carried
            .shutdown(std::net::Shutdown::Write)
            .expect("the command ends its request");
        assert_eq!(read_to_end(carried), (b"carried".to_vec(), Ending::Closed));
        answered.join().expect("the target thread ends cleanly");

        // The report waited for standard error's reader, and arrives once
        // there is one, behind what filled the pipe.
        let reader = std::thread::spawn(move || {
            let mut written = Vec::new();
            (&unread)
                .read_to_end(&mut written)
                .expect("the pipe reads to its end");
            written
        });
        drop(stop);
        joined_within(&thread, Duration::from_secs(5), "the relay");
        reports.finish();
        let written = reader.join().expect("the reader ends cleanly");
        let said = String::from_utf8_lossy(&written[filled..]);
        assert!(
            said.contains("connecting to the target: Connection refused"),
            "the refusal was not reported: {said:?}"
        );
    }

    #[test]
    fn a_stop_ends_the_relay_while_its_target_reads_nothing() {
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, stop, heard) = relay(&target);
        relay.wind_up = Duration::from_millis(200);
        let thread = std::thread::spawn(move || relay.run());

        // The command sends without end, and the target takes the connection
        // and never reads it, so the relay fills its buffer toward a side that
        // will not take it.
        let mut command = TcpStream::connect(address).expect("the command connects");
        let flood = std::thread::spawn(move || {
            let chunk = [0x5a; 64 * 1024];
            while command.write_all(&chunk).is_ok() {}
        });
        let (connection, _) = target.accept().expect("the relay connects to the target");
        let arrived = Instant::now() + Duration::from_secs(10);
        assert!(
            ferroday_cage_testkit::fd::readable_by(&connection, arrived),
            "nothing reached the target"
        );

        drop(stop);
        joined_within(&thread, Duration::from_secs(5), "the relay");
        thread.join().expect("the relay ends cleanly");
        // The relay reset the command's side, so its writes fail, and the
        // target's: the connection did not end in order, and the target must
        // not take what reached it for the whole of it.
        joined_within(&flood, Duration::from_secs(10), "the command's writes");
        flood.join().expect("the command's thread ends cleanly");
        let (_, ending) = read_to_end(connection);
        assert_eq!(ending, Ending::Reset, "the target read an end of stream");
        assert_eq!(
            heard.lines(),
            [
                "the run ended before the target took everything the command sent: connections cut \
              short: 1"
            ]
        );
    }

    #[test]
    fn what_a_command_sent_before_the_stop_reaches_the_target() {
        // The command has connected, sent and gone, and the stop comes ahead of
        // the relay's accepting the connection.
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (relay, address, stop, heard) = relay(&target);
        let mut command = TcpStream::connect(address).expect("the command connects");
        command.write_all(b"the last of it").expect("it sends");
        drop(command);
        drop(stop);
        let thread = std::thread::spawn(move || relay.run());
        assert!(
            ferroday_cage_testkit::fd::readable_by(&target, Instant::now() + WIND_UP),
            "the relay never connected to the target"
        );
        let (mut connection, _) = target.accept().expect("the relay connects to the target");
        // Left unread, a reply would turn a plain close into a reset.
        connection
            .write_all(b"welcome")
            .expect("the target replies");
        joined_within(&thread, WIND_UP / 2, "the relay");
        thread.join().expect("the relay ends cleanly");
        assert_eq!(
            read_to_end(connection),
            (b"the last of it".to_vec(), Ending::Closed)
        );
        assert_eq!(heard.lines(), [""; 0]);
    }

    #[test]
    fn a_stop_waits_for_a_target_that_is_slow_to_read() {
        const SENT: usize = 1 << 20;
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        sockopt::set_socket_recv_buffer_size(&target, 1024).expect("the target takes little");
        let (relay, address, stop, heard) = relay(&target);
        let thread = std::thread::spawn(move || relay.run());
        let mut command = TcpStream::connect(address).expect("the command connects");
        let (connection, _) = target.accept().expect("the relay connects to the target");
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            read_to_end(connection)
        });
        command.write_all(&vec![0x5a; SENT]).expect("it sends");
        drop(command);
        drop(stop);
        let (received, ending) = reader.join().expect("the target reads");
        assert_eq!((received.len(), ending), (SENT, Ending::Closed));
        thread.join().expect("the relay ends cleanly");
        assert_eq!(heard.lines(), [""; 0]);
    }

    #[test]
    fn a_stop_does_not_wait_for_a_connection_the_command_holds_open() {
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, stop, _heard) = relay(&target);
        let (command, _connection) = carried_to(&mut relay, &target, address);
        drop(stop);
        let began = Instant::now();
        relay.run();
        let took = began.elapsed();
        assert!(took < WIND_UP / 2, "the stop took {took:?}");
        assert_eq!(read_to_end(command).1, Ending::Reset);
    }

    /// A relay toward a unix socket in a directory of `test`'s own, the
    /// listener at that socket, and what [`relay_to`] answers of the relay.
    fn relay_to_unix(test: &str) -> (Relay, UnixListener, SocketAddr, OwnedFd, Heard) {
        let directory = ferroday_cage_testkit::scratch::scratch_dir(test);
        let held = File::open(&directory).expect("the scratch directory opens");
        // Through the directory's descriptor, so the path fits an address
        // however long the scratch directory's is. The listener is bound and
        // the relay connects while it is held.
        let path = PathBuf::from(format!("/proc/self/fd/{}/target", held.as_raw_fd()));
        let target = UnixListener::bind(&path).expect("the target binds");
        let (mut relay, address, stop, heard) = relay_to(SocketAddr::from(([127, 0, 0, 1], 1)));
        relay.target = Target::Unix(path)
            .hold()
            .expect("the target's directory opens");
        (relay, target, address, stop, heard)
    }

    /// The relay's one connection, carried.
    fn only(relay: &Relay) -> &Carried {
        assert_eq!(relay.carried.len(), 1, "the connection is carried");
        &relay.carried[0]
    }

    /// Accepts the command's connection on the relay and serves it until it is
    /// carried, and answers the two ends of it: the command's, and the
    /// target's.
    fn carried_to(
        relay: &mut Relay,
        target: &TcpListener,
        address: SocketAddr,
    ) -> (TcpStream, TcpStream) {
        let ends = accepted_at_the_target(relay, target, address);
        serve_until(relay, "the connection is carried", |relay| {
            !relay.carried.is_empty()
        });
        ends
    }

    #[test]
    fn a_half_closed_commands_going_ends_its_connection() {
        // The command has sent its request and shut its sending half, and the
        // target takes its time. The command then goes, and with nothing held
        // toward it nothing would be written that its going could fail.
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, _stop, _heard) = relay(&target);
        let (mut command, connection) = carried_to(&mut relay, &target, address);
        command.write_all(b"a request").expect("the command sends");
        command
            .shutdown(std::net::Shutdown::Write)
            .expect("the command ends its request");
        serve_until(&mut relay, "the request's end is passed on", |relay| {
            only(relay).upstream.passed
        });
        let command = OwnedFd::from(command);
        reset_on_close(&command);
        drop(command);
        serve_until(&mut relay, "the connection ended", |relay| {
            relay.carried.is_empty()
        });
        // The target was sent the whole of what the command sent.
        assert_eq!(
            read_to_end(connection),
            (b"a request".to_vec(), Ending::Closed)
        );
    }

    #[test]
    fn a_half_closed_unix_targets_going_ends_its_connection_behind_its_reply() {
        let (mut relay, target, address, _stop, _heard) = relay_to_unix("fcage-forward-unix-gone");
        let command = TcpStream::connect(address).expect("the command connects");
        relay.accept(Instant::now());
        let (mut connection, _) = target.accept().expect("the target takes the connection");
        let reply = vec![0x5a; 256 << 10];
        let sent = std::thread::spawn({
            let reply = reply.clone();
            move || {
                connection.write_all(&reply).expect("the target replies");
                connection
                    .shutdown(std::net::Shutdown::Write)
                    .expect("the target ends its reply");
                connection
            }
        });
        // The command reads nothing until the connection has ended, so what it
        // reads then is what the end left.
        serve_until(&mut relay, "the reply's end is passed on", |relay| {
            only(relay).downstream.passed
        });
        let connection = sent.join().expect("the target's thread ends cleanly");
        assert_eq!(relay.carried.len(), 1, "a half-closed connection was cut");
        drop(connection);
        serve_until(&mut relay, "the connection ended", |relay| {
            relay.carried.is_empty()
        });
        let (received, ending) = read_to_end(command);
        assert_eq!(received.len(), reply.len());
        assert_eq!(ending, Ending::Closed);
    }

    #[test]
    fn a_carried_connection_probes_the_peers_that_can_go_without_a_word() {
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, _stop, _heard) = relay(&target);
        let _ends = carried_to(&mut relay, &target, address);
        for side in [Side::Inbound, Side::Outbound] {
            let socket = only(&relay).sides.of(side);
            assert_eq!(sockopt::socket_keepalive(socket), Ok(true), "{side:?}");
            assert_eq!(
                sockopt::tcp_keepidle(socket),
                Ok(KEEP_ALIVE_INTERVAL),
                "{side:?}"
            );
            assert_eq!(
                sockopt::tcp_keepintvl(socket),
                Ok(KEEP_ALIVE_INTERVAL),
                "{side:?}"
            );
            assert_eq!(
                sockopt::tcp_keepcnt(socket),
                Ok(KEEP_ALIVE_COUNT),
                "{side:?}"
            );
        }
    }

    #[test]
    fn a_carried_connection_sends_small_writes_at_once() {
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, _stop, _heard) = relay(&target);
        let _ends = carried_to(&mut relay, &target, address);
        for side in [Side::Inbound, Side::Outbound] {
            let socket = only(&relay).sides.of(side);
            assert_eq!(sockopt::tcp_nodelay(socket), Ok(true), "{side:?}");
        }
    }

    #[test]
    fn an_idle_half_closed_connection_is_held_while_both_sides_live() {
        let target = TcpListener::bind("127.0.0.1:0").expect("the target binds");
        let (mut relay, address, _stop, _heard) = relay(&target);
        let (command, mut connection) = carried_to(&mut relay, &target, address);
        command
            .shutdown(std::net::Shutdown::Write)
            .expect("the command ends its request");
        serve_until(&mut relay, "the request's end is passed on", |relay| {
            only(relay).upstream.passed
        });
        assert_eq!(relay.next_deadline(), relay.listener_resumes);
        relay.step(Instant::now() + 1000 * DRAIN_DEADLINE);
        assert_eq!(relay.carried.len(), 1, "an idle connection was cut");
        // And the reply arrives when the target makes it.
        connection
            .write_all(b"late")
            .expect("the target replies at last");
        drop(connection);
        serve_until(&mut relay, "the connection ended", |relay| {
            relay.carried.is_empty()
        });
        assert_eq!(read_to_end(command), (b"late".to_vec(), Ending::Closed));
    }

    /// Sends from the command, in `chunk`s, to a target that reads nothing,
    /// until the relay holds what the target has not taken and `full` holds of
    /// the connection.
    fn fill_toward_the_target(
        relay: &mut Relay,
        command: &mut TcpStream,
        chunk: usize,
        full: impl Fn(&Carried) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(30);
        command
            .set_nonblocking(true)
            .expect("the command's writes do not wait");
        while !full(only(relay)) {
            assert!(Instant::now() < deadline, "the relay was never filled");
            match command.write(&vec![0x5a; chunk]) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("the command cannot send: {error}"),
            }
            relay.listener_resumes = Instant::now().checked_add(Duration::from_millis(20));
            relay.wait(None).expect("the relay waits");
            relay.step(Instant::now());
        }
        command
            .set_nonblocking(false)
            .expect("the command's writes wait again");
    }

    #[test]
    fn a_side_that_reads_slowly_what_the_other_finished_sending_is_left_alone() {
        let (mut relay, target, address, _stop, _heard) = relay_to_unix("fcage-forward-unix-slow");
        let mut command = TcpStream::connect(address).expect("the command connects");
        relay.accept(Instant::now());
        let (mut connection, _) = target.accept().expect("the target takes the connection");
        // The target's socket takes a little at a time, so the relay holds
        // several times what it takes.
        sockopt::set_socket_send_buffer_size(&only(&relay).sides.outbound, 8 << 10)
            .expect("the target's socket is made small");
        fill_toward_the_target(&mut relay, &mut command, 4096, |carried| {
            carried.upstream.end - carried.upstream.start > 48 << 10
        });
        // Nothing is due while the command may still send.
        assert_eq!(only(&relay).drained_by(), None);
        command
            .shutdown(std::net::Shutdown::Write)
            .expect("the command ends its request");
        serve_until(&mut relay, "the request's end is read", |relay| {
            only(relay).upstream.ended
        });
        let due = only(&relay).drained_by().expect("the connection drains");
        assert!(relay.next_deadline().is_some_and(|at| at <= due));

        // What the target takes begins the wait again.
        let mut taken = [0; 64 << 10];
        assert!(connection.read(&mut taken).expect("the target reads some") > 0);
        connection
            .set_nonblocking(true)
            .expect("the target reads no more than there is");
        while connection.read(&mut taken).is_ok_and(|read| read > 0) {}
        serve_until(&mut relay, "the relay sends some more", |relay| {
            only(relay).drained_by() != Some(due)
        });
        let later = only(&relay).drained_by().expect("the connection drains");
        assert!(later > due, "the wait did not begin again");
        relay.step(due);
        assert_eq!(relay.carried.len(), 1, "a connection that moves was cut");
    }

    #[test]
    fn a_connection_draining_past_its_deadline_is_reset() {
        let (mut relay, target, address, _stop, _heard) =
            relay_to_unix("fcage-forward-unix-stalled");
        let mut command = TcpStream::connect(address).expect("the command connects");
        relay.accept(Instant::now());
        let (_connection, _) = target.accept().expect("the target takes the connection");
        // The relay's buffer is full, so the end of what the command sends is
        // behind bytes there is no room to read: its hangup says it finished.
        fill_toward_the_target(&mut relay, &mut command, 4096, |carried| {
            !carried.upstream.wants_input()
        });
        command
            .write_all(&[0x5a; 4096])
            .expect("the kernel holds a little more");
        command
            .shutdown(std::net::Shutdown::Write)
            .expect("the command ends its request");
        serve_until(&mut relay, "the command's hangup is seen", |relay| {
            only(relay).upstream.hung_up
        });
        assert!(!only(&relay).upstream.ended, "its end is not read yet");

        // Seen once: it wakes the relay no more, with nothing to be done of it.
        relay.listener_resumes = Instant::now().checked_add(Duration::from_millis(20));
        relay.wait(None).expect("the relay waits");
        assert!(!only(&relay).ready, "the hangup wakes the relay again");

        let due = only(&relay).drained_by().expect("the connection drains");
        relay.step(due - Duration::from_millis(1));
        assert_eq!(relay.carried.len(), 1, "cut before its deadline");
        relay.step(due);
        assert!(relay.carried.is_empty(), "held past its deadline");
        assert_eq!(read_to_end(command), (Vec::new(), Ending::Reset));
    }

    #[test]
    fn a_unix_target_is_reached_whatever_the_length_of_its_path() {
        let mut directory =
            ferroday_cage_testkit::scratch::scratch_dir("fcage-forward-long-target");
        while directory.as_os_str().len() <= 200 {
            directory.push("a-directory-of-a-long-path");
        }
        std::fs::create_dir_all(&directory).expect("the directories are made");
        // Bound by a path short enough, through the directory's descriptor.
        let held = File::open(&directory).expect("the directory opens");
        let short = format!("/proc/self/fd/{}/target.sock", held.as_raw_fd());
        let listener = UnixListener::bind(short).expect("the target binds");
        let target = held_unix(directory.join("target.sock"));
        let (socket, attempt) = target.connect().expect("the target is reached");
        assert_eq!(attempt, Attempt::Connected);
        drop(socket);
        listener.accept().expect("the connection arrives");
        // One that is not there fails as a short path's connect does.
        let gone = held_unix(directory.join("gone.sock"));
        assert_eq!(
            gone.connect().expect_err("nothing is there").kind(),
            io::ErrorKind::NotFound
        );
    }

    /// A unix target at `path`, held as a forward holds it from its start.
    fn held_unix(path: PathBuf) -> Held {
        Target::Unix(path)
            .hold()
            .expect("the target's directory opens")
    }

    /// A socket listening at `name` in `directory`, reached through a
    /// descriptor of the directory, so the path fits an address whatever the
    /// directory's length.
    fn listen_in(directory: &Path, name: &str) -> UnixListener {
        let held = File::open(directory).expect("the directory opens");
        let listener = UnixListener::bind(format!("/proc/self/fd/{}/{name}", held.as_raw_fd()))
            .expect("the socket binds");
        listener
            .set_nonblocking(true)
            .expect("the socket is made non-blocking");
        listener
    }

    /// Whether a connection waits on `listener`, taking it if so.
    fn was_reached(listener: &UnixListener) -> bool {
        match listener.accept() {
            Ok(_) => true,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => false,
            Err(err) => panic!("accepting on a test's socket: {err}"),
        }
    }

    #[test]
    fn a_link_at_a_unix_target_s_name_is_not_followed() {
        // The command can write the target's directory, through a bind, and
        // puts a link there to another socket of the user's.
        let writable = ferroday_cage_testkit::scratch::Scratch::new("fcage-forward-planted");
        let elsewhere = ferroday_cage_testkit::scratch::Scratch::new("fcage-forward-elsewhere");
        let other = listen_in(&elsewhere, "private.sock");
        std::os::unix::fs::symlink(elsewhere.join("private.sock"), writable.join("target.sock"))
            .expect("the link is made");
        let target = held_unix(writable.join("target.sock"));
        let refused = target.connect().expect_err("the link is not followed");
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
        assert!(refused.to_string().contains("symbolic link"), "{refused}");
        assert!(!was_reached(&other), "the socket the link names is reached");
        // Nor is anything but a socket.
        std::fs::remove_file(writable.join("target.sock")).expect("the link goes");
        std::fs::write(writable.join("target.sock"), b"").expect("a file stands there");
        let refused = target.connect().expect_err("a file is no socket");
        assert!(refused.to_string().contains("not a socket"), "{refused}");
    }

    #[test]
    fn a_unix_target_is_reached_in_the_directory_the_forward_started_with() {
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("fcage-forward-held");
        let directory = scratch.join("run");
        std::fs::create_dir(&directory).expect("the directory is made");
        // Held before its socket exists: a target made after the start is
        // found, as one made again is.
        let target = held_unix(directory.join("target.sock"));
        assert_eq!(
            target.connect().expect_err("nothing listens yet").kind(),
            io::ErrorKind::NotFound
        );
        let first = listen_in(&directory, "target.sock");
        target.connect().expect("the target made since is reached");
        assert!(was_reached(&first), "the connection arrives");
        // The directory renamed away, and a link to another put at its path:
        // the forward still reaches the one it started with.
        std::fs::rename(&directory, scratch.join("moved")).expect("the directory moves");
        let other = scratch.join("other");
        std::fs::create_dir(&other).expect("another directory is made");
        let second = listen_in(&other, "target.sock");
        std::os::unix::fs::symlink(&other, &directory).expect("the link is made");
        target.connect().expect("the target is reached");
        assert!(
            was_reached(&first),
            "the held directory's socket is reached"
        );
        assert!(!was_reached(&second), "the path's new directory is reached");
    }

    #[test]
    fn a_target_is_a_unix_socket_by_its_absolute_path_and_otherwise_an_address() {
        assert_eq!(
            Target::parse("--forward-loopback", "/run/egress.sock"),
            Ok(Target::Unix(PathBuf::from("/run/egress.sock")))
        );
        assert_eq!(
            Target::parse("--forward-loopback", "127.0.0.1:8080"),
            Ok(Target::Tcp("127.0.0.1:8080".parse().unwrap()))
        );
        assert_eq!(
            Target::parse("--forward-loopback", "[::1]:8080"),
            Ok(Target::Tcp("[::1]:8080".parse().unwrap()))
        );
        let refused = Target::parse("--forward-loopback", "egress.sock").unwrap_err();
        assert!(refused.contains("absolute path"), "{refused}");
        let refused = Target::parse("--forward-loopback", "/run/").unwrap_err();
        assert!(refused.contains("names no socket"), "{refused}");
    }
}
