//! An xz file's blocks, decoded on other threads.
//!
//! Decoding is nearly all of what reading an xz archive costs, and a block is
//! a unit ([`xz`](super)): it decodes apart from every other. So where a file
//! has several, they are decoded at once. Three kinds of thread take part:
//!
//! - **The calling thread** reads the decoded stream, in the file's order, and
//!   is the only one to make a call of the caller's ([`Reads`]).
//! - **The feeding thread** reads the file and follows its framing, as the
//!   reader of one thread does. It holds each block in memory and hands it to
//!   a worker.
//! - **The workers** each decode one held block at a time.
//!
//! # One answer, whichever thread decodes
//!
//! The stream the calling thread reads is, byte for byte and failure for
//! failure, the one [`XzReader`](super::XzReader) gives, however many workers
//! there are and however much memory they may use:
//!
//! - A block is decoded by the same decoder over the same bytes, read in
//!   pieces of the same size. The decoder gives up what a failed read had
//!   decoded, so the size of a read decides how much comes before a failure.
//! - What ends a block early is handed to its decoder as it is on one thread:
//!   the file's end as the end of its input, and a failure of the file, or of
//!   the bound on what decodes to nothing, as a failure of its input
//!   ([`Held`]).
//! - The file's end is a turn of its own. A feeding thread that ends without
//!   taking it has not reached the end of the file, and the calling thread
//!   reads a failure, never a short stream.
//!
//! # Memory
//!
//! Everything in flight is charged to a budget ([`Plan`]): a held block for
//! what [`Block::cost`] says it costs, until the calling thread has read what
//! it decodes to. The feeding thread waits for room before it reads on. A
//! block that costs more than a quarter of the budget is not held: the feeding
//! thread decodes it itself, a piece at a time, each piece charged until it is
//! read. That decoder's dictionary is the one cost outside the budget.
//!
//! # Stopping
//!
//! The calling thread stops the others by going: its end of the line closes,
//! and a thread that finds it closed returns. Nothing is signalled and no
//! clock is read. A feeding thread inside a read of the file returns once the
//! read does.
//!
//! Outside a block, in an index or in padding, nothing is charged, so the
//! feeding thread reads only a few times before the calling thread has seen
//! that it did ([`UNSEEN`]). The calling thread asks its caller whenever it
//! sees a read, which is how a cancellation reaches a file that has stopped
//! decoding to anything.

use std::any::Any;
use std::collections::VecDeque;
use std::io::{self, Read};
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::thread::{self, Scope};

use super::{Block, Framing, left_early};
use crate::lock;
use crate::provision::compress::{
    GUARDED_READ, MAX_LZMA_MEMORY_KB, MAX_UNPRODUCTIVE, Refusal, Reread, XZ_REFUSAL, refused_memory,
};

/// The most blocks decoded at once.
///
/// Eight workers took a stage3's decode from 10.5 seconds to 2.5, and fourteen
/// to 1.9, for half as much memory again: past eight, the budget is what a
/// stage3's blocks fill first.
pub(crate) const MAX_WORKERS: usize = 8;

/// The most memory the blocks in flight take, where the host has it to give.
///
/// Nine of a stage3's blocks, which cost about 28 MiB each: 4 MiB as the file
/// holds one, 16 MiB decoded, and an 8 MiB dictionary.
const MAX_BUDGET: u64 = 256 << 20;

/// The least budget worth a thread: below it, a quarter holds no block.
const MIN_BUDGET: u64 = 1 << 20;

/// How many reads of the file outside a block may go unseen by the calling
/// thread before the feeding thread waits for it.
///
/// The file is read in pieces of 64 KiB, so a file that has stopped decoding
/// to anything is read half a mebibyte past where its caller cancelled.
const UNSEEN: u32 = 8;

/// The name of the thread that reads the file.
const FEEDING: &str = "fcage-xz-read";

/// The name of each thread that decodes a block. The kernel keeps fifteen
/// bytes of a name, which this is.
const WORKER: &str = "fcage-xz-decode";

/// A thread to be started under `name`, which is what a listing of the
/// process's threads shows it as.
fn named(name: &str) -> thread::Builder {
    thread::Builder::new().name(name.to_string())
}

/// How an xz file's blocks are decoded apart: by how many workers, within how
/// much memory.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Plan {
    /// How many blocks are decoded at once, at most.
    workers: usize,
    /// The most the blocks in flight are charged.
    budget: u64,
    /// The most of the file that may decode to nothing.
    unproductive: u64,
}

impl Plan {
    /// A plan for `workers` on this host, or `None` where its blocks are
    /// better decoded on the calling thread: one worker is asked for, or the
    /// memory there is holds no block.
    ///
    /// The budget is the least of [`MAX_BUDGET`], a quarter of the room the
    /// process's cgroups leave it, and a quarter of what the host has
    /// available.
    ///
    /// A quarter, because the budget is not all that the threads cost and the
    /// threads are not all that needs the room. The C library keeps some of
    /// what a thread frees: a stage3 on eight workers was measured at 320 to
    /// 345 MB resident under glibc against a budget of 256 MiB, and at 220 MB
    /// where glibc was told to return what is freed. And the tree a run writes
    /// is page cache, charged to the cgroup until the drive has taken it: a
    /// stage3 in a 256 MB cgroup was killed with half of its room budgeted,
    /// where one thread survived.
    pub(crate) fn on_this_host(workers: usize) -> Option<Plan> {
        let mut budget = MAX_BUDGET;
        for room in [
            crate::host::cgroup_memory_room(),
            crate::host::available_memory(),
        ] {
            budget = budget.min(room.map_or(u64::MAX, |room| room / 4));
        }
        Plan::within(workers, budget)
    }

    /// A plan for `workers` within `budget`, or `None` as
    /// [`on_this_host`](Self::on_this_host) answers it.
    fn within(workers: usize, budget: u64) -> Option<Plan> {
        (workers > 1 && budget >= MIN_BUDGET).then_some(Plan {
            workers: workers.min(MAX_WORKERS),
            budget,
            unproductive: MAX_UNPRODUCTIVE,
        })
    }

    /// The most one block may cost and be held: a quarter of the budget, so
    /// that four are in flight wherever one is.
    pub(crate) fn share(&self) -> u64 {
        self.budget / 4
    }
}

/// What the calling thread does about the reads of an archive's source, which
/// another thread may be making.
///
/// A reader on the calling thread calls [`before`](Self::before) and then
/// [`after`](Self::after) around each read. Where another thread reads, the
/// calling thread calls both as it sees that a read was made, and before it
/// waits for one.
pub(crate) trait Reads {
    /// Asked before a read. A failure ends the run with it, as a cancellation
    /// does.
    fn before(&mut self) -> io::Result<()>;

    /// Told that `count` more bytes of the source were read.
    fn after(&mut self, count: u64);
}

/// An archive's source and what was already read of it, handed back where no
/// thread could be started to read it.
pub(crate) type HandedBack = (Vec<u8>, Box<dyn Read + Send>);

/// Decodes an xz file's blocks on other threads, and answers what `body` makes
/// of the decoded stream, which it reads on this one.
///
/// `read` is what was read of the file already, from its first byte, and
/// `source` the rest of it. `reads` is called on this thread alone.
///
/// Every thread started here has ended by the time this returns. A panic on
/// one of them is raised again here, once `body` has returned.
///
/// # Errors
///
/// Where the host starts no thread to read the file, with the file handed back
/// and `body` not called: a task limit refuses a thread, and decoding ahead is
/// an optimization, which is no reason to fail a run. A worker the host will
/// not start is one fewer, and none at all leaves the decoding to the feeding
/// thread.
pub(crate) fn decode<T>(
    read: Vec<u8>,
    source: Box<dyn Read + Send>,
    plan: Plan,
    reads: &mut dyn Reads,
    body: impl FnOnce(&mut dyn Read) -> T,
) -> Result<T, HandedBack> {
    decode_through(&Shared::new(plan), read, source, reads, body)
}

/// [`decode`], through `shared`, which a test reads afterwards.
fn decode_through<T>(
    shared: &Shared,
    read: Vec<u8>,
    source: Box<dyn Read + Send>,
    reads: &mut dyn Reads,
    body: impl FnOnce(&mut dyn Read) -> T,
) -> Result<T, HandedBack> {
    // Handed over through a slot, so that a thread the host refuses leaves the
    // file where the calling thread can take it back.
    let handed = Mutex::new(Some((read, source)));
    let outcome = thread::scope(|scope| {
        let feeding = named(FEEDING).spawn_scoped(scope, || {
            shared.run(|| Feeder::new(scope, shared).feed(&handed));
            shared.fed();
        });
        if feeding.is_err() {
            return None;
        }
        let mut ordered = Ordered::new(shared, reads);
        Some(body(&mut ordered))
    });
    if let Some(panic) = lock::take(&shared.state).panic.take() {
        panic::resume_unwind(panic);
    }
    outcome.ok_or_else(|| {
        lock::take(&handed)
            .take()
            .expect("a thread that never ran took nothing")
    })
}

/// What the threads decoding one file share.
struct Shared {
    plan: Plan,
    state: Mutex<State>,
    /// Where the calling thread waits: for the turn at the front of the line,
    /// for a read of the file, and for a thread to go.
    turned: Condvar,
    /// Where the feeding thread waits: for room in the budget, and for the
    /// calling thread to see its reads.
    room: Condvar,
    /// Where the workers wait for a block.
    queued: Condvar,
}

/// What [`Shared`] keeps behind its lock.
#[derive(Default)]
struct State {
    /// The decoded stream not yet read, in the file's order.
    line: VecDeque<Turn>,
    /// How many turns have left the front of the line.
    taken: u64,
    /// The held blocks no worker has taken.
    jobs: VecDeque<Job>,
    /// How many workers wait for a block.
    idle: usize,
    /// What everything in flight is charged.
    charged: u64,
    /// The most that was ever charged.
    peak: u64,
    /// How much of the file's source has been read.
    read: u64,
    /// How many reads outside a block the calling thread has not seen.
    unseen: u32,
    /// Whether the feeding thread holds a block, whose reads the budget bounds.
    holding: bool,
    /// The failure the source's last read ended in, held for whoever settles
    /// the failure a decoder makes of it.
    failed: Option<io::Error>,
    /// Whether the feeding thread has gone.
    fed: bool,
    /// Whether the calling thread has gone, after which nothing is decoded.
    closed: bool,
    /// The first panic of a thread started here.
    panic: Option<Box<dyn Any + Send>>,
}

/// A place in the line.
enum Turn {
    /// A block a worker has yet to decode.
    Awaited,
    /// What the calling thread reads next.
    Ready(Outcome),
}

/// A stretch of the decoded stream, and what follows it.
struct Outcome {
    /// What was decoded.
    bytes: Vec<u8>,
    /// What it stays charged until it is read.
    charge: u64,
    /// What the stream goes on with.
    then: Then,
}

/// What follows a stretch of the decoded stream.
enum Then {
    /// The next turn.
    More,
    /// A failure, which ends the stream.
    Failed(io::Error),
    /// The end of the file.
    End,
}

/// A held block on its way to a worker.
struct Job {
    /// Its place in the line, counted from the file's first turn.
    turn: u64,
    held: Held,
    charge: u64,
}

impl Shared {
    fn new(plan: Plan) -> Shared {
        Shared {
            plan,
            state: Mutex::default(),
            turned: Condvar::new(),
            room: Condvar::new(),
            queued: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock::take(&self.state)
    }

    /// Runs `work`, a thread's whole work, and keeps a panic it ends in for
    /// the calling thread to raise, which stops waiting for what that thread
    /// would have done.
    fn run(&self, work: impl FnOnce()) {
        if let Err(panic) = panic::catch_unwind(AssertUnwindSafe(work)) {
            let mut state = self.state();
            state.panic.get_or_insert(panic);
            drop(state);
            self.close();
        }
    }

    /// Ends the decoding: nothing in the line is read, and every thread that
    /// waits is woken to find that out.
    fn close(&self) {
        let mut state = self.state();
        state.closed = true;
        state.line.clear();
        state.jobs.clear();
        drop(state);
        self.turned.notify_all();
        self.room.notify_all();
        self.queued.notify_all();
    }

    /// Records that the feeding thread has gone.
    fn fed(&self) {
        self.state().fed = true;
        self.turned.notify_all();
    }

    /// Charges `more` to the budget, waiting for room, where the feeding
    /// thread already holds `own` of what is charged. Answers whether the
    /// decoding goes on.
    ///
    /// It does not wait where nothing but its own is charged: no room can
    /// come, and a block's share is what keeps that within the budget.
    fn charge(&self, more: u64, own: u64) -> bool {
        let mut state = self.state();
        while !state.closed
            && state.charged > own
            && state.charged.saturating_add(more) > self.plan.budget
        {
            state = lock::wait(&self.room, state);
        }
        state.charged = state.charged.saturating_add(more);
        state.peak = state.peak.max(state.charged);
        !state.closed
    }

    /// Gives `charge` back to the budget.
    fn release(&self, charge: u64) {
        let mut state = self.state();
        state.charged = state.charged.saturating_sub(charge);
        drop(state);
        self.room.notify_all();
    }

    /// Says whether the feeding thread holds a block.
    fn hold(&self, holding: bool) {
        self.state().holding = holding;
    }

    /// Puts `outcome` at the end of the line.
    fn push(&self, outcome: Outcome) {
        let mut state = self.state();
        if !state.closed {
            state.line.push_back(Turn::Ready(outcome));
        }
        drop(state);
        self.turned.notify_all();
    }

    /// Fills the turn `turn` with what its block decoded to.
    fn fill(&self, turn: u64, outcome: Outcome) {
        let mut state = self.state();
        let at = turn
            .checked_sub(state.taken)
            .and_then(|at| usize::try_from(at).ok());
        // A closed line holds no turn.
        if let Some(place) = at.and_then(|at| state.line.get_mut(at)) {
            *place = Turn::Ready(outcome);
        }
        drop(state);
        self.turned.notify_all();
    }

    /// `err`, a failure of the framing or of a decoder on the feeding thread,
    /// as the failure it is: the source's own where the source's last read
    /// failed, and otherwise a refusal of the stream.
    fn settle(&self, err: io::Error) -> io::Error {
        match self.state().failed.take() {
            Some(failure) => failure,
            None => Refusal::mark(XZ_REFUSAL, err),
        }
    }
}

/// The file's source, as the feeding thread reads it: each read counted for
/// the calling thread to see, and a failure held aside.
struct Fed<'s> {
    source: Box<dyn Read + Send>,
    shared: &'s Shared,
}

impl Read for Fed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let shared = self.shared;
        let gone = || io::Error::other("the decoded stream is no longer read");
        let mut state = shared.state();
        while !state.closed && !state.holding && state.unseen >= UNSEEN {
            state = lock::wait(&shared.room, state);
        }
        if state.closed {
            return Err(gone());
        }
        drop(state);

        let read = self.source.read(buf);
        let mut state = shared.state();
        let answer = match read {
            Ok(read) => {
                state.read += read as u64;
                // A read into a held block is the budget's to bound.
                if !state.holding {
                    state.unseen = state.unseen.saturating_add(1);
                }
                Ok(read)
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => Err(err),
            // The decoder is told what kind of failure it met, and the failure
            // itself waits for whoever settles what the decoder makes of it.
            Err(err) => {
                let stand_in = io::Error::new(err.kind(), "the stream beneath the decoder failed");
                state.failed = Some(err);
                Err(stand_in)
            }
        };
        drop(state);
        shared.turned.notify_all();
        answer
    }
}

/// The feeding thread's work: the file's framing, and the workers it starts.
struct Feeder<'scope, 'env> {
    scope: &'scope Scope<'scope, 'env>,
    shared: &'env Shared,
    /// How many workers have started.
    started: usize,
    /// Whether the host refused a worker, after which no more are asked for.
    refused: bool,
    /// The buffer a block is read through on its way into memory.
    passed: Box<[u8]>,
}

impl<'scope, 'env> Feeder<'scope, 'env> {
    fn new(scope: &'scope Scope<'scope, 'env>, shared: &'env Shared) -> Feeder<'scope, 'env> {
        Feeder {
            scope,
            shared,
            started: 0,
            refused: false,
            passed: vec![0; GUARDED_READ].into_boxed_slice(),
        }
    }

    /// Reads the file `handed` holds to its end, or to what ends it early, and
    /// puts what it decodes to in the line.
    fn feed(mut self, handed: &Mutex<Option<HandedBack>>) {
        let Some((read, source)) = lock::take(handed).take() else {
            return;
        };
        let shared = self.shared;
        let file = Reread::new(read).chain(Fed { source, shared });
        let mut framing = Framing::new(shared.plan.unproductive, file);
        loop {
            shared.hold(false);
            let (stream, size_byte) = match framing.next_block() {
                Ok(Some(next)) => next,
                Ok(None) => return shared.push(Outcome::then(Then::End)),
                Err(err) => return self.fail(err),
            };
            shared.hold(true);
            let block = match Block::new(framing, stream, size_byte) {
                Ok(block) => block,
                Err(err) => return self.fail(err),
            };
            framing = match self.block(block) {
                Some(framing) => framing,
                None => return,
            };
        }
    }

    /// Ends the stream with `err`, a failure of the framing.
    fn fail(&self, err: io::Error) {
        let failure = self.shared.settle(err);
        self.shared.push(Outcome::then(Then::Failed(failure)));
    }

    /// Reads `block` into memory and hands it to a worker, or decodes it here
    /// where it costs more than a block's share. Answers the file past it, or
    /// `None` where the stream ends at it.
    fn block<R: Read>(&mut self, mut block: Block<R>) -> Option<Framing<R>> {
        let shared = self.shared;
        let dictionary = block.dictionary();
        let mut bytes = Vec::new();
        let mut charged = 0;
        // What ended the reading before the block did.
        let mut then = None;
        loop {
            // A chunk's sizes are charged as its header is staged, which is
            // before its data is read.
            let cost = block.cost(dictionary);
            if cost > shared.plan.share() {
                return self.stream(block, bytes, charged);
            }
            if !shared.charge(cost - charged, charged) {
                return None;
            }
            charged = cost;
            if block.handed_over() {
                break;
            }
            match block.read(&mut self.passed) {
                Ok(read) => bytes.extend_from_slice(&self.passed[..read]),
                Err(err) => {
                    then = Some(shared.settle(err));
                    break;
                }
            }
        }
        let whole = then.is_none() && block.closed();
        self.dispatch(
            Held {
                bytes,
                decodes_to: block.decoded,
                then,
                whole,
            },
            charged,
        );
        if !whole {
            // The block's decoder ends the stream, with what it makes of a
            // block that stops short.
            return None;
        }
        match block.finish() {
            Ok(framing) => Some(framing),
            Err(err) => {
                self.fail(err);
                None
            }
        }
    }

    /// Hands `held` to a worker, starting one where none is free and the plan
    /// allows another.
    fn dispatch(&mut self, held: Held, charge: u64) {
        let shared = self.shared;
        let free = {
            let state = shared.state();
            state.idle > state.jobs.len()
        };
        if !free && !self.refused && self.started < shared.plan.workers {
            let worker =
                named(WORKER).spawn_scoped(self.scope, move || shared.run(|| work(shared)));
            match worker {
                Ok(_) => self.started += 1,
                Err(_) => self.refused = true,
            }
        }

        let mut state = shared.state();
        if state.closed {
            return;
        }
        let turn = state.taken + state.line.len() as u64;
        state.line.push_back(Turn::Awaited);
        if self.started > 0 {
            state.jobs.push_back(Job { turn, held, charge });
            drop(state);
            shared.queued.notify_one();
        } else {
            // The host started no worker, so the block is decoded here.
            drop(state);
            shared.fill(turn, held.decode(charge));
        }
    }

    /// Decodes `block` here, a piece at a time, where `held` is what was read
    /// of it before it was found to cost more than a block's share, and
    /// `charged` what it was charged until then. Answers the file past it, or
    /// `None` where the stream ends at it.
    fn stream<R: Read>(
        &mut self,
        block: Block<R>,
        held: Vec<u8>,
        charged: u64,
    ) -> Option<Framing<R>> {
        let shared = self.shared;
        // What is held of the block stays charged, and the rest of what it
        // was charged, for what it was not going to cost here, is given back.
        let own = (held.len() as u64).min(charged);
        shared.release(charged - own);
        let source = Reread::new(held).chain(block);
        let mut decoder = lzma_rust2::XzReader::new_mem_limit(source, false, MAX_LZMA_MEMORY_KB);
        loop {
            let mut piece = Vec::new();
            match read_piece(&mut decoder, &mut piece) {
                Ok(0) => break,
                Ok(read) => {
                    let charge = read as u64;
                    if !shared.charge(charge, own) {
                        return None;
                    }
                    shared.push(Outcome {
                        bytes: piece,
                        charge,
                        then: Then::More,
                    });
                }
                Err(err) => {
                    self.fail(refused_memory("xz", err));
                    return None;
                }
            }
        }
        shared.release(own);
        let (_, block) = decoder.into_inner().into_inner();
        match block.finish() {
            Ok(framing) => Some(framing),
            Err(err) => {
                self.fail(err);
                None
            }
        }
    }
}

/// A worker's work: the held blocks, one after another, until the calling
/// thread has gone.
fn work(shared: &Shared) {
    loop {
        let job = {
            let mut state = shared.state();
            loop {
                if state.closed {
                    return;
                }
                if let Some(job) = state.jobs.pop_front() {
                    break job;
                }
                state.idle += 1;
                state = lock::wait(&shared.queued, state);
                state.idle -= 1;
            }
        };
        shared.fill(job.turn, job.held.decode(job.charge));
    }
}

/// Appends to `piece` what one read of `decoder` gives, of the size every
/// block is read in ([`GUARDED_READ`]), and answers how much that was.
///
/// One size for every read of a block, whichever thread makes it: `lzma-rust2`
/// gives up what a read had decoded where the read fails, so two sizes would
/// put two different amounts of a damaged block in front of its failure.
fn read_piece(decoder: &mut impl Read, piece: &mut Vec<u8>) -> io::Result<usize> {
    let start = piece.len();
    piece.resize(start + GUARDED_READ, 0);
    let read = loop {
        match decoder.read(&mut piece[start..]) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            read => break read,
        }
    };
    piece.truncate(start + *read.as_ref().unwrap_or(&0));
    read
}

/// A block held in memory, as the stream its decoder reads: the stream's
/// header, the block as far as the file held it, and what closes it where the
/// file held it whole.
struct Held {
    bytes: Vec<u8>,
    /// What the block's chunk headers say it decodes to.
    decodes_to: u64,
    /// The failure that ended the reading of the block, which its decoder
    /// meets where the bytes end, as it met it on one thread.
    then: Option<io::Error>,
    /// Whether the block was read to its end and closed.
    whole: bool,
}

impl Held {
    /// Decodes the block: what it decodes to, and the failure it ends in
    /// where it does not decode whole, which ends the stream.
    fn decode(self, charge: u64) -> Outcome {
        /// The held bytes, and then the failure that followed them.
        struct Ending<'h> {
            left: &'h [u8],
            then: Option<io::Error>,
            /// Whether the decoder read as far as the failure.
            met: bool,
        }

        impl Read for Ending<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.left.is_empty()
                    && let Some(failure) = &self.then
                {
                    self.met = true;
                    return Err(io::Error::new(
                        failure.kind(),
                        "the stream beneath the decoder failed",
                    ));
                }
                self.left.read(buf)
            }
        }

        let mut source = Ending {
            left: &self.bytes,
            then: self.then,
            met: false,
        };
        // The headers were charged for what they say, so this is within the
        // block's share whatever they say. A read is made into room past what
        // has been decoded, the last one too, which finds nothing: without
        // that room the last read would move the whole block to make it.
        let room = usize::try_from(self.decodes_to).unwrap_or(0);
        let mut bytes = Vec::with_capacity(room.saturating_add(GUARDED_READ));
        let mut decoder =
            lzma_rust2::XzReader::new_mem_limit(&mut source, false, MAX_LZMA_MEMORY_KB);
        let ended = loop {
            match read_piece(&mut decoder, &mut bytes) {
                Ok(0) => break Ok(()),
                Ok(_) => {}
                Err(err) => break Err(err),
            }
        };
        drop(decoder);
        let failure = match ended {
            // The decoder's failure is what it made of the one it was handed.
            Err(_) if source.met => source.then,
            Err(err) => Some(Refusal::mark(XZ_REFUSAL, refused_memory("xz", err))),
            Ok(()) if self.whole && source.left.is_empty() => None,
            // The decoder ends a stream only at its footer, which a block
            // that was not read whole has none of.
            Ok(()) => Some(Refusal::mark(XZ_REFUSAL, left_early())),
        };
        Outcome {
            bytes,
            charge,
            then: failure.map_or(Then::More, Then::Failed),
        }
    }
}

impl Outcome {
    /// No bytes, and then `then`.
    fn then(then: Then) -> Outcome {
        Outcome {
            bytes: Vec::new(),
            charge: 0,
            then,
        }
    }
}

/// The decoded stream, as the calling thread reads it: the line's turns, in
/// order.
struct Ordered<'s, 'r> {
    shared: &'s Shared,
    reads: &'r mut dyn Reads,
    /// How much of the source the caller has been told was read.
    seen: u64,
    /// The turn being read.
    bytes: Vec<u8>,
    /// How much of it is read.
    at: usize,
    /// What it is charged.
    charge: u64,
    /// What follows it.
    then: Then,
    /// Whether the stream has failed, after which every read does.
    failed: bool,
}

impl<'s, 'r> Ordered<'s, 'r> {
    fn new(shared: &'s Shared, reads: &'r mut dyn Reads) -> Ordered<'s, 'r> {
        Ordered {
            shared,
            reads,
            seen: 0,
            bytes: Vec::new(),
            at: 0,
            charge: 0,
            then: Then::More,
            failed: false,
        }
    }

    /// Takes the turn at the front of the line, waiting for it, and asking the
    /// caller first and again whenever the file was read while it waits.
    fn take(&mut self) -> io::Result<Outcome> {
        let shared = self.shared;
        loop {
            let read = {
                let mut state = shared.state();
                state.unseen = 0;
                state.read
            };
            shared.room.notify_all();
            if read != self.seen {
                self.reads.after(read - self.seen);
                self.seen = read;
            }
            self.reads.before()?;

            let mut state = shared.state();
            loop {
                // Before a turn is taken, so that the caller has been told of
                // every read made by then: the file's end is a turn too, and
                // nothing is asked for after it.
                if state.read != self.seen {
                    break;
                }
                if let Some(Turn::Ready(_)) = state.line.front() {
                    state.taken += 1;
                    let Some(Turn::Ready(outcome)) = state.line.pop_front() else {
                        unreachable!("the front of the line was just seen ready");
                    };
                    return Ok(outcome);
                }
                if state.panic.is_some() {
                    return Err(io::Error::other("a thread decoding the xz stream panicked"));
                }
                // The end of the file is a turn. A line that empties behind a
                // feeding thread that has gone never reached it.
                if state.fed && state.line.is_empty() {
                    return Err(io::Error::other(
                        "the thread reading the xz stream ended before the stream did",
                    ));
                }
                state = lock::wait(&shared.turned, state);
            }
        }
    }
}

impl Read for Ordered<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(Refusal::mark(
                XZ_REFUSAL,
                io::Error::other("the stream ended at an earlier failure"),
            ));
        }
        loop {
            if self.at < self.bytes.len() {
                let count = buf.len().min(self.bytes.len() - self.at);
                buf[..count].copy_from_slice(&self.bytes[self.at..self.at + count]);
                self.at += count;
                return Ok(count);
            }
            // The turn is read: its memory goes, and its charge with it.
            self.bytes = Vec::new();
            self.at = 0;
            if self.charge > 0 {
                self.shared.release(std::mem::take(&mut self.charge));
            }
            match std::mem::replace(&mut self.then, Then::More) {
                Then::More => {}
                Then::End => {
                    self.then = Then::End;
                    return Ok(0);
                }
                Then::Failed(failure) => {
                    self.failed = true;
                    return Err(failure);
                }
            }
            let outcome = match self.take() {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.failed = true;
                    return Err(err);
                }
            };
            self.bytes = outcome.bytes;
            self.charge = outcome.charge;
            self.then = outcome.then;
        }
    }
}

impl Drop for Ordered<'_, '_> {
    /// The calling thread goes, and the others with it.
    fn drop(&mut self) {
        self.shared.close();
    }
}

/// A caller with nothing to say about a read, for a test and a fuzz target.
#[cfg(any(test, fuzzing))]
struct Unasked;

#[cfg(any(test, fuzzing))]
impl Reads for Unasked {
    fn before(&mut self) -> io::Result<()> {
        Ok(())
    }

    fn after(&mut self, _: u64) {}
}

/// How many plans [`exercise`] decodes by.
#[cfg(any(test, fuzzing))]
pub(super) const EXERCISED: usize = 3;

/// Decodes `bytes` on other threads and answers what `outcome` made of the
/// decoded stream, or `None` where the host starts no thread.
///
/// `plan` picks one of [`EXERCISED`] plans: one that holds every block a test
/// writes, one that holds only the smallest of them and no more than four at
/// once, and one that holds none, so that the feeding thread decodes them
/// all.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise<T>(
    bytes: &[u8],
    plan: usize,
    outcome: impl FnOnce(&mut dyn Read) -> T,
) -> Option<T> {
    use super::HELD_OVERHEAD;

    let (workers, budget) = [
        (2, MAX_BUDGET),
        (MAX_WORKERS, 4 * (HELD_OVERHEAD + 1024)),
        (3, 2 * HELD_OVERHEAD),
    ][plan % EXERCISED];
    let plan = Plan {
        workers,
        budget,
        unproductive: MAX_UNPRODUCTIVE,
    };
    let source = Box::new(io::Cursor::new(bytes.to_vec()));
    decode(Vec::new(), source, plan, &mut Unasked, outcome).ok()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use ferroday_cage_testkit::compress::xz_blocks;
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::provision::compress::XZ_CHUNK;
    use crate::provision::compress::tests::{empty_xz_block, unchecked_xz_header};
    use crate::provision::compress::xz::HELD_OVERHEAD;

    /// Far longer than anything here waits for.
    const PATIENCE: Duration = Duration::from_secs(60);

    /// `len` bytes that do not compress, so a block's size in the file is
    /// near what it decodes to, and `seed` tells one run of them from another.
    fn noise(seed: u32, len: usize) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect()
    }

    /// Runs `test` on a thread of its own, and fails where it has not ended
    /// within [`PATIENCE`]. A decoding that waits for what never comes then
    /// fails its test, where it would hold the whole run.
    fn bounded(test: impl FnOnce() + Send + 'static) {
        let running = std::thread::spawn(test);
        ferroday_cage_testkit::wait::until(PATIENCE, "the test ends", || running.is_finished());
        if let Err(panic) = running.join() {
            panic::resume_unwind(panic);
        }
    }

    fn plan(workers: usize, budget: u64) -> Plan {
        Plan {
            workers,
            budget,
            unproductive: MAX_UNPRODUCTIVE,
        }
    }

    fn read_all(decoded: &mut dyn Read) -> io::Result<Vec<u8>> {
        let mut read = Vec::new();
        decoded.read_to_end(&mut read)?;
        Ok(read)
    }

    /// `file`, decoded on other threads by `plan`.
    fn decoded(file: &[u8], plan: Plan) -> io::Result<Vec<u8>> {
        let source = Box::new(io::Cursor::new(file.to_vec()));
        decode(Vec::new(), source, plan, &mut Unasked, read_all)
            .unwrap_or_else(|_| panic!("the host starts a thread"))
    }

    /// What `decoded` gives, read as an archive is, a buffer of
    /// [`GUARDED_READ`] at a time, and the failure it ends in where it does
    /// not end.
    fn as_an_archive_reads(decoded: &mut dyn Read) -> (Vec<u8>, Option<io::Error>) {
        use std::io::BufRead as _;

        let mut decoded = io::BufReader::with_capacity(GUARDED_READ, decoded);
        let mut read = Vec::new();
        loop {
            match decoded.fill_buf() {
                Ok([]) => return (read, None),
                Ok(filled) => {
                    read.extend_from_slice(filled);
                    let filled = filled.len();
                    decoded.consume(filled);
                }
                Err(err) => return (read, Some(err)),
            }
        }
    }

    /// The reason `err`, a refusal of the stream, gives.
    fn refusal(err: io::Error) -> String {
        Refusal::of(err)
            .unwrap_or_else(|err| panic!("{err} is unmarked"))
            .into_cause()
            .to_string()
    }

    /// A source that counts what is read of it.
    struct Counted<R> {
        inner: R,
        read: Arc<AtomicU64>,
    }

    impl<R: Read> Read for Counted<R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let read = self.inner.read(buf)?;
            self.read.fetch_add(read as u64, Ordering::SeqCst);
            Ok(read)
        }
    }

    /// A caller that stops the run once its source has been read `at` bytes.
    struct StopsAt {
        read: Arc<AtomicU64>,
        at: u64,
    }

    impl Reads for StopsAt {
        fn before(&mut self) -> io::Result<()> {
            if self.read.load(Ordering::SeqCst) >= self.at {
                return Err(io::Error::other("the caller stopped the run"));
            }
            Ok(())
        }

        fn after(&mut self, _: u64) {}
    }

    #[test]
    fn blocks_are_read_in_the_files_order_however_many_decode_at_once() {
        bounded(|| {
            // Sixty-four blocks, which finish in whatever order their workers do.
            let payload = noise(1, 1 << 20);
            let file = xz_blocks(&payload, 16 * 1024);
            for workers in [2, 3, MAX_WORKERS] {
                let shared = Shared::new(plan(workers, MAX_BUDGET));
                let source = Box::new(io::Cursor::new(file.clone()));
                let read = decode_through(&shared, Vec::new(), source, &mut Unasked, read_all)
                    .unwrap_or_else(|_| panic!("the host starts a thread"))
                    .expect("the file decodes");
                assert!(read == payload, "{workers} workers");
                // A turn for each block, and one for the file's end.
                assert_eq!(shared.state().taken, 65, "{workers} workers");
            }
            assert!(decoded(&file, plan(2, MAX_BUDGET)).expect("the file decodes") == payload);

            // What was read of the file before the threads started is read again
            // in front of the rest.
            let (front, rest) = file.split_at(100_000);
            let read = decode(
                front.to_vec(),
                Box::new(io::Cursor::new(rest.to_vec())),
                plan(4, MAX_BUDGET),
                &mut Unasked,
                read_all,
            )
            .unwrap_or_else(|_| panic!("the host starts a thread"))
            .expect("the file decodes");
            assert!(read == payload);
        });
    }

    #[test]
    fn a_caller_is_told_of_every_byte_read_of_the_source() {
        bounded(|| {
            /// Counts what it is told was read.
            struct Told(u64);

            impl Reads for Told {
                fn before(&mut self) -> io::Result<()> {
                    Ok(())
                }

                fn after(&mut self, count: u64) {
                    self.0 += count;
                }
            }

            let file = xz_blocks(&noise(2, 256 * 1024), 16 * 1024);
            let (front, rest) = file.split_at(5000);
            let mut told = Told(0);
            let source = Box::new(io::Cursor::new(rest.to_vec()));
            decode(
                front.to_vec(),
                source,
                plan(4, MAX_BUDGET),
                &mut told,
                read_all,
            )
            .unwrap_or_else(|_| panic!("the host starts a thread"))
            .expect("the file decodes");
            // What was read before the threads started is the caller's own count.
            assert_eq!(told.0, rest.len() as u64);
        });
    }

    #[test]
    fn a_caller_is_told_of_reads_that_come_with_the_files_end() {
        bounded(|| {
            /// A caller during whose answer the file's last bytes are read
            /// and its end is put in the line, as the feeding thread does
            /// both while the calling thread is elsewhere.
            struct AsTheFileEnds<'s> {
                shared: &'s Shared,
                told: u64,
            }

            impl Reads for AsTheFileEnds<'_> {
                fn before(&mut self) -> io::Result<()> {
                    let mut state = self.shared.state();
                    if state.read == 100 {
                        state.read += 12;
                        state.line.push_back(Turn::Ready(Outcome::then(Then::End)));
                    }
                    Ok(())
                }

                fn after(&mut self, count: u64) {
                    self.told += count;
                }
            }

            // The end is ready as soon as the calling thread looks, and the
            // read that came with it is still one the caller is told of: the
            // count it reports last is the length of what was read.
            let shared = Shared::new(plan(2, MAX_BUDGET));
            shared.state().read = 100;
            let mut caller = AsTheFileEnds {
                shared: &shared,
                told: 0,
            };
            let mut ordered = Ordered::new(&shared, &mut caller);
            assert_eq!(ordered.read(&mut [0; 8]).expect("the stream ends"), 0);
            drop(ordered);
            assert_eq!(caller.told, 112);
        });
    }

    #[test]
    fn what_is_in_flight_stays_within_the_budget() {
        bounded(|| {
            // Far more blocks than the budget holds at once, each within a
            // block's share of it.
            let payload = noise(3, 4 << 20);
            let file = xz_blocks(&payload, 16 * 1024);
            let budget = 2 << 20;
            let shared = Shared::new(plan(MAX_WORKERS, budget));
            let source = Box::new(io::Cursor::new(file));
            let read = decode_through(&shared, Vec::new(), source, &mut Unasked, |decoded| {
                // Nothing is read until the feeding thread has filled the budget
                // and waits for room nobody gives it.
                ferroday_cage_testkit::wait::until(PATIENCE, "the budget fills", || {
                    budget - shared.state().charged < shared.plan.share()
                });
                read_all(decoded)
            })
            .unwrap_or_else(|_| panic!("the host starts a thread"))
            .expect("the file decodes");
            assert!(read == payload);
            let state = shared.state();
            assert!(state.peak <= budget, "{} was charged", state.peak);
            assert_eq!(state.charged, 0, "everything read is given back");
        });
    }

    #[test]
    fn a_block_over_its_share_is_decoded_a_piece_at_a_time_among_blocks_that_are_held() {
        bounded(|| {
            // A stream of small blocks, one of a single block that would cost
            // several times the whole budget to hold, and small blocks again.
            let small = noise(4, 64 * 1024);
            let large = noise(5, 3 << 20);
            let file = [
                xz_blocks(&small, 16 * 1024),
                xz_blocks(&large, 4 << 20),
                xz_blocks(&small, 16 * 1024),
            ]
            .concat();
            let budget = 1 << 20;
            let shared = Shared::new(plan(4, budget));
            let source = Box::new(io::Cursor::new(file));
            let read = decode_through(&shared, Vec::new(), source, &mut Unasked, read_all)
                .unwrap_or_else(|_| panic!("the host starts a thread"))
                .expect("the file decodes");
            assert!(read == [&small[..], &large, &small].concat());
            let state = shared.state();
            assert!(state.peak <= budget, "{} was charged", state.peak);
            assert_eq!(state.charged, 0, "everything read is given back");
        });
    }

    #[test]
    fn a_plan_is_made_only_where_threads_and_memory_allow_one() {
        bounded(|| {
            assert!(Plan::within(1, MAX_BUDGET).is_none(), "one worker");
            assert!(Plan::within(4, MIN_BUDGET - 1).is_none(), "no memory");
            let plan = Plan::within(64, MAX_BUDGET).expect("a plan");
            assert_eq!(plan.workers, MAX_WORKERS);
            assert_eq!(plan.share(), MAX_BUDGET / 4);
            // A block of no bytes costs what no plan's share is under.
            assert!(Plan::within(2, MIN_BUDGET).expect("a plan").share() >= HELD_OVERHEAD);
        });
    }

    #[test]
    fn blocks_of_no_bytes_meet_the_bound_on_what_decodes_to_nothing() {
        bounded(|| {
            /// `head`, then `unit` over and over, to `total` bytes.
            struct Repeating {
                head: Vec<u8>,
                unit: Vec<u8>,
                total: usize,
                served: usize,
            }

            impl Read for Repeating {
                fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                    let read = buf.len().min(self.total - self.served);
                    for (offset, slot) in buf[..read].iter_mut().enumerate() {
                        let at = self.served + offset;
                        *slot = match self.head.get(at) {
                            Some(byte) => *byte,
                            None => self.unit[(at - self.head.len()) % self.unit.len()],
                        };
                    }
                    self.served += read;
                    Ok(read)
                }
            }

            // Each block is held and handed to a worker, and none of them is
            // counted apart from the rest: the bound is on the file.
            const BOUND: u64 = 64 * 1024;
            let served = Arc::new(AtomicU64::new(0));
            let source = Counted {
                inner: Repeating {
                    head: unchecked_xz_header(),
                    unit: empty_xz_block(),
                    total: 64 * BOUND as usize,
                    served: 0,
                },
                read: Arc::clone(&served),
            };
            let plan = Plan {
                unproductive: BOUND,
                ..plan(4, MAX_BUDGET)
            };
            let err = decode(Vec::new(), Box::new(source), plan, &mut Unasked, read_all)
                .unwrap_or_else(|_| panic!("the host starts a thread"))
                .expect_err("the file is refused");
            let reason = refusal(err);
            assert!(reason.contains("decode to nothing"), "{reason}");
            // The bound, and what the buffer read ahead of the framing.
            let served = served.load(Ordering::SeqCst);
            assert!(
                served <= BOUND + 2 * XZ_CHUNK as u64,
                "{served} bytes were read"
            );
        });
    }

    #[test]
    fn a_caller_that_stops_the_run_stops_a_file_that_decodes_to_nothing_more() {
        bounded(|| {
            // Blocks, and then padding without end, which is outside any block:
            // nothing bounds the reading of it but the calling thread's seeing it.
            let file = xz_blocks(&noise(6, 256 * 1024), 16 * 1024);
            let at = file.len() as u64 + (1 << 20);
            let read = Arc::new(AtomicU64::new(0));
            let source = Counted {
                inner: io::Cursor::new(file).chain(io::repeat(0).take(64 << 20)),
                read: Arc::clone(&read),
            };
            let mut caller = StopsAt {
                read: Arc::clone(&read),
                at,
            };
            let err = decode(
                Vec::new(),
                Box::new(source),
                plan(4, MAX_BUDGET),
                &mut caller,
                read_all,
            )
            .unwrap_or_else(|_| panic!("the host starts a thread"))
            .expect_err("the run is stopped");
            assert_eq!(err.to_string(), "the caller stopped the run");
            let read = read.load(Ordering::SeqCst);
            let most = at + (u64::from(UNSEEN) + 2) * XZ_CHUNK as u64;
            assert!(read < most, "{read} bytes were read");
        });
    }

    #[test]
    fn a_caller_that_stops_the_run_is_heard_while_a_block_is_awaited() {
        bounded(|| {
            /// A file that is read to `until` and no further before it is opened.
            struct Gated {
                file: io::Cursor<Vec<u8>>,
                until: u64,
                open: Arc<(Mutex<bool>, Condvar)>,
            }

            impl Read for Gated {
                fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                    let left = self.until.saturating_sub(self.file.position());
                    if left == 0 {
                        let (open, opened) = &*self.open;
                        let mut open = lock::take(open);
                        while !*open {
                            open = lock::wait(opened, open);
                        }
                        return self.file.read(buf);
                    }
                    let most = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
                    self.file.read(&mut buf[..most])
                }
            }

            // The file stops inside its first block, so the calling thread waits
            // for a block that does not come. The reads so far reach it, and it
            // asks its caller, who has seen enough.
            let file = xz_blocks(&noise(7, 64 * 1024), 16 * 1024);
            let open = Arc::new((Mutex::new(false), Condvar::new()));
            let read = Arc::new(AtomicU64::new(0));
            let source = Counted {
                inner: Gated {
                    file: io::Cursor::new(file),
                    until: 2000,
                    open: Arc::clone(&open),
                },
                read: Arc::clone(&read),
            };
            let mut caller = StopsAt {
                read: Arc::clone(&read),
                at: 2000,
            };
            let err = decode(
                Vec::new(),
                Box::new(source),
                plan(4, MAX_BUDGET),
                &mut caller,
                |decoded| {
                    let read = read_all(decoded);
                    // The feeding thread is inside a read of the file, and
                    // returns once the read does.
                    *lock::take(&open.0) = true;
                    open.1.notify_all();
                    read
                },
            )
            .unwrap_or_else(|_| panic!("the host starts a thread"))
            .expect_err("the run is stopped");
            assert_eq!(err.to_string(), "the caller stopped the run");
        });
    }

    #[test]
    fn a_source_that_fails_gives_what_one_thread_gives_before_its_own_failure() {
        bounded(|| {
            /// `bytes`, and then a failure as a reset connection gives one.
            struct Reset(io::Cursor<Vec<u8>>);

            impl Read for Reset {
                fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                    match self.0.read(buf)? {
                        0 => Err(io::ErrorKind::ConnectionReset.into()),
                        read => Ok(read),
                    }
                }
            }

            /// What `decoded` gives before its source fails, and the failure.
            fn outcome(decoded: &mut dyn Read) -> (Vec<u8>, io::Error) {
                let (read, failure) = as_an_archive_reads(decoded);
                (read, failure.expect("the source fails"))
            }

            // The file is cut inside a header, a block, the index and the footer,
            // and at the boundaries between them. Wherever the source fails, the
            // blocks before the failure are read, then what its own block had
            // decoded, and then the source's failure as the source gave it.
            let file = xz_blocks(&noise(9, 96 * 1024), 16 * 1024);
            for cut in (997..file.len()).step_by(997).chain([file.len()]) {
                let reset = || Reset(io::Cursor::new(file[..cut].to_vec()));
                let (_, mut on_one) =
                    crate::provision::compress::decoder(reset()).expect("the head reads");
                let (expected, failure) = outcome(&mut on_one);
                assert_eq!(failure.kind(), io::ErrorKind::ConnectionReset, "{cut}");
                for budget in [MAX_BUDGET, 2 * HELD_OVERHEAD] {
                    let (read, err) = decode(
                        Vec::new(),
                        Box::new(reset()),
                        plan(3, budget),
                        &mut Unasked,
                        outcome,
                    )
                    .unwrap_or_else(|_| panic!("the host starts a thread"));
                    assert!(
                        read == expected,
                        "cut at {cut}, within {budget}: {} bytes and not {}, then {err:?}",
                        read.len(),
                        expected.len(),
                    );
                    assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "{cut}");
                    assert!(
                        Refusal::of(err).is_err(),
                        "{cut}: the failure is the source's"
                    );
                }
            }
        });
    }

    #[test]
    fn a_block_of_several_reads_gives_what_one_thread_gives_before_it_fails() {
        bounded(|| {
            // One block that decodes in four reads, damaged at places through it.
            // The decoder gives up what a read had decoded where the read fails,
            // so how much comes before the failure follows from where the reads
            // fall, and they fall alike on every thread.
            let payload: Vec<u8> = (0..60 * 1024u32).flat_map(u32::to_le_bytes).collect();
            let file = xz_blocks(&payload, 1 << 20);
            let mut refused = 0;
            for at in (file.len() / 16..file.len()).step_by(file.len() / 16) {
                let mut damaged = file.clone();
                damaged[at] ^= 0x10;
                let (_, mut on_one) =
                    crate::provision::compress::decoder(&damaged[..]).expect("the head reads");
                let (expected, failure) = as_an_archive_reads(&mut on_one);
                let failure = failure.map(refusal);
                refused += usize::from(failure.is_some());
                for budget in [MAX_BUDGET, 2 * HELD_OVERHEAD] {
                    let source = Box::new(io::Cursor::new(damaged.clone()));
                    let (read, err) = decode(
                        Vec::new(),
                        source,
                        plan(3, budget),
                        &mut Unasked,
                        |decoded| as_an_archive_reads(decoded),
                    )
                    .unwrap_or_else(|_| panic!("the host starts a thread"));
                    assert!(
                        read == expected,
                        "damaged at {at}, within {budget}: {} bytes and not {}",
                        read.len(),
                        expected.len(),
                    );
                    assert_eq!(
                        err.map(refusal),
                        failure,
                        "damaged at {at}, within {budget}"
                    );
                }
            }
            assert!(refused >= 12, "{refused} of the damaged files were refused");
        });
    }

    #[test]
    fn a_held_block_its_decoder_did_not_read_whole_is_refused() {
        bounded(|| {
            // A whole block, held, is a stream of its own, as this one-block file
            // is. The decoder ends a stream at its footer and nowhere else, which
            // is what holds a block to having been read to its end.
            let stream = xz_blocks(b"one block", 4096);
            let decode = |bytes: Vec<u8>, whole| {
                let held = Held {
                    bytes,
                    decodes_to: 9,
                    then: None,
                    whole,
                };
                held.decode(0)
            };
            let decoded = decode(stream.clone(), true);
            assert_eq!(decoded.bytes, b"one block");
            assert!(matches!(decoded.then, Then::More));

            // A block that was not read whole is not one, whatever its decoder
            // made of it, and neither is one whose decoder left bytes unread.
            let longer = [&stream[..], b"and more"].concat();
            for (bytes, whole) in [(stream, false), (longer, true)] {
                let decoded = decode(bytes, whole);
                assert_eq!(decoded.bytes, b"one block");
                let Then::Failed(err) = decoded.then else {
                    panic!("the block passed for whole");
                };
                assert_eq!(refusal(err), "an xz block was left before its end");
            }
        });
    }

    #[test]
    fn outside_a_block_the_file_is_read_no_further_than_the_calling_thread_has_seen() {
        bounded(|| {
            // Blocks, and then padding without end. Nobody reads the decoded
            // stream, so the calling thread sees no read: the blocks are held
            // within the budget, and the padding is read a few times and no more.
            let file = xz_blocks(&noise(10, 64 * 1024), 16 * 1024);
            let blocks = file.len() as u64;
            let read = Arc::new(AtomicU64::new(0));
            let source = Counted {
                inner: io::Cursor::new(file).chain(io::repeat(0).take(64 << 20)),
                read: Arc::clone(&read),
            };
            let shared = Shared::new(plan(4, MAX_BUDGET));
            decode_through(&shared, Vec::new(), Box::new(source), &mut Unasked, |_| {
                ferroday_cage_testkit::wait::until(PATIENCE, "the reading waits", || {
                    shared.state().unseen >= UNSEEN
                });
                let stopped = read.load(Ordering::SeqCst);
                let read_on =
                    ferroday_cage_testkit::wait::within(Duration::from_millis(200), || {
                        read.load(Ordering::SeqCst) != stopped
                    });
                assert!(!read_on, "the file was read on, unseen");
                let most = blocks + (u64::from(UNSEEN) + 1) * XZ_CHUNK as u64;
                assert!(stopped <= most, "{stopped} bytes were read");
            })
            .unwrap_or_else(|_| panic!("the host starts a thread"));
        });
    }

    #[test]
    fn a_panic_on_another_thread_is_raised_on_the_calling_thread() {
        bounded(|| {
            struct Panics;

            impl Read for Panics {
                fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                    panic!("the source panicked");
                }
            }

            let raised = panic::catch_unwind(AssertUnwindSafe(|| {
                let _ = decode(
                    Vec::new(),
                    Box::new(Panics),
                    plan(2, MAX_BUDGET),
                    &mut Unasked,
                    read_all,
                );
            }))
            .expect_err("the panic is raised again");
            assert_eq!(
                raised.downcast_ref::<&str>(),
                Some(&"the source panicked"),
                "the panic keeps its own message",
            );
        });
    }

    #[test]
    fn a_line_its_feeding_thread_left_unended_is_a_failure_and_no_short_stream() {
        bounded(|| {
            // The file's end is a turn of its own. A feeding thread that goes
            // without taking it leaves a stream that fails, where one read as
            // ended would pass for a short archive.
            let shared = Shared::new(plan(2, MAX_BUDGET));
            shared.push(Outcome {
                bytes: b"decoded".to_vec(),
                charge: 0,
                then: Then::More,
            });
            shared.fed();
            let mut caller = Unasked;
            let mut ordered = Ordered::new(&shared, &mut caller);
            let mut read = Vec::new();
            let err = ordered
                .read_to_end(&mut read)
                .expect_err("the stream does not end");
            assert_eq!(read, b"decoded");
            assert!(
                err.to_string().contains("ended before the stream did"),
                "{err}"
            );
            // And it stays failed.
            assert!(ordered.read(&mut [0; 8]).is_err());
        });
    }

    /// Set in a process whose task limit refuses it a thread, to the
    /// directory the test leaves its marker in.
    const TASK_LIMITED: &str = "FERRODAY_CAGE_TEST_XZ_TASK_LIMIT";

    #[test]
    fn a_file_the_host_starts_no_thread_for_is_handed_back_and_still_extracts() {
        bounded(|| {
            use crate::provision::{Tarball, ensure};

            // A task limit refuses a new thread with `EAGAIN`. Decoding ahead is
            // an optimization, so the archive is decoded on the calling thread
            // instead. The limit counts every task the user runs, so it is
            // lowered in a child process of its own.
            if let Some(dir) = std::env::var_os(TASK_LIMITED) {
                let dir = std::path::PathBuf::from(dir);
                let limit = rustix::process::Rlimit {
                    current: Some(1),
                    maximum: Some(1),
                };
                rustix::process::setrlimit(rustix::process::Resource::Nproc, limit)
                    .expect("the task limit lowers");
                if std::thread::Builder::new().spawn(|| ()).is_ok() {
                    ferroday_cage_testkit::require::premise_unmet(
                        "the task limit does not hold this caller, as it does not hold root",
                    );
                    std::fs::write(dir.join("unheld"), b"").expect("the marker is written");
                    return;
                }

                let file = std::fs::read(dir.join("archive.tar.xz")).expect("the archive");
                let (front, rest) = file.split_at(1000);
                let source = Box::new(io::Cursor::new(rest.to_vec()));
                let handed_back = decode(
                    front.to_vec(),
                    source,
                    plan(4, MAX_BUDGET),
                    &mut Unasked,
                    |_| (),
                );
                let Err((read, mut source)) = handed_back else {
                    panic!("a thread started");
                };
                let mut rest_read = Vec::new();
                source.read_to_end(&mut rest_read).expect("the rest reads");
                assert!(
                    read == front && rest_read == rest,
                    "the file comes back whole"
                );

                let mut tarball = Tarball::new(dir.join("archive.tar.xz")).concurrency(4);
                ensure(dir.join("rootfs"), &mut tarball).expect("the archive extracts");
                let extracted = std::fs::read(dir.join("rootfs/payload")).expect("the file");
                assert!(extracted == noise(8, 256 * 1024));
                std::fs::write(dir.join("done"), b"").expect("the marker is written");
                return;
            }

            let dir = Scratch::new("xz-task-limit");
            let mut tar = ferroday_cage_testkit::tar::Tar::new();
            tar.file("./payload", 0o644, &noise(8, 256 * 1024));
            let file = xz_blocks(&tar.finish(), 16 * 1024);
            std::fs::write(dir.join("archive.tar.xz"), file).expect("the archive is written");
            let child = ferroday_cage_testkit::process::run_bounded(
                ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                    a_file_the_host_starts_no_thread_for_is_handed_back_and_still_extracts
                ))
                .env(TASK_LIMITED, dir.path()),
                PATIENCE,
            );
            assert!(
                child.status.success(),
                "the child process failed: {}\n{}{}",
                child.status,
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr),
            );
            // A child that matched no test would succeed having asserted nothing.
            assert!(
                dir.join("done").exists() || dir.join("unheld").exists(),
                "the child ran the test",
            );
        });
    }
}
