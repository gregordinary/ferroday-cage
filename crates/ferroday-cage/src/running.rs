//! The running-sandbox handle: wait, deadline, terminate, kill.

mod join;
mod pending;
mod signal;

pub use pending::Pending;
pub use signal::KillHandle;

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, epoll};
use rustix::io::Errno;
use rustix::process::Signal;

use crate::cgroup::Cgroup;
use crate::error::Error;
use crate::mechanism::{
    self, CreatedTarget, LaunchPlan, STATUS_RECORD_LEN, launch_channel_error, wait_syscall_error,
};
use crate::observer::{Collect, Observer, Output, Progress};
use crate::placeholder::PlaceholderGuard;
use crate::poll;
use crate::status::{ExitStatus, ResourceUsage};
use crate::terminal::{Pty, Terminal};
use join::Sandbox;
use signal::KillRecord;

/// The pump's read buffer size: one read per poll wake per stream, of as much
/// as a pipe holds.
const PUMP_BUF: usize = mechanism::bounds::DATA_BUF;

/// A running sandbox.
///
/// Returned by [`Cage::spawn`] and [`Cage::spawn_with`] once the command is
/// executing. The handle owns the caller side of the sandbox's channels:
/// waiting pumps captured output to the observer and collects the command's
/// exit status, [`terminate`](Self::terminate) requests a graceful stop,
/// and [`kill`](Self::kill) forcibly tears the sandbox down.
///
/// Waiting is fused: once the outcome is known, every further wait returns
/// it without blocking.
///
/// Dropping the handle without waiting neither kills the sandbox (unless
/// [`stop_with_caller`] is set, whose tie the drop severs) nor collects its
/// outcome. Where a stage supervises the command from outside the sandbox, as
/// its parent, that stage then remains a zombie child process of the caller
/// once it exits, until the caller exits: the launch stage without a PID
/// namespace, and the join stage of every further command's handle, from
/// [`exec`](Self::exec), with a PID namespace or without. A file the launch
/// created in the root as a file bind's target stays there too, since removing
/// it would unmount the running sandbox's bind. Prefer waiting — including
/// after a kill.
///
/// A sandbox with a cgroup of its own, from [`cgroup_parent`], has it removed
/// once the handle collects the outcome, where nothing is left in it then.
/// Without a PID namespace a process the command left behind can still occupy
/// it, and the handle keeps it. A [`kill`](Self::kill), through this handle or
/// a [`KillHandle`], ends that process through the cgroup, and the last of the
/// handle and its kill handles to drop removes the cgroup once its tree has
/// emptied, waiting up to five seconds for it. With [`stop_with_caller`], the
/// drop of the last of them ends the tree through the cgroup as a kill does,
/// and removes the cgroup the same way. Otherwise, without a kill, a cgroup
/// still occupied when the last of them drops stays beneath the parent, for
/// the caller to remove once what is in it has ended. A further command's
/// cgroup is beneath the sandbox's, so its handle and kill handles are among
/// those the sandbox's waits for, and one left running when they drop goes with
/// the sandbox's.
///
/// Where the launch gave the sandbox the foreground of the caller's terminal
/// (see [`Stdio`](crate::Stdio)), the wait that observes the outcome gives it
/// back to the caller's process group, and so does dropping the handle. A
/// sandbox still running when its handle is dropped runs on in the background
/// of the terminal, where a read of it fails or stops the reader, and a `^C`
/// typed at it reaches the caller's group rather than the sandbox. A shell with
/// job control left running there takes the terminal again as it starts a job or
/// as one ends, which nothing outside the sandbox can refuse it, so end the
/// sandbox rather than only drop its handle where the caller needs the terminal
/// afterwards. While the sandbox holds the terminal, the caller's group is the
/// background job: a process in it that reads the terminal stops until its shell
/// resumes it.
///
/// A caller that drives many sandboxes from one thread, such as an async
/// runtime's, waits on the handle's readiness descriptor instead of blocking a
/// thread on each: [`as_fd`](AsFd::as_fd) is readable whenever the handle has
/// work, and [`try_wait`](Self::try_wait) does it without blocking. The
/// embedding chapter of the guide gives the recipe for tokio.
///
/// The escalation recipe, for callers that need a bounded stop:
///
/// ```no_run
/// # use std::time::Instant;
/// # use std::time::Duration;
/// # fn main() -> ferroday_cage::Result<()> {
/// # let cage = ferroday_cage::Cage::builder().rootfs("/r").command("/bin/x").build()?;
/// # let soft = Instant::now() + Duration::from_secs(60);
/// # let hard = Instant::now() + Duration::from_secs(70);
/// let mut running = cage.spawn()?;
/// let status = match running.wait_deadline(soft)? {
///     Some(status) => status,
///     None => {
///         running.terminate()?; // SIGTERM: a chance to exit cleanly
///         match running.wait_deadline(hard)? {
///             Some(status) => status,
///             None => {
///                 running.kill()?; // SIGKILL: tear the sandbox down
///                 running.wait()?
///             }
///         }
///     }
/// };
/// # Ok(())
/// # }
/// ```
///
/// The last wait is bounded where the kill ends every process of the sandbox:
/// under a PID namespace, the default, or with a cgroup of its own, from
/// [`cgroup_parent`]. Without either, a process the command left behind
/// survives the kill. It runs as the caller's user, as the launch stage that
/// collects the command's outcome from outside does, and can stop that stage
/// for as long as it runs, unless Landlock's signal scope keeps the command's
/// processes from signaling outside the sandbox.
///
/// [`Cage::spawn`]: crate::Cage::spawn
/// [`Cage::spawn_with`]: crate::Cage::spawn_with
/// [`stop_with_caller`]: crate::CageBuilder::stop_with_caller
/// [`cgroup_parent`]: crate::CageBuilder::cgroup_parent
pub struct Running<'obs> {
    /// Pidfd of the supervisor; the kill anchor, immune to pid reuse.
    pidfd: OwnedFd,
    /// The supervisor's host pid.
    pid: u32,
    /// Caller end of the control socket.
    control: OwnedFd,
    /// Read end of the status pipe; dropped once the record or EOF arrives.
    status: Option<OwnedFd>,
    /// Captured stream read ends; each dropped at its EOF, or once the
    /// outcome is known and the supervisor has exited; see
    /// [`finish_streams`](Self::finish_streams).
    stdout: Option<OwnedFd>,
    stderr: Option<OwnedFd>,
    /// The observer receiving captured output, when capturing.
    observer: Option<&'obs mut dyn Observer>,
    /// Accumulates the status record across partial reads.
    record: [u8; STATUS_RECORD_LEN],
    record_len: usize,
    /// The command's outcome, once known — the fuse for repeated waits.
    outcome: Option<ExitStatus>,
    /// What the command used, once its status record has arrived carrying it.
    usage: Option<ResourceUsage>,
    /// Whether a kill was delivered through this handle or a [`KillHandle`];
    /// decides how a status pipe that closes without a record is read.
    kill_sent: Arc<KillRecord>,
    /// The launch stage, for the handle to reap once the status arrives (no
    /// PID namespace, or a further command); the in-namespace init is not the
    /// caller's child process. Reaped through its pidfd, so the reap cannot
    /// alias a recycled pid.
    reap: Option<mechanism::Forked>,
    /// Whether the supervisor has been seen to exit; see
    /// [`awaiting_supervisor`](Self::awaiting_supervisor).
    supervisor_exited: bool,
    /// The pump's read buffer, allocated once when capturing.
    buf: Vec<u8>,
    /// Held only for its `Drop`: it removes the mount targets the launch
    /// created in the root, if any. See
    /// [`LaunchPlan::managed_placeholders`].
    _placeholders: PlaceholderGuard,
    /// The caller's terminal, where the launch lent the sandbox its
    /// foreground: handed back once a wait observes the outcome, or when the
    /// handle drops. A field with a `Drop` of its own rather than a `Drop` on
    /// the handle, for the reason [`PlaceholderGuard`] gives.
    foreground: Option<mechanism::Foreground>,
    /// The readiness descriptor: an epoll set over the channels the pump
    /// would poll. See [`sync_readiness`](Self::sync_readiness).
    ready: Readiness,
    /// The sandbox's cgroup, where the launch has one, shared with each
    /// [`KillHandle`]: a kill ends its tree, before the outcome or after it,
    /// and the last of the handles to drop removes it.
    cgroup: Option<Arc<Cgroup>>,
    /// Whether [`resolve`](Self::resolve) has read the cgroup's account of the
    /// tree and tried to remove it, which it does once.
    cgroup_read: bool,
    /// The receiving end of the seccomp filter's reports, where the launch
    /// reports its refusals, until the caller takes it.
    #[cfg(feature = "hardening")]
    seccomp_reports: Option<mechanism::SeccompReports>,
    /// The sandbox a further command joins through this handle; see
    /// [`exec`](Self::exec). `None` for a restriction, which has no namespaces
    /// to join.
    sandbox: Option<Sandbox>,
}

/// Which channel one of the pump's poll slots watches, and where its readiness
/// is recorded after a poll.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Watch {
    /// The captured standard output.
    Stdout,
    /// The captured standard error.
    Stderr,
    /// The status pipe the outcome arrives on: written by the init, or
    /// without a PID namespace by the launch stage.
    Status,
    /// The supervisor's pidfd, once the outcome is known and only until the
    /// supervisor has exited; see [`Running::awaiting_supervisor`].
    Supervisor,
    /// A waiter's own descriptor; see [`Running::wait_or_readable`].
    Wake,
}

/// What one pass of the pump over the live channels ended with.
enum Pass {
    /// Nothing became ready before the pass's timeout.
    TimedOut,
    /// The waiter's own descriptor became ready.
    Woken,
    /// The channels that were ready have been served.
    Served,
}

/// A handle's readiness descriptor: an epoll set over the channels its pump
/// polls, and which of them it holds.
///
/// An epoll registration belongs to the channel's open file description rather
/// than to the descriptor the handle registered it through, and a close ends it
/// only once no descriptor refers to that description. A fork copies the
/// caller's whole descriptor table, so a process the caller forks while the
/// sandbox runs holds every channel open after the handle has closed its own:
/// another launch's stage until it sweeps its inherited descriptors, a child of
/// the caller's own until it executes. A channel left to its close stays in the
/// set for that long, hung up and so always ready, and an event loop waiting on
/// the set spins. So a channel leaves the set through [`close`](Self::close),
/// which takes it out before closing it, and the supervisor's pidfd, which the
/// handle holds for its whole life, through [`remove`](Self::remove).
struct Readiness {
    /// The epoll set.
    set: OwnedFd,
    /// Which channels the set holds, one bit per [`Watch`].
    registered: u8,
}

impl Readiness {
    /// Creates the set a handle owns, before the launch it will serve, so a
    /// failure leaves nothing running.
    ///
    /// The set is kept off the standard streams' numbers, as every descriptor
    /// of the launch's is; see [`mechanism::above_stdio`].
    fn new() -> Result<Readiness, Error> {
        let failed = |errno: Errno| Error::Spawn {
            source: errno.into(),
        };
        let mut set = epoll::create(epoll::CreateFlags::CLOEXEC).map_err(failed)?;
        mechanism::above_stdio(&mut set).map_err(failed)?;
        Ok(Readiness { set, registered: 0 })
    }

    /// The bit [`registered`](Self::registered) keeps for `watch`.
    fn bit(watch: Watch) -> u8 {
        1 << watch as u8
    }

    /// Whether the set holds `watch`'s channel.
    fn holds(&self, watch: Watch) -> bool {
        self.registered & Readiness::bit(watch) != 0
    }

    /// Adds `fd`, the channel `watch` names, to the set.
    fn add(&mut self, watch: Watch, fd: BorrowedFd<'_>) -> Result<(), Errno> {
        let data = epoll::EventData::new_u64(watch as u64);
        epoll::add(&self.set, fd, data, epoll::EventFlags::IN)?;
        self.registered |= Readiness::bit(watch);
        Ok(())
    }

    /// Takes `fd`, the channel `watch` names, out of the set, leaving it open.
    fn remove(&mut self, watch: Watch, fd: BorrowedFd<'_>) -> Result<(), Errno> {
        epoll::delete(&self.set, fd)?;
        self.registered &= !Readiness::bit(watch);
        Ok(())
    }

    /// Closes the channel `slot` holds, if any, taking it out of the set first.
    ///
    /// The descriptor is closed whether or not the removal succeeds.
    fn close(&mut self, watch: Watch, slot: &mut Option<OwnedFd>) -> Result<(), Error> {
        let Some(fd) = slot.take() else {
            return Ok(());
        };
        match self.holds(watch) {
            true => self.remove(watch, fd.as_fd()).map_err(wait_syscall_error),
            false => Ok(()),
        }
    }
}

/// Which captured stream a read belongs to.
///
/// Deliberately a second answer to the question `provision::Stream` also asks.
/// That one is public and gated on a userland feature, and provisioning is built
/// on top of the launch mechanism rather than the other way round, so reaching
/// for it here would point the dependency backwards and put a feature gate on a
/// module every build compiles.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Channel {
    Stdout,
    Stderr,
}

/// Launching the command and waiting on it: pid, status, reports and usage.
impl<'obs> Running<'obs> {
    /// Launches the plan and wraps the caller-side channels, capturing into
    /// `observer` where there is one.
    pub(crate) fn launch(
        plan: &Arc<LaunchPlan>,
        observer: Option<&'obs mut dyn Observer>,
    ) -> Result<Running<'obs>, Error> {
        Running::launch_on(plan, observer, None).map(|(running, _)| running)
    }

    /// Launches the plan on a pseudoterminal of its own, returning the handle
    /// and the caller's end of the terminal.
    ///
    /// No observer, so no progress milestone is reported and nothing is
    /// captured: the terminal is the command's output, and the caller reads it.
    pub(crate) fn launch_terminal(
        plan: &Arc<LaunchPlan>,
        terminal: &Terminal,
    ) -> Result<(Running<'static>, Pty), Error> {
        let (running, primary) = Running::launch_on(plan, None, Some(terminal))?;
        Ok((running, terminal_of(primary)?))
    }

    /// Launches the plan, on `terminal` where it is given one, and wraps its
    /// channels, returning the terminal's primary beside them.
    fn launch_on(
        plan: &Arc<LaunchPlan>,
        mut observer: Option<&'obs mut dyn Observer>,
        terminal: Option<&Terminal>,
    ) -> Result<(Running<'obs>, Option<OwnedFd>), Error> {
        let observe = observer.is_some();
        check_supplied(plan, observe, terminal.is_some())?;
        let ready = Readiness::new()?;
        // The progress sink borrows the observer only for the launch; the
        // borrow ends with the statement, leaving the observer to move into
        // the handle for the output pump.
        let started = start(
            plan,
            |procs, created| {
                mechanism::spawn(
                    plan,
                    observe,
                    terminal,
                    procs,
                    None,
                    &mut progress_to(&mut observer),
                    created,
                )
            },
            |launched| launched.pidfd.as_fd(),
        )?;
        let running = Running::from_launched(
            started.launched,
            observer,
            started.placeholders,
            ready,
            started.cgroup.map(Arc::new),
            Sandbox::of(plan),
        )?;
        Ok((running, started.primary))
    }

    /// Launches the plan capturing both streams whole, waits for it, and
    /// returns the outcome with everything the command wrote: what
    /// [`Cage::output`](crate::Cage::output) and its restriction counterpart
    /// return.
    pub(crate) fn output(plan: &Arc<LaunchPlan>) -> Result<Output, Error> {
        let mut collect = Collect::default();
        let (status, usage) = {
            let mut running = Running::launch(plan, Some(&mut collect))?;
            let status = running.wait()?;
            (status, running.usage())
        };
        Ok(collect.into_output(status, usage))
    }

    /// Wraps the caller-side channels of an already-launched sandbox.
    ///
    /// `cgroup` is the cgroup this handle kills and removes, and `sandbox` what
    /// a further command joins through it.
    ///
    /// The channels join the readiness set here, so the handle's descriptor
    /// reports its work from the moment there is a handle. Where one cannot,
    /// the sandbox is ended, as a launch that fails leaves nothing running.
    fn from_launched(
        launched: mechanism::Launched,
        observer: Option<&'obs mut dyn Observer>,
        placeholders: PlaceholderGuard,
        ready: Readiness,
        cgroup: Option<Arc<Cgroup>>,
        sandbox: Option<Sandbox>,
    ) -> Result<Running<'obs>, Error> {
        let buf = if observer.is_some() {
            vec![0; PUMP_BUF]
        } else {
            Vec::new()
        };
        let mut running = Running {
            pidfd: launched.pidfd,
            pid: launched.pid,
            control: launched.control,
            status: Some(launched.status),
            stdout: launched.stdout,
            stderr: launched.stderr,
            observer,
            record: [0; STATUS_RECORD_LEN],
            record_len: 0,
            outcome: None,
            usage: None,
            kill_sent: Arc::new(KillRecord::default()),
            reap: launched.reap,
            supervisor_exited: false,
            buf,
            _placeholders: placeholders,
            foreground: launched.foreground,
            ready,
            cgroup,
            cgroup_read: false,
            #[cfg(feature = "hardening")]
            seccomp_reports: launched.seccomp_reports,
            sandbox,
        };
        match running.sync_readiness() {
            Ok(()) => Ok(running),
            Err(errno) => {
                running.abandon();
                Err(Error::Spawn {
                    source: errno.into(),
                })
            }
        }
    }

    /// Ends a sandbox no handle to which reaches the caller, and waits until
    /// its supervisor is gone. The handle's fields release the rest as it
    /// drops.
    fn abandon(mut self) {
        if self.kill().is_ok() {
            let _ = mechanism::await_exit(self.pidfd.as_fd());
            if let Some(stage) = self.reap.take() {
                let _ = stage.reap();
            }
        }
    }

    /// The host process id of the sandbox supervisor — the process this handle
    /// anchors on: the namespace init, or the command process itself without a
    /// PID namespace. Not the launch stage, which built the namespaces and, with
    /// a PID namespace, has already exited.
    ///
    /// Informational — for signaling, use [`kill`](Self::kill) and
    /// [`terminate`](Self::terminate), which cannot hit a recycled pid.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Takes the receiving end of the seccomp filter's reports: each call the
    /// command's filter refused, where the launch reports its refusals
    /// ([`seccomp_reports`](crate::CageBuilder::seccomp_reports)). `None`
    /// where it does not, and once the reports have been taken.
    ///
    /// The filter holds each refused call until the caller answers it, and a
    /// thread of the caller's answers it whether or not the reports are taken.
    /// It never waits on their reader: the queue holds 1024 reports, and a
    /// report it has no room for is dropped and counted. A handle whose reports
    /// are never taken holds 1024 at most. Dropping the receiving end stops the
    /// reports, not the answers.
    ///
    /// The reports end once no process the filter governs remains and every
    /// queued report has been read: under a PID namespace, soon after
    /// [`wait`](Self::wait) returns, so a thread reading them ends then. Without
    /// one, a process the command leaves behind keeps them going. On a kernel
    /// before Linux 5.8 they end only with the caller's process.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ferroday_cage::{Cage, SeccompPolicy, SeccompRules};
    ///
    /// let cage = Cage::builder()
    ///     .rootfs("/var/cache/myapp/rootfs")
    ///     .command("/usr/bin/job")
    ///     .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
    ///     .seccomp_reports(true)
    ///     .build()?;
    /// let mut running = cage.spawn()?;
    /// let reports = running.take_seccomp_reports().expect("the reports are made");
    /// let reader = std::thread::spawn(move || {
    ///     while let Ok(report) = reports.recv() {
    ///         eprintln!("{report}");
    ///     }
    /// });
    /// let status = running.wait()?;
    /// reader.join().expect("the reader finishes");
    /// # let _ = status;
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "hardening")]
    pub fn take_seccomp_reports(
        &mut self,
    ) -> Option<crate::reports::Reports<crate::hardening::SeccompReport>> {
        self.seccomp_reports.take()
    }

    /// Waits for the command to terminate, pumping captured output to the
    /// observer, and returns its exit status.
    ///
    /// Like [`Cage::run`], a non-zero exit is data, not an error. An error
    /// means the library failed to collect the outcome.
    ///
    /// The wait completes once the command's outcome is known and the
    /// supervisor has exited, which with a PID namespace is once the kernel
    /// has torn the namespace down. A process of the sandbox the kernel cannot
    /// end at once, one in an uninterruptible sleep on an unresponsive
    /// filesystem, holds that teardown, and the wait with it.
    ///
    /// When output is captured, the wait delivers what the command wrote.
    /// Under the default PID namespace the teardown closes the streams. A
    /// process left running elsewhere can hold them open: what a further
    /// command, from [`exec_with`](Self::exec_with), started, since it has no
    /// PID namespace of its own, and what a command launched with
    /// [`pid_namespace(false)`] started. So once the outcome is known and the
    /// supervisor has exited, the wait reads what each stream still holds, up
    /// to the pipe's capacity, which is the most the command can have left
    /// queued, and closes it. What a process left running writes after that is
    /// not delivered.
    ///
    /// [`Cage::run`]: crate::Cage::run
    /// [`pid_namespace(false)`]: crate::CageBuilder::pid_namespace
    pub fn wait(&mut self) -> Result<ExitStatus, Error> {
        match self.pump(None, None)? {
            Some(status) => Ok(status),
            // The pump reports no outcome only where a deadline expired, and
            // there is none here, so this is unreachable today. It is an error
            // rather than a panic because the invariant lives in another
            // function: a future early return added to `pump` would break it
            // with no compiler assistance, and a library whose error type is
            // otherwise exhaustive should not answer that with an abort. Same
            // treatment `drain_status` gives a record it cannot decode.
            None => Err(wait_syscall_error(Errno::PROTO)),
        }
    }

    /// Waits until the command terminates or the deadline passes.
    ///
    /// Returns `Ok(None)` when the deadline passes first; the sandbox keeps
    /// running, or is still being torn down, output produced before the
    /// deadline has been delivered, and the wait can be resumed. The deadline
    /// does not kill anything — escalation is the caller's, per the recipe
    /// above.
    ///
    /// A deadline already past still delivers what the streams hold, without
    /// blocking, and returns the outcome where that settles it. A command that
    /// writes without pause cannot hold the wait past its deadline: each stream
    /// is read no further than its pipe's capacity, which is the most that can
    /// have been written by then and not read. Collecting an outcome the
    /// supervisor reported can take two such calls: one reads the report, and
    /// the next sees the supervisor gone.
    pub fn wait_deadline(&mut self, deadline: Instant) -> Result<Option<ExitStatus>, Error> {
        self.pump(Some(deadline), None)
    }

    /// [`wait_deadline`](Self::wait_deadline) with a relative timeout.
    ///
    /// A zero timeout delivers what the streams hold without blocking.
    pub fn wait_timeout(&mut self, timeout: Duration) -> Result<Option<ExitStatus>, Error> {
        // A timeout too large for the clock is a wait without one.
        match Instant::now().checked_add(timeout) {
            Some(deadline) => self.pump(Some(deadline), None),
            None => self.pump(None, None),
        }
    }

    /// Serves whatever of the handle's channels is ready, without blocking,
    /// and returns the command's outcome once it is known.
    ///
    /// `Ok(None)` means the sandbox is still running, or still being torn
    /// down. Like [`wait`](Self::wait), it delivers captured output to the
    /// observer as it reads it, and reports the outcome only once every
    /// channel has settled, so it returns the same outcome a wait would.
    ///
    /// It is the non-blocking half of the readiness descriptor
    /// [`as_fd`](AsFd::as_fd) returns. A caller registers that descriptor
    /// with its event loop, and calls `try_wait` each time the descriptor is
    /// readable, until it returns the outcome:
    ///
    /// ```no_run
    /// # fn main() -> ferroday_cage::Result<()> {
    /// # let cage = ferroday_cage::Cage::builder().rootfs("/r").command("/bin/x").build()?;
    /// # fn readable(_: std::os::fd::BorrowedFd<'_>) {}
    /// use std::os::fd::AsFd;
    ///
    /// let mut running = cage.spawn()?;
    /// let status = loop {
    ///     // The event loop's wait for the descriptor to be readable.
    ///     readable(running.as_fd());
    ///     if let Some(status) = running.try_wait()? {
    ///         break status;
    ///     }
    /// };
    /// # let _ = status;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// One call reads at most one chunk of each captured stream, so a command
    /// writing without pause cannot hold it, and the descriptor stays readable
    /// while more is waiting.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>, Error> {
        if !self.settled() {
            let now = poll::timeout(Duration::ZERO);
            self.pass(Some(&now), None)?;
        }
        self.sync_readiness().map_err(wait_syscall_error)?;
        self.outcome_if_settled()
    }

    /// The outcome where every channel has settled, and `None` otherwise.
    fn outcome_if_settled(&mut self) -> Result<Option<ExitStatus>, Error> {
        match self.settled() {
            true => self.resolve().map(Some),
            false => Ok(None),
        }
    }

    /// Waits until the command terminates, the deadline passes, or `wake`
    /// becomes readable, whichever comes first.
    ///
    /// For a waiter with a channel of its own to answer while it waits: the
    /// terminal relay's signal descriptor, once the session's terminal has
    /// closed and only the command's exit is left to collect. `Ok(None)` does
    /// not say which of the two ended the wait, because the caller can ask its
    /// own clock and drain its own channel, and draining an empty one costs a
    /// read.
    pub(crate) fn wait_or_readable(
        &mut self,
        deadline: Option<Instant>,
        wake: BorrowedFd<'_>,
    ) -> Result<Option<ExitStatus>, Error> {
        self.pump(deadline, Some(wake))
    }

    /// The status pipe, for a waiter that polls channels of its own and must
    /// notice the command's exit among them.
    ///
    /// It becomes readable once the supervisor has reported the command's
    /// exit, or has gone without reporting one; either way the outcome is
    /// ready to be read. `None` means it has been read already. The terminal
    /// relay polls it beside the session's terminal, which a descendant that
    /// outlives the command can hold open without a PID namespace.
    pub(crate) fn status_pipe(&self) -> Option<BorrowedFd<'_>> {
        self.status.as_ref().map(AsFd::as_fd)
    }

    /// What the command and its descendants used of the processor and of
    /// memory, once a wait has returned the command's outcome.
    ///
    /// [`ResourceUsage`] says which processes it covers. `None` before the
    /// outcome is known, and where neither source reported a figure. Under a
    /// PID namespace a [`kill`](Self::kill) ends the init that would have
    /// reported the collected processes' figures, so a killed sandbox reports
    /// only what its cgroup read for the whole tree, and without a cgroup it
    /// reports no usage at all. Without a PID namespace the kill ends the
    /// command, and where the sandbox has no cgroup its usage is reported as
    /// for any other exit. With a cgroup, the kill's `cgroup.kill` also ends
    /// the launch stage that collects the command's outcome from outside,
    /// which runs in the cgroup too, as a rule before it reports, and the
    /// sandbox then reports only what its cgroup read.
    pub fn usage(&self) -> Option<ResourceUsage> {
        self.usage
    }

    /// Whether every channel has settled: the streams at end-of-file, the
    /// status record or its end-of-file received, and, where the outcome is
    /// known, the supervisor exited.
    fn settled(&self) -> bool {
        self.status.is_none()
            && self.stdout.is_none()
            && self.stderr.is_none()
            && !self.awaiting_supervisor()
    }

    /// Whether the outcome is known and the supervisor has not yet been seen
    /// to exit.
    ///
    /// A known outcome, a status record or a kill, means the supervisor is
    /// ending, and the wait lasts until it has ended. With a PID namespace its
    /// exit follows the kernel's teardown of the namespace, after which no
    /// process of the sandbox remains to hold a bind onto a file the launch
    /// created in the root, and the handle's drop can remove it. An unknown
    /// outcome is a lost supervisor, reported as one without waiting on a
    /// process that need never exit.
    fn awaiting_supervisor(&self) -> bool {
        !self.supervisor_exited && (self.outcome.is_some() || self.kill_sent.delivered())
    }

    /// The fused outcome once every channel has settled.
    ///
    /// A status pipe that closed without a record means the supervisor
    /// exited without reporting. After a kill that is the expected shape —
    /// the kill took the supervisor and, with it, the namespace — and the
    /// outcome is termination by SIGKILL. Unprovoked, it is an error.
    fn resolve(&mut self) -> Result<ExitStatus, Error> {
        // Every process of the sandbox is gone once the channels settle, so the
        // terminal it held goes back to the caller's process group.
        if let Some(foreground) = &mut self.foreground {
            foreground.hand_back();
        }
        if let Some(stage) = self.reap.take() {
            // The launch stage has written its status record, or closed the
            // pipe without one, so nothing it does from here is reported: it
            // exits right after the write. It is killed before it is reaped
            // all the same. Outside a PID namespace the command's processes
            // run as the stage's own user, and one the command left behind
            // can stop it between the write and its exit, which would hold
            // the reap, and every wait with it, the non-blocking ones
            // included; a kill ends a stopped process too, so the reap is
            // prompt either way. Reaped through its pidfd, so the wait targets
            // exactly that process and cannot alias a pid a concurrent reaper
            // freed and the OS recycled. Best-effort: an application-wide
            // child reaper may have collected it first. Reaped before the
            // cgroup below is removed, since the stage joined the cgroup, and
            // the kernel removes none that still holds a process.
            stage.kill();
            let _ = stage.reap();
        }
        // The cgroup's own account of the tree, read once the outcome is known
        // and before the cgroup is removed. It stands alone where the
        // supervisor reported nothing, as after a kill. A cgroup still holding
        // a process the sandbox left behind stays with the handles, for a kill
        // to end its tree and the last of them to drop to remove it.
        if let Some(cgroup) = &self.cgroup
            && !self.cgroup_read
        {
            self.cgroup_read = true;
            self.usage = ResourceUsage::joined(self.usage, cgroup.usage());
            cgroup.remove_if_empty();
        }
        if let Some(outcome) = self.outcome {
            return Ok(outcome);
        }
        if self.kill_sent.delivered() {
            let outcome = ExitStatus::signaled(Signal::KILL.as_raw());
            self.outcome = Some(outcome);
            return Ok(outcome);
        }
        // The supervisor is gone with no status record and no kill delivered:
        // a lost supervisor. A kill another thread had in flight when this one
        // saw the death has been recorded by now, since `delivered` waits it
        // out.
        Err(Error::SupervisorLost)
    }

    /// The pump: polls the live channels, delivers captured output, and
    /// accumulates the status record, until everything settles, the deadline
    /// passes, or `wake` becomes readable.
    ///
    /// Every wait makes at least one pass, so a deadline already past serves
    /// what is ready without blocking. A pass reads one chunk of each stream,
    /// so once the deadline is past the rest of what each held is read after it,
    /// and no further pass is made.
    fn pump(
        &mut self,
        deadline: Option<Instant>,
        wake: Option<BorrowedFd<'_>>,
    ) -> Result<Option<ExitStatus>, Error> {
        loop {
            if self.settled() {
                return self.resolve().map(Some);
            }
            let timeout = deadline.map(poll::until);
            let pass = self.pass(timeout.as_ref(), wake)?;
            let passed = deadline.is_some_and(|deadline| deadline <= Instant::now());
            match pass {
                Pass::TimedOut => return Ok(None),
                // The waiter's channel is answered after this pass's own
                // reads, so an outcome that arrived beside it is reported
                // rather than left for the next wait.
                Pass::Woken => return self.outcome_if_settled(),
                Pass::Served if passed => {
                    for channel in [Channel::Stdout, Channel::Stderr] {
                        self.drain_held(channel)?;
                    }
                    return self.outcome_if_settled();
                }
                Pass::Served => {}
            }
        }
    }

    /// One pass of the pump: polls the live channels until one is ready or
    /// `timeout` passes, and serves each that is.
    fn pass(
        &mut self,
        timeout: Option<&Timespec>,
        wake: Option<BorrowedFd<'_>>,
    ) -> Result<Pass, Error> {
        // Only the live channels are polled: each is gathered to the front
        // of a fixed array, so the hot loop allocates nothing, and the
        // slice handed to `poll` ends where they do. A retired channel
        // left in it would be ready on every pass (see `poll`), the
        // supervisor's pidfd above all once its process is reaped, so it is
        // watched only until it is first seen ready. The entries past the
        // live ones are never polled; they hold the pidfd only because
        // every entry of the array needs a descriptor.
        let mut watched = [Watch::Stdout; 5];
        let mut pollfds: [PollFd<'_>; 5] =
            std::array::from_fn(|_| PollFd::new(&self.pidfd, PollFlags::empty()));
        let mut live = 0;
        for (watch, fd) in [
            (Watch::Stdout, self.stdout.as_ref().map(AsFd::as_fd)),
            (Watch::Stderr, self.stderr.as_ref().map(AsFd::as_fd)),
            (Watch::Status, self.status.as_ref().map(AsFd::as_fd)),
            (
                Watch::Supervisor,
                self.awaiting_supervisor().then(|| self.pidfd.as_fd()),
            ),
            (Watch::Wake, wake),
        ] {
            if let Some(fd) = fd {
                watched[live] = watch;
                pollfds[live] = PollFd::from_borrowed_fd(fd, PollFlags::IN);
                live += 1;
            }
        }

        match rustix::event::poll(&mut pollfds[..live], timeout) {
            Ok(0) => return Ok(Pass::TimedOut),
            Ok(_) => {}
            Err(Errno::INTR) => return Ok(Pass::Served),
            Err(errno) => return Err(wait_syscall_error(errno)),
        }

        let mut ready = [false; 5];
        for (&watch, fd) in watched[..live].iter().zip(&pollfds) {
            ready[watch as usize] = !fd.revents().is_empty();
        }
        if ready[Watch::Stdout as usize] {
            self.drain_stream(Channel::Stdout)?;
        }
        if ready[Watch::Stderr as usize] {
            self.drain_stream(Channel::Stderr)?;
        }
        if ready[Watch::Status as usize] {
            self.drain_status()?;
        }
        if ready[Watch::Supervisor as usize] {
            self.supervisor_exited = true;
            // The init is not the caller's child process, except where the
            // caller is a child subreaper: the launch stage that forked it has
            // exited, and the kernel reparents an orphan to the nearest
            // subreaper above it. It is then the caller's zombie, which nothing
            // else collects. Anywhere else there is nothing to collect.
            mechanism::collect_exited(self.pidfd.as_fd());
        }
        if self.status.is_none() && !self.awaiting_supervisor() {
            self.finish_streams()?;
        }
        self.sync_readiness().map_err(wait_syscall_error)?;
        Ok(match ready[Watch::Wake as usize] {
            true => Pass::Woken,
            false => Pass::Served,
        })
    }

    /// Brings the readiness set in line with the channels the pump polls.
    ///
    /// The set holds what the next pass would poll, so it is readable exactly
    /// when that pass has work: a stream or the status pipe while it is live,
    /// and the supervisor's pidfd while the outcome is known and the
    /// supervisor has not been seen to exit. A pidfd stays readable once its
    /// process is gone, so the pump watches it only until it is first seen
    /// ready, and the set drops it then too. A stream and the status pipe
    /// leave the set as the pump closes them, through [`Readiness::close`].
    ///
    /// Run as the handle is made, after every pass and by
    /// [`try_wait`](Self::try_wait), so the set follows the handle however it
    /// is driven.
    fn sync_readiness(&mut self) -> Result<(), Errno> {
        for (watch, fd) in [
            (Watch::Stdout, &self.stdout),
            (Watch::Stderr, &self.stderr),
            (Watch::Status, &self.status),
        ] {
            if let Some(fd) = fd
                && !self.ready.holds(watch)
            {
                self.ready.add(watch, fd.as_fd())?;
            }
        }
        let supervisor = Watch::Supervisor;
        match (self.awaiting_supervisor(), self.ready.holds(supervisor)) {
            (true, false) => self.ready.add(supervisor, self.pidfd.as_fd()),
            (false, true) => self.ready.remove(supervisor, self.pidfd.as_fd()),
            _ => Ok(()),
        }
    }

    /// Reads one chunk from a captured stream and delivers it; end-of-file
    /// retires the stream.
    fn drain_stream(&mut self, channel: Channel) -> Result<(), Error> {
        self.read_chunk(channel).map(drop)
    }

    /// Delivers what each captured stream still holds once the outcome is
    /// known and the supervisor has exited, and retires the stream.
    ///
    /// Everything the command wrote is in the pipe by then, since a pipe takes
    /// a write before the write returns. A process the command left running
    /// can still hold the pipe open, though: a further command's, which has no
    /// PID namespace whose end would close it, and one launched without a PID
    /// namespace. The wait would then last as long as that process. So each
    /// stream is closed once [`drain_held`](Self::drain_held) has read it. What
    /// a process left running writes later is not delivered.
    fn finish_streams(&mut self) -> Result<(), Error> {
        for channel in [Channel::Stdout, Channel::Stderr] {
            self.drain_held(channel)?;
            let (slot, watch) = match channel {
                Channel::Stdout => (&mut self.stdout, Watch::Stdout),
                Channel::Stderr => (&mut self.stderr, Watch::Stderr),
            };
            self.ready.close(watch, slot)?;
        }
        Ok(())
    }

    /// Delivers what a captured stream holds now, without waiting for more: it
    /// is read until it has nothing ready, ends, or has given the pipe's
    /// capacity, whichever comes first.
    ///
    /// A write the pipe has no room for waits for a reader, so the capacity is
    /// the most that can have been written by now and not read. It is read from
    /// the pipe, since a process holding the pipe can raise it. A writer that
    /// never pauses is read no further than that.
    ///
    /// The terminal relay's drain answers the same question for the sandbox's
    /// terminal with a fixed bound, `relay::DRAIN_LIMIT`: the kernel bounds a
    /// terminal's queue, and no process can raise that bound.
    fn drain_held(&mut self, channel: Channel) -> Result<(), Error> {
        let Some(fd) = self.stream(channel) else {
            return Ok(());
        };
        let capacity = rustix::pipe::fcntl_getpipe_size(fd).map_err(wait_syscall_error)?;
        let readable = |fd: BorrowedFd<'_>| {
            let mut fds = [PollFd::from_borrowed_fd(fd, PollFlags::IN)];
            let now = poll::timeout(Duration::ZERO);
            matches!(rustix::event::poll(&mut fds, Some(&now)), Ok(ready) if ready > 0)
        };
        let mut drained = 0;
        while drained < capacity && self.stream(channel).is_some_and(readable) {
            drained += self.read_chunk(channel)?;
        }
        Ok(())
    }

    /// The captured stream `channel` names, while it is open.
    fn stream(&self, channel: Channel) -> Option<BorrowedFd<'_>> {
        match channel {
            Channel::Stdout => self.stdout.as_ref(),
            Channel::Stderr => self.stderr.as_ref(),
        }
        .map(AsFd::as_fd)
    }

    /// Reads one chunk from a captured stream and delivers it, and answers how
    /// many bytes it delivered; end-of-file retires the stream.
    fn read_chunk(&mut self, channel: Channel) -> Result<usize, Error> {
        let (slot, watch) = match channel {
            Channel::Stdout => (&mut self.stdout, Watch::Stdout),
            Channel::Stderr => (&mut self.stderr, Watch::Stderr),
        };
        let Some(fd) = slot else {
            return Ok(0);
        };
        // The observer is checked before the read, not after it. The read buffer
        // is sized only when capturing, so a captured stream arriving without an
        // observer would read into a zero-length buffer, take the resulting
        // `Ok(0)` for end-of-file, and retire the stream with its output
        // discarded — masking the very mismatch a check after the read is meant
        // to catch. The pairing is established at launch, so a mismatch is a
        // library defect, reported the way `drain_status` reports a record it
        // cannot decode.
        let Some(observer) = self.observer.as_deref_mut() else {
            return Err(wait_syscall_error(Errno::PROTO));
        };
        match rustix::io::read(&*fd, &mut self.buf) {
            Ok(0) => self.ready.close(watch, slot).map(|()| 0),
            Ok(n) => {
                let chunk = &self.buf[..n];
                match channel {
                    Channel::Stdout => observer.stdout(chunk),
                    Channel::Stderr => observer.stderr(chunk),
                }
                Ok(n)
            }
            Err(Errno::INTR) => Ok(0),
            Err(errno) => Err(wait_syscall_error(errno)),
        }
    }

    /// Accumulates the status record; the full record or end-of-file
    /// retires the pipe.
    fn drain_status(&mut self) -> Result<(), Error> {
        let Some(fd) = &self.status else {
            return Ok(());
        };
        match rustix::io::read(fd, &mut self.record[self.record_len..]) {
            Ok(0) => self.ready.close(Watch::Status, &mut self.status),
            Ok(n) => {
                self.record_len += n;
                if self.record_len < self.record.len() {
                    return Ok(());
                }
                let closed = self.ready.close(Watch::Status, &mut self.status);
                // A record this build never writes is a defect in the library,
                // not a caller error, but the decode still must not panic:
                // EPROTO fails the wait, with the pipe retired.
                let Some((status, usage)) = mechanism::decode_status(self.record) else {
                    return Err(wait_syscall_error(Errno::PROTO));
                };
                self.outcome = Some(status);
                self.usage = usage;
                closed
            }
            Err(Errno::INTR) => Ok(()),
            Err(errno) => Err(wait_syscall_error(errno)),
        }
    }
}

impl AsFd for Running<'_> {
    /// The handle's readiness descriptor, readable whenever
    /// [`try_wait`](Running::try_wait) has work: output to deliver, the
    /// outcome to read, or the teardown to observe.
    ///
    /// It is an epoll set the handle owns, over the channels a wait polls. It
    /// holds them from the moment there is a handle, and follows them as each
    /// closes. Register it with an event loop as readable, level-triggered,
    /// and call `try_wait` each time it is readable. Once `try_wait` has
    /// returned the outcome the set is empty, and it never becomes readable
    /// again. A duplicate, such as one an event loop that owns its descriptors
    /// takes, watches the same set.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.ready.set.as_fd()
    }
}

impl fmt::Debug for Running<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Running")
            .field("pid", &self.pid)
            .field("outcome", &self.outcome)
            .field("usage", &self.usage)
            .finish_non_exhaustive()
    }
}

/// A launch the mechanism has started, and what the caller side keeps of it
/// beside the launch itself.
struct Started<T> {
    /// What the mechanism handed back: a running launch, or one held at its
    /// gate.
    launched: T,
    /// The caller's end of the launch's terminal, where it has one.
    primary: Option<OwnedFd>,
    /// The guard for the targets the launch created in the root.
    placeholders: PlaceholderGuard,
    /// The sandbox's cgroup, where the launch has one.
    cgroup: Option<Cgroup>,
}

/// The sequence every launch entry point runs once its plan composes with how
/// it is launched: the sandbox's cgroup, created where the plan asks for one;
/// `spawn`, handed the cgroup's `cgroup.procs` and the list the mechanism
/// reports the targets it creates in; where the launch failed, the end of what
/// is left in the cgroup and the removal of those targets; and otherwise their
/// guard, which frees them once the process
/// `supervisor` names has exited.
///
/// A panic out of `spawn`, an observer's, is a failed launch too: the launch
/// ends its processes as the panic leaves it, and here the cgroup's and the
/// targets follow, before the panic goes on.
fn start<T>(
    plan: &LaunchPlan,
    spawn: impl FnOnce(
        Option<BorrowedFd<'_>>,
        &mut Vec<CreatedTarget>,
    ) -> Result<(T, Option<OwnedFd>), Error>,
    supervisor: fn(&T) -> BorrowedFd<'_>,
) -> Result<Started<T>, Error> {
    let cgroup = plan
        .cgroup
        .as_ref()
        .map(|cgroup| Cgroup::create(cgroup, plan.stop_with_caller))
        .transpose()?;
    let mut created = Vec::new();
    let procs = cgroup.as_ref().map(Cgroup::procs);
    let spawned =
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| spawn(procs, &mut created)))
        {
            Ok(spawned) => spawned,
            Err(panic) => {
                Cgroup::abandon(cgroup.as_ref());
                drop(PlaceholderGuard::new(plan, &created, None));
                std::panic::resume_unwind(panic)
            }
        };
    let spawned = spawned.inspect_err(|_| Cgroup::abandon(cgroup.as_ref()));
    let (launched, primary) = guarded(plan, &created, spawned)?;
    let placeholders = PlaceholderGuard::new(plan, &created, Some(supervisor(&launched)));
    Ok(Started {
        launched,
        primary,
        placeholders,
        cgroup,
    })
}

/// The guard for what a launch created, given its outcome.
///
/// A launch that failed has ended every process of its own whose targets it
/// reports, so the guard built here, holding no supervisor, removes them as the
/// `?` it is used with drops it: a launch that creates `/etc/resolv.conf` and
/// then fails at the pivot, the working-directory change, or the exec, the case
/// a caller getting a configuration right hits repeatedly, leaves nothing
/// behind.
fn guarded<T>(
    plan: &LaunchPlan,
    created: &[CreatedTarget],
    spawned: Result<T, Error>,
) -> Result<T, Error> {
    spawned.inspect_err(|_| drop(PlaceholderGuard::new(plan, created, None)))
}

/// The sink a launch reports its milestones to: the observer's
/// [`progress`](Observer::progress), where the launch has an observer.
///
/// The sink borrows the observer only while it lives, so a launch that
/// passes it for one statement keeps the observer for the handle after.
fn progress_to(observer: &mut Option<&mut dyn Observer>) -> impl FnMut(Progress) {
    move |event| {
        if let Some(observer) = observer.as_deref_mut() {
            observer.progress(event);
        }
    }
}

/// Refuses a launch that supplies streams of its own, a capture's where it
/// `captures` and a terminal's where it has a `terminal`, for a plan that
/// directs one of them somewhere else.
fn check_supplied(plan: &LaunchPlan, captures: bool, terminal: bool) -> Result<(), Error> {
    if captures {
        check_capture_composes(plan)?;
    }
    if terminal {
        check_terminal_composes(plan)?;
    }
    Ok(())
}

/// The caller's end of the terminal a launch was given, from the `primary` that
/// came back with it: a launch on a terminal that brought none back broke its
/// protocol.
fn terminal_of(primary: Option<OwnedFd>) -> Result<Pty, Error> {
    primary
        .map(Pty::new)
        .ok_or_else(|| launch_channel_error(Errno::PROTO))
}

/// Refuses a capturing launch of a sandbox whose output pair is directed
/// somewhere else.
///
/// Capture supplies a pipe for each output stream, which is a destination; a
/// plan that names one of its own contradicts it, and the caller meant one of
/// the two. [`Stdio::Inherit`](crate::Stdio::Inherit) names none, so it composes
/// with capture and is what every sandbox carries unless the caller said
/// otherwise.
///
/// Standard input is not part of this: capture never touches it, so no
/// disposition of it can contradict a capturing launch.
fn check_capture_composes(plan: &LaunchPlan) -> Result<(), Error> {
    check_composes(
        "an observer's capture pipe",
        &[
            ("standard output", &plan.stdout),
            ("standard error", &plan.stderr),
        ],
    )
}

/// Refuses a terminal launch of a sandbox whose streams are directed somewhere
/// else.
///
/// The replica is all three streams, so a disposition naming a different
/// destination is a contradiction: the caller asked for two things. As with
/// capture, [`Stdio::Inherit`](crate::Stdio::Inherit) names no destination and
/// is therefore no contradiction — the launch is free to supply one, and the
/// terminal overrides nothing the caller said.
fn check_terminal_composes(plan: &LaunchPlan) -> Result<(), Error> {
    check_composes(
        "a terminal",
        &[
            ("standard input", &plan.stdin),
            ("standard output", &plan.stdout),
            ("standard error", &plan.stderr),
        ],
    )
}

/// Refuses `attachment` for a launch where one of `streams`, each named
/// beside its disposition, is directed somewhere else: the launch supplies
/// the stream, and a disposition naming a destination of its own
/// contradicts it.
fn check_composes(
    attachment: &'static str,
    streams: &[(&'static str, &mechanism::StdioPlan)],
) -> Result<(), Error> {
    for &(stream, disposition) in streams {
        if disposition.names_a_destination() {
            return Err(crate::ConfigError::StreamAttachmentConflict { stream, attachment }.into());
        }
    }
    Ok(())
}

/// Helpers the unit tests of a running sandbox, and of the placeholders its
/// launch leaves, share: a pidfd standing in for a supervisor.
#[cfg(test)]
pub(crate) mod fixture {
    use std::os::fd::OwnedFd;

    use rustix::process::{self, Pid, PidfdFlags};

    /// A pidfd for `child`, a process this test started.
    pub(crate) fn pidfd_of(child: &std::process::Child) -> OwnedFd {
        let pid = Pid::from_raw(i32::try_from(child.id()).expect("a pid fits"))
            .expect("a process id is not zero");
        process::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd")
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::fd::readable_by;
    use rustix::pipe::{PipeFlags, pipe_with};
    use rustix::process;
    use rustix::process::{Pid, PidfdFlags};

    use super::fixture::pidfd_of;
    use super::*;
    use crate::observer::Progress;

    /// How many clock ticks a wait may use over the window below while it
    /// blocks. A spinning wait uses the whole window, a hundred and more.
    const IDLE_TICKS: u64 = 20;

    /// A reaped process's pidfd reports a hangup whatever is asked of it, and
    /// the pump holds the supervisor's for as long as it waits. Without a PID
    /// namespace the supervisor is reaped as soon as it exits, while a
    /// descendant may hold the captured output open long after. Waiting out
    /// that stream must block, not spin on the pidfd.
    #[test]
    fn a_wait_on_a_stream_that_outlives_the_supervisor_blocks() {
        // The supervisor: a process that exits and is reaped before the wait.
        let mut supervisor = std::process::Command::new("true")
            .spawn()
            .expect("a process to stand for the supervisor");
        let pid = Pid::from_raw(i32::try_from(supervisor.id()).expect("a pid fits"))
            .expect("a process id is not zero");
        let pidfd = process::pidfd_open(pid, PidfdFlags::empty()).expect("a pidfd");
        supervisor.wait().expect("the stand-in is reaped");

        // The outcome is already waiting in the status pipe.
        let (status, status_write) = pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        let record = mechanism::encode_status(mechanism::STATUS_EXITED, 0, None);
        rustix::io::write(&status_write, &record).expect("the record fits the pipe");
        drop(status_write);

        // A descendant's hold on standard output, released after the window.
        let window = Duration::from_millis(1500);
        let (stdout, stdout_write) = pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        let holder = std::thread::spawn(move || {
            std::thread::sleep(window);
            drop(stdout_write);
        });

        let (control, _peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair stands in for the control channel");
        let mut observer = |_: Progress| {};
        let mut running = Running::from_launched(
            mechanism::Launched {
                pidfd,
                pid: supervisor.id(),
                control,
                status,
                stdout: Some(stdout),
                stderr: None,
                reap: None,
                foreground: None,
                #[cfg(feature = "hardening")]
                seccomp_reports: None,
            },
            Some(&mut observer),
            PlaceholderGuard::default(),
            Readiness::new().expect("an epoll set"),
            None,
            None,
        )
        .expect("the channels join the readiness set");

        let thread = rustix::thread::gettid().as_raw_nonzero().get();
        let before = ferroday_cage_testkit::process::thread_ticks(thread);
        let started = Instant::now();
        let outcome = running.wait().expect("the outcome is collected");
        let used = ferroday_cage_testkit::process::thread_ticks(thread) - before;
        holder.join().expect("the holder releases the stream");

        assert_eq!(outcome.code(), Some(0));
        assert!(
            started.elapsed() >= window - Duration::from_millis(100),
            "the wait returned before the stream closed"
        );
        assert!(
            used < IDLE_TICKS,
            "the wait spun: {used} ticks while the stream was held open"
        );
    }

    /// A wait whose deadline has already passed still serves what is ready,
    /// so repeating a zero wait collects an outcome waiting in the status pipe
    /// rather than reporting the deadline passed before reading anything.
    #[test]
    fn a_wait_whose_deadline_has_passed_serves_what_is_ready() {
        let mut supervisor = std::process::Command::new("true")
            .spawn()
            .expect("a process to stand for the supervisor");
        let pidfd = pidfd_of(&supervisor);
        supervisor.wait().expect("the stand-in is reaped");
        let (status, status_write) = pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        let record = mechanism::encode_status(mechanism::STATUS_EXITED, 3, None);
        rustix::io::write(&status_write, &record).expect("the record fits the pipe");
        drop(status_write);
        let (control, _peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair stands in for the control channel");
        let mut running = Running::from_launched(
            mechanism::Launched {
                pidfd,
                pid: supervisor.id(),
                control,
                status,
                stdout: None,
                stderr: None,
                reap: None,
                foreground: None,
                #[cfg(feature = "hardening")]
                seccomp_reports: None,
            },
            None,
            PlaceholderGuard::default(),
            Readiness::new().expect("an epoll set"),
            None,
            None,
        )
        .expect("the channels join the readiness set");
        // One wait reads the record and the next sees the supervisor gone.
        let outcome = (0..3).find_map(|_| {
            running
                .wait_timeout(Duration::ZERO)
                .expect("the channels are served")
        });
        assert_eq!(outcome.and_then(|status| status.code()), Some(3));
    }

    /// A wait that its deadline ends has delivered what the command wrote
    /// before it, more than the one chunk of it a pass reads.
    #[test]
    fn a_wait_its_deadline_ends_delivers_what_the_stream_holds() {
        let mut supervisor = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a process to stand for the supervisor");
        let (status, _status_write) = pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        let (stdout, stdout_write) = pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        let (control, _peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair stands in for the control channel");
        let mut collect = Collect::default();
        let mut running = Running::from_launched(
            mechanism::Launched {
                pidfd: pidfd_of(&supervisor),
                pid: supervisor.id(),
                control,
                status,
                stdout: Some(stdout),
                stderr: None,
                reap: None,
                foreground: None,
                #[cfg(feature = "hardening")]
                seccomp_reports: None,
            },
            Some(&mut collect),
            PlaceholderGuard::default(),
            Readiness::new().expect("an epoll set"),
            None,
            None,
        )
        .expect("the channels join the readiness set");
        let written = vec![b'x'; 60_000];
        mechanism::frame::write_full(stdout_write.as_fd(), &written)
            .expect("the output fits the pipe");
        let waited = running
            .wait_timeout(Duration::ZERO)
            .expect("the channels are served");
        assert_eq!(waited, None, "the command runs on");
        drop(running);
        supervisor.kill().expect("the stand-in is ended");
        supervisor.wait().expect("the stand-in is reaped");
        let outcome = ExitStatus::signaled(Signal::KILL.as_raw());
        assert_eq!(
            collect.into_output(outcome, None).stdout.len(),
            written.len()
        );
    }

    /// A handle whose readiness set cannot hold its channels never reaches the
    /// caller, so the sandbox it would have been a handle to is ended.
    #[test]
    fn a_handle_that_cannot_be_made_leaves_nothing_running() {
        use std::os::unix::process::ExitStatusExt;

        let mut supervisor = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a process to stand for the supervisor");
        // A regular file is nothing an epoll set holds.
        let status = std::fs::File::open("/proc/self/exe").expect("the test binary opens");
        let (control, _peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair stands in for the control channel");
        let made = Running::from_launched(
            mechanism::Launched {
                pidfd: pidfd_of(&supervisor),
                pid: supervisor.id(),
                control,
                status: status.into(),
                stdout: None,
                stderr: None,
                reap: None,
                foreground: None,
                #[cfg(feature = "hardening")]
                seccomp_reports: None,
            },
            None,
            PlaceholderGuard::default(),
            Readiness::new().expect("an epoll set"),
            None,
            None,
        );
        assert!(matches!(made, Err(Error::Spawn { .. })), "{made:?}");
        let ended = supervisor.wait().expect("the stand-in is reaped");
        assert_eq!(ended.signal(), Some(Signal::KILL.as_raw()));
    }

    /// A fork copies the descriptor table, so a process the caller forks while
    /// a sandbox runs, another launch's stage before its sweep among them,
    /// holds the sandbox's channels open after the handle has closed them. A
    /// channel the handle has finished with leaves the readiness set all the
    /// same, or the set reports it, hung up, for as long as the copy lives,
    /// and an event loop waiting on the set spins.
    #[test]
    fn a_closed_channel_leaves_the_readiness_set_while_a_copy_of_it_lives() {
        // The supervisor: a process that exits and is reaped before the wait.
        let mut supervisor = std::process::Command::new("true")
            .spawn()
            .expect("a process to stand for the supervisor");
        let pidfd = pidfd_of(&supervisor);
        supervisor.wait().expect("the stand-in is reaped");

        let (status, status_write) = pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        let (stdout, stdout_write) = pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        // What a concurrent fork holds: the channels' own open file
        // descriptions, under descriptors of its own.
        let copies = [&status, &stdout].map(|fd| fd.try_clone().expect("a duplicate"));

        let (control, _peer) = rustix::net::socketpair(
            rustix::net::AddressFamily::UNIX,
            rustix::net::SocketType::STREAM,
            rustix::net::SocketFlags::CLOEXEC,
            None,
        )
        .expect("a socket pair stands in for the control channel");
        let mut collect = Collect::default();
        let mut running = Running::from_launched(
            mechanism::Launched {
                pidfd,
                pid: supervisor.id(),
                control,
                status,
                stdout: Some(stdout),
                stderr: None,
                reap: None,
                foreground: None,
                #[cfg(feature = "hardening")]
                seccomp_reports: None,
            },
            Some(&mut collect),
            PlaceholderGuard::default(),
            Readiness::new().expect("an epoll set"),
            None,
            None,
        )
        .expect("the channels join the readiness set");
        let quiet = |running: &Running<'_>| {
            !readable_by(running, Instant::now() + Duration::from_millis(100))
        };

        // The command writes its output and closes it; its outcome is still
        // to come. The end of the stream arrives once every copy of its write
        // end has closed, and a test forking beside this one holds a copy of
        // its own until that fork executes or exits, so it is waited for.
        rustix::io::write(&stdout_write, b"out").expect("the output fits the pipe");
        drop(stdout_write);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            assert_eq!(running.try_wait().expect("the stream is served"), None);
            if running.stdout.is_none() {
                break;
            }
            assert!(
                readable_by(&running, deadline),
                "the stream was never closed"
            );
        }
        assert!(quiet(&running), "the set reports the closed stream");

        // The outcome arrives, and the supervisor that sent it is gone.
        let record = mechanism::encode_status(mechanism::STATUS_EXITED, 0, None);
        rustix::io::write(&status_write, &record).expect("the record fits the pipe");
        drop(status_write);
        let deadline = Instant::now() + Duration::from_secs(10);
        let outcome = loop {
            if let Some(outcome) = running.try_wait().expect("the outcome is collected") {
                break outcome;
            }
            assert!(
                readable_by(&running, deadline),
                "the outcome went unreported"
            );
        };
        assert_eq!(outcome.code(), Some(0));
        assert!(
            quiet(&running),
            "the set reports a channel once the outcome is known"
        );
        drop(running);
        drop(copies);
        assert_eq!(collect.into_output(outcome, None).stdout, b"out");
    }
}
