//! Running a further command in a sandbox that is running: what a handle keeps
//! to join it by, and the launch of the command.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use rustix::io::Errno;

use super::{Readiness, Running, check_capture_composes, check_terminal_composes, progress_to};
use crate::cgroup::Cgroup;
use crate::error::{ConfigError, Error, SetupStep};
use crate::exec::Exec;
use crate::mechanism::{self, LaunchPlan, launch_channel_error};
use crate::observer::Observer;
use crate::placeholder::PlaceholderGuard;
use crate::terminal::{Pty, Terminal};

/// The sandbox a handle's command runs in, as a further command joins it.
#[derive(Clone)]
pub(super) enum Sandbox {
    /// The handle is the launch's own: the plan it launched, the process its
    /// launch left holding the namespaces, and its cgroup are the sandbox's.
    Launched(Arc<LaunchPlan>),
    /// The handle is a further command's, which shares what the sandbox's own
    /// handle made for it, so a command it starts joins the same sandbox.
    Joined(Arc<Joinable>),
}

impl Sandbox {
    /// What a launch of `plan` leaves a further command to join: a container's
    /// sandbox, and nothing for a restriction.
    pub(super) fn of(plan: &Arc<LaunchPlan>) -> Option<Sandbox> {
        matches!(plan.confinement, mechanism::Confinement::Container)
            .then(|| Sandbox::Launched(Arc::clone(plan)))
    }
}

/// What a further command joins a running sandbox through.
pub(super) struct Joinable {
    /// The plan of the sandbox's own launch, which a further command's plan is
    /// the launch's with the command replaced; see `Exec::plan`.
    plan: Arc<LaunchPlan>,
    /// A pidfd of the process holding the sandbox's namespaces: its init, or
    /// without a PID namespace the launch stage that supervises its first
    /// command from outside. Either lives exactly as long as the sandbox, so
    /// its exit is the sandbox's end.
    holder: OwnedFd,
    /// The holder's pid in the caller's PID namespace; see
    /// [`JoinTarget`](mechanism::JoinTarget).
    holder_pid: u32,
    /// The sandbox's cgroup, whose leaf a further command's launch stage joins.
    /// Held as a kill handle holds it, for as long as the further command's
    /// handle lives; killing it stays the sandbox's own handle's.
    cgroup: Option<Arc<Cgroup>>,
}

/// How long a further command's launch waits, after a failure an ending
/// sandbox causes, for the sandbox's holder to be seen exiting.
///
/// A holder that is exiting gives up its namespaces before its exit shows on
/// its pidfd, and an init then ends its PID namespace, waiting for every member
/// to be gone. Meanwhile the join answers `ESRCH`, and a fork into the
/// namespace `ENOMEM`. The members are killed, so the wait is short, and a
/// failure that is genuinely memory's costs this long once.
const ENDING_PATIENCE: Duration = Duration::from_secs(1);

/// The error a further command's failed launch reports: [`Error::SandboxEnded`]
/// where the sandbox's end is what failed it, and `err` otherwise.
///
/// A failure is the sandbox's end where the holder has exited by the time it
/// is read. The two an ending holder causes before its exit shows on its pidfd,
/// the join's `ESRCH` and the fork's `ENOMEM`, give it [`ENDING_PATIENCE`] to
/// be seen exiting.
fn sandbox_ended(err: Error, holder: BorrowedFd<'_>) -> Error {
    let caused_by_an_ending_holder = |step: SetupStep, source: &std::io::Error| {
        let errno = source.raw_os_error();
        match step {
            SetupStep::JoinSandbox => errno == Some(Errno::SRCH.raw_os_error()),
            SetupStep::ForkCommand => errno == Some(Errno::NOMEM.raw_os_error()),
            _ => false,
        }
    };
    let patience = match &err {
        Error::Setup { step, source, .. } if caused_by_an_ending_holder(*step, source) => {
            ENDING_PATIENCE
        }
        _ => Duration::ZERO,
    };
    if mechanism::exits_within(holder, patience) {
        Error::SandboxEnded
    } else {
        err
    }
}

/// `err`, or [`Error::SandboxPaused`] where the join it stands for was not done
/// in time and the sandbox is paused. A pause made once the command was on its way
/// in stops it short of its exec, as one made before is refused.
fn stopped_by_a_pause(err: Error, sandbox: Option<&Cgroup>) -> Error {
    let ran_out = matches!(
        &err,
        Error::Setup { step: SetupStep::JoinSandbox, source, .. }
            if source.raw_os_error() == Some(Errno::TIMEDOUT.raw_os_error())
    );
    if ran_out && sandbox.is_some_and(Cgroup::is_paused) {
        Error::SandboxPaused
    } else {
        err
    }
}

/// Running a further command in the sandbox.
impl<'obs> Running<'obs> {
    /// Runs a further command in this handle's sandbox, confined as its first
    /// command is, and returns a handle to it.
    ///
    /// The command joins the sandbox the handle's own command runs in: its
    /// root and every mount its setup made, its processes, its network and any
    /// network stack attached to it, its hostname, its IPC namespace, and its
    /// cgroup and limits. It enters a nested user and mount namespace of its
    /// own, as the first command did, copied from the sandbox's setup rather
    /// than from the first command's, so a read-only bind is as read-only to it
    /// and a mount the first command made in its own namespace is not seen. Its
    /// identity, resource limits and hardening are the launch's, applied afresh:
    /// it is a Landlock domain and a seccomp filter of its own, with the same
    /// rules. [`Exec`] says what the exec states itself.
    ///
    /// Like [`Cage::spawn`](crate::Cage::spawn), this blocks until the command
    /// is executing, so a failure of its setup, its exec included, is reported
    /// here. It costs a fork, the join, the nested namespace and the hardening,
    /// and none of the sandbox's own setup.
    ///
    /// # Commands side by side
    ///
    /// Each command is a user namespace of its own, so one cannot `ptrace`
    /// another, or read another's `/proc/<pid>/environ`, `fd` or `mem`. Each can
    /// see the others in `/proc` and signal them, as every process of the
    /// sandbox can, unless the hardening sets Landlock's signal scope, under
    /// which each command is a domain the others cannot signal. A command can
    /// therefore end or stop another, a further command still being set up
    /// included. One stopped before its exec would hold this call for as long
    /// as it stayed stopped, so the call is bounded: a further command that has
    /// not reached its exec ten seconds after its fork is killed, with its
    /// launch stage, and the call fails. A further command's setup costs about
    /// a millisecond.
    ///
    /// A command on a terminal of its own has the terminal's replica in the
    /// `/dev/pts` every command of the sandbox shares, owned by the identity
    /// each of them runs under. Another command can open it there, and so write
    /// to the terminal or read what is typed at it, as two sessions of one user
    /// can on any host.
    ///
    /// # Lifetime
    ///
    /// The returned handle governs the further command and not the sandbox: its
    /// [`terminate`](Self::terminate) signals that command, and its
    /// [`kill`](Self::kill) ends it. Where the sandbox has a cgroup, from
    /// [`cgroup_parent`](crate::CageBuilder::cgroup_parent), the command runs in
    /// a cgroup of its own beneath the sandbox's, still held to the sandbox's
    /// limits, and the kill ends everything the command started through that
    /// cgroup, as a sandbox's own kill ends its tree. Without a cgroup it
    /// signals the command alone, as a launch without a PID namespace does, and
    /// what the command started runs on until the sandbox ends. Its
    /// [`stop_with_caller`](Exec::stop_with_caller) ends the command, and its
    /// cgroup's tree, not the sandbox. A further command's handle runs further
    /// commands in the same sandbox.
    ///
    /// The sandbox ends as it always does, with its first command. With a PID
    /// namespace that ends every further command too, which reports `SIGKILL`.
    /// Without one a further command runs on, as the first command's own
    /// descendants do, unless a kill of the sandbox's cgroup ends it.
    ///
    /// Inside the sandbox the command's parent is outside its PID namespace, so
    /// `getppid` answers 0, and a process it leaves behind is reparented to the
    /// sandbox's init. Its [`usage`](Self::usage) is what the command and the
    /// descendants it waited for used, and with a cgroup of its own the
    /// processor time its whole tree used there. The sandbox's memory and
    /// process figures are the sandbox's cgroup's and stay on its own handle.
    ///
    /// # Errors
    ///
    /// [`Error::SandboxEnded`] where the sandbox has ended, before or while the
    /// command joined it, [`Error::SandboxPaused`] where it is
    /// [paused](Self::pause), which takes the bound above to say where the pause
    /// came as the command joined, and [`ConfigError::ExecIntoRestriction`] on a
    /// restriction's handle, which has nothing to join. A command the launch's
    /// composition refuses is a configuration error, as at build. The join
    /// itself fails as [`Error::Setup`] at [`SetupStep::JoinSandbox`], where
    /// the caller runs under a seccomp policy that refuses `setns`, for one,
    /// and with `ETIMEDOUT` there where the command did not reach its exec
    /// within the bound above.
    pub fn exec(&self, exec: &Exec) -> Result<Running<'static>, Error> {
        Running::join(self.joinable()?, exec, None, None).map(|(running, _)| running)
    }

    /// Runs a further command in this handle's sandbox, capturing its output
    /// for the observer, and returns a handle to it.
    ///
    /// Like [`exec`](Self::exec), with the capture
    /// [`Cage::spawn_with`](crate::Cage::spawn_with) makes for a first command.
    /// What the command starts inherits the captured streams and, without a
    /// PID namespace of the command's own, can outlive it; its wait does not
    /// wait for that process, and delivers what the command wrote: see
    /// [`wait`](Self::wait).
    pub fn exec_with<'o>(
        &self,
        exec: &Exec,
        observer: &'o mut dyn Observer,
    ) -> Result<Running<'o>, Error> {
        Running::join(self.joinable()?, exec, Some(observer), None).map(|(running, _)| running)
    }

    /// Runs a further command in this handle's sandbox on a pseudoterminal of
    /// its own, returning a handle to it and the caller's end of the terminal.
    ///
    /// Like [`exec`](Self::exec), with the terminal
    /// [`Cage::spawn_terminal`](crate::Cage::spawn_terminal) gives a first
    /// command: allocated from the `/dev/ptmx` the sandbox's mount profile
    /// provides, so its replica is a node the command can name, and the
    /// controlling terminal of a session the command leads. The further
    /// command's [`Exec`] names no stream of its own, since all three are the
    /// terminal.
    ///
    /// # Errors
    ///
    /// As [`exec`](Self::exec)'s, and [`ConfigError::StreamAttachmentConflict`]
    /// where the exec names a stream of its own.
    pub fn exec_terminal(
        &self,
        exec: &Exec,
        terminal: &Terminal,
    ) -> Result<(Running<'static>, Pty), Error> {
        let (running, primary) = Running::join(self.joinable()?, exec, None, Some(terminal))?;
        let primary = primary.ok_or_else(|| launch_channel_error(Errno::PROTO))?;
        Ok((running, Pty::new(primary)))
    }

    /// What a further command joins this handle's sandbox through.
    ///
    /// The sandbox's own handle makes it from the plan it launched, a
    /// duplicate of the pidfd of the process holding the namespaces, and the
    /// cgroup. A further command's handle shares the one it was made with.
    fn joinable(&self) -> Result<Arc<Joinable>, Error> {
        let plan = match &self.sandbox {
            None => return Err(ConfigError::ExecIntoRestriction.into()),
            Some(Sandbox::Joined(joinable)) => return Ok(Arc::clone(joinable)),
            Some(Sandbox::Launched(plan)) => plan,
        };
        // With a PID namespace the anchor is the init. Without one it is the
        // first command, in nested namespaces of its own, and the sandbox's are
        // held by the launch stage this handle reaps, which is gone once reaped.
        let holder = if plan.pid_namespace {
            Some((self.pidfd.as_fd(), self.pid))
        } else {
            self.reap
                .as_ref()
                .map(|stage| (stage.pidfd(), stage.pid().as_raw_nonzero().get() as u32))
        };
        let (holder, holder_pid) = holder.ok_or(Error::SandboxEnded)?;
        let holder = holder
            .try_clone_to_owned()
            .map_err(|source| Error::Spawn { source })?;
        Ok(Arc::new(Joinable {
            plan: Arc::clone(plan),
            holder,
            holder_pid,
            cgroup: self.cgroup.clone(),
        }))
    }

    /// Launches `exec` into the sandbox `joinable` names, on `terminal` where
    /// it names one, and wraps its channels, returning the terminal's primary
    /// beside them.
    fn join(
        joinable: Arc<Joinable>,
        exec: &Exec,
        mut observer: Option<&'obs mut dyn Observer>,
        terminal: Option<&Terminal>,
    ) -> Result<(Running<'obs>, Option<OwnedFd>), Error> {
        if mechanism::has_exited(joinable.holder.as_fd()) {
            return Err(Error::SandboxEnded);
        }
        // The command would join a stopped cgroup, and stop short of its exec.
        if joinable.cgroup.as_deref().is_some_and(Cgroup::is_paused) {
            return Err(Error::SandboxPaused);
        }
        let plan = exec.plan(&joinable.plan)?;
        let observe = observer.is_some();
        if observe {
            check_capture_composes(&plan)?;
        }
        if terminal.is_some() {
            check_terminal_composes(&plan)?;
        }
        let ready = Readiness::new()?;
        // Where the sandbox has a cgroup, the command gets one of its own
        // beneath it, which this handle kills and removes as a sandbox's own
        // handle does the sandbox's.
        let cgroup = joinable
            .cgroup
            .as_ref()
            .map(|sandbox| sandbox.beneath(plan.stop_with_caller))
            .transpose()?;
        let spawned = mechanism::spawn(
            &plan,
            observe,
            terminal,
            cgroup.as_ref().map(Cgroup::procs),
            Some(mechanism::JoinTarget {
                holder: joinable.holder.as_fd(),
                pid: joinable.holder_pid,
            }),
            &mut progress_to(&mut observer),
            // A joining launch mounts nothing, so it creates no target.
            &mut Vec::new(),
        );
        let (launched, primary) = spawned
            .inspect_err(|_| Cgroup::abandon(cgroup.as_ref()))
            .map_err(|err| sandbox_ended(err, joinable.holder.as_fd()))
            .map_err(|err| stopped_by_a_pause(err, joinable.cgroup.as_deref()))?;
        let running = Running::from_launched(
            launched,
            observer,
            PlaceholderGuard::default(),
            ready,
            cgroup.map(Arc::new),
            Some(Sandbox::Joined(joinable)),
        )?;
        Ok((running, primary))
    }
}
