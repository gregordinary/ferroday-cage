//! The restriction fallback: confine a plain spawned command with Landlock
//! and seccomp, for hosts without unprivileged user namespaces.
//!
//! A [`Restriction`] is the degraded counterpart of a [`Cage`], for a host that
//! cannot provide the namespaces and root-swap a cage is built from. It spawns
//! the command directly on the host, confined by the same Landlock filesystem
//! and network rules and seccomp filters the cage's hardening layer applies,
//! always under the no-new-privileges flag. The command runs in the host PID
//! space as the calling user, unmapped.
//!
//! Each control confines only what it covers, and nothing is confined by
//! default:
//!
//! - a Landlock filesystem grant restricts the host filesystem to the granted
//!   paths, but with no filesystem grant the command sees the entire host
//!   filesystem;
//! - a Landlock network grant restricts *TCP* bind and connect to the granted
//!   ports, and has the network filter refuse the Multipath TCP and SMC
//!   sockets that would reach TCP services past it, but leaves UDP, other
//!   socket families, and — with no network grant — all networking
//!   unrestricted;
//! - a seccomp filter restricts syscalls, but confines neither the filesystem
//!   nor the network.
//!
//! A restriction confined only by seccomp therefore still exposes the whole
//! host filesystem as the calling user; the filesystem boundary is the
//! Landlock grant, not the filter.
//!
//! # Residual host surface
//!
//! Because a restriction runs a host process with no namespace or root-swap
//! isolation, several host-reaching surfaces are governed only by the controls
//! the restriction applies. A restriction always drops to the empty capability
//! set, so no capability-gated reach remains; what is left is same-credential
//! access:
//!
//! - **Signals.** The command shares the host's PID space and runs as the
//!   calling user, so it can signal every process that user owns, and
//!   `kill(-1, ..)` reaches all of them at once.
//! - **Abstract-socket services.** An abstract `AF_UNIX` address belongs to the
//!   network namespace, which a restriction shares, so the session bus and the
//!   X server are reachable through theirs. A Landlock network grant governs TCP
//!   alone, and a seccomp filter cannot read the address a connect names.
//! - **Pathname sockets.** A unix socket at a path the command can name accepts
//!   its connection: the session bus's and the user's service manager's under
//!   `/run/user`, an SSH agent's, a container runtime's. A Landlock filesystem
//!   grant governs files, not a `connect`, before ABI 9. From ABI 9, the
//!   unix-socket restriction,
//!   [`landlock_resolve_unix`](RestrictionBuilder::landlock_resolve_unix), on
//!   by default, confines it to the sockets the command created and those
//!   beneath a path granted
//!   [`FsAccess::RESOLVE_UNIX`](crate::FsAccess::RESOLVE_UNIX).
//! - **Same-user `/proc` and `ptrace`.** A command with no Landlock domain can
//!   `ptrace` the calling user's other processes, where the host's Yama policy
//!   permits it, and read their `/proc/<pid>/{environ,mem,maps}`. Any Landlock
//!   domain refuses both against a process outside it, whatever it grants.
//! - **Other processes' limits and scheduling.** The kernel lets the command
//!   change the resource limits, scheduling and I/O priority of every process
//!   the calling user owns, through `prlimit64`, `setpriority`, the
//!   `sched_set*` calls and `ioprio_set`, and no Landlock scope governs them:
//!   lowering a process's `RLIMIT_CPU` ends it. Under the signal scope, a
//!   restriction's default from ABI 6, the launch installs the process filter,
//!   which refuses each where it names a process other than the command's
//!   own, a thread of its own included; see [`LandlockScope::Signal`]. Without
//!   the scope the reach stays open.
//! - **Other processes' files in `/proc`.** The command can write the files of
//!   `/proc/<pid>` that the kernel lets a process's user write without a ptrace
//!   check, for every process the calling user owns: a raised `oom_score_adj`
//!   makes one the out-of-memory killer's first choice, and `oom_adj`,
//!   `autogroup`, `coredump_filter` and `clear_refs` are others. Neither a scope
//!   nor the process filter governs a file write. A Landlock domain that governs
//!   writing files, which any grant of reading, writing or executing gives,
//!   refuses them wherever it grants no write beneath `/proc`; the domain of the
//!   scopes alone, or of a
//!   [`FsAccess::RESOLVE_UNIX`](crate::FsAccess::RESOLVE_UNIX) grant alone,
//!   governs no file.
//! - **SysV IPC and POSIX message queues.** A restriction creates no IPC
//!   namespace, so the command can attach to, read, write and remove every
//!   SysV shared memory segment, message queue and semaphore set whose
//!   permissions admit the calling user, and no Landlock right or scope
//!   governs them. It can open the user's POSIX message queues with
//!   `mq_open` too, unless its Landlock domain governs files: a grant of
//!   reading, writing or executing refuses that open, since a queue lies
//!   beneath no path a grant names. It leaves `mq_unlink`, which removes one.
//!   The curated denylist refuses none of these calls, since a sandbox's IPC
//!   namespace makes them its own; a [`SeccompRules`](crate::SeccompRules)
//!   policy that lists them beside the roster closes both, as the guide's
//!   [restriction
//!   chapter](https://gregordinary.github.io/ferroday-cage/restriction-fallback.html#refusing-sysv-ipc-and-posix-message-queues)
//!   shows.
//! - **The user's keyrings.** The fresh session keyring every launch joins
//!   ends possession of the caller's session keys, but the user keyring, the
//!   user session keyring, and the persistent keyring belong to the user rather
//!   than the session. The command is that user, so it can link them into its
//!   own keyring and read every key they hold. A launch the kernel refuses the
//!   fresh keyring refuses the command every key syscall instead, which closes
//!   this too. See [The session
//!   keyring](https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#the-session-keyring).
//! - **The caller's terminal.** A command holding a descriptor onto the
//!   caller's terminal can read what is typed at it, change its settings, and —
//!   where the terminal is the command's own controlling terminal — push input
//!   into it with the `TIOCSTI` ioctl. Landlock does not close this, whatever
//!   the ABI: its rights bind a descriptor when it is opened, and an inherited
//!   terminal was opened before the ruleset existed. Neither does a namespace or
//!   a swapped root: a controlling terminal is reached through the session, not
//!   through the filesystem, and an inherited descriptor is reached through
//!   neither. What closes it is not handing the terminal over — see below — the
//!   `dev.tty.legacy_tiocsti` sysctl, which modern kernels default to off, or a
//!   seccomp filter on `ioctl`, which the curated denylist provides.
//!
//! On a kernel with Landlock ABI 6 (Linux 6.12) or later, a restriction closes
//! signals, other processes' limits and scheduling, abstract-socket services,
//! and same-user `/proc` reading and `ptrace`. Other processes' files in `/proc`
//! it closes only under a grant of reading, writing or executing, with none of
//! writing beneath `/proc`. Its default
//! [`landlock_scope`](RestrictionBuilder::landlock_scope) confines signals and
//! abstract-socket connections to the processes the command started, the signal
//! scope brings the process filter with it, and the scopes give every
//! restriction a Landlock domain, grants or none. From ABI 9 it closes pathname
//! sockets too, through the unix-socket restriction it applies by default. On
//! an older kernel the defaults it cannot enforce are dropped and those reaches
//! stay open. From ABI 2 a restriction left at its defaults has a domain there
//! all the same, one that confines nothing of its own, so same-user `/proc`
//! reading and `ptrace` stay closed; the curated seccomp denylist blocks
//! `ptrace` and `process_vm_*` as well. Scopes
//! and the unix-socket restriction the caller names are refused there instead,
//! since nothing else would bound those reaches. The curated denylist also
//! blocks `keyctl`, which is what closes the keyrings. SysV IPC stays open on
//! every kernel, and so do POSIX message queues where no grant of reading,
//! writing or executing governs files.
//!
//! **A reachable service manager is unconfined execution.** The user's
//! service manager and the session bus listen on unix sockets: pathname ones
//! under `/run/user`, and on some hosts an abstract one. A command that reaches
//! either can ask it to start any command, as `systemd-run --user` does, and
//! that command runs as the calling user outside the restriction, held to none
//! of its Landlock rules, its seccomp filter, or its cgroup. A root caller's
//! command reaches the system's service manager the same way. Wherever
//! pathname sockets stay reachable, below ABI 9 or with the unix-socket
//! restriction turned off, or abstract ones without the abstract-socket scope,
//! a restriction confines a command only as far as the command does not ask.
//!
//! A default sandbox closes signals, abstract-socket services, pathname
//! sockets the caller does not bind in, and same-user `/proc` and `ptrace`,
//! through its PID, network and mount namespaces. Its own user namespace gives
//! it user keyrings of its own, so of the user's keyrings only a key whose
//! permissions grant its owner read stays reachable, by serial number.
//!
//! # The caller's terminal
//!
//! The terminal is not a namespace question, so a sandbox and a restriction
//! answer it the same way: **a sandboxed command reaches the caller's terminal
//! exactly through the standard streams the caller handed it.** Closing it
//! therefore takes all three streams, and each closes a different part.
//!
//! **Standard input decides the session.** A command that inherits it
//! ([`Stdio::Inherit`], the default) has been given the caller's terminal along
//! with it, so it stays in the caller's session. There the terminal is
//! reachable through file descriptor 0 and through `/dev/tty`, which is the
//! same terminal by a different name. A command that does not inherit it —
//! [`Stdio::Null`] or [`Stdio::Fd`] — runs in a session of its own, with no
//! controlling terminal at all: `/dev/tty` fails with `ENXIO`, and `TIOCSTI` is
//! refused on every terminal descriptor, because the kernel grants it only for
//! the caller's own controlling terminal.
//!
//! **The output pair is not closed by the session.** Run from a shell with no
//! redirection, file descriptors 1 and 2 are dups of one read-write open of the
//! caller's terminal, and a session of the sandbox's own does not take them
//! away. A command holding them can still read what is typed, leave the
//! terminal without echo with `tcsetattr`, and resize it with `TIOCSWINSZ`.
//! [`stdout`](RestrictionBuilder::stdout) and
//! [`stderr`](RestrictionBuilder::stderr) are what close that, and a capturing
//! launch closes it too by supplying pipes of its own.
//!
//! **What it costs.** A sandbox in a session of its own is outside the caller's
//! job control, so a caller that wants to stop it on an interrupt uses
//! [`Running::terminate`](crate::Running::terminate) or
//! [`Running::kill`](crate::Running::kill). It also has no job control of its
//! own, since the session it holds owns no terminal — and under
//! [`Stdio::Inherit`] it does, but only by taking the caller's terminal's
//! foreground process group, a shell inside the sandbox competing with the
//! caller's own shell for one terminal.
//!
//! A restriction is a deliberately weaker boundary with its own
//! configuration, not an automatic downgrade of a cage: its paths are host
//! paths, so the grants that make a command runnable (its interpreter and
//! libraries among them) must name host locations. A launch of a [`Cage`] on
//! a blocked host still fails with [`Error::UsernsUnavailable`]; a caller
//! that wants to degrade catches that error and runs its separately
//! configured restriction.
//!
//! Beyond the confinement, a restriction shares the cage's process model:
//! the clean deterministic environment, the standard-stream dispositions,
//! output streaming to an [`Observer`], a pseudoterminal of its own through
//! [`spawn_terminal`](Restriction::spawn_terminal), and the [`Running`] handle
//! with waiting, deadlines, termination, and kill. Because there is no PID
//! namespace, the same caveats as [`CageBuilder::pid_namespace`]`(false)`
//! apply: descendants of the command can outlive it, and a kill reaches only
//! the command process itself, unless the restriction has a cgroup of its own
//! from [`cgroup_parent`](RestrictionBuilder::cgroup_parent), through which it
//! ends every process of the tree. The cgroup is also what bounds the tree
//! together, where an [`rlimit`](RestrictionBuilder::rlimit) bounds each
//! process alone.
//!
//! [`Cage`]: crate::Cage
//! [`CageBuilder::pid_namespace`]: crate::CageBuilder::pid_namespace
//! [`Error::UsernsUnavailable`]: crate::Error::UsernsUnavailable

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::sync::Arc;

use rustix::thread::UnshareFlags;

use crate::cgroup::{CgroupLimit, CgroupReach, CgroupSettings};
use crate::command::{self, CommandRequest, Variables, setting};
use crate::error::{ConfigError, Error};
use crate::hardening::{LandlockScope, Request, SeccompPolicy};
use crate::limits::{Limit, Resource};
use crate::mechanism::{
    Confinement, HardeningPlan, IdentityPlan, LaunchPlan, ManagedPlaceholders, MountProfile,
    RootPlan, StdioPlan,
};
use crate::observer::{Observer, Output};
use crate::running::Running;
use crate::spec::Stdio;
use crate::status::ExitStatus;

/// Whether a restriction applies the unix-socket restriction where its caller
/// leaves it unset: it does, since a restriction has no root of its own to
/// leave the host's sockets out of, and the session bus and the user's service
/// manager among them start commands outside it. A kernel below Landlock ABI 9
/// drops it, as it drops the default scopes.
const RESOLVE_UNIX_BY_DEFAULT: bool = true;

/// A validated, ready-to-run restriction.
///
/// Constructed by [`Restriction::builder`]; all validation, the seccomp
/// compilation, and the Landlock lowering happen in
/// [`RestrictionBuilder::build`], which freezes the configuration into a
/// launch plan. [`run`](Restriction::run) then executes the command under
/// the restriction and blocks until it terminates.
///
/// # Example
///
/// Run a command that may read the system trees and a work directory, and
/// nothing else on the filesystem:
///
/// ```no_run
/// use ferroday_cage::{FsAccess, Restriction};
///
/// # fn main() -> ferroday_cage::Result<()> {
/// let status = Restriction::builder()
///     .command("/usr/bin/sort")
///     .args(["/work/input"])
///     .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/usr")
///     .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/lib")
///     .landlock_fs(FsAccess::READ, "/etc")
///     .landlock_fs(FsAccess::READ | FsAccess::WRITE, "/work")
///     .build()?
///     .run()?;
/// assert!(status.success());
/// # Ok(())
/// # }
/// ```
///
/// A `Restriction` holds no live resources — it is a frozen plan — so it is
/// `Clone` and every launch method takes `&self`, exactly as
/// [`Cage`](crate::Cage) is. One restriction can launch the same command any
/// number of times, concurrently or in sequence.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Restriction {
    /// The frozen launch plan the mechanism executes, shared with the handles
    /// its launches return.
    plan: Arc<LaunchPlan>,
}

impl Restriction {
    /// The environment this restriction will actually apply.
    ///
    /// The counterpart of [`Cage::resolved_inputs`](crate::Cage::resolved_inputs).
    /// Its mount list is always empty: a restriction confines a process in
    /// place rather than building a filesystem for it.
    pub fn resolved_inputs(&self) -> crate::ResolvedInputs {
        crate::ResolvedInputs::project(&self.plan)
    }

    /// The cgroup each launch of this restriction is placed in, or the limits
    /// its launches run without, or `None` where the configuration states
    /// neither.
    ///
    /// The counterpart of [`Cage::resolved_cgroup`](crate::Cage::resolved_cgroup).
    pub fn resolved_cgroup(&self) -> Option<crate::ResolvedCgroup> {
        crate::ResolvedCgroup::project(&self.plan)
    }

    /// What a launch of this restriction would answer a system call of its
    /// command, and which setting decides it.
    ///
    /// The counterpart of [`Cage::explain_syscall`](crate::Cage::explain_syscall).
    pub fn explain_syscall(&self, call: &crate::SyscallQuery) -> crate::Explanation {
        crate::explain::syscall(&self.plan, call)
    }

    /// What a launch of this restriction would decide about a path its command
    /// could open, and which setting decides it.
    ///
    /// The counterpart of [`Cage::explain_path`](crate::Cage::explain_path). A
    /// restriction's command sees the host's own tree, so the path is one of
    /// the host's, and what decides is the host's own mount there and
    /// Landlock, where the restriction grants any path.
    pub fn explain_path(&self, path: &crate::PathQuery) -> crate::Explanation {
        crate::explain::path(&self.plan, path)
    }

    /// What a launch of this restriction would decide about a network
    /// destination of its command, and which setting decides it.
    ///
    /// The counterpart of
    /// [`Cage::explain_destination`](crate::Cage::explain_destination). A
    /// restriction's command runs on the caller's own network, so the one
    /// thing that decides is Landlock's network rights, where the restriction
    /// grants any.
    #[cfg(feature = "netstack")]
    pub fn explain_destination(&self, to: &crate::DestinationQuery) -> crate::Explanation {
        crate::explain::destination(&self.plan, None, to)
    }

    /// Returns a builder for configuring a restriction.
    pub fn builder() -> RestrictionBuilder {
        RestrictionBuilder::default()
    }

    /// Runs the command under the restriction and blocks until it
    /// terminates.
    ///
    /// Returns `Ok` with the command's [`ExitStatus`] whenever the command
    /// was executed, regardless of its exit code. `Err` is reserved for the
    /// library failing: spawning the process, a setup step (a Landlock rule
    /// that cannot apply, a rejected filter), or collecting the outcome.
    ///
    /// The command runs with the stream dispositions the restriction carries,
    /// which are inherited unless the builder said otherwise.
    pub fn run(&self) -> Result<ExitStatus, Error> {
        self.spawn()?.wait()
    }

    /// Runs the command under the restriction, streaming its output to the
    /// observer, and blocks until it terminates.
    ///
    /// Like [`run`](Self::run), but the command's standard output and
    /// standard error are captured and delivered to `observer` as they are
    /// produced, on the calling thread.
    pub fn run_with(&self, observer: &mut dyn Observer) -> Result<ExitStatus, Error> {
        self.spawn_with(observer)?.wait()
    }

    /// Runs the command under the restriction and returns its exit status
    /// together with everything it wrote.
    ///
    /// The restriction's counterpart of [`Cage::output`](crate::Cage::output),
    /// with the same unbounded-capture caution: for a command whose output
    /// volume the caller does not control, run it with a
    /// [`Capped`](crate::Capped) observer instead.
    pub fn output(&self) -> Result<Output, Error> {
        Running::output(&self.plan)
    }

    /// Starts the command under the restriction and returns a handle to it.
    ///
    /// `spawn` blocks until the restriction is applied and the command is
    /// executing, so a setup failure is reported here, as the same typed
    /// error [`run`](Self::run) would return. The command runs with
    /// the stream dispositions the restriction carries; the returned [`Running`]
    /// waits for,
    /// signals, or kills it.
    pub fn spawn(&self) -> Result<Running<'static>, Error> {
        Running::launch(&self.plan, None)
    }

    /// Starts the command under the restriction, capturing its output for
    /// the observer, and returns a handle to it.
    ///
    /// Like [`spawn`](Self::spawn), but the command's standard output and
    /// standard error are captured into pipes. The captured bytes are
    /// delivered to `observer` while the returned handle is waited on; see
    /// [`Observer`].
    pub fn spawn_with<'obs>(
        &self,
        observer: &'obs mut dyn Observer,
    ) -> Result<Running<'obs>, Error> {
        Running::launch(&self.plan, Some(observer))
    }

    /// Starts the command on a pseudoterminal of its own, returning a handle to
    /// it and the caller's end of the terminal.
    ///
    /// The counterpart of
    /// [`Cage::spawn_terminal`](crate::Cage::spawn_terminal), and the fallback
    /// supports it in full. The terminal is allocated the same way, from the
    /// `/dev/ptmx` the command sees, which for a restriction is the host's, so
    /// its replica is a node of the host's `devpts` that the command can name.
    /// The command process is the session leader here, and the allocating
    /// process, since a restriction has no PID namespace and so no init above
    /// it.
    pub fn spawn_terminal(
        &self,
        terminal: &crate::Terminal,
    ) -> Result<(Running<'static>, crate::Pty), Error> {
        Running::launch_terminal(&self.plan, terminal)
    }
}

/// Builder for a [`Restriction`].
///
/// A restriction needs a command and at least one thing to enforce — a
/// Landlock grant or a seccomp policy; a restriction that restricts nothing
/// is rejected by [`build`](Self::build) rather than launching a plain
/// process that appears sandboxed.
///
/// The command starts in `/` with the deterministic base environment
/// (`PATH` alone) plus the caller's variables, inherited standard streams,
/// default signal dispositions, an empty signal mask, and a descriptor table
/// holding only its standard streams. It also starts with no capabilities: a
/// restriction always drops to the empty capability set, and the always-set
/// no-new-privileges flag keeps a set-user-ID or file-capabilities binary from
/// regaining any across the exec. This matters when the caller is privileged —
/// a root process on a host with unprivileged user namespaces disabled is a
/// plausible way to reach the restriction fallback — since it would otherwise
/// pass its full capability set to the command; when the caller is already
/// unprivileged the drop is a no-op.
#[derive(Debug, Clone)]
pub struct RestrictionBuilder {
    command: Option<std::path::PathBuf>,
    args: Vec<OsString>,
    env: Variables,
    /// Whether the deterministic base environment is composed under the
    /// caller's variables. Defaults to `true`, which is why this type carries
    /// a hand-written `Default` rather than deriving one.
    base_env: bool,
    workdir: Option<std::path::PathBuf>,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
    stop_with_caller: bool,
    rlimits: BTreeMap<Resource, (Limit, Limit)>,
    cgroup: CgroupSettings,
    allow_vsock: bool,
    hardening: Request,
    /// Whether the caller named the scopes through
    /// [`landlock_scope`](Self::landlock_scope), rather than leaving the default
    /// every restriction starts with. A kernel that cannot enforce a named scope
    /// refuses the build, and drops a default one.
    scopes_named: bool,
}

impl Default for RestrictionBuilder {
    fn default() -> Self {
        RestrictionBuilder {
            command: None,
            args: Vec::new(),
            env: Variables::default(),
            base_env: true,
            workdir: None,
            stdin: Stdio::default(),
            stdout: Stdio::default(),
            stderr: Stdio::default(),
            stop_with_caller: false,
            rlimits: BTreeMap::new(),
            cgroup: CgroupSettings::default(),
            allow_vsock: false,
            hardening: {
                // Every scope, which a restriction needs and a sandbox does not: it
                // has no PID namespace and no network namespace to hide the
                // calling user's other processes behind.
                let mut hardening = Request::default();
                hardening.set_scope(LandlockScope::ALL.iter().copied());
                hardening
            },
            scopes_named: false,
        }
    }
}

impl RestrictionBuilder {
    setting! {
        /// Sets the command to execute under the restriction.
        ///
        /// The path is a host path and must be absolute. It is not resolved
        /// against `PATH`. Executing it requires a Landlock grant with
        /// [`FsAccess::EXECUTE`] covering the file when any grant is configured.
        ///
        /// [`FsAccess::EXECUTE`]: crate::FsAccess::EXECUTE
        command
    }

    setting! {
        /// Sets a resource limit on the command.
        ///
        /// The restriction's counterpart of
        /// [`CageBuilder::rlimit`](crate::CageBuilder::rlimit), with the same
        /// semantics: the limit is applied to the command process before the
        /// hardening layer and inherited by every process it starts. It matters
        /// more here than in a cage, because a restriction has no namespaces at
        /// all — the only thing bounding what the command consumes is what the
        /// caller sets, this and a cgroup's limits. Each process is held to it
        /// alone, so a command that starts more processes uses more in all;
        /// [`cgroup_limit`](Self::cgroup_limit) bounds the tree together. The
        /// exception is [`Resource::Processes`], which the kernel counts per user:
        /// with no user namespace, the count is every process of the calling
        /// user's on the host, and a root caller's command is exempt from it, so
        /// [`build`](Self::build) refuses one for a root caller.
        rlimit
    }

    setting! {
        /// Places each launch in a cgroup of its own beneath `parent`.
        ///
        /// The restriction's counterpart of
        /// [`CageBuilder::cgroup_parent`](crate::CageBuilder::cgroup_parent), with
        /// the same semantics: the launch stage joins the cgroup's leaf before it
        /// runs anything, so the command and every process it starts are charged
        /// to the cgroup and held to its limits, and
        /// [`Running::kill`](crate::Running::kill) ends every process of the tree
        /// through it.
        ///
        /// # What the build requires
        ///
        /// The command runs as the caller's user in the host's cgroup namespace,
        /// and the kernel gives a cgroup's files to the user that created it. Left
        /// to itself, the command could lift its limits by writing the files that
        /// hold them, or leave the tree by writing its process id to the parent's
        /// `cgroup.procs`. It could also start a process in another cgroup with
        /// `clone3` and `CLONE_INTO_CGROUP`, which names the cgroup by a
        /// descriptor that may be opened with `O_PATH`, and Landlock checks no such
        /// open, or ask the user's service manager to start one over its socket or
        /// the session bus, as `systemd-run --user --scope` does. A restriction
        /// with a cgroup parent or a [`cgroup_limit`](Self::cgroup_limit) therefore
        /// builds only where each of these reaches is closed:
        ///
        /// - its Landlock domain governs file writes, which a grant of reading,
        ///   writing or executing gives it, and no grant carrying
        ///   [`FsAccess::WRITE`] reaches the cgroup v2 hierarchy's files. A grant
        ///   reaches them where the directory it opens is one of the hierarchy's,
        ///   a mount of it in this process's mount table, a directory above one,
        ///   or the directory one covers, by device and inode, since Landlock
        ///   binds a rule to an inode: a bind of `/` without its submounts reaches
        ///   them as `/` does. The grant is judged through links as the launch
        ///   resolves it;
        /// - its Landlock domain confines connections to unix sockets, so no
        ///   service manager is in reach: the
        ///   [unix-socket restriction](Self::landlock_resolve_unix) is in force,
        ///   which takes Landlock ABI 9, no grant carries
        ///   [`FsAccess::RESOLVE_UNIX`], and the
        ///   [abstract-socket scope](Self::landlock_scope) is in force;
        /// - its [`seccomp`](Self::seccomp) policy lets no call of `clone3` run,
        ///   answering it with an errno, as the
        ///   [curated roster](crate::SeccompRules::curated) does with `ENOSYS`, or
        ///   killing the thread or the process that makes it. A precompiled
        ///   [`SeccompPolicy::Program`] is not read, so it does not count.
        ///
        /// Only `ENOSYS` leaves `clone3` usable as a kernel without it, from which
        /// the C library falls back to `clone`. glibc 2.34 and later starts a
        /// thread and a `posix_spawn` through `clone3`, so under any other errno a
        /// program that does either fails to, and under a kill it ends.
        ///
        /// Otherwise [`build`](Self::build) fails with
        /// [`ConfigError::RestrictionCgroupReachable`], whose [`CgroupReach`] names
        /// the reach left open. Limits that are not
        /// [required](Self::cgroup_required) are refused the same way: what is
        /// refused is a cgroup the command could escape, not a missing parent.
        ///
        /// ```no_run
        /// use ferroday_cage::{CgroupLimit, FsAccess, Restriction, SeccompPolicy, SeccompRules};
        ///
        /// # fn main() -> ferroday_cage::Result<()> {
        /// let restriction = Restriction::builder()
        ///     .command("/usr/bin/sort")
        ///     .args(["/work/input"])
        ///     .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/usr")
        ///     .landlock_fs(FsAccess::READ | FsAccess::WRITE, "/work")
        ///     .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        ///     .cgroup_parent("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/sandboxes.scope")
        ///     .cgroup_limit(CgroupLimit::PidsMax(64))
        ///     .build()?;
        /// # let _ = restriction;
        /// # Ok(())
        /// # }
        /// ```
        ///
        /// [`FsAccess::WRITE`]: crate::FsAccess::WRITE
        /// [`FsAccess::RESOLVE_UNIX`]: crate::FsAccess::RESOLVE_UNIX
        cgroup_parent
    }

    setting! {
        /// Holds the command's whole process tree to `limit`, through its cgroup.
        ///
        /// The restriction's counterpart of
        /// [`CageBuilder::cgroup_limit`](crate::CageBuilder::cgroup_limit). The
        /// build requires the confinement
        /// [`cgroup_parent`](Self::cgroup_parent) states, which keeps the command
        /// from lifting the limit or leaving the cgroup, whether or not the limits
        /// are [required](Self::cgroup_required).
        cgroup_limit
    }

    setting! {
        /// Whether the cgroup limits need a cgroup parent (default `true`).
        ///
        /// The restriction's counterpart of
        /// [`CageBuilder::cgroup_required`](crate::CageBuilder::cgroup_required),
        /// with the same semantics. It does not waive the confinement
        /// [`cgroup_parent`](Self::cgroup_parent) states.
        cgroup_required
    }

    setting! {
        /// Appends one argument to the command's argument list.
        arg
    }

    setting! {
        /// Appends arguments to the command's argument list.
        args
    }

    setting! {
        /// Sets an environment variable for the command.
        ///
        /// The command's environment is built from scratch: the deterministic
        /// base (`PATH` alone) plus the variables set here, which override the
        /// base on collision. Nothing is inherited from the host.
        env
    }

    setting! {
        /// Sets environment variables for the command.
        ///
        /// Equivalent to calling [`env`](Self::env) for each pair.
        envs
    }

    /// Controls whether the deterministic base environment is composed under
    /// the caller's variables (default `true`).
    ///
    /// Set to `false`, the command's environment is exactly the pairs given
    /// to [`env`](Self::env) and [`envs`](Self::envs) — `PATH` is not
    /// supplied, and no variable the library may add to its base in a later
    /// release is supplied either.
    ///
    /// The counterpart of [`CageBuilder::base_env`](crate::CageBuilder::base_env),
    /// over the restriction's own `PATH`-only base.
    pub fn base_env(mut self, base: bool) -> Self {
        self.base_env = base;
        self
    }

    setting! {
        /// Sets the command's working directory, a host path.
        ///
        /// The path must be absolute, with no `..` component, and must exist at
        /// launch; a missing directory is a setup error, not a fallback. The
        /// default is `/`.
        current_dir
    }

    setting! {
        /// Selects the disposition of the command's standard input.
        ///
        /// The default is [`Stdio::Inherit`], which also keeps the command in the
        /// caller's session; see [`Stdio`] for the whole rule. It applies here
        /// unchanged: a restriction has no namespace to close the caller's terminal
        /// with, so the standard streams are the only thing that can.
        stdin
    }

    setting! {
        /// Selects the disposition of the command's standard output.
        ///
        /// The counterpart of [`CageBuilder::stdout`](crate::CageBuilder::stdout),
        /// with the same default and the same interaction with a capturing launch.
        /// It matters at least as much here: a restriction's command inherits the
        /// caller's file descriptors exactly as a cage's does, and closing the
        /// caller's terminal to it takes the output pair as well as standard input.
        stdout
    }

    setting! {
        /// Selects the disposition of the command's standard error.
        ///
        /// The counterpart of [`stdout`](Self::stdout).
        stderr
    }

    /// Ties the command's lifetime to the caller's (default `false`).
    ///
    /// As on the cage builder: when enabled, the command is stopped as soon
    /// as the calling process exits — however it exits — or the last handle
    /// to the launch is dropped, with the exceptions
    /// [`CageBuilder::stop_with_caller`](crate::CageBuilder::stop_with_caller)
    /// states for a launch without a PID namespace. The supervisor stops only
    /// the command process itself; its descendants are beyond that reach.
    /// With a [`cgroup_parent`](Self::cgroup_parent), dropping the last handle
    /// also ends every process of the cgroup's tree, as
    /// [`Running::kill`](crate::Running::kill) does, and removes the cgroup
    /// once they have exited.
    pub fn stop_with_caller(mut self, tie: bool) -> Self {
        self.stop_with_caller = tie;
        self
    }

    /// Allows the command vsock (default `false`).
    ///
    /// Vsock reaches the hypervisor's host from a virtual machine guest, and the
    /// host's own services where the host runs vsock loopback. What answers
    /// there runs outside the restriction: under WSL2, it starts a Windows
    /// program as the Windows user. No Landlock right or scope governs it, so
    /// the launch refuses it through the network filter, which
    /// [`CageBuilder::allow_vsock`](crate::CageBuilder::allow_vsock) describes.
    /// The filter also refuses `io_uring_setup` and x86's `socketcall`, which
    /// create a socket out of its sight, so no 32-bit glibc program creates a
    /// socket under it. The filter needs seccomp, and a host that cannot install
    /// it fails the launch at
    /// [`SetupStep::InstallNetworkFilter`](crate::SetupStep::InstallNetworkFilter).
    ///
    /// Set to `true`, the filter refuses none of these, and is installed only
    /// where a [network grant](Self::landlock_net) needs it.
    pub fn allow_vsock(mut self, allow: bool) -> Self {
        self.allow_vsock = allow;
        self
    }

    setting! {
        /// Grants `access` beneath the host path `path` under a Landlock
        /// ruleset.
        ///
        /// Configuring a grant of reading, writing or executing enrolls the
        /// command's filesystem in Landlock: it may then read, write, and execute
        /// files, and list, create, remove, and rename entries, only where a
        /// filesystem grant allows it. Each kind of grant restricts its own kind,
        /// so TCP binds and connects stay as open as before unless a
        /// [`landlock_net`](Self::landlock_net) grant governs them. A runnable
        /// command therefore needs grants covering its own binary and libraries —
        /// commonly `FsAccess::READ | FsAccess::EXECUTE` on `/usr`, `/bin`, and
        /// `/lib` — alongside the data paths it works on. A grant may name a single
        /// file or device node as well as a directory; there it allows only the
        /// rights that act on a file, since there are no entries to list, create,
        /// or remove.
        ///
        /// The path is resolved at [`build`](Self::build) as the host resolves it,
        /// through symbolic links, so a grant on a merged-`/usr` host's `/lib`
        /// covers `/usr/lib`, and the canonical path it resolves to is what every
        /// launch grants. A launch opens that path without following a link, so a
        /// link put on it since, by an earlier run that could write a directory on
        /// the way, fails the launch at the grant rather than carrying the grant
        /// to whatever it names. A path that does not resolve at build is refused
        /// with [`ConfigError::LandlockGrantUnresolved`].
        ///
        /// Nor may a path resolve into the building process's own entry of `/proc`,
        /// as `/proc/self` and `/proc/net` do. The command's entry is another, so
        /// the grant would cover the caller's files there and not the command's
        /// own, and it is refused with [`ConfigError::LandlockGrantOwnProcess`]. A
        /// link that only starts there, such as `/proc/self/fd/3`, grants the file
        /// it leads to.
        ///
        /// Landlock does not govern a file's metadata, as
        /// [`CageBuilder::landlock_fs`](crate::CageBuilder::landlock_fs) states:
        /// `chmod`, `chown`, extended attributes, timestamps, `stat`, and `chdir`
        /// reach any host path the command can name.
        ///
        /// The ruleset is enforced on a kernel that offers Landlock, best-effort
        /// down to the kernel's supported ABI. A filesystem grant keeps its ABI-1
        /// base rights on every Landlock kernel, so it always enforces there; a
        /// kernel without the Landlock LSM cannot enforce the grant, so the
        /// restriction is refused at build rather than run unconfined.
        ///
        /// An empty `access` is refused at build with
        /// [`ConfigError::LandlockGrantEmpty`]: it reads as "grant nothing here"
        /// and would behave as "deny the whole filesystem", the command's own
        /// binary included.
        landlock_fs
    }

    setting! {
        /// Grants network `access` on the TCP `port` under a Landlock ruleset.
        ///
        /// Configuring a network grant enrolls the command's TCP sockets in
        /// Landlock, and leaves the filesystem as open as before unless a
        /// [`landlock_fs`](Self::landlock_fs) grant governs it. A network grant
        /// governs TCP bind and connect only: the command
        /// may bind a TCP socket only to ports granted [`NetAccess::BIND`] and
        /// connect one only to ports granted [`NetAccess::CONNECT`], and every
        /// other TCP bind and connect is denied. Because a restriction runs on the
        /// host, these grants govern the command's TCP access to the host network.
        ///
        /// These grants confine TCP sockets alone. A Multipath TCP or
        /// an SMC socket falls back to TCP and so reaches every TCP service, and
        /// no right governs it, so a restriction with a network grant runs its
        /// command under the network filter, which refuses creating either, and
        /// refuses `io_uring_setup` and x86's `socketcall`, which create sockets
        /// out of a filter's sight. The filter needs seccomp, and a host that
        /// cannot install it fails the launch at
        /// [`SetupStep::InstallNetworkFilter`](crate::SetupStep::InstallNetworkFilter).
        /// UDP, raw sockets, and other socket families are not restricted by a
        /// network grant, and a restriction that must deny them needs a seccomp
        /// filter on the socket syscalls. An abstract `AF_UNIX` socket, such as the
        /// session bus's or the X server's, is the exception: the default
        /// [`landlock_scope`](Self::landlock_scope) confines connections to one.
        ///
        /// Network rights require Landlock ABI 4. A sandbox on an older kernel
        /// narrows them away best-effort, but a restriction has no network
        /// namespace behind the grant, so a restriction with any network grant is
        /// refused at build on such a kernel, whatever filesystem grants it also
        /// makes. The refusal is [`ConfigError::RestrictionLandlockUnenforceable`].
        /// An empty `access` is refused at build for the same reason an empty
        /// filesystem grant is: it would deny all TCP rather than nothing.
        ///
        /// [`NetAccess::BIND`]: crate::NetAccess::BIND
        /// [`NetAccess::CONNECT`]: crate::NetAccess::CONNECT
        landlock_net
    }

    /// Replaces the Landlock scopes the command is confined by (default:
    /// every scope).
    ///
    /// A scope denies an interaction with a process outside the restriction's
    /// Landlock domain: [`LandlockScope::Signal`] sending it a signal, and
    /// [`LandlockScope::AbstractUnixSocket`] connecting to an abstract socket it
    /// created. A restriction shares the host's PID space and network
    /// namespace, so without them the command can signal every process of the
    /// calling user and reach the session bus and the X server. Both are on by
    /// default; name fewer only for a command that needs that reach.
    ///
    /// Scopes need Landlock ABI 6 (Linux 6.12), and a restriction has no
    /// namespace behind either reach. A scope named here is therefore refused at
    /// build on a kernel without it, Landlock LSM or not, as
    /// [`ConfigError::LandlockScopeUnenforceable`]. The default scopes, left
    /// unnamed, are dropped on such a kernel instead, which leaves those
    /// reaches open so that a seccomp-only restriction still runs there. From
    /// ABI 2 such a restriction keeps a Landlock domain that confines nothing
    /// of its own, which still refuses the command `ptrace` of a process
    /// outside it, and the kernel refuses the command every change to its mount
    /// tree under it. Turning the scopes or the
    /// [unix-socket restriction](Self::landlock_resolve_unix) off leaves that
    /// domain out.
    /// [`host::landlock_enforces_scope`](crate::host::landlock_enforces_scope)
    /// reports whether the running kernel enforces a scope. Naming no scope at
    /// all, an empty list, turns them off on every kernel.
    ///
    /// Unlike a grant, a scope alone does not count as confinement: a
    /// restriction with no grant and no seccomp policy is still refused as
    /// [`ConfigError::RestrictionEmpty`].
    ///
    /// [`LandlockScope::Signal`]: crate::LandlockScope::Signal
    /// [`LandlockScope::AbstractUnixSocket`]: crate::LandlockScope::AbstractUnixSocket
    pub fn landlock_scope<I: IntoIterator<Item = LandlockScope>>(mut self, scopes: I) -> Self {
        self.hardening.set_scope(scopes);
        self.scopes_named = true;
        self
    }

    setting! {
        /// Refuses the command a connection to a pathname unix socket created
        /// outside its Landlock domain, except beneath a path granted
        /// [`FsAccess::RESOLVE_UNIX`] (default: on, where the kernel enforces it).
        ///
        /// A restriction runs on the host, so every socket the calling user can
        /// name is otherwise reachable: the session bus's, the user's service
        /// manager's, an agent's, a container runtime's. The first two start any
        /// command they are asked to, outside the restriction, as [the restriction
        /// fallback](https://gregordinary.github.io/ferroday-cage/restriction-fallback.html)
        /// sets out. See
        /// [`CageBuilder::landlock_resolve_unix`](crate::CageBuilder::landlock_resolve_unix)
        /// for what the right governs.
        ///
        /// It needs Landlock ABI 9. Left at its default, it is dropped on an older
        /// kernel, or one without the Landlock LSM, as the default scopes are, and
        /// those sockets stay reachable there. Turned on here, it is refused at
        /// build on such a kernel instead, as
        /// [`ConfigError::LandlockResolveUnixUnenforceable`].
        /// [`host::landlock_enforces_fs`](crate::host::landlock_enforces_fs)
        /// reports whether the running kernel enforces it. Turned off, every
        /// socket stays reachable on every kernel. Like a scope, it does not count
        /// as confinement on its own.
        ///
        /// It is a filesystem right, and under a Landlock domain that governs one,
        /// as under a filesystem grant, the kernel refuses the command `mount`,
        /// `pivot_root` and every other change to its mount tree. A command that
        /// builds a sandbox of its own, `fcage` among them, therefore runs in a
        /// restriction with it turned off and no filesystem grant. Renames and
        /// links between directories are not among what it refuses: with no file
        /// grant, the domain allows them everywhere but into a grant of
        /// `RESOLVE_UNIX` from outside it.
        ///
        /// [`FsAccess::RESOLVE_UNIX`]: crate::FsAccess::RESOLVE_UNIX
        landlock_resolve_unix
    }

    setting! {
        /// Applies a seccomp syscall filter to the command.
        ///
        /// See [`SeccompPolicy`] for rule sets, the
        /// [curated roster](crate::SeccompRules::curated) among them, and the
        /// pre-compiled escape hatch. The filter binds the command and its
        /// descendants.
        seccomp
    }

    setting! {
        /// Reports each call the [seccomp](Self::seccomp) filter refuses the
        /// command, as [`CageBuilder::seccomp_reports`](crate::CageBuilder::seccomp_reports)
        /// describes for a sandbox. Off by default.
        ///
        /// The command runs in the host's PID namespace, so a process it leaves
        /// behind keeps the reports going after it exits.
        seccomp_reports
    }

    setting! {
        /// The configured command path.
        get_command
    }

    setting! {
        /// The command's arguments, excluding the conventional `argv[0]`.
        get_args
    }

    setting! {
        /// The caller-set environment variables, in the order they were set.
        ///
        /// These are the caller's additions; the command's full environment is
        /// these composed over the restriction's `PATH`-only base, unless
        /// [`base_env`](Self::base_env) is off.
        get_envs
    }

    /// Whether the deterministic base environment is composed under the
    /// caller's variables.
    pub fn get_base_env(&self) -> bool {
        self.base_env
    }

    setting! {
        /// The command's working directory, a host path, when one is set.
        get_current_dir
    }

    setting! {
        /// The command's standard-input disposition.
        get_stdin
    }

    setting! {
        /// The command's standard-output disposition.
        get_stdout
    }

    setting! {
        /// The command's standard-error disposition.
        get_stderr
    }

    /// Whether the command's lifetime is tied to the caller's.
    pub fn get_stop_with_caller(&self) -> bool {
        self.stop_with_caller
    }

    /// Whether the command can use vsock; see [`allow_vsock`](Self::allow_vsock).
    pub fn get_allow_vsock(&self) -> bool {
        self.allow_vsock
    }

    setting! {
        /// The configured resource limits, ordered by resource.
        get_rlimits
    }

    setting! {
        /// The directory each launch's cgroup is created beneath, if one is set.
        get_cgroup_parent
    }

    setting! {
        /// The configured cgroup limits, one of each kind, in a fixed order.
        get_cgroup_limits
    }

    setting! {
        /// Whether the cgroup limits need a cgroup parent; see
        /// [`cgroup_required`](Self::cgroup_required).
        get_cgroup_required
    }

    setting! {
        /// The Landlock filesystem grants, in the order they were configured:
        /// each access set with the host path it is granted beneath.
        get_landlock_fs
    }

    setting! {
        /// The Landlock network grants, in the order they were configured: each
        /// access set with the TCP port it governs.
        get_landlock_net
    }

    setting! {
        /// The Landlock scopes requested, in the order
        /// [`LandlockScope::ALL`](crate::LandlockScope::ALL) lists them; every
        /// scope by default. A kernel too old for the default drops it, as
        /// [`landlock_scope`](Self::landlock_scope) says.
        get_landlock_scope
    }

    /// Whether the command is held to the unix-socket restriction: the
    /// [`landlock_resolve_unix`](Self::landlock_resolve_unix) setting, or on
    /// where it is unset. What a kernel too old for the default does with it is
    /// [`resolved_inputs`](Restriction::resolved_inputs)'s to report.
    pub fn get_landlock_resolve_unix(&self) -> bool {
        self.hardening
            .resolve_unix()
            .unwrap_or(RESOLVE_UNIX_BY_DEFAULT)
    }

    setting! {
        /// The seccomp policy applied to the command, or `None` for no filter.
        get_seccomp
    }

    setting! {
        /// Whether the seccomp policy's refusals are reported to the caller; see
        /// [`seccomp_reports`](Self::seccomp_reports). Off by default.
        get_seccomp_reports
    }

    /// Validates the configuration and freezes it into a [`Restriction`].
    ///
    /// All fallible and allocating preparation happens here: the command
    /// line and environment are marshaled, the Landlock grants are validated
    /// and frozen, and the seccomp policy is compiled to its BPF program. A
    /// restriction with no grant and no policy is rejected as
    /// [`ConfigError::RestrictionEmpty`].
    pub fn build(self) -> Result<Restriction, Error> {
        // A restricted command runs as the calling user, so its base is the
        // one a sandbox gives a command that is not uid 0.
        let base_env: &[(&str, &str)] = if self.base_env {
            &command::BASE_ENV_UNPRIVILEGED
        } else {
            &[]
        };
        // The lowering a sandbox reads its command by, without path lookup: a
        // restriction never searches the host's `PATH`.
        let command = CommandRequest {
            command: self.command.as_deref(),
            path_lookup: None,
            args: &self.args,
            base_env,
            env: &self.env,
        }
        .lower()?;
        let (rlimits, rlimit_labels) = command::lower_rlimits(&self.rlimits)?;
        // A restriction switches no identity: the command's host user is the
        // caller's real one.
        command::ensure_rlimits_hold(&self.rlimits, rustix::process::getuid().as_raw())?;
        let cgroup = self.cgroup.plan()?;
        let cgroup_unapplied = self.cgroup.unapplied();
        let workdir = self
            .workdir
            .as_deref()
            .map(command::validate_workdir)
            .transpose()?
            .flatten();

        if self.hardening.is_unrestricted() {
            return Err(ConfigError::RestrictionEmpty.into());
        }
        let mut hardening = self.hardening.lower(RESOLVE_UNIX_BY_DEFAULT)?;
        let abi = crate::mechanism::probe_landlock_abi();
        settle_landlock(
            &mut hardening,
            self.scopes_named,
            self.hardening.resolve_unix(),
            abi,
        )?;
        freeze_grants(
            &mut hardening,
            |path| std::fs::canonicalize(path),
            std::fs::canonicalize("/proc/self").ok().as_deref(),
        )?;
        if hardening.reported.is_some() {
            command::ensure_listener_fits(&self.rlimits, 0)?;
        }
        if self.cgroup.parent.is_some() || !self.cgroup.limits().is_empty() {
            let mounts = crate::host::mount_table().map(|table| {
                crate::host::cgroup2_mounts(&table)
                    .map(|mount| mount.mount_point)
                    .collect::<Vec<_>>()
            });
            ensure_cgroup_held(&hardening, self.hardening.seccomp(), mounts.as_deref())?;
        }
        // Always drop to the empty capability set. A restriction runs on the
        // host with no user namespace, so a privileged caller (root, or one
        // holding file capabilities) would otherwise carry its full permitted
        // and effective sets into the command — CAP_SYS_PTRACE, CAP_SYS_ADMIN,
        // and the rest, none of which Landlock governs. The drop is applied
        // after the (no-op) identity switch, under the no-new-privileges flag
        // set for every non-empty plan, so nothing can be regained across the
        // exec. Reducing the capability sets is safe and a no-op when the
        // caller is already unprivileged, which is the common case a
        // restriction exists to serve.
        hardening.keep_caps = Some(0);

        Ok(Restriction {
            plan: Arc::new(LaunchPlan {
                confinement: Confinement::Restriction,
                // A restriction creates no user namespace: there is no map
                // to establish, no identity to switch to or to present, and
                // nothing to nest inside — the mount flags a cage locks by
                // nesting are the host's here, and no mount of its own is
                // established.
                identity: IdentityPlan::Single,
                nested: None,
                run_as: None,
                present_as: None,
                program: command.program,
                runs_command: command.runs_command,
                // Empty: a restriction keeps the absolute-command contract, with
                // no PATH search over the shared host filesystem.
                program_search: command.program_search,
                args: command.args,
                env: command.env,
                // No root is swapped and no namespace is created: the
                // container fields stay empty and the launch runs the
                // outside-supervised process shape.
                root: RootPlan::Host,
                unshare: UnshareFlags::empty(),
                pid_namespace: false,
                stdin: StdioPlan::of(&self.stdin),
                stdout: StdioPlan::of(&self.stdout),
                stderr: StdioPlan::of(&self.stderr),
                // The same rule a cage follows: the command joins the caller's
                // session only to inherit its standard input. A restriction has
                // no namespace to close the terminal, so the session and the
                // output dispositions are the only things that can.
                own_session: self.stdin.takes_own_session(),
                stop_with_caller: self.stop_with_caller,
                hostname: None,
                configure_loopback: false,
                // No network namespace is created, so the command runs in the
                // caller's.
                network: crate::Network::Host,
                allow_vsock: self.allow_vsock,
                workdir,
                ops: MountProfile::default(),
                // A restriction establishes no mount, so none of its own rests
                // on a name.
                mount_filter: false,
                noexec_writable: false,
                op_labels: Vec::new(),
                op_origins: Vec::new(),
                // A restriction establishes no mount, so it creates no target.
                managed_placeholders: ManagedPlaceholders::default(),
                exec_label: command.exec_label,
                rlimits,
                rlimit_labels,
                cgroup,
                cgroup_unapplied,
                hardening,
            }),
        })
    }
}

/// Holds a restriction's Landlock request to what a kernel at `abi` enforces,
/// where `abi` is `None` when the kernel offers no Landlock LSM.
///
/// The unix-socket restriction comes first. Where its caller asked for it
/// (`resolve_unix` is `Some(true)`), a kernel that cannot enforce it refuses the build,
/// and does so under its own error: a grant of
/// [`FsAccess::RESOLVE_UNIX`](crate::FsAccess::RESOLVE_UNIX) alone is masked
/// away below ABI 9, which the grant check below would otherwise report as a
/// grant of another kind. Where it is the restriction's default, such a kernel
/// drops it, as the default scopes are dropped.
///
/// A restriction is confined only by what the host enforces, so a grant that
/// falls outside the kernel's ABI, which would leave the command unconfined
/// for that access kind, is refused rather than dropped. So is a scope the
/// caller named (`scopes_named`): a restriction has no namespace behind either
/// reach a scope confines. The default scopes are the exception, since every
/// restriction requests them unasked. A kernel that cannot enforce them drops
/// them here, or a kernel with no Landlock LSM would fail a seccomp-only
/// restriction at setup for want of a ruleset nobody asked for.
///
/// What the defaults give beside what they confine is a domain, and any domain
/// keeps the command from tracing a process outside it and from reading its
/// memory and environment through `/proc`. Where the kernel leaves nothing of
/// them, the request becomes [`REFER`](crate::mechanism::landlock::fs_access::REFER) alone, which the
/// command stage grants on the root: a domain that refuses no file, rename or
/// link. It does govern a filesystem right, so the kernel refuses the command
/// any change to its mount tree. A caller that turned either default off, as
/// one whose command builds a sandbox does, is therefore given no domain it
/// did not ask for. `REFER` is ABI 2's, and a kernel without it would refuse
/// every rename between directories in its place.
fn settle_landlock(
    hardening: &mut HardeningPlan,
    scopes_named: bool,
    resolve_unix: Option<bool>,
    abi: Option<i32>,
) -> Result<(), ConfigError> {
    use crate::mechanism::landlock::{fs_access, fs_access_for_abi, scope_for_abi};

    crate::hardening::settle_resolve_unix(hardening, resolve_unix == Some(true), || abi)?;
    hardening.ensure_landlock_enforceable(abi)?;
    if scopes_named {
        return crate::hardening::ensure_scopes_enforceable(hardening.landlock_scoped, abi);
    }
    hardening.landlock_scoped &= abi.map_or(0, scope_for_abi);
    if resolve_unix != Some(false) && !hardening.requests_landlock() {
        hardening.landlock_handled = fs_access::REFER & abi.map_or(0, fs_access_for_abi);
    }
    Ok(())
}

/// Freezes each Landlock grant's path to the canonical path `resolve` reads it
/// as, which every launch then opens without following a link.
///
/// A grant names a host path, and a host is laid out with links: a
/// merged-`/usr` host's `/lib` is one. They are followed here, once, in the
/// caller's process, so what the build judges of a grant, as
/// [`ensure_cgroup_held`] does, is what each launch grants. Followed again at
/// launch, a link put on the path since would carry the grant elsewhere: an
/// earlier run of the same restriction that could write a directory on the way
/// could make its next run's write grant reach its own cgroup, or the caller's
/// home directory. A path that does not resolve has nothing to freeze, and is
/// refused.
///
/// `own` is this process's own directory of `/proc`, or `None` where there is
/// none to read. A path that resolves into it was frozen to a process that is
/// not the command, and is refused: `/proc/self` names a different directory to
/// each.
fn freeze_grants(
    hardening: &mut HardeningPlan,
    resolve: impl Fn(&Path) -> std::io::Result<std::path::PathBuf>,
    own: Option<&Path>,
) -> Result<(), ConfigError> {
    use crate::mechanism::frozen_path;

    for rule in &mut hardening.landlock {
        let path = frozen_path(&rule.path);
        let canonical = resolve(path).map_err(|source| ConfigError::LandlockGrantUnresolved {
            path: path.to_path_buf(),
            source,
        })?;
        if own.is_some_and(|own| canonical.starts_with(own)) {
            return Err(ConfigError::LandlockGrantOwnProcess {
                path: path.to_path_buf(),
                resolved: canonical,
            });
        }
        rule.path = command::cstring(canonical.as_os_str())?;
    }
    Ok(())
}

/// Refuses a restriction with a cgroup whose command could lift the cgroup's
/// limits or leave the cgroup, naming the [`CgroupReach`] it would have.
///
/// The command could write the cgroup's files unless its Landlock domain
/// governs file writes and grants no write that reaches the cgroup v2
/// hierarchy, as [`crate::cgroup::hierarchy_granted`] judges one by device and
/// inode. It could start a process in another cgroup unless its
/// seccomp policy lets no call of `clone3` run, and unless its Landlock domain
/// keeps it from every unix socket a process outside it created, through which
/// a service manager starts one: the unix-socket restriction in force, with no
/// grant of [`FsAccess::RESOLVE_UNIX`](crate::FsAccess::RESOLVE_UNIX), and the
/// abstract-socket scope in force. The plan is judged as the kernel settled it,
/// so a default the kernel cannot enforce counts as off. Each grant is judged
/// by the canonical path [`freeze_grants`] froze, which is the path every
/// launch opens.
///
/// `mounts` is where this process's mount table mounts the hierarchy, or
/// `None` where the table cannot be read.
fn ensure_cgroup_held(
    hardening: &HardeningPlan,
    seccomp: Option<&SeccompPolicy>,
    mounts: Option<&[std::path::PathBuf]>,
) -> Result<(), ConfigError> {
    use crate::mechanism::frozen_path;
    use crate::mechanism::landlock::fs_access::{RESOLVE_UNIX, WRITE_FILE};

    let refused = |reach| Err(ConfigError::RestrictionCgroupReachable { reach });
    if hardening.landlock_handled & WRITE_FILE == 0 {
        return refused(CgroupReach::WritesUngoverned);
    }
    let Some(mounts) = mounts else {
        return refused(CgroupReach::MountTableUnread);
    };
    for rule in &hardening.landlock {
        if rule.access & WRITE_FILE == 0 {
            continue;
        }
        let grant = frozen_path(&rule.path);
        if let Some(mount) = crate::cgroup::hierarchy_granted(grant, mounts) {
            return refused(CgroupReach::WriteGranted {
                grant: grant.to_path_buf(),
                mount: mount.clone(),
            });
        }
    }
    if !crate::cgroup::clone3_never_runs(seccomp) {
        return refused(CgroupReach::Clone3Allowed);
    }
    if hardening.landlock_handled & RESOLVE_UNIX == 0 {
        return refused(CgroupReach::PathnameSocketsUnrestricted);
    }
    if let Some(rule) = hardening
        .landlock
        .iter()
        .find(|rule| rule.access & RESOLVE_UNIX != 0)
    {
        return refused(CgroupReach::UnixSocketsGranted {
            grant: frozen_path(&rule.path).to_path_buf(),
        });
    }
    if hardening.landlock_scoped & crate::mechanism::landlock::scope::ABSTRACT_UNIX_SOCKET == 0 {
        return refused(CgroupReach::AbstractSocketsUnscoped);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::{FsAccess, NetAccess, SeccompAction, SeccompArg, SeccompRules};

    /// Every field of a restriction's builder is classified against the cage
    /// builder's, and stays classified because this stops compiling otherwise.
    ///
    /// The two types are deliberate twins: a restriction is the degraded mode a
    /// cage's caller falls back to, and the point is that the same
    /// configuration reads the same way. A method the two answer alike is
    /// written once, by `command::setting!`, under each type's own account of
    /// what it means there. What is held here is that neither grows a field the
    /// other has not considered, and the test after this one holds the same of
    /// their methods.
    ///
    /// The destructure below is exhaustive, with no `..`, the technique
    /// `CageBuilder::check_restricted` uses: a field added to
    /// `RestrictionBuilder` fails to compile here until someone classifies it.
    /// The other direction is that same `check_restricted`, which destructures
    /// `CageBuilder` exhaustively for its own reason -- so a field added there
    /// is already refused until it is classified, and this comment is where a
    /// reader is told the pair is what the two destructures are about.
    #[test]
    fn every_restriction_builder_field_is_classified_against_the_cage_builder() {
        let RestrictionBuilder {
            // The same field, meaning the same thing, on `CageBuilder`. A
            // change to one of these is a change to both.
            allow_vsock: _,
            command: _,
            args: _,
            env: _,
            workdir: _,
            stdin: _,
            stdout: _,
            stderr: _,
            rlimits: _,
            cgroup: _,
            hardening: _,
            // Deliberately different in type. `CageBuilder` holds an
            // `Option<bool>` for each, because a profile that says nothing has
            // to be distinguishable from one that says `false` when the two are
            // merged. A restriction has no profile, so the two-state form is
            // the whole question here.
            base_env: _,
            stop_with_caller: _,
            // A restriction's alone. It starts with every scope, which a
            // sandbox does not, so it tells that default apart from scopes its
            // caller named: a kernel too old for scopes drops the one and
            // refuses the other.
            scopes_named: _,
        } = RestrictionBuilder::default();
    }

    /// The names of the public methods a builder's inherent `impl` in `source`
    /// has, whether written out or by [`setting!`].
    fn methods<'a>(source: &'a str, header: &str) -> BTreeSet<&'a str> {
        let (_, body) = source.split_once(header).expect("the builder's impl");
        let (body, _) = body.split_once("\n}\n").expect("the impl's end");
        let written_out = body
            .split("\n    pub fn ")
            .skip(1)
            .filter_map(|method| method.split(['(', '<']).next());
        let by_the_macro = body
            .split("\n    setting! {\n")
            .skip(1)
            .filter_map(|method| method.split("\n    }").next()?.lines().last())
            .map(str::trim);
        written_out.chain(by_the_macro).collect()
    }

    /// A method one builder has and the other lacks is one this names, so a
    /// setting or a getter added to either is considered for both.
    #[test]
    fn every_method_the_two_builders_do_not_share_is_named() {
        /// A sandbox's alone. A restriction creates no namespace and mounts
        /// nothing, so it has no root, no mount profile, no identity to map and
        /// no network of its own; it never searches the host's `PATH`, and it
        /// always drops every capability. `clear_args` is for a profile's
        /// arguments, and a restriction reads no profile.
        const OF_A_SANDBOX: &[&str] = &[
            // The root.
            "rootfs",
            "empty_rootfs",
            "host_rootfs",
            "reveal",
            "overlay_rootfs",
            "overlay",
            "read_only_rootfs",
            "noexec_writable",
            "get_rootfs",
            "get_empty_rootfs",
            "get_host_rootfs",
            "get_reveal",
            "get_overlay",
            "get_read_only_rootfs",
            "get_noexec_writable",
            // The mount profile.
            "bind",
            "bind_ro",
            "raw_mount",
            "symlink",
            "hide",
            "hide_matching",
            "read_only",
            "overlay_at",
            "mount",
            "mounts",
            "mount_proc",
            "mount_dev",
            "mount_tmp",
            "tmp_size",
            "shm_size",
            "managed_mounts",
            "mount_filter",
            "get_mounts",
            "get_binds",
            "get_raw_mounts",
            "get_mount_proc",
            "get_mount_dev",
            "get_mount_tmp",
            "get_tmp_size",
            "get_shm_size",
            "get_managed_mounts",
            "get_mount_filter",
            // The namespaces and what is in them.
            "network",
            "hostname",
            "pid_namespace",
            "resolv_conf",
            "nameservers",
            "resolver_wait",
            "get_network",
            "get_hostname",
            "get_pid_namespace",
            "get_resolv_conf",
            "get_nameservers",
            "get_resolver_wait",
            // The identity.
            "identity_map",
            "id_mapper",
            "run_as",
            "present_as",
            "drop_all_capabilities",
            "keep_capabilities",
            "get_identity_map",
            "get_run_as",
            "get_present_as",
            "get_keep_capabilities",
            // The command.
            "path_lookup",
            "clear_args",
            "get_path_lookup",
        ];

        let mut cage = methods(include_str!("spec/builder.rs"), "\nimpl CageBuilder {");
        cage.extend(methods(
            include_str!("spec/hardening.rs"),
            "\nimpl CageBuilder {",
        ));
        cage.extend(methods(
            include_str!("spec/build.rs"),
            "\nimpl CageBuilder {",
        ));
        let restriction = methods(include_str!("restrict.rs"), "\nimpl RestrictionBuilder {");
        assert_eq!(
            cage.difference(&restriction).copied().collect::<Vec<_>>(),
            OF_A_SANDBOX
                .iter()
                .copied()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>(),
            "the methods of a sandbox's builder alone",
        );
        assert!(
            restriction.is_subset(&cage),
            "the methods of a restriction's builder alone: {:?}",
            restriction.difference(&cage).collect::<Vec<_>>(),
        );
    }

    /// Every setting the two builders share reads back through a getter of the
    /// cage builder's name, so a caller judging a launch asks the builder
    /// rather than tracking what it set. Each has the cage builder's shape
    /// except `get_stop_with_caller`, which answers `bool` here: a
    /// restriction's tie has a default of its own, where the cage's may be
    /// unstated.
    #[test]
    fn a_restriction_reads_back_the_settings_it_shares_with_a_cage() {
        let unset = RestrictionBuilder::default();
        assert_eq!(unset.get_command(), None);
        assert!(unset.get_args().is_empty());
        assert_eq!(unset.get_envs().count(), 0);
        assert!(unset.get_base_env());
        assert_eq!(unset.get_current_dir(), None);
        for stream in [unset.get_stdin(), unset.get_stdout(), unset.get_stderr()] {
            assert!(matches!(stream, Stdio::Inherit), "{stream:?}");
        }
        assert!(!unset.get_stop_with_caller());
        assert!(!unset.get_allow_vsock());
        assert_eq!(unset.get_rlimits().count(), 0);
        assert_eq!(unset.get_cgroup_parent(), None);
        assert!(unset.get_cgroup_limits().is_empty());
        assert!(unset.get_cgroup_required());
        assert_eq!(unset.get_landlock_fs().count(), 0);
        assert_eq!(unset.get_landlock_net().count(), 0);
        // The two a restriction starts with and a sandbox does not.
        assert_eq!(
            unset.get_landlock_scope().collect::<Vec<_>>(),
            LandlockScope::ALL,
        );
        assert!(unset.get_landlock_resolve_unix());
        assert!(unset.get_seccomp().is_none());
        assert!(!unset.get_seccomp_reports());

        let set = Restriction::builder()
            .command("/bin/sh")
            .args(["-c", "true"])
            .env("K", "V")
            .base_env(false)
            .current_dir("/srv")
            .stdin(Stdio::Null)
            .stdout(Stdio::Fd(std::sync::Arc::new(
                std::fs::File::open("/dev/null").unwrap().into(),
            )))
            .stop_with_caller(true)
            .allow_vsock(true)
            .rlimit(Resource::OpenFiles, 64, 128)
            .cgroup_parent("/sys/fs/cgroup/box")
            .cgroup_limit(CgroupLimit::PidsMax(64))
            .cgroup_required(false)
            .landlock_fs(FsAccess::READ, "/usr")
            .landlock_net(NetAccess::CONNECT, 443)
            .landlock_scope([LandlockScope::Signal])
            .landlock_resolve_unix(false)
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
            .seccomp_reports(true);
        assert_eq!(set.get_command(), Some(Path::new("/bin/sh")));
        assert_eq!(
            set.get_args(),
            [OsString::from("-c"), OsString::from("true")]
        );
        assert_eq!(
            set.get_envs().collect::<Vec<_>>(),
            [(OsStr::new("K"), OsStr::new("V"))],
        );
        assert!(!set.get_base_env());
        assert_eq!(set.get_current_dir(), Some(Path::new("/srv")));
        // Three different dispositions, so each getter is seen to read its own.
        assert!(matches!(set.get_stdin(), Stdio::Null));
        assert!(matches!(set.get_stdout(), Stdio::Fd(_)));
        assert!(matches!(set.get_stderr(), Stdio::Inherit));
        assert!(set.get_stop_with_caller());
        assert_eq!(
            set.get_rlimits().collect::<Vec<_>>(),
            [(Resource::OpenFiles, Limit::of(64), Limit::of(128))],
        );
        assert!(set.get_allow_vsock());
        assert_eq!(
            set.get_cgroup_parent(),
            Some(Path::new("/sys/fs/cgroup/box")),
        );
        assert_eq!(set.get_cgroup_limits(), [CgroupLimit::PidsMax(64)]);
        assert!(!set.get_cgroup_required());
        assert_eq!(
            set.get_landlock_fs().collect::<Vec<_>>(),
            [(FsAccess::READ, Path::new("/usr"))],
        );
        assert_eq!(
            set.get_landlock_net().collect::<Vec<_>>(),
            [(NetAccess::CONNECT, 443)],
        );
        assert_eq!(
            set.get_landlock_scope().collect::<Vec<_>>(),
            [LandlockScope::Signal],
        );
        assert!(!set.get_landlock_resolve_unix());
        assert!(matches!(set.get_seccomp(), Some(SeccompPolicy::Rules(_))));
        assert!(set.get_seccomp_reports());
    }

    fn restricted_true() -> RestrictionBuilder {
        Restriction::builder()
            .command("/bin/true")
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
    }

    #[test]
    fn build_requires_a_command() {
        let err = Restriction::builder()
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
            .build()
            .unwrap_err();
        assert!(matches!(err, Error::Config(ConfigError::CommandMissing)));
    }

    #[test]
    fn build_rejects_a_relative_command() {
        let err = Restriction::builder()
            .command("bin/true")
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
            .build()
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Config(ConfigError::CommandNotAbsolute { .. })
        ));
    }

    #[test]
    fn a_bare_command_is_refused_without_an_offer_of_path_lookup() {
        // A restriction has no path lookup, so the refusal of a bare name
        // cannot point at one: it says the name is never searched.
        let err = Restriction::builder()
            .command("true")
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
            .build()
            .unwrap_err();
        assert!(
            matches!(
                &err,
                Error::Config(ConfigError::CommandNotAbsolute {
                    lookup_offered: false,
                    ..
                })
            ),
            "{err:?}"
        );
        let Error::Config(config) = &err else {
            unreachable!()
        };
        let message = config.to_string();
        assert!(message.contains("never searches PATH"), "{message}");
        assert!(!message.contains("path lookup"), "{message}");
    }

    #[test]
    fn a_dot_or_dot_dot_command_is_refused_as_a_cage_refuses_it() {
        // The command is read by the rule a sandbox reads its own by.
        for command in [".", ".."] {
            let err = Restriction::builder()
                .command(command)
                .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
                .build()
                .unwrap_err();
            assert!(
                matches!(err, Error::Config(ConfigError::CommandNotAbsolute { .. })),
                "{command}: {err}"
            );
        }
    }

    #[test]
    fn an_empty_restriction_is_rejected() {
        let err = Restriction::builder()
            .command("/bin/true")
            .build()
            .unwrap_err();
        assert!(matches!(err, Error::Config(ConfigError::RestrictionEmpty)));
    }

    #[test]
    fn a_net_grant_alone_is_a_valid_restriction() {
        // A network grant is something to enforce, so it satisfies the
        // non-empty requirement on its own. Whether it then builds depends on
        // the host: a network grant needs Landlock ABI 4, and a net-only
        // restriction is refused below it rather than run unconfined.
        let builder = || {
            Restriction::builder()
                .command("/bin/true")
                .landlock_net(NetAccess::CONNECT, 443)
        };
        let abi = crate::mechanism::probe_landlock_abi();
        match crate::hardening::net_enforced(NetAccess::CONNECT, abi) {
            true => {
                let restriction = builder().build().expect("a network grant is a restriction");
                let hardening = &restriction.plan.hardening;
                assert_eq!(hardening.landlock_net.len(), 1);
                assert_ne!(hardening.landlock_net_handled, 0);
                assert!(hardening.landlock.is_empty());
            }
            false => {
                // Below ABI 4, or with no Landlock LSM, the grant cannot apply,
                // so the build is refused rather than silently dropping it.
                assert!(matches!(
                    builder().build(),
                    Err(Error::Config(
                        ConfigError::RestrictionLandlockUnenforceable { .. }
                    ))
                ));
            }
        }
    }

    /// Settles `builder`'s Landlock request against a kernel that reported
    /// `abi`, as its build does.
    fn settled(
        builder: RestrictionBuilder,
        abi: Option<i32>,
    ) -> Result<HardeningPlan, ConfigError> {
        let mut hardening = builder
            .hardening
            .lower(RESOLVE_UNIX_BY_DEFAULT)
            .expect("a valid request");
        let resolve_unix = builder.hardening.resolve_unix();
        settle_landlock(&mut hardening, builder.scopes_named, resolve_unix, abi)?;
        Ok(hardening)
    }

    /// The scopes [`settled`] keeps.
    fn settle(builder: RestrictionBuilder, abi: Option<i32>) -> Result<u64, ConfigError> {
        settled(builder, abi).map(|hardening| hardening.landlock_scoped)
    }

    #[test]
    fn a_restriction_at_its_defaults_has_a_domain_wherever_the_kernel_has_one() {
        use crate::mechanism::landlock::fs_access::REFER;
        let builder = || {
            Restriction::builder()
                .command("/bin/true")
                .seccomp(crate::SeccompPolicy::Rules(crate::SeccompRules::curated()))
        };
        // What is left of the defaults makes the domain from ABI 6, and below it
        // the domain is of its own, down to the ABI that lets it grant renames.
        for (abi, handled) in [
            (Some(9), None),
            (Some(6), None),
            (Some(5), Some(REFER)),
            (Some(4), Some(REFER)),
            (Some(2), Some(REFER)),
        ] {
            let hardening = settled(builder(), abi).expect("the defaults build");
            assert!(hardening.requests_landlock(), "ABI {abi:?}");
            if let Some(handled) = handled {
                assert_eq!(hardening.landlock_handled, handled, "ABI {abi:?}");
                assert_eq!(hardening.landlock_scoped, 0, "ABI {abi:?}");
            }
        }
        for abi in [Some(1), None] {
            let hardening = settled(builder(), abi).expect("the defaults build");
            assert!(!hardening.requests_landlock(), "ABI {abi:?}");
        }
        // A caller that turns a default off gets no domain in its place.
        for builder in [
            builder().landlock_scope([]),
            builder().landlock_resolve_unix(false),
        ] {
            let hardening = settled(builder, Some(4)).expect("the request builds");
            assert!(!hardening.requests_landlock());
        }
        // A grant makes the domain, and none is added to what it governs.
        let granted = settled(builder().landlock_net(NetAccess::CONNECT, 443), Some(4))
            .expect("a network grant builds");
        assert_eq!(granted.landlock_handled, 0);
    }

    /// The domain a kernel below ABI 6 is asked for, on whatever kernel this
    /// is: it keeps the command from another process's entries in `/proc`, and
    /// from no file, rename or link.
    #[test]
    fn a_domain_alone_refuses_other_processes_and_no_file() {
        use crate::mechanism::landlock::fs_access::REFER;
        if crate::mechanism::probe_landlock_abi().is_none_or(|abi| abi < 2)
            || !ferroday_cage_testkit::require::seccomp()
        {
            return;
        }
        let outside = std::process::id();
        let script = format!(
            "cat /proc/{outside}/environ > /dev/null 2>&1 && echo read; \
             mkdir from to && : > from/file && mv from/file to/file && ln to/file from/link \
             && echo moved"
        );
        let run = |handled, name| {
            let dir = ferroday_cage_testkit::scratch::Scratch::for_test("restrict", name);
            let mut restriction = Restriction::builder()
                .command("/bin/sh")
                .args(["-c", script.as_str()])
                .current_dir(dir.path())
                .landlock_scope([])
                .landlock_resolve_unix(false)
                .seccomp(crate::SeccompPolicy::Rules(crate::SeccompRules::curated()))
                .build()
                .expect("a seccomp policy alone makes a restriction");
            Arc::get_mut(&mut restriction.plan)
                .expect("the plan is this restriction's alone")
                .hardening
                .landlock_handled = handled;
            let output = restriction.output().expect("the restriction launches");
            String::from_utf8_lossy(&output.stdout).into_owned()
        };
        // Without a domain the entry is read, or the refusal would show nothing.
        assert_eq!(run(0, "no-domain"), "read\nmoved\n");
        assert_eq!(run(REFER, "domain-alone"), "moved\n");
    }

    #[test]
    fn a_restriction_restricts_unix_sockets_by_default_where_the_kernel_can() {
        use crate::mechanism::landlock::fs_access::RESOLVE_UNIX;
        let restricted = |builder: RestrictionBuilder, abi| {
            settled(builder, abi)
                .map(|hardening| hardening.landlock_handled & RESOLVE_UNIX != 0)
                .map_err(|err| err.to_string())
        };
        // On by default where the kernel enforces it, and dropped below, as the
        // default scopes are.
        assert_eq!(restricted(restricted_true(), Some(9)), Ok(true));
        for abi in [None, Some(6), Some(8)] {
            assert_eq!(restricted(restricted_true(), abi), Ok(false), "{abi:?}");
        }
        // Named, it is refused where the kernel cannot enforce it.
        let named = || restricted_true().landlock_resolve_unix(true);
        assert_eq!(restricted(named(), Some(9)), Ok(true));
        assert!(matches!(
            settled(named(), Some(8)),
            Err(ConfigError::LandlockResolveUnixUnenforceable { abi: Some(8) })
        ));
        // Turned off, it is off on every kernel.
        let off = restricted_true().landlock_resolve_unix(false);
        assert_eq!(restricted(off, Some(9)), Ok(false));
    }

    #[test]
    fn a_kernel_without_scopes_drops_the_default_and_refuses_named_ones() {
        use crate::mechanism::landlock::scope;
        let every = scope::SIGNAL | scope::ABSTRACT_UNIX_SOCKET;
        for abi in [None, Some(5)] {
            // The default is every restriction's, asked for or not, so a kernel
            // that cannot enforce it drops it and the build goes ahead.
            assert_eq!(settle(restricted_true(), abi).unwrap(), 0);
            // A scope the caller named is refused, since nothing but Landlock
            // would bound its reach. The full default, named, is refused too.
            for (named, name) in [
                (vec![LandlockScope::Signal], "signal"),
                (
                    vec![LandlockScope::AbstractUnixSocket],
                    "abstract-unix-socket",
                ),
                (LandlockScope::ALL.to_vec(), "signal"),
            ] {
                match settle(restricted_true().landlock_scope(named), abi) {
                    Err(ConfigError::LandlockScopeUnenforceable {
                        scope,
                        abi: reported,
                    }) => {
                        assert_eq!((scope, reported), (name, abi));
                    }
                    other => panic!("a named scope at {abi:?} was not refused: {other:?}"),
                }
            }
            // Naming none asks for nothing to refuse.
            let off = restricted_true().landlock_scope([]);
            assert_eq!(settle(off, abi).unwrap(), 0);
        }
        // A kernel with scopes keeps the default and a named scope alike.
        assert_eq!(settle(restricted_true(), Some(6)).unwrap(), every);
        let named = restricted_true().landlock_scope([LandlockScope::Signal]);
        assert_eq!(settle(named, Some(6)).unwrap(), scope::SIGNAL);
    }

    #[test]
    fn a_grant_the_kernel_cannot_enforce_is_refused_whatever_the_scopes() {
        let granted = || restricted_true().landlock_fs(FsAccess::READ, "/usr");
        assert!(matches!(
            settle(granted(), None),
            Err(ConfigError::RestrictionLandlockUnenforceable { abi: None })
        ));
        let net = || restricted_true().landlock_net(NetAccess::CONNECT, 443);
        assert!(matches!(
            settle(net(), Some(3)),
            Err(ConfigError::RestrictionLandlockUnenforceable { abi: Some(3) })
        ));
        assert!(settle(net(), Some(4)).is_ok());
        assert!(settle(granted(), Some(1)).is_ok());
    }

    #[test]
    fn a_unix_socket_grant_alone_is_refused_as_the_unix_socket_restriction() {
        let granted = || {
            restricted_true()
                .landlock_resolve_unix(true)
                .landlock_fs(FsAccess::RESOLVE_UNIX, "/run")
        };
        for abi in [None, Some(4), Some(6), Some(8)] {
            assert!(
                matches!(
                    settle(granted(), abi),
                    Err(ConfigError::LandlockResolveUnixUnenforceable { abi: reported })
                        if reported == abi
                ),
                "{abi:?}",
            );
        }
        assert!(settle(granted(), Some(9)).is_ok());
    }

    #[test]
    fn a_named_scope_builds_only_where_the_kernel_enforces_it() {
        let built = restricted_true()
            .landlock_scope([LandlockScope::Signal])
            .build();
        let abi = crate::mechanism::probe_landlock_abi();
        match crate::hardening::scope_enforced(LandlockScope::Signal, abi) {
            true => {
                let restriction = built.expect("a kernel with scopes enforces a named one");
                assert_eq!(
                    restriction.plan.hardening.landlock_scoped,
                    crate::mechanism::landlock::scope::SIGNAL,
                );
            }
            false => assert!(matches!(
                built,
                Err(Error::Config(ConfigError::LandlockScopeUnenforceable { abi: reported, .. }))
                    if reported == abi
            )),
        }
    }

    #[test]
    fn a_restriction_freezes_its_grants_where_the_host_s_links_lead() {
        // The links are followed once, at build, and a launch opens what they
        // led to, following none.
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("frozen-grant");
        std::fs::create_dir(scratch.join("real")).unwrap();
        std::os::unix::fs::symlink("real", scratch.join("link")).unwrap();
        let restriction = restricted_true()
            .landlock_fs(FsAccess::READ, scratch.join("link"))
            .build()
            .unwrap();
        let canonical = std::fs::canonicalize(scratch.join("real")).unwrap();
        assert_eq!(
            restriction.plan.hardening.landlock[0].path.as_bytes(),
            std::os::unix::ffi::OsStrExt::as_bytes(canonical.as_os_str())
        );
        // A path with nothing at it has nothing to freeze.
        match restricted_true()
            .landlock_fs(FsAccess::READ, scratch.join("missing"))
            .build()
        {
            Err(Error::Config(ConfigError::LandlockGrantUnresolved { path, .. })) => {
                assert_eq!(path, scratch.join("missing"));
            }
            other => panic!("a grant on nothing: {other:?}"),
        }
    }

    #[test]
    fn a_grant_into_this_process_s_own_proc_entry_is_refused() {
        // Each resolves to a directory or a file of the building process's,
        // where the command would look in its own.
        let own = std::fs::canonicalize("/proc/self").unwrap();
        for named in [
            "/proc/self",
            "/proc/self/status",
            "/proc/thread-self",
            "/proc/net",
        ] {
            match restricted_true()
                .landlock_fs(FsAccess::READ | FsAccess::WRITE, named)
                .build()
            {
                Err(Error::Config(ConfigError::LandlockGrantOwnProcess {
                    path, resolved, ..
                })) => {
                    assert_eq!(path, Path::new(named));
                    assert!(resolved.starts_with(&own), "{resolved:?}");
                }
                other => panic!("{named}: {other:?}"),
            }
        }
        // All of /proc is no process's, and a descriptor's link leads to the
        // file it holds.
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("grant-by-descriptor");
        let held = std::fs::File::open(scratch.path()).unwrap();
        let link = format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&held));
        let frozen = |named: &str| {
            let restriction = restricted_true()
                .landlock_fs(FsAccess::READ, named)
                .build()
                .unwrap();
            restriction.plan.hardening.landlock[0].path.clone()
        };
        assert_eq!(frozen("/proc").as_c_str(), c"/proc");
        assert_eq!(
            frozen(&link).as_bytes(),
            std::os::unix::ffi::OsStrExt::as_bytes(
                std::fs::canonicalize(scratch.path()).unwrap().as_os_str()
            )
        );
    }

    #[test]
    fn a_relative_landlock_path_is_rejected() {
        let err = Restriction::builder()
            .command("/bin/true")
            .landlock_fs(FsAccess::READ, "usr")
            .build()
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Config(ConfigError::LandlockPathInvalid { .. })
        ));
    }

    #[test]
    fn a_dot_dot_landlock_path_is_rejected() {
        let err = Restriction::builder()
            .command("/bin/true")
            .landlock_fs(FsAccess::READ, "/usr/../etc")
            .build()
            .unwrap_err();
        assert!(matches!(
            err,
            Error::Config(ConfigError::LandlockPathInvalid { .. })
        ));
    }

    #[test]
    fn the_root_is_a_valid_landlock_path() {
        restricted_true()
            .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/")
            .build()
            .expect("a grant on the root covers the whole filesystem");
    }

    #[test]
    fn build_rejects_an_empty_command() {
        // The absence of a command written down, reported as that rather than
        // as a path that is not absolute -- which is how a cage reads it too.
        let err = Restriction::builder()
            .command("")
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
            .build()
            .unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::CommandMissing)),
            "{err}",
        );
    }

    #[test]
    fn build_rejects_a_relative_workdir() {
        let err = restricted_true().current_dir("work").build().unwrap_err();
        assert!(matches!(
            err,
            Error::Config(ConfigError::WorkdirNotAbsolute { .. })
        ));
    }

    #[test]
    fn the_environment_base_is_path_alone() {
        let restriction = restricted_true().env("A", "b").build().unwrap();
        let env: Vec<&str> = restriction
            .plan
            .env
            .iter()
            .map(|entry| entry.to_str().unwrap())
            .collect();
        assert_eq!(env, ["A=b", &format!("PATH={}", command::BASE_PATH)]);
    }

    #[test]
    fn an_exact_environment_drops_the_restriction_base_too() {
        // The restriction's base is `PATH` alone, and opting out removes it as
        // completely as the cage's opt-out removes `PATH` and `HOME`.
        let restriction = restricted_true()
            .base_env(false)
            .env("A", "b")
            .build()
            .unwrap();
        let env: Vec<&str> = restriction
            .plan
            .env
            .iter()
            .map(|entry| entry.to_str().unwrap())
            .collect();
        assert_eq!(env, ["A=b"]);
    }

    #[test]
    fn the_plan_creates_no_namespaces_and_mounts_nothing() {
        let restriction = restricted_true()
            .current_dir("/tmp")
            .stdin(Stdio::Null)
            .stop_with_caller(true)
            .build()
            .unwrap();
        let plan = &restriction.plan;
        assert_eq!(plan.confinement, Confinement::Restriction);
        assert!(plan.unshare.is_empty());
        assert!(!plan.pid_namespace);
        assert!(!plan.configure_loopback);
        assert!(plan.hostname.is_none());
        assert!(plan.ops.is_empty() && plan.op_labels.is_empty());
        assert!(matches!(plan.root, RootPlan::Host));
        assert!(matches!(plan.stdin, StdioPlan::Null));
        assert!(plan.stop_with_caller);
        assert_eq!(plan.workdir.as_deref(), Some(c"/tmp"));
        // The lowered hardening carries the compiled policy and always the
        // empty capability keep set, so a privileged caller's capabilities are
        // dropped rather than inherited by the command.
        assert!(plan.hardening.seccomp.is_some());
        assert_eq!(plan.hardening.keep_caps, Some(0));
    }

    /// A tree standing in for the host's, holding a directory the cgroup v2
    /// hierarchy is taken to be mounted at, `sys/fs/cgroup`, with a cgroup
    /// beneath it and siblings beside it, and a working tree apart: the reach
    /// judges a grant by device and inode, so every path a test names exists.
    struct Host {
        scratch: Scratch,
    }

    impl Host {
        fn new() -> Host {
            let scratch = Scratch::new("restriction-cgroup-reach");
            for dir in [
                "sys/fs/cgroup/user.slice/x.scope",
                "sys/fs/bpf",
                "sys/fs/cgroupx",
                "home/user/work",
                "home/user/cgroup",
            ] {
                std::fs::create_dir_all(scratch.join(dir)).unwrap();
            }
            Host { scratch }
        }

        /// The path `relative` names in the tree.
        fn at(&self, relative: &str) -> std::path::PathBuf {
            self.scratch.join(relative)
        }
    }

    /// The reach `builder`'s Landlock grants and seccomp policy leave a
    /// command to a cgroup beneath `host`'s hierarchy, with every grant's path
    /// frozen as `resolve` reads it.
    fn reach(
        host: &Host,
        builder: RestrictionBuilder,
        resolve: impl Fn(&Path) -> std::path::PathBuf,
    ) -> Option<CgroupReach> {
        let mut hardening = builder
            .hardening
            .lower(RESOLVE_UNIX_BY_DEFAULT)
            .expect("a valid request");
        reach_of(host, &mut hardening, builder.hardening.seccomp(), resolve)
    }

    /// The reach [`reach`] answers, of `hardening`, a request already lowered,
    /// under `seccomp`.
    fn reach_of(
        host: &Host,
        hardening: &mut HardeningPlan,
        seccomp: Option<&SeccompPolicy>,
        resolve: impl Fn(&Path) -> std::path::PathBuf,
    ) -> Option<CgroupReach> {
        freeze_grants(hardening, |path| Ok(resolve(path)), None).expect("every grant resolves");
        let mounts = [host.at("sys/fs/cgroup")];
        match ensure_cgroup_held(hardening, seccomp, Some(&mounts)) {
            Ok(()) => None,
            Err(ConfigError::RestrictionCgroupReachable { reach }) => Some(reach),
            Err(err) => panic!("{err:?}"),
        }
    }

    /// A grant's path as it stands, with no link on it.
    fn as_named(path: &Path) -> std::path::PathBuf {
        path.to_path_buf()
    }

    /// A restriction granted read and execute on the system and write on
    /// `host`'s working tree, under `policy`.
    fn confined(host: &Host, policy: SeccompPolicy) -> RestrictionBuilder {
        Restriction::builder()
            .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/")
            .landlock_fs(FsAccess::READ | FsAccess::WRITE, host.at("home/user/work"))
            .seccomp(policy)
    }

    #[test]
    fn a_restriction_held_from_its_cgroup_s_files_and_clone3_keeps_its_cgroup() {
        let host = Host::new();
        let curated = || SeccompPolicy::Rules(SeccompRules::curated());
        assert_eq!(reach(&host, confined(&host, curated()), as_named), None);
        // The roster's errno for clone3 can be the caller's own.
        let enosys = SeccompRules::curated().errno_for(clone3_number(), 38);
        assert_eq!(
            reach(
                &host,
                confined(&host, SeccompPolicy::Rules(enosys)),
                as_named
            ),
            None
        );
        // An allowlist answers what it does not list with its default errno.
        let allowlist = SeccompRules::allowing([clone3_number() - 1]);
        assert_eq!(
            reach(
                &host,
                confined(&host, SeccompPolicy::Rules(allowlist)),
                as_named
            ),
            None
        );
        let denied = SeccompRules::denying([clone3_number()]);
        assert_eq!(
            reach(
                &host,
                confined(&host, SeccompPolicy::Rules(denied)),
                as_named
            ),
            None
        );
        // A kill runs no call either, listed or as the default.
        for action in [SeccompAction::KillThread, SeccompAction::KillProcess] {
            let killed = SeccompRules::denying([clone3_number()]).listed_action(action);
            let unlisted = SeccompRules::allowing([clone3_number() - 1]).default_action(action);
            for rules in [killed, unlisted] {
                assert_eq!(
                    reach(
                        &host,
                        confined(&host, SeccompPolicy::Rules(rules)),
                        as_named
                    ),
                    None,
                    "{action:?}"
                );
            }
        }
        // A rule with conditions refuses every call where both actions do.
        let conditional = SeccompRules::denying([])
            .rule(clone3_number(), [SeccompArg::eq_qword(1, 88)])
            .default_action(SeccompAction::KillProcess);
        assert_eq!(
            reach(
                &host,
                confined(&host, SeccompPolicy::Rules(conditional)),
                as_named
            ),
            None
        );
    }

    #[test]
    fn a_restriction_whose_landlock_domain_governs_no_write_is_refused_a_cgroup() {
        let host = Host::new();
        let curated = SeccompPolicy::Rules(SeccompRules::curated());
        let no_grant = Restriction::builder().seccomp(curated.clone());
        assert_eq!(
            reach(&host, no_grant, as_named),
            Some(CgroupReach::WritesUngoverned)
        );
        // A network grant governs no file.
        let network = Restriction::builder()
            .landlock_net(NetAccess::CONNECT, 443)
            .seccomp(curated);
        assert_eq!(
            reach(&host, network, as_named),
            Some(CgroupReach::WritesUngoverned)
        );
    }

    #[test]
    fn a_write_grant_at_above_or_beneath_the_cgroup_mount_is_refused_a_cgroup() {
        let host = Host::new();
        let curated = || SeccompPolicy::Rules(SeccompRules::curated());
        let mount = host.at("sys/fs/cgroup");
        for path in [
            std::path::PathBuf::from("/"),
            host.at("sys"),
            host.at("sys/fs/cgroup"),
            host.at("sys/fs/cgroup/user.slice/x.scope"),
        ] {
            let builder = confined(&host, curated()).landlock_fs(FsAccess::WRITE, &path);
            assert_eq!(
                reach(&host, builder, as_named),
                Some(CgroupReach::WriteGranted {
                    grant: path.clone(),
                    mount: mount.clone(),
                }),
                "{}",
                path.display(),
            );
        }
        // A sibling of the mount, and a name that only begins like it.
        for path in [host.at("sys/fs/bpf"), host.at("sys/fs/cgroupx")] {
            let builder = confined(&host, curated()).landlock_fs(FsAccess::WRITE, &path);
            assert_eq!(reach(&host, builder, as_named), None, "{}", path.display());
        }
        // A grant reaching the mount through a link.
        let named = host.at("home/user/cgroup");
        let linked = confined(&host, curated()).landlock_fs(FsAccess::WRITE, &named);
        let leads_to = host.at("sys/fs/cgroup/user.slice");
        let through_link = |path: &Path| match path == named {
            true => leads_to.clone(),
            false => path.to_path_buf(),
        };
        assert_eq!(
            reach(&host, linked, through_link),
            Some(CgroupReach::WriteGranted {
                grant: leads_to.clone(),
                mount: mount.clone(),
            })
        );
        // A grant the build cannot open is taken to reach the hierarchy, and
        // a write grant on a file covers that file alone.
        let gone = host.at("gone");
        let unopened = confined(&host, curated()).landlock_fs(FsAccess::WRITE, &gone);
        assert_eq!(
            reach(&host, unopened, as_named),
            Some(CgroupReach::WriteGranted {
                grant: gone,
                mount: mount.clone(),
            })
        );
        let file = host.at("sys/fs/file");
        std::fs::write(&file, b"").unwrap();
        let on_a_file = confined(&host, curated()).landlock_fs(FsAccess::WRITE, &file);
        assert_eq!(reach(&host, on_a_file, as_named), None);
    }

    #[test]
    fn a_restriction_whose_seccomp_policy_lets_clone3_run_is_refused_a_cgroup() {
        let host = Host::new();
        let clone3 = clone3_number();
        let flags_on_the_stack =
            SeccompRules::denying([]).rule(clone3, [SeccompArg::eq_qword(1, 88)]);
        let logged = SeccompRules::denying([clone3]).listed_action(SeccompAction::Log);
        let unlisted_logged =
            SeccompRules::allowing([clone3 - 1]).default_action(SeccompAction::Log);
        for policy in [
            None,
            Some(SeccompPolicy::Rules(SeccompRules::denying([
                clone3_number() - 1,
            ]))),
            Some(SeccompPolicy::Rules(SeccompRules::allowing([clone3]))),
            Some(SeccompPolicy::Rules(flags_on_the_stack)),
            Some(SeccompPolicy::Rules(logged)),
            Some(SeccompPolicy::Rules(unlisted_logged)),
            // A program the build cannot read.
            Some(SeccompPolicy::Program(Vec::new())),
        ] {
            let mut builder =
                Restriction::builder().landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/");
            if let Some(policy) = policy.clone() {
                builder = builder.seccomp(policy);
            }
            assert_eq!(
                reach(&host, builder, as_named),
                Some(CgroupReach::Clone3Allowed),
                "{policy:?}"
            );
        }
    }

    #[test]
    fn a_restriction_that_leaves_a_unix_socket_in_reach_is_refused_a_cgroup() {
        let host = Host::new();
        let curated = || SeccompPolicy::Rules(SeccompRules::curated());
        // The unix-socket restriction turned off, or dropped by a kernel below
        // ABI 9, leaves the user's service manager in reach.
        let off = confined(&host, curated()).landlock_resolve_unix(false);
        assert_eq!(
            reach(&host, off, as_named),
            Some(CgroupReach::PathnameSocketsUnrestricted)
        );
        let builder = confined(&host, curated());
        let mut dropped = settled(builder.clone(), Some(8)).expect("a kernel with Landlock");
        assert_eq!(
            reach_of(&host, &mut dropped, builder.hardening.seccomp(), as_named),
            Some(CgroupReach::PathnameSocketsUnrestricted)
        );
        let mut kept = settled(builder.clone(), Some(9)).expect("a kernel with Landlock");
        assert_eq!(
            reach_of(&host, &mut kept, builder.hardening.seccomp(), as_named),
            None
        );
        // A grant opening some sockets, wherever it lies.
        for path in ["/run/user/1000", "/tmp/agent"] {
            let granted = confined(&host, curated()).landlock_fs(FsAccess::RESOLVE_UNIX, path);
            assert_eq!(
                reach(&host, granted, as_named),
                Some(CgroupReach::UnixSocketsGranted { grant: path.into() }),
                "{path}"
            );
        }
        // Abstract sockets, where a session bus may listen, without their
        // scope.
        let unscoped = confined(&host, curated()).landlock_scope([LandlockScope::Signal]);
        assert_eq!(
            reach(&host, unscoped, as_named),
            Some(CgroupReach::AbstractSocketsUnscoped)
        );
    }

    #[test]
    fn a_restriction_s_cgroup_is_refused_whether_or_not_its_limits_are_required() {
        let seccomp_only = || {
            Restriction::builder()
                .command("/bin/true")
                .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        };
        seccomp_only()
            .build()
            .expect("a seccomp policy is a restriction");
        for builder in [
            seccomp_only().cgroup_parent("/sys/fs/cgroup/delegated"),
            seccomp_only()
                .cgroup_limit(CgroupLimit::PidsMax(8))
                .cgroup_required(false),
        ] {
            assert!(matches!(
                builder.build(),
                Err(Error::Config(ConfigError::RestrictionCgroupReachable {
                    reach: CgroupReach::WritesUngoverned,
                }))
            ));
        }
    }

    /// `clone3`'s number on the host architecture.
    fn clone3_number() -> i64 {
        SeccompRules::syscall("clone3").expect("the host has clone3")
    }

    /// A request with two faults reports the one the command's lowering
    /// checks first, as a sandbox does: the environment before the arguments,
    /// and the arguments before the resource limits.
    #[test]
    fn a_restriction_with_two_faults_reports_them_in_a_sandbox_s_order() {
        let base = || RestrictionBuilder::default().command("/bin/sh");
        let limited = || base().rlimit(Resource::OpenFiles, Limit::of(10), Limit::of(5));
        for builder in [base().arg("a\0b"), limited()] {
            let err = builder.env("BAD=NAME", "x").build().unwrap_err();
            assert!(
                matches!(err, Error::Config(ConfigError::EnvNameInvalid { .. })),
                "{err:?}"
            );
        }
        let err = limited().arg("a\0b").build().unwrap_err();
        assert!(
            matches!(err, Error::Config(ConfigError::EmbeddedNul { .. })),
            "{err:?}"
        );
    }
}
