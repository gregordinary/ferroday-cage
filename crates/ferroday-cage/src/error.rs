//! Typed errors for sandbox configuration, spawn, setup, and wait failures.
//!
//! # Every `Display` here is written out, and none is derived
//!
//! The crate carries roughly 1,100 lines of hand-written `Display` and
//! `source`, one match arm per variant, and a derive macro would remove almost
//! all of it. It is written out on purpose.
//!
//! What these messages are is the reason. Several are three sentences of
//! guidance — what failed, what it was operating on, and what to do about it —
//! and one of them is chosen by a guard rather than by a variant:
//! `CommandNotAbsolute` says something different about a bare name than about
//! a relative path with a slash, and different again to a builder with no path
//! lookup, because path lookup is the remedy for one and misdirection for the
//! others. Attribute strings hold a label well and a paragraph badly, and the
//! paragraph is what a caller acts on.
//!
//! No message repeats its cause. A variant that carries an OS error, or another
//! error of the crate's, returns it from `source()`, and its own message says
//! what failed and what it was operating on and stops there. A wrapper such as
//! [`Error::Config`] is a layer like any other, with a message of its own. A
//! renderer that walks the chain, such as [`ErrorChain`](crate::ErrorChain),
//! then prints each layer once.
//!
//! The cost is real and worth naming: a variant, its message, and its cause sit
//! in three places in its file. What the arrangement buys is that the messages
//! read as prose someone wrote, and that the crate's manifest still justifies
//! every dependency in it — a rendering convenience is not a reason to add a
//! proc macro to a sandbox library's build.
//!
//! The `Io { op, path, source }` shape those errors share *is* declared once,
//! by `failure::path_io_error!`; it is the constructors that were four copies,
//! not the messages.

mod config;
mod step;

pub use config::ConfigError;
pub use step::SetupStep;

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use crate::cgroup::CgroupRefusal;
use crate::host::{Confinement, ProcfsBlocker, UsernsBlocker};

/// Which directory of an overlay a failure names.
///
/// Every layer is the caller's to place, and each must exist and be resolvable
/// before the mount, so a failure preparing one has to say which it was. An
/// overlay root's rootfs is its first lower and keeps its own
/// [`RootfsUnusable`](ConfigError::RootfsUnusable) reporting; `Lower` names the
/// layers stacked over it, except in an
/// [`OverlayLayersOverlap`](ConfigError::OverlayLayersOverlap), where it names
/// any lower, the rootfs included. An overlay mounted at a path has no rootfs,
/// and `Lower` names any of its lowers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OverlayLayer {
    /// A lower layer: read-only, stacked over an overlay root's rootfs,
    /// contributing files the merge shows.
    Lower,
    /// The upper layer: where the sandbox's writes land.
    Upper,
    /// The work directory the overlay uses for its own bookkeeping.
    Work,
}

impl fmt::Display for OverlayLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OverlayLayer::Lower => "lower",
            OverlayLayer::Upper => "upper",
            OverlayLayer::Work => "work",
        })
    }
}

/// An error from the library itself.
///
/// [`Cage::run`] returns `Err` only when the library fails: invalid
/// configuration, an unsupported host, a failed setup step, or a failure to
/// spawn or wait. The sandboxed command's own exit code is data, carried by
/// [`ExitStatus`], and is never an `Error`.
///
/// The message says what failed and what it was operating on. The cause
/// underneath, such as the OS error a setup step met or the [`ConfigError`] a
/// build refused with, is returned from
/// [`source`](std::error::Error::source) rather than repeated in it. Print an
/// error through [`ErrorChain`](crate::ErrorChain) to show both.
///
/// [`Cage::run`]: crate::Cage::run
/// [`ExitStatus`]: crate::ExitStatus
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The sandbox configuration was rejected at build time.
    Config(ConfigError),
    /// The host cannot create unprivileged user namespaces.
    ///
    /// Produced when the kernel refuses to create the sandbox's user
    /// namespace, and when it creates one and refuses the capabilities the
    /// launch holds in it, as AppArmor's restriction of unprivileged user
    /// namespaces does at the launch's first step that uses one. When the
    /// probe in [`crate::host`] identifies the mechanism responsible, it is
    /// carried in `blocker`.
    #[non_exhaustive]
    UsernsUnavailable {
        /// The host configuration identified as blocking user namespaces,
        /// when one could be determined.
        blocker: Option<UsernsBlocker>,
        /// The error the kernel returned: for the namespace's creation, or for
        /// the first step that used a capability in it.
        source: io::Error,
    },
    /// The kernel refused to create a namespace because a namespace limit is
    /// reached.
    ///
    /// The limits are a family: a per-user count of each kind of namespace, set
    /// by the `user.max_*_namespaces` sysctls under `/proc/sys/user`, and the
    /// nesting depth of user and PID namespaces, 32 levels each. A namespace
    /// is charged against its count at every level of user namespace up to the
    /// initial one, and a launch holds two user namespaces and two mount
    /// namespaces: the sandbox's own, and the nested ones the command enters.
    /// The kernel's `ENOSPC` names none of them, so this is reported rather
    /// than a bare "No space left on device".
    ///
    /// `step` says which creation was refused:
    /// [`Unshare`](SetupStep::Unshare) for the sandbox's own namespaces, and
    /// [`NestedUnshare`](SetupStep::NestedUnshare) for the command's nested
    /// ones, where a host whose ceiling admits one user namespace and not two
    /// fails. Distinct from [`UsernsUnavailable`](Self::UsernsUnavailable),
    /// which is a host that permits no user namespace at all.
    #[non_exhaustive]
    NamespaceLimitReached {
        /// The creation that was refused.
        step: SetupStep,
        /// The error the kernel returned, `ENOSPC`.
        source: io::Error,
    },
    /// The calling user's kernel key quota is exhausted, so the sandbox could
    /// not be given a session keyring of its own.
    ///
    /// Every launch replaces the session keyring it inherited with a fresh one,
    /// so that the command cannot read the keys the caller's session holds, and
    /// that keyring is charged against the calling user's quota until the
    /// sandbox has ended and, for one on a terminal, its [`Pty`](crate::Pty) is
    /// dropped. The quota is `kernel.keys.maxkeys` keys and `kernel.keys.maxbytes` bytes per
    /// user, 200 and 20000 by default, shared with every other key the user
    /// holds. A host running that many sandboxes at once as one user reports
    /// this rather than a bare `EDQUOT`.
    /// [`host::key_quota`](crate::host::key_quota) reads how much is left.
    #[non_exhaustive]
    KeyQuotaExhausted {
        /// The error the kernel returned for the new keyring, `EDQUOT`.
        source: io::Error,
    },
    /// A sandbox setup step failed in the child process.
    #[non_exhaustive]
    Setup {
        /// The step that failed.
        step: SetupStep,
        /// The error the step failed with.
        source: io::Error,
        /// What the step was operating on, when the step has a subject — for a
        /// mount step, the mount it was assembling; for
        /// [`Exec`](SetupStep::Exec), the command path, and for a command
        /// resolved by path lookup, the candidates the search tried.
        ///
        /// An `ENOENT` from the exec step means either that the command itself
        /// is absent or that its ELF interpreter is: a dynamically linked
        /// binary whose loader is missing from the rootfs reports the same
        /// errno as a missing binary. The detail names the command, not the
        /// interpreter, so a path that plainly exists inside the rootfs points
        /// at the second reading.
        detail: Option<String>,
    },
    /// The sandbox process could not be created.
    #[non_exhaustive]
    Spawn {
        /// The error from pipe creation or fork.
        source: io::Error,
    },
    /// The sandbox process outcome could not be collected.
    #[non_exhaustive]
    Wait {
        /// The error from collecting the outcome: reading the setup-error,
        /// status, or capture pipes, waiting on them, or the wait itself.
        source: io::Error,
    },
    /// The sandbox supervisor exited without reporting the command's
    /// outcome.
    ///
    /// [`Pending::proceed`] reports it too, where the held sandbox is gone
    /// before its command is released.
    ///
    /// The supervisor always reports the command's wait status before it
    /// exits; its silent disappearance means it was killed from outside or
    /// exited abnormally, and the command's outcome is unknown. A kill
    /// requested through the handle is not this error: after
    /// [`Running::kill`] reaches a supervisor that had not exited, the
    /// outcome is reported as termination by `SIGKILL`.
    ///
    /// Where the sandbox has a cgroup, [`Running::usage`] then returns what the
    /// cgroup counted, which can say why: a
    /// [`cgroup_oom_kills`](crate::ResourceUsage::cgroup_oom_kills) above zero
    /// means its memory limit ended processes of the tree.
    ///
    /// [`Pending::proceed`]: crate::Pending::proceed
    /// [`Running::kill`]: crate::Running::kill
    /// [`Running::usage`]: crate::Running::usage
    SupervisorLost,
    /// The sandbox could not be signaled through the handle.
    #[non_exhaustive]
    Signal {
        /// The error from the signaling machinery.
        source: io::Error,
    },
    /// A [`KillHandle`](crate::KillHandle) could not be made: duplicating the
    /// handle's descriptors failed, typically because the process has run out
    /// of them. Nothing was signaled.
    #[non_exhaustive]
    KillHandle {
        /// The error from duplicating a descriptor.
        source: io::Error,
    },
    /// The identity-map delegate failed to establish the range map.
    ///
    /// The delegate runs caller-side against the gated launch, so its own
    /// error is the diagnostic; the gated sandbox is torn down.
    IdentityMap(crate::IdMapError),
    /// A pseudoterminal operation on the caller's side failed: reading or
    /// setting the window size of the sandbox's terminal.
    ///
    /// The allocation itself happens inside the sandbox, so a failure there is
    /// [`Setup`](Self::Setup) with [`SetupStep::AllocateTerminal`].
    #[non_exhaustive]
    Terminal {
        /// The error the operation failed with.
        source: io::Error,
    },
    /// The host has no free pseudoterminal to allocate.
    ///
    /// Pseudoterminals are a bounded resource, so a host running many sandboxes
    /// at once can exhaust them. `/proc/sys/kernel/pty/max` states the ceiling,
    /// and `/proc/sys/kernel/pty/reserve` the share of it kept for the host's own
    /// `devpts`, which a sandbox's private instance cannot draw on. Distinct from
    /// [`Setup`](Self::Setup) because it is the one allocation failure that says
    /// nothing is wrong with the request: the same launch succeeds once something
    /// releases a terminal.
    #[non_exhaustive]
    TerminalsExhausted {
        /// The error the sandbox's `devpts` instance returned for the
        /// multiplexer, `ENOSPC`.
        source: io::Error,
    },
    /// A launch would have handed the command a directory as one of its standard
    /// streams, and refused before creating anything.
    ///
    /// A directory descriptor is a path as well as a stream. `/proc/self/fd/N`
    /// and `openat(N, "..")` walk from it through the host's filesystem, past
    /// the root the sandbox swapped in. The rule covers every stream a launch
    /// hands over, whether [`Stdio::from_fd`](crate::Stdio::from_fd) supplied
    /// it or [`Stdio::Inherit`](crate::Stdio::Inherit) passes on the caller's
    /// own. See [`Stdio`](crate::Stdio).
    #[non_exhaustive]
    StreamIsDirectory {
        /// The stream, as a short phrase: `"standard input"`,
        /// `"standard output"`, or `"standard error"`.
        stream: &'static str,
    },
    /// [`Pending::listen`](crate::Pending::listen) was asked for a listener it
    /// does not make, and created nothing.
    #[non_exhaustive]
    ListenRefused {
        /// The address the listener was asked for.
        address: SocketAddr,
        /// Why no listener is made there.
        reason: ListenRefusal,
    },
    /// [`Pending::listen`](crate::Pending::listen) could not make the listener
    /// in the sandbox's network namespace.
    ///
    /// `EADDRINUSE` from the bind means the sandbox already listens at the
    /// address, through an earlier listener of the caller's.
    #[non_exhaustive]
    Listen {
        /// The address the listener was to bind.
        address: SocketAddr,
        /// What was being done, as a phrase that completes "while".
        op: &'static str,
        /// The error the operation failed with, absent where the helper that
        /// makes the listener ended without saying why.
        source: Option<io::Error>,
    },
    /// The kernel refused the fresh procfs a sandbox with a PID namespace of
    /// its own mounts, as it does inside a container whose runtime masks
    /// entries of the container's procfs.
    ///
    /// The kernel mounts a procfs for a user namespace only where an existing
    /// procfs is fully visible, and [`ProcfsBlocker`] says what the mount table
    /// shows about why none is, and what to do. The same check is available
    /// before a launch as [`host::procfs_blocker`](crate::host::procfs_blocker).
    /// Reported in place of [`Setup`](Self::Setup) for a
    /// [`MountProc`](SetupStep::MountProc) step that failed with `EPERM`.
    #[non_exhaustive]
    ProcfsRefused {
        /// What the mount table shows, and the remedies.
        blocker: ProcfsBlocker,
        /// The error the kernel returned for the mount, `EPERM`.
        source: io::Error,
    },
    /// The sandbox could not be given a cgroup of its own beneath the parent
    /// [`cgroup_parent`](crate::CageBuilder::cgroup_parent) names, for a
    /// reason [`CgroupRefusal`] states. Nothing was launched.
    #[non_exhaustive]
    CgroupRefused {
        /// The parent the caller named.
        parent: PathBuf,
        /// Why it cannot hold the sandbox's cgroup.
        reason: CgroupRefusal,
    },
    /// Preparing the sandbox's cgroup failed for a reason of the host's that no
    /// [`CgroupRefusal`] names, such as running out of descriptors. Nothing
    /// was launched.
    #[non_exhaustive]
    Cgroup {
        /// What the step was doing.
        op: &'static str,
        /// The cgroup directory concerned.
        path: PathBuf,
        /// The error the step failed with.
        source: io::Error,
    },
    /// The launch stage published the sandbox's supervisor, and the descriptor
    /// naming it did not reach this process, so the launch was ended.
    ///
    /// The kernel installs a descriptor sent over a socket only where the
    /// receiving process has a descriptor number free under `RLIMIT_NOFILE`
    /// and the system's file limit, and where no security module refuses it;
    /// otherwise the message arrives without it. A sandbox whose supervisor
    /// this process holds no handle to could be neither waited for nor killed,
    /// so the launch asks the supervisor to end it, over the channel the
    /// launch still holds, before this is returned. Without a PID namespace
    /// every process of the launch has exited by then; with one, the
    /// namespace is ending.
    SupervisorUnreceived,
    /// The security module's policy confining this process refused a setup
    /// step that mounts, remounts, unmounts or pivots the root.
    ///
    /// AppArmor mediates each of these. A profile in enforce mode refuses
    /// with `EACCES` every one its rules do not allow, and a container
    /// runtime's default profile, Docker's `docker-default` among them, allows
    /// no mount, so inside a container started with its defaults a sandbox
    /// fails at its first. [`Confinement`] names the profile.
    ///
    /// Reported in place of [`Setup`](Self::Setup) for a step that met `EACCES`
    /// where no file's permissions are weighed, while a profile that refuses
    /// confines this process, from Linux 5.8. A step that also opens a path
    /// the caller named stays [`Setup`](Self::Setup), since a directory the
    /// caller cannot search answers `EACCES` too: binding the rootfs or a
    /// host path, mounting an overlay root, and a raw mount.
    #[non_exhaustive]
    MountRefused {
        /// The step that was refused.
        step: SetupStep,
        /// The policy that refused it.
        confinement: Confinement,
        /// What the step was operating on, where it has a subject, as for
        /// [`Setup`](Self::Setup).
        detail: Option<String>,
        /// The error the kernel returned, `EACCES`.
        source: io::Error,
    },
    /// The seccomp filter's refusals could not be reported: a filter this
    /// process already runs under holds a listener, and a process may be
    /// under one such filter at most.
    ///
    /// A container runtime or a sandbox that intercepts syscalls with a
    /// listener of its own leaves no room for this one. The same launch
    /// without `seccomp_reports`
    /// installs its filter as usual.
    #[non_exhaustive]
    SeccompListenerHeld {
        /// The error the kernel returned for the install, `EBUSY`.
        source: io::Error,
    },
    /// The sandbox a further command was to run in has ended: the process
    /// holding its namespaces had exited by the time the command joined, or
    /// exited before the command could be started there. See
    /// `Running::exec`.
    ///
    /// No syscall failure is carried, as none is the cause: the join answers
    /// `ESRCH` and a fork into an ended PID namespace `ENOMEM`, and either only
    /// says the same thing again.
    SandboxEnded,
    /// The calling process is not dumpable, so the identity maps a sandbox
    /// needs cannot be written, and the launch was refused before it forked.
    ///
    /// The kernel gives a process it does not dump `/proc/<pid>` files owned by
    /// root of its user namespace, and every stage of a launch inherits that
    /// from the caller. The files that establish a user namespace's identity
    /// map are among them, and neither the stage writing its own map nor the
    /// sandbox's root writing its command's is that root, so the kernel would
    /// refuse each write. A process stops being dumpable through
    /// `PR_SET_DUMPABLE`, or by changing its credentials, as a set-user-ID
    /// program does; setting `PR_SET_DUMPABLE` to 1 again is the caller's to
    /// decide, and the library does not.
    ///
    /// A caller that is root of its user namespace owns those files still, and
    /// is not refused. A restriction writes no identity map, and launches from
    /// a caller that is not dumpable.
    NotDumpable,
    /// A channel the launch holds with its own processes failed while the
    /// launch was starting, or carried what the launch never sends: the
    /// setup's report, the descriptor of the supervisor or of the sandbox's
    /// pseudoterminal, or the gate the identity map is established at.
    ///
    /// [`Wait`](Self::Wait) is the same failure once the sandbox runs and its
    /// outcome is being collected.
    #[non_exhaustive]
    LaunchChannel {
        /// The error from the channel, `EPROTO` for a message the launch never
        /// sends.
        source: io::Error,
    },
    /// The sandbox a further command was to run in is paused, so the command
    /// would stop before it began. Nothing was started. See
    /// [`Running::pause`](crate::Running::pause).
    SandboxPaused,
    /// The sandbox could not be paused through its cgroup. It runs on, unless
    /// undoing the pause is what failed; see
    /// [`Running::pause`](crate::Running::pause).
    #[non_exhaustive]
    Pause {
        /// The error the pause met: `ENOENT` where the kernel has no
        /// `cgroup.freeze`, before Linux 5.2, and `ETIMEDOUT` where a process
        /// of the sandbox had not stopped in the time a pause waits.
        source: io::Error,
    },
    /// The paused sandbox could not be resumed through its cgroup, and stays
    /// paused.
    #[non_exhaustive]
    Resume {
        /// The error the resume met.
        source: io::Error,
    },
}

/// Why [`Pending::listen`](crate::Pending::listen) makes no listener at an
/// address, carried by [`Error::ListenRefused`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ListenRefusal {
    /// The address is not a loopback address: it is outside `127.0.0.0/8` and
    /// is not `::1`. A listener carries what the command connects to on its
    /// own loopback, and nothing else.
    NotLoopback,
    /// The sandbox runs under [`Network::None`](crate::Network::None), whose
    /// loopback is down.
    LoopbackDown,
    /// The sandbox runs under [`Network::Host`](crate::Network::Host) and has
    /// no network namespace of its own: its loopback is the host's.
    SharedNamespace,
}

impl fmt::Display for ListenRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ListenRefusal::NotLoopback => "the address is not a loopback address",
            ListenRefusal::LoopbackDown => {
                "the sandbox runs without a network, whose loopback is down"
            }
            ListenRefusal::SharedNamespace => {
                "the sandbox shares the host's network namespace, whose loopback is the host's"
            }
        })
    }
}

impl Error {
    /// The exit code a launcher reports when a launch fails, following the
    /// conventions `sh` and `timeout(1)` established.
    ///
    /// A caller whose whole purpose is to run one command inside a sandbox is a
    /// launcher, and a launcher's own failures have to be distinguishable from
    /// the command's exit codes. The conventions are:
    ///
    /// | Code | Meaning |
    /// | --- | --- |
    /// | 127 | The command does not exist. |
    /// | 126 | The command exists but could not be executed. |
    /// | 125 | The launcher itself failed, for any other reason. |
    ///
    /// The distinction between 127 and 126 comes from the errno the
    /// [`Exec`](SetupStep::Exec) step failed with. An `ENOENT` there has two
    /// readings — the command is absent, or its ELF interpreter is — and both
    /// are reported as 127, since neither produced a runnable process.
    ///
    /// This is what the `fcage` binary returns. A caller with its own
    /// convention is free to map [`Error`] itself; this is the answer for one
    /// that has none, and the one that makes a consumer behave like a shell.
    ///
    /// 124, `timeout(1)`'s "the deadline expired", is not produced here: an
    /// expired deadline is not an [`Error`], it is a
    /// [`Running::wait_timeout`](crate::Running::wait_timeout) that returned no
    /// status, so only the caller knows it happened.
    ///
    /// # Example
    ///
    /// ```
    /// use std::process::ExitCode;
    ///
    /// use ferroday_cage::{Cage, ErrorChain};
    ///
    /// fn launch(rootfs: &str) -> ExitCode {
    ///     match Cage::builder().command("/bin/true").rootfs(rootfs).build() {
    ///         Ok(_cage) => ExitCode::SUCCESS,
    ///         Err(error) => {
    ///             eprintln!("myapp: {}", ErrorChain::new(&error));
    ///             ExitCode::from(error.shell_code())
    ///         }
    ///     }
    /// }
    /// # let _ = launch;
    /// ```
    pub fn shell_code(&self) -> u8 {
        match self {
            Error::Setup {
                step: SetupStep::Exec,
                source,
                ..
            } => match source.kind() {
                std::io::ErrorKind::NotFound => 127,
                _ => 126,
            },
            _ => 125,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Config(_) => f.write_str("invalid sandbox configuration"),
            // The guidance sits in parentheses wherever the message carries a
            // cause, so the cause a renderer appends reads as the reason for the
            // failure rather than for the remedy.
            Error::UsernsUnavailable {
                blocker: Some(blocker),
                ..
            } => write!(
                f,
                "unprivileged user namespaces are unavailable ({blocker})"
            ),
            Error::UsernsUnavailable { blocker: None, .. } => f.write_str(
                "the kernel denied user namespace creation (a seccomp filter or an LSM policy \
                 may be blocking unprivileged user namespaces)",
            ),
            Error::NamespaceLimitReached { step, .. } => write!(
                f,
                "sandbox setup failed while {step}, because a namespace limit is reached (a \
                 count under /proc/sys/user such as user.max_user_namespaces or \
                 user.max_mnt_namespaces, of which every launch takes two, or the nesting \
                 depth of 32 user or PID namespaces; raise the count, or reduce the number of \
                 namespaces already live)"
            ),
            Error::KeyQuotaExhausted { .. } => f.write_str(
                "the sandbox could not be given a session keyring of its own, because the \
                 calling user's kernel key quota is exhausted (every running sandbox holds one \
                 keyring; raise kernel.keys.maxkeys and kernel.keys.maxbytes, or run fewer \
                 sandboxes at once)",
            ),
            Error::Setup {
                step,
                detail: Some(detail),
                ..
            } => write!(f, "sandbox setup failed while {step} ({detail})"),
            Error::Setup {
                step, detail: None, ..
            } => write!(f, "sandbox setup failed while {step}"),
            Error::Spawn { .. } => f.write_str("could not spawn the sandbox process"),
            Error::Wait { .. } => f.write_str("could not collect the sandbox process outcome"),
            Error::LaunchChannel { .. } => {
                f.write_str("could not communicate with the sandbox's launch")
            }
            Error::SupervisorLost => {
                f.write_str("the sandbox supervisor exited without reporting the command's outcome")
            }
            Error::Signal { .. } => f.write_str("could not signal the sandbox"),
            Error::KillHandle { .. } => f.write_str("could not make a kill handle for the sandbox"),
            Error::IdentityMap(_) => f.write_str("could not establish the identity map"),
            Error::Terminal { .. } => f.write_str("a pseudoterminal operation failed"),
            Error::TerminalsExhausted { .. } => f.write_str(
                "the host has no free pseudoterminal to allocate (/proc/sys/kernel/pty/max \
                 states the ceiling, less /proc/sys/kernel/pty/reserve for a sandbox's own)",
            ),
            Error::StreamIsDirectory { stream } => write!(
                f,
                "the command's {stream} would be a directory, which reaches the host's \
                 filesystem by path; a launch hands no directory to the command"
            ),
            Error::ListenRefused { address, reason } => write!(
                f,
                "no listener is made at {address} on the sandbox's loopback: {reason}"
            ),
            Error::Listen { address, op, .. } => write!(
                f,
                "could not listen at {address} on the sandbox's loopback while {op}"
            ),
            Error::ProcfsRefused { blocker, .. } => write!(
                f,
                "sandbox setup failed while mounting a fresh procfs for the sandbox's PID \
                 namespace ({blocker})"
            ),
            Error::CgroupRefused { parent, reason } => write!(
                f,
                "the sandbox cannot be given a cgroup beneath {}: {reason}",
                parent.display(),
            ),
            Error::Cgroup { op, path, .. } => write!(
                f,
                "the sandbox's cgroup could not be prepared while {op} {}",
                path.display(),
            ),
            Error::SupervisorUnreceived => f.write_str(
                "the launch was ended because this process could not receive the descriptor \
                 naming the sandbox's supervisor (no descriptor number was free under \
                 RLIMIT_NOFILE, or a security module refused it)",
            ),
            Error::SeccompListenerHeld { .. } => f.write_str(
                "the seccomp filter's refusals cannot be reported: a filter this process \
                 already runs under holds the one listener a process may have",
            ),
            Error::SandboxEnded => {
                f.write_str("the sandbox has ended, so no further command can run in it")
            }
            Error::MountRefused {
                step,
                confinement,
                detail,
                ..
            } => {
                write!(f, "sandbox setup failed while {step}")?;
                if let Some(detail) = detail {
                    write!(f, " ({detail})")?;
                }
                write!(
                    f,
                    ", refused by {confinement}, which confines this process (a sandbox needs \
                     a profile that allows mount, remount, umount and pivot_root, or none)"
                )
            }
            Error::NotDumpable => f.write_str(
                "the calling process is not dumpable, so the sandbox's identity maps cannot be \
                 written",
            ),
            Error::SandboxPaused => {
                f.write_str("the sandbox is paused, so no further command can start in it")
            }
            Error::Pause { .. } => f.write_str("could not pause the sandbox"),
            Error::Resume { .. } => f.write_str("could not resume the sandbox"),
        }
    }
}

impl std::error::Error for Error {
    /// The failure underneath, where there is one.
    ///
    /// Every OS failure this type carries is an [`io::Error`], so every one of
    /// them is returned here, including the syscall a recognized exhaustion
    /// came from. The variants that answer `None` carry nothing, since no
    /// syscall failed: [`SupervisorLost`](Self::SupervisorLost),
    /// [`SupervisorUnreceived`](Self::SupervisorUnreceived) and
    /// [`SandboxEnded`](Self::SandboxEnded) are absences the library noticed,
    /// [`StreamIsDirectory`](Self::StreamIsDirectory),
    /// [`ListenRefused`](Self::ListenRefused),
    /// [`SandboxPaused`](Self::SandboxPaused) and
    /// [`NotDumpable`](Self::NotDumpable) are refusals it made before it made
    /// any, and [`Listen`](Self::Listen) answers `None` where its helper ended
    /// without saying why.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Config(err) => Some(err),
            Error::IdentityMap(err) => Some(err),
            Error::UsernsUnavailable { source, .. }
            | Error::NamespaceLimitReached { source, .. }
            | Error::KeyQuotaExhausted { source }
            | Error::Setup { source, .. }
            | Error::Spawn { source }
            | Error::Wait { source }
            | Error::LaunchChannel { source }
            | Error::Signal { source }
            | Error::KillHandle { source }
            | Error::Pause { source }
            | Error::Resume { source }
            | Error::Terminal { source }
            | Error::TerminalsExhausted { source }
            | Error::ProcfsRefused { source, .. }
            | Error::Cgroup { source, .. }
            | Error::MountRefused { source, .. }
            | Error::SeccompListenerHeld { source } => Some(source),
            Error::Listen { source, .. } => source
                .as_ref()
                .map(|source| source as &(dyn std::error::Error + 'static)),
            Error::SupervisorLost
            | Error::SupervisorUnreceived
            | Error::SandboxEnded
            | Error::SandboxPaused
            | Error::StreamIsDirectory { .. }
            | Error::ListenRefused { .. }
            | Error::CgroupRefused { .. }
            | Error::NotDumpable => None,
        }
    }
}

impl From<ConfigError> for Error {
    fn from(err: ConfigError) -> Self {
        Error::Config(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_names_the_failed_step() {
        let err = Error::Setup {
            step: SetupStep::PivotRoot,
            source: io::Error::from_raw_os_error(22),
            detail: None,
        };
        let message = err.to_string();
        assert!(message.contains("pivoting into the rootfs"), "{message}");
    }

    #[test]
    fn error_display_includes_the_step_detail() {
        let err = Error::Setup {
            step: SetupStep::BindMount,
            source: io::Error::from_raw_os_error(13),
            detail: Some("/host/data at /data, read-only".to_string()),
        };
        let message = err.to_string();
        assert!(
            message.contains("bind-mounting (/host/data at /data, read-only)"),
            "{message}"
        );
    }
}
