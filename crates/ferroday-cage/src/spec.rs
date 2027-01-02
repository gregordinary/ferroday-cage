//! The sandbox specification: builder, validation, and the launch entry point.

mod build;
mod builder;
#[cfg(all(feature = "serde", any(test, fuzzing)))]
pub(crate) mod fuzzing;
#[cfg(feature = "hardening")]
mod hardening;
mod host_root;
mod landing;
mod lowering;
mod mount;
mod nested;
mod network;
mod overlay;
#[cfg(feature = "serde")]
mod restricted;
mod stdio;
mod target;

pub(crate) use host_root::{HOST_ROOT_HIDDEN, HOST_ROOT_REPLACED};
#[cfg(feature = "hardening")]
pub(crate) use landing::Reached;
pub(crate) use landing::{Flagged, Landings, Stands, Unreached};
pub use mount::{
    Bind, Hide, HideMatching, Mount, Overlay, OverlayMount, RawMount, ReadOnly, Symlink,
};
pub use network::Network;
#[cfg(feature = "serde")]
pub use restricted::RestrictedProfile;
pub use stdio::Stdio;
pub(crate) use target::{beneath, covers, sandbox_path, sandbox_target};

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use crate::cgroup::CgroupSettings;
use crate::command::Variables;
use crate::error::{ConfigError, Error};
use crate::idmap::{IdMapper, Identity, IdentityMap, PresentedIdentity};
use crate::limits::{Limit, Resource};
use crate::mechanism::{LaunchPlan, StdioPlan};
use crate::observer::{Observer, Output};
use crate::resolved::{ResolvedCgroup, ResolvedInputs};
use crate::running::{Pending, Running};
use crate::status::ExitStatus;
use crate::terminal::{Pty, Terminal};

/// A validated, ready-to-run sandbox.
///
/// A `Cage` is constructed by [`Cage::builder`]; all validation and all
/// fallible preparation happen in [`CageBuilder::build`], which freezes the
/// configuration into a launch plan. [`Cage::run`] then executes the command
/// inside the sandbox and blocks until it terminates.
///
/// The rootfs is resolved to a canonical path and validated at build time;
/// each launch resolves that canonical path again inside the sandbox's own
/// mount namespace.
///
/// A `Cage` holds no live resources — it is a frozen plan — so it is `Clone`
/// and every launch method takes `&self`. One cage can launch the same
/// sandbox any number of times, concurrently or in sequence, and a clone is
/// an independent copy a caller can adjust nothing on (adjustment happens on
/// the [`CageBuilder`], which is also `Clone`).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Cage {
    /// The frozen launch plan the mechanism executes, shared with the handles
    /// its launches return, which a further command joining the sandbox is
    /// planned from.
    plan: Arc<LaunchPlan>,
    /// The tie to the caller as the builder stated it, `None` where nothing
    /// did. The plan holds what a launch that runs the command makes of it, no
    /// tie where nothing stated one; [`start`](Self::start) ties the sandbox
    /// there instead, since a sandbox with no command has nothing else to end
    /// it.
    stated_tie: Option<bool>,
}

impl Cage {
    /// Returns a builder for configuring a sandbox.
    pub fn builder() -> CageBuilder {
        CageBuilder::default()
    }

    /// The environment and mounts this cage will actually apply.
    ///
    /// Where the builder's `get_` accessors report the request, this reports
    /// what that request resolved to: the caller's variables
    /// composed over the library's base, and the caller's mounts behind the
    /// managed profile, in the order the sandbox establishes them.
    ///
    /// The value a consumer stamps into an artifact's provenance to record the
    /// inputs a build ran under. See [`ResolvedInputs`] for what its
    /// contents do and do not promise.
    pub fn resolved_inputs(&self) -> ResolvedInputs {
        ResolvedInputs::project(&self.plan)
    }

    /// The cgroup each launch of this cage is placed in, or the limits its
    /// launches run without, or `None` where the configuration states neither.
    ///
    /// The [`cgroup`](ResolvedInputs::cgroup) of
    /// [`resolved_inputs`](Self::resolved_inputs), without working out the rest
    /// of the record: ask it before a launch to learn whether the limits hold.
    pub fn resolved_cgroup(&self) -> Option<ResolvedCgroup> {
        ResolvedCgroup::project(&self.plan)
    }

    /// The frozen plan, for the crate's unit tests outside this module.
    #[cfg(test)]
    pub(crate) fn plan(&self) -> &LaunchPlan {
        &self.plan
    }

    /// What a launch of this cage would answer a system call of its command,
    /// and which setting decides it.
    ///
    /// Nothing is launched. The call is run through the seccomp filters a
    /// launch installs, the launch's own and the caller's policy, as the
    /// kernel runs them: every filter answers, and the most severe answer
    /// stands. The explanation has a finding for each filter and a verdict
    /// over them.
    ///
    /// The call is one of the host's own architecture. A filter kills a call
    /// made under an architecture it does not know, and refuses or allows a
    /// 32-bit one by its own table, neither of which is asked here.
    ///
    /// ```no_run
    /// # fn main() -> ferroday_cage::Result<()> {
    /// use ferroday_cage::{Cage, SyscallQuery, Verdict};
    ///
    /// let cage = Cage::builder().rootfs("/srv/rootfs/alpine").command("sh").build()?;
    /// let query = SyscallQuery::named("socket").expect("the host has socket");
    /// // AF_VSOCK, which a launch refuses unless its caller allowed vsock.
    /// let vsock = query.with_arguments([Some(40), None, None, None, None, None]);
    /// let explanation = cage.explain_syscall(&vsock);
    /// assert!(matches!(explanation.verdict, Verdict::Refused { .. }));
    /// println!("{explanation}");
    /// # Ok(())
    /// # }
    /// ```
    pub fn explain_syscall(&self, call: &crate::SyscallQuery) -> crate::Explanation {
        crate::explain::syscall(&self.plan, call)
    }

    /// What a launch of this cage would decide about a path its command could
    /// open, and which setting decides it.
    ///
    /// Nothing is launched. The explanation says where the path leads once
    /// every symbolic link on it is followed, through the cage's mounts, as
    /// the build itself reads them. Then it says what the mount it ends in
    /// allows, what Landlock allows there where the cage grants any path, and
    /// the entry's own mode and owner as the command would see them.
    ///
    /// The verdict is over the first three. A path that is hidden, or that
    /// leads to nothing, is refused. Otherwise a write is refused by a
    /// read-only mount, an execute by a mount that runs no program, and any of
    /// the three by a right Landlock does not grant. The entry's own
    /// permissions are stated and not judged: the kernel decides by them
    /// last, with access control lists and capabilities the explanation does
    /// not weigh.
    ///
    /// The trees are read as they stand now. One changed before a launch
    /// outdates the answer.
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ferroday_cage::{Cage, PathAccess, PathQuery, Verdict};
    ///
    /// let cage = Cage::builder()
    ///     .empty_rootfs()
    ///     .bind_ro("/usr", "/usr")
    ///     .command("/usr/bin/true")
    ///     .build()?;
    /// let explanation = cage.explain_path(&PathQuery::new("/usr")?);
    /// let Verdict::Partly { refused, .. } = &explanation.verdict else {
    ///     panic!("a read-only bind refuses a write:\n{explanation}");
    /// };
    /// assert_eq!(refused[0].access, PathAccess::Write);
    /// // Nothing of the host's is at a path the cage mounts nothing at.
    /// let missing = cage.explain_path(&PathQuery::new("/home")?);
    /// assert!(matches!(missing.verdict, Verdict::Refused { .. }));
    /// # Ok(())
    /// # }
    /// ```
    pub fn explain_path(&self, path: &crate::PathQuery) -> crate::Explanation {
        crate::explain::path(&self.plan, path)
    }

    /// What a launch of this cage would decide about a network destination of
    /// its command, and which setting decides it.
    ///
    /// Nothing is launched, and nothing is connected to. The explanation has a
    /// finding for the network the cage gives its command, one for Landlock's
    /// network rights where the cage grants any, and those of `stack`, where
    /// a launch is to have one attached: what its nameserver does with a
    /// question for a name, and what it does with a flow.
    ///
    /// A stack decides a flow by what it learns as it runs, which is not known
    /// here. A name's flow is decided for a public address the name could
    /// resolve to, and for a private one where the rules decide that
    /// differently, and the verdict says the launch decides between them.
    /// Where the stack would ask its caller, or hold a flow to the server it
    /// asks for, the verdict says that too.
    ///
    /// An `@local` rule matches the host's own networks only where `stack` has
    /// read them: pass what
    /// [`NetStack::with_own_networks`](crate::NetStack::with_own_networks)
    /// answers to have them read as they stand now.
    ///
    /// ```
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ferroday_cage::{Cage, NetStack, Verdict};
    ///
    /// let cage = Cage::builder().empty_rootfs().command("/bin/true").build()?;
    /// let stack = NetStack::builder().allow("192.0.2.0/24".parse()?).build()?;
    /// let admitted = cage.explain_destination(Some(&stack), &"tcp:192.0.2.7:443".parse()?);
    /// assert_eq!(admitted.verdict, Verdict::NotRefused);
    /// let refused = cage.explain_destination(Some(&stack), &"tcp:198.51.100.7:443".parse()?);
    /// assert!(matches!(refused.verdict, Verdict::Refused { .. }));
    /// // With no stack attached, the cage's own loopback is all it reaches.
    /// let alone = cage.explain_destination(None, &"tcp:192.0.2.7:443".parse()?);
    /// assert!(matches!(alone.verdict, Verdict::Refused { .. }));
    /// # Ok(())
    /// # }
    /// ```
    #[cfg(feature = "netstack")]
    pub fn explain_destination(
        &self,
        stack: Option<&crate::NetStack>,
        to: &crate::DestinationQuery,
    ) -> crate::Explanation {
        crate::explain::destination(&self.plan, stack, to)
    }

    /// Runs the command inside the sandbox and blocks until it terminates.
    ///
    /// Returns `Ok` with the command's [`ExitStatus`] whenever the command was
    /// executed, regardless of its exit code. `Err` is reserved for the
    /// library failing: spawning the sandbox process, a setup step inside it,
    /// or collecting its outcome.
    ///
    /// The command runs with the stream dispositions the sandbox carries,
    /// which are inherited unless the builder said otherwise.
    pub fn run(&self) -> Result<ExitStatus, Error> {
        self.spawn()?.wait()
    }

    /// Runs the command inside the sandbox, streaming its output to the
    /// observer, and blocks until it terminates.
    ///
    /// Like [`run`](Self::run), but the command's standard output and
    /// standard error are captured and delivered to `observer` as they are
    /// produced, on the calling thread.
    pub fn run_with(&self, observer: &mut dyn Observer) -> Result<ExitStatus, Error> {
        self.spawn_with(observer)?.wait()
    }

    /// Runs the command inside the sandbox and returns its exit status
    /// together with everything it wrote.
    ///
    /// The whole-run convenience: [`run_with`](Self::run_with) against an
    /// observer that keeps both streams entire.
    ///
    /// ```no_run
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let output = ferroday_cage::Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .command("/bin/sh")
    ///     .args(["-c", "echo out; echo err >&2"])
    ///     .build()?
    ///     .output()?;
    /// assert!(output.status.success());
    /// assert_eq!(output.stdout, b"out\n");
    /// assert_eq!(output.stderr, b"err\n");
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// What it keeps is unbounded: a command that writes without stopping is
    /// held entirely in memory. For a command whose output volume the caller
    /// does not control — model-generated code, an untrusted build — use
    /// [`run_with`](Self::run_with) with a [`Capped`](crate::Capped) observer,
    /// which keeps each stream's beginning and end, and pair it with a deadline
    /// through [`spawn_with`](Self::spawn_with).
    ///
    /// Capture reaches the command's descendants too, and with it the endpoint
    /// of the wait; see [`Running::wait`](crate::Running::wait) for the case
    /// where the command leaves descendants behind.
    pub fn output(&self) -> Result<Output, Error> {
        Running::output(self.runnable()?)
    }

    /// Starts the command inside the sandbox and returns a handle to it.
    ///
    /// `spawn` blocks until the sandbox is set up and the command is
    /// executing, so a setup failure is reported here, as the same typed
    /// error [`run`](Self::run) would return. The command runs with
    /// the stream dispositions the sandbox carries; the returned [`Running`] waits for,
    /// signals, or kills it.
    pub fn spawn(&self) -> Result<Running<'static>, Error> {
        Running::launch(self.runnable()?, None)
    }

    /// Starts the command inside the sandbox, capturing its output for the
    /// observer, and returns a handle to it.
    ///
    /// Like [`spawn`](Self::spawn), but the command's standard output and
    /// standard error are captured into pipes. The captured bytes are
    /// delivered to `observer` while the returned handle is waited on;
    /// see [`Observer`].
    pub fn spawn_with<'obs>(
        &self,
        observer: &'obs mut dyn Observer,
    ) -> Result<Running<'obs>, Error> {
        Running::launch(self.runnable()?, Some(observer))
    }

    /// Starts the sandbox but holds the command before it runs, returning a
    /// [`Pending`] handle — the userspace-network seam.
    ///
    /// The namespaces are created and the supervisor is published, but the
    /// command is held at a gate before its own confinement and its `execve`.
    /// The returned handle
    /// exposes [`netns_pid`](Pending::netns_pid), a process in the sandbox's
    /// network namespace, so a caller can attach a userspace network stack
    /// (`pasta`, `slirp4netns`) to `/proc/<pid>/ns/net` before releasing the
    /// command with [`proceed`](Pending::proceed). Attaching a stack before
    /// proceeding is what lets the command see the network from its first
    /// instruction, with no race against the stack's startup.
    ///
    /// The seam is meaningful only for a network posture with a private
    /// namespace — [`Network::Isolated`] (the default) or [`Network::None`];
    /// under [`Network::Host`] the sandbox shares the host's network
    /// namespace and there is nothing to attach.
    ///
    /// The call returns once the command is at the gate, with the sandbox's
    /// namespaces and mounts in place, so a setup step that fails up to there,
    /// a refused mount or a failed pivot, is its error. One that fails past the
    /// gate, in the command's nested user namespace, the identity switch, the
    /// hardening, or the exec, is `proceed`'s.
    ///
    /// A caller that needs no pause uses [`spawn`](Self::spawn) instead; this
    /// entry point exists for the attach-then-run sequence.
    pub fn spawn_pending(&self) -> Result<Pending<'static>, Error> {
        Pending::launch(self.runnable()?, None)
    }

    /// Starts the sandbox held before its command runs, capturing the
    /// command's output for the observer once it is released.
    ///
    /// Like [`spawn_pending`](Self::spawn_pending), but the observer bound
    /// here receives the command's captured output while the [`Running`]
    /// handle from [`proceed`](Pending::proceed) is waited on, exactly as
    /// [`spawn_with`](Self::spawn_with) does for a direct launch.
    pub fn spawn_pending_with<'obs>(
        &self,
        observer: &'obs mut dyn Observer,
    ) -> Result<Pending<'obs>, Error> {
        Pending::launch(self.runnable()?, Some(observer))
    }

    /// Starts the command on a pseudoterminal of its own, returning a handle to
    /// it and the caller's end of the terminal.
    ///
    /// The replica is wired onto the command's file descriptors 0, 1 and 2 — a
    /// terminal is one stream — and the launch owns its session, so the
    /// pseudoterminal is the sandbox's controlling terminal whatever the
    /// standard-input disposition would otherwise have decided. `isatty` is
    /// deterministically true inside, a full-screen program behaves, and a shell
    /// inside the sandbox runs jobs of its own. Nothing of the *caller's*
    /// terminal is reachable.
    ///
    /// The two values come back together because the caller holds both at once
    /// and drives them against each other — reading the primary while waiting on
    /// the command. See [`Pty`] for what that takes, including the one ordering
    /// that deadlocks.
    ///
    /// Nothing is captured, so no [`Observer`] is involved and no
    /// [`Progress`](crate::Progress) milestone is reported. A terminal composes
    /// with [`Stdio::Inherit`] on all three streams and is refused against a
    /// disposition that names a destination of its own, since the replica is
    /// already all three.
    ///
    /// ```no_run
    /// use ferroday_cage::{Cage, Terminal};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let cage = Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .command("/bin/sh")
    ///     .env("TERM", "xterm-256color")
    ///     .build()?;
    ///
    /// let (mut running, mut pty) = cage.spawn_terminal(&Terminal::new())?;
    /// std::io::copy(&mut pty, &mut std::io::stdout())?;
    /// let status = running.wait()?;
    /// # let _ = status;
    /// # Ok(())
    /// # }
    /// ```
    pub fn spawn_terminal(&self, terminal: &Terminal) -> Result<(Running<'static>, Pty), Error> {
        Running::launch_terminal(self.runnable()?, terminal)
    }

    /// [`spawn_terminal`](Self::spawn_terminal), held at the gate before the
    /// command runs — the userspace-network seam with a terminal.
    ///
    /// The composition an interactive session needs: a shell with outbound
    /// networking. The primary comes back here rather than out of
    /// [`proceed`](Pending::proceed), because the sandbox allocates the
    /// pseudoterminal and sends its primary before the command reaches the
    /// gate, and this returns once the command is there, so a setup step that
    /// fails before the gate is reported here rather than by `proceed`. Nothing
    /// writes to the terminal while the launch is held, so the caller attaches
    /// its stack and proceeds with the primary in hand.
    pub fn spawn_pending_terminal(
        &self,
        terminal: &Terminal,
    ) -> Result<(Pending<'static>, Pty), Error> {
        Pending::launch_terminal(self.runnable()?, terminal)
    }

    /// Starts the sandbox with no command of its own, and returns a handle to
    /// it, for further commands to run in through [`Running::exec`].
    ///
    /// The sandbox is set up as for any launch, and its init holds it rather
    /// than run a command: a session's sandbox, which lives for the session
    /// rather than for one command, and which needs nothing in its root to keep
    /// it up. A cage built without a command is made for this, and one built
    /// with a command starts the same way, without running it. The init takes
    /// none of the caller's streams.
    ///
    /// The handle ends the sandbox as it ends any: [`kill`](Running::kill)
    /// ends every process of it, and [`terminate`](Running::terminate) sends
    /// `SIGTERM` to every process of the sandbox, which ends once none is left,
    /// its wait reporting an exit code of 0. A further command still running
    /// then ends with it.
    ///
    /// With no command to end it, the sandbox is tied to its handles unless
    /// [`stop_with_caller`](CageBuilder::stop_with_caller) stated otherwise:
    /// dropping the last of them ends it, and so does the caller's exit. A
    /// sandbox started with `stop_with_caller(false)` outlives both, and only
    /// a signal sent its init from outside its PID namespace ends it then.
    ///
    /// Blocks until the sandbox is set up, so a failure of its setup is
    /// reported here. [`start_pending`](Self::start_pending) holds it there for
    /// a network stack to attach.
    ///
    /// # Errors
    ///
    /// [`ConfigError::StartWithoutPidNamespace`] where the cage shares the
    /// caller's PID namespace, since the init that holds the sandbox is that
    /// namespace's; otherwise as [`spawn`](Self::spawn).
    pub fn start(&self) -> Result<Running<'static>, Error> {
        Running::launch(&self.started()?, None)
    }

    /// [`start`](Self::start), held at the gate before the sandbox is handed
    /// over: the userspace-network seam for a sandbox with no command of its
    /// own.
    ///
    /// The init reports itself held as a command does at the gate, so a
    /// userspace network stack attaches to the sandbox as to a pending
    /// launch's, and [`proceed`](Pending::proceed) returns the sandbox's
    /// handle.
    // The sentence links a feature-gated item, so it is gated on the feature:
    // present in the canonical all-features build, absent, link and all, from
    // a build without it.
    #[cfg_attr(
        feature = "netstack",
        doc = "",
        doc = "The native one, [`NetStack`](crate::NetStack), attaches the same way."
    )]
    pub fn start_pending(&self) -> Result<Pending<'static>, Error> {
        Pending::launch(&self.started()?, None)
    }

    /// The plan, for a launch that runs the cage's command: refused for a cage
    /// built without one, which only starts.
    fn runnable(&self) -> Result<&Arc<LaunchPlan>, Error> {
        if self.plan.runs_command {
            Ok(&self.plan)
        } else {
            Err(ConfigError::CommandMissing.into())
        }
    }

    /// The plan of the sandbox started with no command of its own: the cage's,
    /// running nothing, its init on none of the caller's streams.
    fn started(&self) -> Result<Arc<LaunchPlan>, Error> {
        if !self.plan.pid_namespace {
            return Err(ConfigError::StartWithoutPidNamespace.into());
        }
        Ok(Arc::new(LaunchPlan {
            runs_command: false,
            stdin: StdioPlan::Null,
            stdout: StdioPlan::Null,
            stderr: StdioPlan::Null,
            own_session: true,
            stop_with_caller: self.stated_tie.unwrap_or(true),
            ..(*self.plan).clone()
        }))
    }
}

/// Builder for a [`Cage`].
///
/// A sandbox needs at least a rootfs and a command:
///
/// ```no_run
/// use ferroday_cage::Cage;
///
/// # fn main() -> Result<(), ferroday_cage::Error> {
/// let status = Cage::builder()
///     .rootfs("/srv/rootfs/alpine")
///     .command("/bin/sh")
///     .args(["-c", "echo hello"])
///     .build()?
///     .run()?;
/// assert!(status.success());
/// # Ok(())
/// # }
/// ```
///
/// By default the sandbox mounts `/proc`, a minimal `/dev`, and a tmpfs
/// `/tmp` over the rootfs, runs in its own PID namespace under a reaping
/// init and in an isolated loopback-only network namespace, starts in `/`
/// with the deterministic base environment (`PATH`, and `HOME` for a command
/// running as root inside), and keeps the host's hostname. Every part of that profile has a builder method to
/// change it.
///
/// With the `serde` feature the builder is the profile format: it
/// serializes and deserializes as the sandbox specification, so a profile
/// file is a `CageBuilder` in any serde format. Keys are kebab-case;
/// unknown keys are rejected. In TOML:
///
/// ```toml
/// rootfs = "/srv/rootfs/alpine"
/// command = "/usr/bin/make"
/// network = "host"
/// workdir = "/build"
///
/// [env]
/// CARGO_HOME = "/cache/cargo"
///
/// [[mount]]
/// kind = "bind"
/// source = "/home/user/project"
/// target = "/build"
///
/// [[mount]]
/// kind = "bind"
/// source = "/home/user/cache"
/// target = "/cache"
/// read-only = true
/// ```
///
/// # Trust
///
/// Deserializing a profile straight into a `CageBuilder` trusts it as
/// code-equivalent configuration. A profile can bind any host path into the
/// sandbox (`/`, `/etc/shadow`), issue a raw mount with an arbitrary source,
/// type, flags, and data, share the host network namespace, and overmount the
/// sandbox's managed `/proc` and `/dev`. Under the single-identity map these
/// take effect as the calling user, so it is an isolation bypass rather than a
/// privilege escalation — but a consumer that loads profiles from an untrusted
/// source (a repository, a download, a multi-tenant store) hands that source
/// the full sandbox surface.
///
// The paragraph links a feature-gated item, so it is gated on the feature: a
// build without `serde` loads no profile at all.
#[cfg_attr(
    feature = "serde",
    doc = "
Load a profile from an untrusted source through
[`RestrictedProfile`] instead, whose documentation
lists what it refuses: the operations that map host resources into the
sandbox, write to the host, or share a host namespace, and the hardening a
consumer's own calls add to rather than replace. What it yields is a builder
the consumer extends with its own trusted calls.
"
)]
///
/// # Composing over a loaded profile
///
/// A setter called again replaces what it set, whichever of a profile and the
/// consumer's own calls came first, except where what it sets is a list. The
/// mounts, the paths revealed, the Landlock grants and the arguments only
/// accumulate; [`clear_args`](Self::clear_args) empties the last. An environment
/// variable set again takes the later value, and none can be taken out.
///
/// What a profile sets can be replaced and not unset: a hostname, a run-as or
/// presented identity, a resource limit, a limit of the cgroup's, or a seccomp
/// policy. A sandbox that presents an identity takes a run-as identity that
/// names the same one and no other, for one, so a consumer that gives either
/// looks for the other. It reads what a profile carries through the accessors
/// before it composes over it, and refuses the profile where the two cannot
/// both stand.
///
/// # Inspection
///
/// A builder can be read back as well as written. Every setting has a `get_`
/// accessor — [`get_binds`](Self::get_binds),
/// [`get_network`](Self::get_network),
/// [`get_identity_map`](Self::get_identity_map), and so on — so a consumer
/// that loads configuration it did not write can answer "what does this bind?"
/// and "does this share the host network?" before launching it. The prefix
/// exists because the setters own the bare names, the same arrangement
/// [`std::process::Command`] uses.
///
/// The whole builder is also `Debug`, which names each environment variable and
/// leaves its value out, as a [`Cage`]'s does. With `serde` it serializes back
/// to the profile format, so `toml::to_string(&builder)` renders a configuration
/// for review, the environment's values in it. Some things do not survive that.
/// An
/// [`id_mapper`](Self::id_mapper) delegate is code rather than configuration,
/// and is simply absent from the output. A builder holding anything a profile
/// cannot spell fails to serialize at all: a
/// [`Stdio::from_fd`](crate::Stdio::from_fd) disposition, since a descriptor
/// names nothing a profile could carry; a value that is not UTF-8, since a
/// profile is text; and a seccomp policy the profile's table cannot state,
/// which is a precompiled program, a rule set whose actions are not a plain
/// allow-list's or deny-list's, one that names no syscall, one that relaxes the
/// curated roster without starting from it, or one with a syscall or an errno
/// this library has no name for. Everything else round-trips.
// Scalar fields precede the env table and the bind and raw-mount table
// arrays so the serialized form is valid TOML in field order.
#[derive(Debug, Clone)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(default, rename_all = "kebab-case", deny_unknown_fields)
)]
pub struct CageBuilder {
    rootfs: Option<PathBuf>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "std::ops::Not::not"))]
    empty_rootfs: bool,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "std::ops::Not::not"))]
    host_rootfs: bool,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "std::ops::Not::not"))]
    read_only_rootfs: bool,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "std::ops::Not::not"))]
    noexec_writable: bool,
    // The host root's default hides the caller takes back. An array of strings
    // is a value rather than a table, so it may sit among the scalars.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Vec::is_empty"))]
    reveal: Vec<PathBuf>,
    command: Option<PathBuf>,
    #[cfg_attr(
        feature = "serde",
        serde(
            with = "crate::serde_os::string_vec",
            skip_serializing_if = "Vec::is_empty"
        )
    )]
    args: Vec<OsString>,
    network: Network,
    #[cfg_attr(
        feature = "serde",
        serde(
            with = "crate::serde_os::string_opt",
            skip_serializing_if = "Option::is_none"
        )
    )]
    hostname: Option<OsString>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    workdir: Option<PathBuf>,
    stdin: Stdio,
    stdout: Stdio,
    stderr: Stdio,
    pid_namespace: bool,
    // The managed mounts are `Option<bool>` rather than `bool` so that "left at
    // its default" is distinguishable from "explicitly asked for". Only that
    // distinction lets `managed_mounts(false)` refuse a contradicting
    // `mount_dev(true)` instead of silently overriding it. `None` reads as the
    // default, which every one of them documents as `true`.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    managed_mounts: Option<bool>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    mount_proc: Option<bool>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    mount_dev: Option<bool>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    mount_tmp: Option<bool>,
    // The sizes of the managed `/tmp` and `/dev/shm`, in bytes; the kernel's
    // default where unset.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    tmp_size: Option<u64>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    shm_size: Option<u64>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    resolv_conf: Option<bool>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Vec::is_empty"))]
    nameservers: Vec<IpAddr>,
    // How long the sandbox's resolver is to wait for an answer, in seconds; its
    // own default where unset.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    resolver_wait: Option<u64>,
    // Whether the command can use vsock, which the network filter refuses
    // otherwise. `Option` for the reason the mount toggles above carry one.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    allow_vsock: Option<bool>,
    // Whether the launch installs the mount filter where its mounts rest on a
    // name. `Option` for the reason the mount toggles above carry one.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    mount_filter: Option<bool>,
    // Whether the library's deterministic base environment is composed under
    // the caller's variables. `false` means the command's environment is
    // exactly what the caller set, with nothing of the library's underneath.
    // `Option` for the same reason the mount toggles carry one: a profile
    // records what its author asked for, and an unstated key stays unstated
    // through a render-and-reload cycle.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    base_env: Option<bool>,
    // `Option` for the same reason again, and because a consumer whose own
    // default differs from the library's, as `fcage`'s does, applies it only
    // where nothing stated the tie.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    stop_with_caller: Option<bool>,
    path_lookup: bool,
    // The identity fields sit between the scalars and the tables. The presented
    // identity is always a string and the run-as identity always a table, and
    // the map is a string for the unit forms and a table for ranges, so this
    // order keeps the serialized profile valid TOML in field order whichever
    // form the map takes.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    present_as: Option<PresentedIdentity>,
    #[cfg_attr(
        feature = "serde",
        serde(skip_serializing_if = "identity_map_is_default")
    )]
    identity_map: IdentityMap,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    run_as: Option<Identity>,
    // The overlay root, set only for an overlay-rooted cage; `None` for a plain
    // `rootfs`. Exactly one of the two is in force. It serializes as a table, so
    // it sits after every scalar key: a scalar following a table header would be
    // parsed into that table.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    overlay: Option<Overlay>,
    // Whether the caller has found that an overlay can be established on the
    // filesystem of the overlay root's upper, which the build then does not
    // probe for again; set by `overlay_probed`. What a run of this process
    // found out, so never part of a profile.
    #[cfg_attr(feature = "serde", serde(skip))]
    overlay_probed: bool,
    // The delegate is code, not configuration: never part of a profile.
    //
    // The derived `Debug` renders it through the delegate's own `Debug`, where
    // the provisioning builders render theirs by presence alone, through
    // `provision::Delegate`. A second answer, kept because this builder holds
    // no other delegate: `IdMapper` requires `Debug`, so the derive compiles
    // and renders every field with no list of them to maintain, where a
    // hand-written impl would be a list of more than thirty fields kept only
    // to render this one differently.
    #[cfg_attr(feature = "serde", serde(skip))]
    id_mapper: Option<Arc<dyn IdMapper>>,
    // Keyed by resource, so a repeated call replaces and the applied order is
    // fixed. It serializes as the `[rlimit]` table, so it sits with the other
    // tables rather than among the scalars.
    // One of the two fields whose wire name is not what `rename_all` derives:
    // the Rust field is plural and the TOML table it names is singular, as a
    // table of entries reads. `mounts` below is the other, and they are the
    // only two — every other key in the format comes from `rename_all`.
    #[cfg_attr(
        feature = "serde",
        serde(
            rename = "rlimit",
            with = "crate::limits::serde_rlimits",
            skip_serializing_if = "BTreeMap::is_empty"
        )
    )]
    rlimits: BTreeMap<Resource, (Limit, Limit)>,
    // The `[cgroup]` table: the parent directory and the limits, each optional.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "CgroupSettings::is_unset")
    )]
    cgroup: CgroupSettings,
    #[cfg_attr(
        feature = "serde",
        serde(
            with = "crate::serde_os::string_map",
            skip_serializing_if = "Variables::is_empty"
        )
    )]
    env: Variables,
    // Binds and raw mounts share one sequence so the order the caller declared
    // them in is the order they are applied in. Two kind-segregated lists could
    // not express a raw tmpfs populated by binds, because every bind would
    // precede every raw mount whatever the caller wrote.
    #[cfg_attr(
        feature = "serde",
        serde(rename = "mount", skip_serializing_if = "Vec::is_empty")
    )]
    mounts: Vec<Mount>,
    // The hardening request — Landlock grants, a seccomp policy, and a
    // capability posture — as the `[hardening]` table. The field holds the
    // request directly; a serde adapter bridges it to the profile's reviewable
    // form (see `crate::hardening::serde_request`).
    #[cfg(feature = "hardening")]
    #[cfg_attr(
        feature = "serde",
        serde(
            default,
            with = "crate::hardening::serde_request",
            skip_serializing_if = "crate::hardening::Request::has_no_hardening"
        )
    )]
    hardening: crate::hardening::Request,
    // In a build with `serde` but without `hardening`, a placeholder keeps the
    // `hardening` key known so a profile that configures it is refused with a
    // clear message rather than silently ignored. The field is never read; it
    // exists only for the rejecting `Deserialize` its type carries.
    #[cfg(all(feature = "serde", not(feature = "hardening")))]
    #[serde(default, skip_serializing)]
    #[allow(dead_code)]
    hardening: HardeningUnsupported,
}

/// Placeholder occupying the `hardening` profile key in a build with `serde`
/// but without the `hardening` feature.
///
/// Its [`Deserialize`](serde::Deserialize) rejects a `[hardening]` table with
/// a clear message, so a profile's hardening posture is refused outright
/// rather than silently dropped by a library that cannot enforce it. It never
/// serializes and is never constructed with data.
#[cfg(all(feature = "serde", not(feature = "hardening")))]
#[derive(Debug, Clone, Default)]
struct HardeningUnsupported;

#[cfg(all(feature = "serde", not(feature = "hardening")))]
impl<'de> serde::Deserialize<'de> for HardeningUnsupported {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Consume the table so the deserializer stays consistent, then refuse:
        // a hardening posture must never be silently discarded.
        serde::de::IgnoredAny::deserialize(deserializer)?;
        Err(serde::de::Error::custom(
            "this profile configures hardening, but the library was built without the \
             `hardening` feature",
        ))
    }
}

impl Default for CageBuilder {
    fn default() -> Self {
        CageBuilder {
            rootfs: None,
            empty_rootfs: false,
            host_rootfs: false,
            read_only_rootfs: false,
            noexec_writable: false,
            reveal: Vec::new(),
            command: None,
            args: Vec::new(),
            network: Network::default(),
            hostname: None,
            workdir: None,
            stdin: Stdio::default(),
            stdout: Stdio::default(),
            stderr: Stdio::default(),
            pid_namespace: true,
            managed_mounts: None,
            mount_proc: None,
            mount_dev: None,
            mount_tmp: None,
            tmp_size: None,
            shm_size: None,
            resolv_conf: None,
            nameservers: Vec::new(),
            resolver_wait: None,
            allow_vsock: None,
            mount_filter: None,
            base_env: None,
            stop_with_caller: None,
            path_lookup: false,
            present_as: None,
            identity_map: IdentityMap::Single,
            run_as: None,
            overlay: None,
            overlay_probed: false,
            id_mapper: None,
            rlimits: BTreeMap::new(),
            cgroup: CgroupSettings::default(),
            env: Variables::default(),
            mounts: Vec::new(),
            #[cfg(feature = "hardening")]
            hardening: crate::hardening::Request::default(),
            #[cfg(all(feature = "serde", not(feature = "hardening")))]
            hardening: HardeningUnsupported,
        }
    }
}

/// Whether the identity map is the default, for profile serialization.
#[cfg(feature = "serde")]
fn identity_map_is_default(map: &IdentityMap) -> bool {
    matches!(map, IdentityMap::Single)
}

#[cfg(test)]
pub(crate) mod fixture;

#[cfg(test)]
mod tests {
    use super::fixture::{open_null, sh_in};
    use super::*;

    #[test]
    fn a_cage_without_a_command_builds_and_only_starts() {
        let cage = Cage::builder()
            .rootfs("/tmp")
            .build()
            .expect("a cage without a command builds");
        assert!(!cage.plan.runs_command);
        assert!(matches!(
            cage.spawn(),
            Err(Error::Config(ConfigError::CommandMissing))
        ));
        assert!(matches!(
            cage.output(),
            Err(Error::Config(ConfigError::CommandMissing))
        ));
        assert!(matches!(
            cage.spawn_pending(),
            Err(Error::Config(ConfigError::CommandMissing))
        ));
        let shared = Cage::builder()
            .rootfs("/tmp")
            .pid_namespace(false)
            .build()
            .expect("a cage without a command builds");
        assert!(matches!(
            shared.start(),
            Err(Error::Config(ConfigError::StartWithoutPidNamespace))
        ));
    }

    #[test]
    fn a_capturing_launch_is_refused_against_a_directed_output_stream() {
        // Capture supplies a pipe, which is a destination; a plan naming one of
        // its own means the caller asked for two different things. Refused at
        // the launch rather than at build, because the same sandbox launches
        // without contradiction through an entry point that captures nothing —
        // and refused before anything is forked, which is what lets this assert
        // it without a rootfs to launch into.
        for builder in [
            sh_in("/tmp").stdout(Stdio::Null),
            sh_in("/tmp").stderr(Stdio::from_fd(open_null())),
        ] {
            let cage = builder.build().expect("the sandbox itself is valid");
            let err = cage.output().unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::Config(ConfigError::StreamAttachmentConflict { .. })
                ),
                "{err:?}",
            );
        }
    }

    #[test]
    fn a_capturing_launch_is_indifferent_to_standard_input() {
        // Capture never touches standard input, so no disposition of it
        // contradicts a capturing launch. The launch below gets as far as
        // trying to build a sandbox over `/tmp`, which is exactly the point:
        // whatever it fails with, it is not the stream refusal.
        let cage = sh_in("/tmp")
            .stdin(Stdio::from_fd(open_null()))
            .build()
            .unwrap();
        assert!(!matches!(
            cage.output(),
            Err(Error::Config(ConfigError::StreamAttachmentConflict { .. })),
        ));
    }
}

#[cfg(all(test, feature = "serde"))]
mod serde_tests;
