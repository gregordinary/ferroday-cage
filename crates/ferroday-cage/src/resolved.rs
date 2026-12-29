//! The inputs a built sandbox will actually apply.
//!
//! A [`CageBuilder`](crate::CageBuilder)'s `get_` accessors report the request:
//! each setting as the caller made it, or its default, and for the few whose
//! documentation says so, with the builder's other settings folded in. This
//! module reports what that request resolved to: the root filesystem the
//! command will see, the environment it will carry, base included, the mounts
//! the sandbox will establish, managed profile included, in the order they will
//! be applied, and the posture the launch will put it under.
//!
//! The distinction matters to a consumer recording provenance. What a build
//! produces depends on the environment and the filesystem the command sees, on
//! the identity it holds and the privileges that come with it, on whether it
//! can reach a network, and on which syscalls will succeed — and neither the
//! caller's own inputs nor a library version number states those directly. [`ResolvedInputs`] does, as data a
//! consumer can stamp into an artifact beside its own version pin.

use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

use crate::Network;
use crate::cgroup::CgroupLimit;
use crate::idmap::{IdRange, Identity};
use crate::limits::{Limit, Resource};
use crate::mechanism::{
    Confinement, IdentityPlan, LaunchPlan, MountAction, RootPlan, frozen_path, seccomp,
};
use crate::spec::sandbox_path;

/// The root, environment, mounts, and posture a built sandbox will apply.
///
/// Obtained from [`Cage::resolved_inputs`](crate::Cage::resolved_inputs).
///
/// It records the conditions a command runs under, not the command line: the
/// command, its arguments, and its working directory are not part of it. Those
/// are what the caller states, and a launch applies them as stated, the
/// working directory being `/` where none is set, so a consumer's provenance
/// names them beside this record. Two builds that differ only in them produce
/// the same record.
///
/// # Stability
///
/// This type's *shape* follows the compatibility promise like any other public
/// item, and with the `serde` feature that includes the keys it serializes to:
/// a test pins every key the record can carry. Its *contents* do not: they
/// report the defaults in force, and those are explicitly outside the promise
/// — the mount profile and the base environment may both change in a patch
/// release. That is the reason to
/// record the value rather than assume it, and a consumer that needs the
/// contents themselves to be stable should set
/// [`managed_mounts(false)`](crate::CageBuilder::managed_mounts) and
/// [`base_env(false)`](crate::CageBuilder::base_env) and declare its own.
///
/// # Example
///
/// ```no_run
/// # fn main() -> ferroday_cage::Result<()> {
/// let cage = ferroday_cage::Cage::builder()
///     .rootfs("/srv/rootfs/alpine")
///     .command("/usr/bin/make")
///     .build()?;
///
/// let inputs = cage.resolved_inputs();
/// for (name, value) in &inputs.env {
///     println!("{}={}", name.to_string_lossy(), value.to_string_lossy());
/// }
/// for mount in &inputs.mounts {
///     println!("{}", mount.get_target().display());
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedInputs {
    /// What the command's root filesystem is.
    ///
    /// Its own field rather than a mount: the root is not something the profile
    /// lays over the sandbox, it is what the profile is laid over.
    pub root: ResolvedRoot,
    /// The command's complete environment, sorted by variable name.
    ///
    /// The caller's variables composed over the library's base, or the
    /// caller's alone where [`base_env(false)`](crate::CageBuilder::base_env)
    /// is set.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_os::string_map"))]
    pub env: Vec<(OsString, OsString)>,
    /// Every mount the sandbox establishes over its root, in the order it
    /// establishes them: the managed profile, then the caller's own, and last
    /// the `resolv.conf` bind that [`Network::Host`] adds.
    ///
    /// Empty for a restriction, which mounts nothing.
    pub mounts: Vec<ResolvedMount>,
    /// The identity map of the sandbox's user namespace: which ids exist
    /// inside it, and what each is on the host.
    pub identity: ResolvedIdentity,
    /// The identity the command switches to before it executes, when one is
    /// configured with [`run_as`](crate::CageBuilder::run_as).
    ///
    /// It is the configured [`Identity`], which a build has validated against
    /// the map in [`identity`](Self::identity) and does not change: every id
    /// is a sandbox-inside one, as that map holds it.
    ///
    /// `None` runs the command as uid 0 of the sandbox's user namespace, or as
    /// the identity in [`present_as`](Self::present_as), or, for a
    /// restriction, as the calling user. Whether a build sees uid 0 or another
    /// id changes what it produces: a Debian build's `Rules-Requires-Root`
    /// handling turns on exactly this.
    ///
    /// A switch to a non-root id clears the command's capabilities, unless a
    /// keep set carries some across it, which [`hardening`](Self::hardening)
    /// records. A configured identity of any id also sets
    /// [`no_new_privileges`](Self::no_new_privileges). Under a gid map of the
    /// caller's own gid alone, the single-identity map's or a range map's, no
    /// supplementary group can be set. The command then keeps the list it
    /// inherited, every entry of which the map does not hold presenting as the
    /// overflow gid.
    pub run_as: Option<Identity>,
    /// The identity the single-identity map presents the caller to the
    /// command as, when one is configured with
    /// [`present_as`](crate::CageBuilder::present_as).
    ///
    /// [`PresentedIdentity::Own`](crate::PresentedIdentity::Own) is reported
    /// as the ids it resolved to when the sandbox was built. It carries no
    /// supplementary groups, and is never set alongside a range map. The
    /// command runs as this identity without a switch, and holds no capability
    /// across its `execve` beyond those [`hardening`](Self::hardening) records
    /// a keep set carrying. It also sets
    /// [`no_new_privileges`](Self::no_new_privileges). On the host the command
    /// is still the caller.
    pub present_as: Option<Identity>,
    /// Whether the command runs with the no-new-privileges flag set, so that a
    /// set-user-ID binary or a file capability grants nothing across
    /// `execve`.
    ///
    /// A run-as identity sets it, so does a presented identity, and so does
    /// any hardening control. A command also inherits it from a caller
    /// already under it, such as one started by `setpriv --no-new-privs`: the
    /// record reads the calling thread's flag when it is made. A build
    /// whose packages reach for `sudo` or a capability-bearing helper behaves
    /// differently under it.
    pub no_new_privileges: bool,
    /// The network the command can reach.
    ///
    // The sentence links a feature-gated item, so its doc text is gated on the
    // feature: present in the canonical all-features build, absent — link and
    // all — from a no-feature `cargo doc`.
    #[cfg_attr(
        feature = "netstack",
        doc = "A [`NetStack`](crate::NetStack) is not visible here: a stack attaches to"
    )]
    #[cfg_attr(
        feature = "netstack",
        doc = "
a pending launch after the cage is built, so what this reports is the
namespace the sandbox creates, not what may later be plugged into it.
"
    )]
    pub network: Network,
    /// What the network filter refuses, where the command carries it: unless
    /// [`allow_vsock(true)`](crate::CageBuilder::allow_vsock) allowed vsock,
    /// and wherever a Landlock network grant holds the command to Landlock's
    /// network rights, under any network and in a restriction.
    ///
    /// `None` where vsock is allowed and no network grant applies. The filter is
    /// the library's own rather than a policy of the caller's, so what it
    /// refuses follows the library version and those two settings, rather than
    /// anything else of the configuration. It is recorded for the reason
    /// [`hardening`](Self::hardening) is: a configure test that probes one of
    /// these calls reads the refusal as an absent feature.
    pub network_filter: Option<ResolvedNetworkFilter>,
    /// What the process filter refuses, where the command carries it: wherever
    /// the hardening layer's `LandlockScope::Signal` holds a command that
    /// shares the PID namespace of processes outside the sandbox, as a
    /// restriction's does, and a sandbox's under
    /// [`pid_namespace(false)`](crate::CageBuilder::pid_namespace).
    ///
    /// `None` behind a PID namespace of the sandbox's own, where the command
    /// names no process outside it, and wherever the signal scope is off,
    /// which a restriction's kernel below Landlock ABI 6 turns it. It is
    /// recorded for the reason [`network_filter`](Self::network_filter) is.
    pub process_filter: Option<ResolvedProcessFilter>,
    /// What the mount filter refuses, where the command carries it: wherever the
    /// sandbox's mounts rest on a name in a tree the command can write, unless
    /// [`mount_filter(false)`](crate::CageBuilder::mount_filter) turned it off,
    /// and wherever [`memfd_filter`](Self::memfd_filter) is.
    ///
    /// `None` where no mount rests on a name, where the filter is turned off,
    /// and for a restriction, which makes no mount. It is recorded for the
    /// reason [`network_filter`](Self::network_filter) is, and says whether a
    /// command can build a sandbox of its own.
    pub mount_filter: Option<ResolvedMountFilter>,
    /// What the memfd filter refuses, where the command carries it: wherever
    /// [`noexec_writable(true)`](crate::CageBuilder::noexec_writable) has no
    /// writable mount run a program.
    ///
    /// `None` without that setting, and for a restriction, which makes no mount.
    /// It is recorded for the reason [`network_filter`](Self::network_filter)
    /// is, and says the setting is on: each mount states its own `noexec`.
    pub memfd_filter: Option<ResolvedMemfdFilter>,
    /// Whether the command runs in a PID namespace of the sandbox's own, under
    /// the sandbox's init.
    ///
    /// Without one the command shares the caller's PID namespace: `/proc` is
    /// the host's, the command sees and can signal the caller's processes, and
    /// its descendants can outlive it. `false` for a restriction, which creates
    /// no namespace.
    pub pid_namespace: bool,
    /// The hostname the command sees.
    ///
    /// The one configured with [`hostname`](crate::CageBuilder::hostname), or
    /// else the host's own: a sandbox's UTS namespace starts with the host's
    /// name, and a restriction shares the host's. The host's is read when the
    /// record is made, which is the name a launch made then inherits.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_os::string"))]
    pub hostname: OsString,
    /// Where the command's three standard streams are wired.
    pub streams: ResolvedStreams,
    /// The resource limits applied to the command process, in the order they
    /// are applied.
    pub rlimits: Vec<ResolvedRlimit>,
    /// The cgroup each launch is placed in, with the limits it holds the
    /// sandbox's whole process tree to, or the cgroup limits a launch runs
    /// without.
    ///
    /// `None` where the configuration names neither a cgroup parent nor a
    /// cgroup limit.
    pub cgroup: Option<ResolvedCgroup>,
    /// The hardening controls the command runs under.
    ///
    /// Present whether or not the `hardening` feature is compiled in, reporting
    /// [`Unavailable`](ResolvedHardening::Unavailable) when it is not. A record
    /// that simply omitted the key could not be told apart from one written
    /// before the key existed, and a provenance record has to be readable
    /// without knowing which build wrote it.
    pub hardening: ResolvedHardening,
}

/// What a built sandbox's root filesystem is.
///
/// The root is a first-order build input on the same argument this module
/// exists on — it is the filesystem the command sees — and it is not a mount:
/// a plain rootfs is pivoted into, and an overlay is assembled before every
/// mount the profile lays over it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(
        tag = "kind",
        rename_all = "kebab-case",
        rename_all_fields = "kebab-case"
    )
)]
pub enum ResolvedRoot {
    /// No root swap: the command runs against the host's own filesystem.
    // The sentence links a feature-gated item, so its doc text is gated on the
    // feature: present in the canonical all-features build, absent — link and
    // all — from a no-feature `cargo doc`.
    #[cfg_attr(
        feature = "hardening",
        doc = "That is what a [`Restriction`](crate::Restriction)'s command sees."
    )]
    Host,
    /// A plain rootfs, pivoted into.
    #[non_exhaustive]
    Plain {
        /// The rootfs as the build resolved it: an absolute, canonicalized host
        /// path.
        path: PathBuf,
        /// Whether the command finds the root read-only; see
        /// [`CageBuilder::read_only_rootfs`](crate::CageBuilder::read_only_rootfs).
        read_only: bool,
    },
    /// An overlay assembled over the rootfs and pivoted into.
    #[non_exhaustive]
    Overlay {
        /// The lower layers, base first — the reverse of the kernel's own
        /// highest-precedence-first option order.
        lower: Vec<PathBuf>,
        /// The upper layer, where the sandbox's writes land.
        upper: PathBuf,
        /// The work directory the overlay requires beside the upper.
        work: PathBuf,
        /// Whether the command finds the root read-only; see
        /// [`CageBuilder::read_only_rootfs`](crate::CageBuilder::read_only_rootfs).
        read_only: bool,
    },
    /// An empty root: a tmpfs of the sandbox's own, holding only what the
    /// mount profile creates in it, and read-only once the profile is in
    /// place. See [`CageBuilder::empty_rootfs`](crate::CageBuilder::empty_rootfs).
    Empty,
    /// The host's own tree, cloned and read-only throughout, with the profile
    /// laid over it. See
    /// [`CageBuilder::host_rootfs`](crate::CageBuilder::host_rootfs).
    HostReadOnly,
}

/// The identity map a built sandbox's user namespace carries.
///
/// Which ids exist inside the sandbox changes what a build produces: a file's
/// recorded ownership follows from it, and a `chown` to an id the map does not
/// hold fails. The id the command itself runs as is
/// [`ResolvedInputs::run_as`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(
        tag = "kind",
        rename_all = "kebab-case",
        rename_all_fields = "kebab-case"
    )
)]
pub enum ResolvedIdentity {
    /// No user namespace, so no map: the command runs as the calling user.
    // Gated for the reason `ResolvedRoot::Host`'s second sentence is.
    #[cfg_attr(
        feature = "hardening",
        doc = "That is what a [`Restriction`](crate::Restriction)'s command holds."
    )]
    Caller,
    /// The single-identity map: the calling user is root inside the sandbox
    /// and no other id is mapped.
    ///
    /// The command sees that one id as root too, unless
    /// [`ResolvedInputs::present_as`] names the identity it is presented as.
    Single,
    /// A range map, written from outside the namespace by a delegate.
    #[non_exhaustive]
    Ranged {
        /// The uid extents, in the order they are written.
        uid: Vec<IdRange>,
        /// The gid extents, in the order they are written.
        gid: Vec<IdRange>,
    },
}

/// Where a built sandbox wires the command's three standard streams.
///
/// What a build produces depends on what the command sees, and these are that:
/// `isatty` on the standard streams steers debconf's frontend choice, a
/// compiler's color diagnostics, and every progress display, and the
/// standard-input disposition additionally decides whether the command runs in
/// the caller's session.
///
/// # What this reports
///
/// The plan — what every launch of the sandbox shares. A launch that attaches a
/// conduit of its own supersedes it at that one call site, in two ways:
///
/// - a capturing launch ([`Cage::run_with`](crate::Cage::run_with),
///   [`Cage::output`](crate::Cage::output)) puts a pipe on the output pair;
/// - a terminal launch
///   ([`Cage::spawn_terminal`](crate::Cage::spawn_terminal),
///   [`Cage::spawn_pending_terminal`](crate::Cage::spawn_pending_terminal))
///   wires a pseudoterminal replica onto all three, because a terminal is one
///   stream rather than three.
///
/// That act belongs to the caller that made it, and recording it does too. The
/// dispositions here are refused against a launch that would contradict them,
/// so a record and a launch cannot disagree about a stream the caller directed
/// somewhere. [`Inherit`](ResolvedStdio::Inherit) states no destination and so
/// contradicts nothing: a record reading `Inherit` on all three is what a cage
/// launched with a terminal reports, and it is a true statement about the plan
/// rather than about what that launch's command saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedStreams {
    /// Where the command's standard input reads from.
    pub stdin: ResolvedStdio,
    /// Where the command's standard output is written.
    pub stdout: ResolvedStdio,
    /// Where the command's standard error is written.
    pub stderr: ResolvedStdio,
}

/// One standard stream's disposition, by kind.
///
/// The counterpart of [`Stdio`](crate::Stdio), reduced to the kind of wiring: a
/// descriptor is reported as [`Fd`](Self::Fd) and not otherwise described,
/// because it names a live resource of the caller's rather than anything a
/// record could carry forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum ResolvedStdio {
    /// The stream is left as the launch inherited it.
    Inherit,
    /// The stream is wired to `/dev/null`.
    Null,
    /// The stream is wired to a descriptor the caller supplied.
    Fd,
}

/// The seccomp filter a launch installs unless its caller allowed vsock, and
/// wherever its command is held to Landlock's network rights, closing the routes
/// out that no network namespace and no such right covers.
///
/// The guide's [network
/// filter](https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#the-network-filter)
/// chapter describes the routes and why each answer is the one it is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedNetworkFilter {
    /// Each syscall the filter refuses, with the errno it answers in place of
    /// running the call. Every other syscall the filter allows.
    pub refusals: Vec<ResolvedSyscallRefusal>,
}

/// The seccomp filter a launch installs where the Landlock signal scope holds a
/// command sharing the PID namespace of processes outside the sandbox,
/// refusing the calls that change another process's resource limits,
/// scheduling, or I/O priority, which the scope does not govern.
///
/// The guide's [process
/// filter](https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#the-process-filter)
/// chapter describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedProcessFilter {
    /// Each syscall the filter refuses unless it names the command itself,
    /// with the errno it answers otherwise. Every other syscall the filter
    /// allows.
    pub refusals: Vec<ResolvedProcessRefusal>,
}

/// One syscall the process filter refuses unless it names the calling process,
/// which it does with an id of 0, and the errno the command reads from it
/// otherwise.
///
/// A thread's own id, the caller's pid, and another process's alike are
/// refused, since a filter cannot tell them apart. The refusal applies at
/// every entry point the host's kernel presents that has the call.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedProcessRefusal {
    /// The syscall, by its name in the kernel's syscall table.
    pub syscall: String,
    /// The argument naming the process, by its position from 0: the call runs
    /// only where its low 32 bits hold 0.
    pub process_argument: u8,
    /// Where the call's first argument says what the process argument names,
    /// as `setpriority`'s and `ioprio_set`'s do, the value naming one process:
    /// the call runs only where the first argument's low 32 bits hold it, and
    /// is refused for a process group or a user whatever the id.
    ///
    /// `None` where the process argument always names one process.
    pub one_process: Option<u32>,
    /// The errno the call answers with, as the kernel numbers it.
    pub errno: u16,
}

/// The seccomp filter a launch installs where the sandbox's mounts rest on a
/// name in a tree the command can write, or where no writable mount runs a
/// program, refusing the calls that change its
/// mounts, or create or enter another mount namespace, where the name is not
/// held.
///
/// The guide's [mount
/// filter](https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#the-mount-filter)
/// chapter describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedMountFilter {
    /// Each syscall the filter refuses, with the errno it answers in place of
    /// running the call. Every other syscall the filter allows.
    pub refusals: Vec<ResolvedMountRefusal>,
}

/// One syscall the mount filter refuses, and the errno the command reads from it
/// instead.
///
/// The refusal applies at every entry point the host's kernel presents that
/// has the call.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedMountRefusal {
    /// The syscall, by its name in the kernel's syscall table.
    pub syscall: String,
    /// The errno the call answers with, as the kernel numbers it.
    pub errno: u16,
    /// The flags the call runs with, refused with any other.
    ///
    /// `None` where the call never runs.
    pub permitted: Option<ResolvedPermittedFlags>,
}

/// The flags a syscall runs with under the mount filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedPermittedFlags {
    /// The argument that holds the flags, by its position from 0.
    pub argument: u8,
    /// Every flag the call may be given. One given any other is refused.
    pub flags: u32,
    /// Whether the call runs given no flag at all, which `setns` does not: a
    /// type of 0 names a namespace of any kind.
    pub none: bool,
}

/// The seccomp filter a launch installs where no writable mount runs a program,
/// refusing the command an executable file in memory.
///
/// The guide's [memfd
/// filter](https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#the-memfd-filter)
/// chapter describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedMemfdFilter {
    /// Each syscall the filter refuses, with the errno it answers in place of
    /// running the call. Every other syscall the filter allows.
    pub refusals: Vec<ResolvedMemfdRefusal>,
}

/// One syscall the memfd filter refuses unless it is given a flag, and the errno
/// the command reads from it instead.
///
/// The refusal applies at every entry point the host's kernel presents that
/// has the call.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedMemfdRefusal {
    /// The syscall, by its name in the kernel's syscall table.
    pub syscall: String,
    /// The argument that holds the flags, by its position from 0.
    pub argument: u8,
    /// The flag the call runs with, and is refused without.
    pub required: u32,
    /// The errno the call answers with, as the kernel numbers it.
    pub errno: u16,
}

/// One syscall a seccomp filter refuses, and the errno the command reads from
/// it instead.
///
/// The refusal applies at every entry point the host's kernel presents that
/// has the call: the 64-bit ABI, x32, and the 32-bit compat layer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedSyscallRefusal {
    /// The syscall, by its name in the kernel's syscall table.
    ///
    /// A name rather than a number, because the number differs from one entry
    /// point to the next where the name does not.
    pub syscall: String,
    /// The value the low 32 bits of the call's first argument hold where the
    /// call is refused: the address family for `socket` and `socketpair`, and
    /// the call number for `socketcall`.
    ///
    /// `None` where the refusal does not depend on it.
    pub first_argument: Option<u32>,
    /// The value the low 32 bits of the call's second argument hold where the
    /// call is refused: the level for `setsockopt`.
    ///
    /// `None` where the refusal does not depend on it.
    pub second_argument: Option<u32>,
    /// The value the low 32 bits of the call's third argument hold where the
    /// call is refused: the protocol for `socket` and `socketpair`, and the
    /// option for `setsockopt`.
    ///
    /// `None` where the refusal does not depend on it.
    pub third_argument: Option<u32>,
    /// The errno the call answers with, as the kernel numbers it.
    pub errno: u16,
}

/// One resource limit a built sandbox applies to the command process.
///
/// A build that adapts its parallelism to `RLIMIT_NOFILE`, or that fails a link
/// under `RLIMIT_AS`, produces different output, so the limits in force belong
/// in the record beside the environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedRlimit {
    /// The kernel resource the limit governs.
    pub resource: Resource,
    /// The soft limit: what the kernel enforces.
    pub soft: Limit,
    /// The hard limit: the ceiling the command may raise its soft limit to.
    pub hard: Limit,
}

/// The cgroup a built sandbox's launches are placed in, and the limits on the
/// whole process tree.
///
/// A tree held to a memory or a process ceiling can fail a build that an
/// unbounded one completes, so the limits belong in the record beside the
/// resource limits. Limits a launch runs without are recorded as well, so a
/// record shows them dropped rather than leaving them out.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(
        tag = "kind",
        rename_all = "kebab-case",
        rename_all_fields = "kebab-case"
    )
)]
pub enum ResolvedCgroup {
    /// Each launch creates a cgroup of its own beneath `parent` and holds the
    /// sandbox's whole process tree to `limits`. See
    /// [`CageBuilder::cgroup_parent`](crate::CageBuilder::cgroup_parent).
    #[non_exhaustive]
    Applied {
        /// The delegated directory each launch's cgroup is created beneath.
        parent: PathBuf,
        /// The limits, one of each kind, in a fixed order. Serialized as the
        /// profile format's `[cgroup]` table spells them.
        #[cfg_attr(
            feature = "serde",
            serde(serialize_with = "crate::cgroup::serialize_limits")
        )]
        limits: Vec<CgroupLimit>,
    },
    /// The limits are not applied. The configuration does not require them,
    /// with [`cgroup_required(false)`](crate::CageBuilder::cgroup_required),
    /// and names no parent, so a launch runs without them.
    #[non_exhaustive]
    NotApplied {
        /// The limits a launch runs without, as
        /// [`Applied::limits`](Self::Applied::limits) holds them.
        #[cfg_attr(
            feature = "serde",
            serde(serialize_with = "crate::cgroup::serialize_limits")
        )]
        limits: Vec<CgroupLimit>,
    },
}

/// The hardening controls a built sandbox applies before `execve`.
///
/// The subtlest of the postures to record and the one most worth recording: a
/// seccomp policy changes which syscalls succeed, and a configure test that
/// probes a syscall reads the refusal as an absent feature, so two builds under
/// two policies can differ with nothing else to show for it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(
        tag = "kind",
        rename_all = "kebab-case",
        rename_all_fields = "kebab-case"
    )
)]
pub enum ResolvedHardening {
    /// The hardening layer is not compiled into this build, so no Landlock
    /// ruleset, seccomp filter, or capability drop can apply.
    ///
    /// Distinct from an [`Applied`](Self::Applied) posture whose controls are
    /// all empty, which is a build that *could* have hardened and did not.
    Unavailable,
    /// The hardening layer is compiled in; these are the controls in force.
    /// Every field empty is a sandbox that applies no hardening.
    #[non_exhaustive]
    Applied {
        /// The Landlock filesystem grants, in the order they were declared.
        landlock_fs: Vec<ResolvedLandlockFs>,
        /// The Landlock network grants, in the order they were declared.
        landlock_net: Vec<ResolvedLandlockNet>,
        /// Whether the ruleset handles `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`: the
        /// unix-socket restriction, which refuses a connection to a pathname
        /// socket created outside the command's domain except beneath a path
        /// granted it.
        ///
        /// What the build kept: the default the host's own root applies is
        /// dropped at build on a kernel below Landlock ABI 9.
        landlock_resolve_unix: bool,
        /// The `LANDLOCK_SCOPE_*` flags the ruleset scopes, as the kernel spells
        /// them; zero when none applies.
        ///
        /// A sandbox reports what it asked for, before the command stage masks it
        /// to the running kernel's ABI. A restriction starts with every scope
        /// and drops at build the default ones the kernel cannot enforce, so it
        /// reports what the build kept.
        landlock_scope: u64,
        /// The installed seccomp filter's length in BPF instructions; `None`
        /// when no filter is installed.
        ///
        /// The program itself is not reported: it is thousands of instructions
        /// and means nothing to a reader. The length is what distinguishes one
        /// policy from another at a glance, and a consumer that needs to pin
        /// the exact program has the policy it supplied.
        seccomp_instructions: Option<usize>,
        /// Whether the seccomp filter's refusals are reported to the caller;
        /// see `CageBuilder::seccomp_reports`.
        seccomp_reports: bool,
        /// The capability bits retained across the drop.
        ///
        /// `None` drops nothing, leaving the set the identity switch leaves:
        /// every capability of the namespace's root, or none at all for a
        /// non-root [`run_as`](ResolvedInputs::run_as).
        keep_capabilities: Option<u64>,
        /// The Landlock ABI the running kernel supports, read when the record
        /// is made.
        ///
        /// The grants and the scope above are what the posture requests, and
        /// the command stage masks them to this ABI, so two hosts recording the
        /// same requests can enforce different postures; this is what tells
        /// them apart. A value beside no grant, no scope and no unix-socket
        /// restriction is a `Restriction`'s domain that
        /// confines nothing of its own, which keeps its command from tracing
        /// the processes outside it. `None` where the posture requests nothing of Landlock,
        /// which the ABI then does not touch, and where the kernel offers no
        /// Landlock, under which a request fails at launch.
        landlock_abi: Option<i32>,
    },
}

/// One Landlock filesystem grant a built sandbox enrols.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedLandlockFs {
    /// The granted path, as the command sees it after the root swap.
    pub path: PathBuf,
    /// The `LANDLOCK_ACCESS_FS_*` rights allowed beneath the path, as the
    /// kernel spells them.
    ///
    /// This is what the build kept of the grant: the rights it asks for, less
    /// `RESOLVE_UNIX` where the unix-socket restriction does not apply, which
    /// is where it is off, by default or by request, and where it is only the
    /// host root's default and the kernel cannot enforce it. It is reported
    /// before the command stage narrows it further at launch: to the running
    /// kernel's ABI, and, where the path names something other than a
    /// directory, to the rights that act on a file.
    // Gated for the reason `ResolvedRoot::Host`'s second sentence is: the type
    // is reported whether or not the feature is compiled in, but the type it
    // contrasts with is not.
    #[cfg_attr(
        feature = "hardening",
        doc = "They are the kernel's own bits rather than [`FsAccess`](crate::FsAccess)'s."
    )]
    pub access: u64,
}

/// One Landlock network grant a built sandbox enrols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct ResolvedLandlockNet {
    /// The TCP port the grant governs.
    pub port: u16,
    /// The `LANDLOCK_ACCESS_NET_*` rights allowed on the port, as the kernel
    /// spells them and before the command stage masks them to its ABI.
    pub access: u64,
}

/// One mount a built sandbox will establish.
///
/// The resolved counterpart of [`Mount`](crate::Mount): where that records
/// what a caller declared, this records every mount the sandbox performs,
/// including the ones the managed profile contributes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(
        tag = "kind",
        rename_all = "kebab-case",
        rename_all_fields = "kebab-case"
    )
)]
pub enum ResolvedMount {
    /// A tmpfs.
    #[non_exhaustive]
    Tmpfs {
        /// The mount point inside the sandbox.
        target: PathBuf,
        /// The kernel's raw `MS_*` flags.
        flags: u64,
        /// The filesystem data string.
        data: String,
    },
    /// A procfs instance.
    #[non_exhaustive]
    Procfs {
        /// The mount point inside the sandbox.
        target: PathBuf,
    },
    /// A devpts instance.
    #[non_exhaustive]
    Devpts {
        /// The mount point inside the sandbox.
        target: PathBuf,
        /// The filesystem data string.
        data: String,
    },
    /// A bind of a host path.
    #[non_exhaustive]
    Bind {
        /// The host path bound in.
        source: PathBuf,
        /// The mount point inside the sandbox.
        target: PathBuf,
        /// Whether the bind is remounted read-only.
        read_only: bool,
        /// Whether the bind is `noexec`, so that nothing in it runs, whatever
        /// flags its source has on the host. See
        /// [`Bind::noexec`](crate::Bind::noexec) and
        /// [`noexec_writable`](crate::CageBuilder::noexec_writable).
        noexec: bool,
    },
    /// A mount whose parameters go to the kernel verbatim.
    ///
    /// The optional fields report `None` both for a parameter that was never
    /// set and for one set to the empty string: the two are frozen alike, and
    /// the kernel receives the same nothing from either.
    #[non_exhaustive]
    Raw {
        /// The mount source, when one was given.
        source: Option<PathBuf>,
        /// The mount point inside the sandbox.
        target: PathBuf,
        /// The filesystem type, when one was given.
        fstype: Option<String>,
        /// The kernel's raw `MS_*` flags.
        flags: u64,
        /// The filesystem data string, when one was given.
        data: Option<String>,
    },
    /// A symlink created inside the rootfs.
    ///
    /// Not a mount in the kernel's sense, but part of what the mount profile
    /// establishes — the five `/dev` symlinks arrive this way, as does each
    /// [`Symlink`](crate::Symlink) of the caller's — and so part of the
    /// filesystem the command sees.
    #[non_exhaustive]
    Symlink {
        /// The link's own path inside the sandbox.
        path: PathBuf,
        /// The path the link points at, as written.
        target: PathBuf,
    },
    /// A hidden path: an empty directory or an empty file, read-only, where
    /// something stands at the path. See [`Hide`](crate::Hide). The
    /// [host's own root](crate::CageBuilder::host_rootfs)'s default hides
    /// arrive this way.
    #[non_exhaustive]
    Hide {
        /// The path inside the sandbox it hides.
        target: PathBuf,
    },
    /// A path made read-only where it stands. See
    /// [`ReadOnly`](crate::ReadOnly).
    #[non_exhaustive]
    ReadOnly {
        /// The path inside the sandbox it makes read-only.
        target: PathBuf,
    },
    /// A read-only file of the sandbox's own, holding text the build composed:
    /// the `resolv.conf` naming
    /// [`nameservers`](crate::CageBuilder::nameservers), with the wait for them
    /// [`resolver_wait`](crate::CageBuilder::resolver_wait) sets.
    #[non_exhaustive]
    File {
        /// The path inside the sandbox it covers.
        target: PathBuf,
        /// What the file holds.
        contents: String,
    },
    /// An overlay mounted at a path. See [`OverlayMount`](crate::OverlayMount).
    #[non_exhaustive]
    Overlay {
        /// The mount point inside the sandbox.
        target: PathBuf,
        /// The lower layers, base first, as canonical host paths.
        lower: Vec<PathBuf>,
        /// The upper layer, where the sandbox's writes there land.
        upper: PathBuf,
        /// The work directory beside the upper.
        work: PathBuf,
        /// Whether the overlay is `noexec`, so that nothing in it runs. See
        /// [`noexec_writable`](crate::CageBuilder::noexec_writable).
        noexec: bool,
    },
}

impl ResolvedMount {
    /// The path inside the sandbox this mount is established at.
    ///
    /// For a [`Symlink`](Self::Symlink) this is the link itself, not the path
    /// it points at.
    pub fn get_target(&self) -> &std::path::Path {
        match self {
            ResolvedMount::Tmpfs { target, .. }
            | ResolvedMount::Procfs { target }
            | ResolvedMount::Devpts { target, .. }
            | ResolvedMount::Bind { target, .. }
            | ResolvedMount::Raw { target, .. }
            | ResolvedMount::Hide { target }
            | ResolvedMount::ReadOnly { target }
            | ResolvedMount::File { target, .. }
            | ResolvedMount::Overlay { target, .. } => target,
            ResolvedMount::Symlink { path, .. } => path,
        }
    }
}

impl ResolvedCgroup {
    /// Projects the cgroup a frozen launch plan places each launch in, or the
    /// limits its launches run without: what [`ResolvedInputs`] records of it,
    /// alone.
    pub(crate) fn project(plan: &LaunchPlan) -> Option<ResolvedCgroup> {
        match &plan.cgroup {
            Some(cgroup) => Some(ResolvedCgroup::Applied {
                parent: cgroup.parent.clone(),
                limits: cgroup.limits.clone(),
            }),
            None if !plan.cgroup_unapplied.is_empty() => Some(ResolvedCgroup::NotApplied {
                limits: plan.cgroup_unapplied.clone(),
            }),
            None => None,
        }
    }
}

impl ResolvedInputs {
    /// Projects a frozen launch plan onto the public shape.
    ///
    /// Runs on the caller's own thread, on demand: nothing here is computed
    /// during a launch, and a [`Cage`](crate::Cage) does not carry the result.
    pub(crate) fn project(plan: &LaunchPlan) -> ResolvedInputs {
        ResolvedInputs {
            root: project_root(plan),
            env: crate::command::env_pairs(&plan.env),
            mounts: plan
                .ops
                .iter()
                .map(|op| project_mount(&op.action))
                .collect(),
            identity: project_identity(plan),
            run_as: plan.run_as.as_ref().map(|run_as| {
                Identity::new(run_as.uid.as_raw(), run_as.gid.as_raw())
                    .groups(run_as.groups.iter().flatten().map(|gid| gid.as_raw()))
            }),
            present_as: plan
                .present_as
                .map(|presented| Identity::new(presented.uid, presented.gid)),
            no_new_privileges: no_new_privileges(plan),
            network: plan.network,
            network_filter: project_network_filter(plan),
            process_filter: project_process_filter(plan),
            mount_filter: project_mount_filter(plan),
            memfd_filter: project_memfd_filter(plan),
            pid_namespace: plan.pid_namespace,
            hostname: project_hostname(plan),
            streams: ResolvedStreams {
                stdin: project_stdio(&plan.stdin),
                stdout: project_stdio(&plan.stdout),
                stderr: project_stdio(&plan.stderr),
            },
            rlimits: plan.rlimits.iter().map(project_rlimit).collect(),
            cgroup: ResolvedCgroup::project(plan),
            hardening: project_hardening(plan),
        }
    }
}

/// Projects the sandbox's root filesystem.
///
/// The root is reported from the plan's own root rather than from `ops`
/// because it is not in them: the setup establishes it before the profile's
/// mounts, which land in it.
fn project_root(plan: &LaunchPlan) -> ResolvedRoot {
    match &plan.root {
        RootPlan::Host => ResolvedRoot::Host,
        RootPlan::Bind { rootfs, read_only } => ResolvedRoot::Plain {
            path: frozen_path(rootfs).to_path_buf(),
            read_only: *read_only,
        },
        RootPlan::Overlay {
            overlay, read_only, ..
        } => ResolvedRoot::Overlay {
            lower: overlay.lower_paths(),
            upper: overlay.upper_path().to_path_buf(),
            work: overlay.work_path().to_path_buf(),
            read_only: *read_only,
        },
        RootPlan::Empty => ResolvedRoot::Empty,
        RootPlan::HostReadOnly => ResolvedRoot::HostReadOnly,
    }
}

/// Projects the network filter the launch installs, if it installs one.
///
/// The question is the launch's own, asked of the same plan, and the refusals
/// are the ones the unit tests hold the installed program to.
fn project_network_filter(plan: &LaunchPlan) -> Option<ResolvedNetworkFilter> {
    seccomp::NetworkFilter::of(plan).map(|filter| ResolvedNetworkFilter {
        refusals: filter
            .refusals()
            .iter()
            .map(|refusal| ResolvedSyscallRefusal {
                syscall: refusal.syscall.to_string(),
                first_argument: refusal.first_argument,
                second_argument: refusal.second_argument,
                third_argument: refusal.third_argument,
                errno: refusal.errno,
            })
            .collect(),
    })
}

/// Projects the process filter the launch installs, if it installs one.
///
/// The question is the launch's own, asked of the same plan, and the refusals
/// are the ones the unit tests hold the installed program to.
fn project_process_filter(plan: &LaunchPlan) -> Option<ResolvedProcessFilter> {
    seccomp::installs_process_filter(plan).then(|| ResolvedProcessFilter {
        refusals: seccomp::PROCESS_FILTER_REFUSALS
            .iter()
            .map(|refusal| ResolvedProcessRefusal {
                syscall: refusal.syscall.to_string(),
                process_argument: refusal.process_argument,
                one_process: refusal.one_process,
                errno: refusal.errno,
            })
            .collect(),
    })
}

/// Projects the mount filter the launch installs, if it installs one.
///
/// The question is the launch's own, asked of the same plan, and the refusals
/// are the ones the unit tests hold the installed program to.
fn project_mount_filter(plan: &LaunchPlan) -> Option<ResolvedMountFilter> {
    seccomp::installs_mount_filter(plan).then(|| ResolvedMountFilter {
        refusals: seccomp::MOUNT_FILTER_REFUSALS
            .iter()
            .map(|refusal| ResolvedMountRefusal {
                syscall: refusal.syscall.to_string(),
                errno: refusal.errno,
                permitted: refusal.permitted.map(|permitted| ResolvedPermittedFlags {
                    argument: permitted.argument,
                    flags: permitted.flags,
                    none: permitted.none,
                }),
            })
            .collect(),
    })
}

/// Projects what the memfd filter refuses, or `None` where a launch of `plan`
/// installs none.
fn project_memfd_filter(plan: &LaunchPlan) -> Option<ResolvedMemfdFilter> {
    seccomp::installs_memfd_filter(plan).then(|| ResolvedMemfdFilter {
        refusals: seccomp::MEMFD_FILTER_REFUSALS
            .iter()
            .map(|refusal| ResolvedMemfdRefusal {
                syscall: refusal.syscall.to_string(),
                argument: refusal.argument,
                required: refusal.required,
                errno: refusal.errno,
            })
            .collect(),
    })
}

/// Projects the hostname the command sees: the configured one, or the host's.
///
/// No configured name leaves the UTS namespace with the one it started with,
/// which is the caller's, so that is read here.
fn project_hostname(plan: &LaunchPlan) -> OsString {
    let name = match &plan.hostname {
        Some(name) => name.as_bytes().to_vec(),
        None => rustix::system::uname().nodename().to_bytes().to_vec(),
    };
    OsString::from_vec(name)
}

/// Projects one stream's disposition onto its kind.
fn project_stdio(plan: &crate::mechanism::StdioPlan) -> ResolvedStdio {
    match plan {
        crate::mechanism::StdioPlan::Inherit => ResolvedStdio::Inherit,
        crate::mechanism::StdioPlan::Null => ResolvedStdio::Null,
        crate::mechanism::StdioPlan::Fd(_) => ResolvedStdio::Fd,
    }
}

/// Projects the identity the command holds.
///
/// A restriction creates no user namespace, so its plan's `Single` map is a
/// placeholder rather than a map that is applied; the confinement is what
/// distinguishes the two.
fn project_identity(plan: &LaunchPlan) -> ResolvedIdentity {
    match plan.confinement {
        #[cfg(feature = "hardening")]
        Confinement::Restriction => ResolvedIdentity::Caller,
        Confinement::Container => match &plan.identity {
            IdentityPlan::Single => ResolvedIdentity::Single,
            IdentityPlan::Ranged { map, .. } => ResolvedIdentity::Ranged {
                uid: map.uid().to_vec(),
                gid: map.gid().to_vec(),
            },
        },
    }
}

/// Whether the command runs with the no-new-privileges flag set: where the
/// launch sets it, which the plan answers, or where the command inherits it
/// from the thread that launches it, so a caller already under it runs every
/// command under it. The record reads the calling thread's flag when it is
/// made, as it reads the host name: it describes a launch from that thread,
/// which a flag set later would change.
fn no_new_privileges(plan: &LaunchPlan) -> bool {
    plan.sets_no_new_privileges() || crate::idmap::no_new_privs()
}

/// Projects one frozen resource limit.
///
/// The plan carries the resource the caller named alongside the kernel number
/// it was lowered to, so this reads it back rather than searching for a
/// resource that translates to the same number. A provenance record is the one
/// value that cannot afford to answer approximately, and a reverse lookup has
/// no honest answer when it finds nothing.
fn project_rlimit(plan: &crate::mechanism::RlimitPlan) -> ResolvedRlimit {
    ResolvedRlimit {
        resource: plan.resource,
        soft: plan.limit.current.map_or(Limit::UNLIMITED, Limit::of),
        hard: plan.limit.maximum.map_or(Limit::UNLIMITED, Limit::of),
    }
}

/// Projects the hardening posture.
///
/// Always reports something: without the feature there is nothing that could
/// have been applied, which is itself the fact a provenance record needs.
fn project_hardening(plan: &LaunchPlan) -> ResolvedHardening {
    #[cfg(not(feature = "hardening"))]
    {
        let _ = plan;
        ResolvedHardening::Unavailable
    }
    #[cfg(feature = "hardening")]
    {
        ResolvedHardening::Applied {
            landlock_fs: plan
                .hardening
                .landlock
                .iter()
                .map(|rule| ResolvedLandlockFs {
                    path: frozen_path(&rule.path).to_path_buf(),
                    access: rule.access,
                })
                .collect(),
            landlock_net: plan
                .hardening
                .landlock_net
                .iter()
                .map(|rule| ResolvedLandlockNet {
                    port: rule.port,
                    access: rule.access,
                })
                .collect(),
            landlock_resolve_unix: plan.hardening.landlock_handled
                & crate::mechanism::landlock::fs_access::RESOLVE_UNIX
                != 0,
            landlock_scope: plan.hardening.landlock_scoped,
            seccomp_instructions: plan.hardening.seccomp.as_ref().map(Vec::len),
            seccomp_reports: plan.hardening.reported.is_some(),
            keep_capabilities: plan.hardening.keep_caps,
            landlock_abi: plan
                .hardening
                .requests_landlock()
                .then(crate::mechanism::probe_landlock_abi)
                .flatten(),
        }
    }
}

/// Projects one internal mount action onto the public shape.
fn project_mount(action: &MountAction) -> ResolvedMount {
    match action {
        // A filesystem the launch makes through the mount API is stated as
        // `mount(2)` would make it, the form a raw mount takes.
        MountAction::Tmpfs { target, fs } => ResolvedMount::Tmpfs {
            target: sandbox_path(target),
            // Widened to match `RawMount::get_flags`, which is `u64` so the
            // public surface does not depend on the kernel type's width.
            flags: u64::from(fs.mount_flags().bits()),
            data: fs.data(),
        },
        MountAction::Procfs { target } => ResolvedMount::Procfs {
            target: sandbox_path(target),
        },
        MountAction::Devpts { target, fs } => ResolvedMount::Devpts {
            target: sandbox_path(target),
            data: fs.data(),
        },
        MountAction::Bind {
            source,
            target,
            read_only,
            noexec,
        } => ResolvedMount::Bind {
            source: frozen_path(source).to_path_buf(),
            target: sandbox_path(target),
            read_only: *read_only,
            noexec: *noexec,
        },
        MountAction::Raw {
            source,
            target,
            fstype,
            flags,
            data,
        } => ResolvedMount::Raw {
            // An unset source, fstype, or data is frozen as an empty string,
            // which is what the kernel receives either way, so the projection
            // reads empty back as absent.
            source: optional(source).map(PathBuf::from),
            target: sandbox_path(target),
            fstype: optional(fstype).map(|value| value.to_string_lossy().into_owned()),
            // Widened to match `RawMount::get_flags`, which is `u64` so the
            // public surface does not depend on the kernel type's width.
            flags: u64::from(flags.bits()),
            data: optional(data).map(|value| value.to_string_lossy().into_owned()),
        },
        MountAction::Symlink {
            parent,
            leaf,
            content,
        } => {
            let mut path = sandbox_path(parent);
            path.push(OsString::from_vec(leaf.as_bytes().to_vec()));
            ResolvedMount::Symlink {
                path,
                target: crate::path::from_bytes(content.as_bytes()).to_path_buf(),
            }
        }
        MountAction::Hide { target, .. } => ResolvedMount::Hide {
            target: sandbox_path(target),
        },
        MountAction::ReadOnly { target, .. } => ResolvedMount::ReadOnly {
            target: sandbox_path(target),
        },
        // The build composes the contents as text, so nothing is lost here.
        MountAction::File { target, contents } => ResolvedMount::File {
            target: sandbox_path(target),
            contents: String::from_utf8_lossy(contents).into_owned(),
        },
        MountAction::Overlay {
            overlay,
            target,
            noexec,
        } => ResolvedMount::Overlay {
            target: sandbox_path(target),
            lower: overlay.lower_paths(),
            upper: overlay.upper_path().to_path_buf(),
            work: overlay.work_path().to_path_buf(),
            noexec: *noexec,
        },
    }
}

/// Reads a frozen optional field: empty means it was never set.
fn optional(value: &CString) -> Option<OsString> {
    if value.as_bytes().is_empty() {
        None
    } else {
        Some(OsString::from_vec(value.as_bytes().to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cgroup limit, and what a build that does not require it and names no
    /// parent resolves it to.
    fn unapplied_limit() -> (CgroupLimit, Option<ResolvedCgroup>) {
        let limit = CgroupLimit::PidsMax(8);
        let limits = vec![limit];
        (limit, Some(ResolvedCgroup::NotApplied { limits }))
    }

    /// The cgroup asked for alone is the record's: none, limits run without, or
    /// one beneath a parent.
    #[test]
    fn a_sandboxs_cgroup_alone_is_the_one_its_record_holds() {
        let (limit, unapplied) = unapplied_limit();
        let plain = crate::Cage::builder().empty_rootfs().command("/bin/true");
        let limited = plain.clone().cgroup_limit(limit).cgroup_required(false);
        for (builder, expected) in [(plain, None), (limited, unapplied)] {
            let cage = builder.build().expect("the sandbox builds");
            assert_eq!(cage.resolved_cgroup(), expected);
            assert_eq!(cage.resolved_inputs().cgroup, expected);
        }

        // A parent is frozen as it is named, where this host has one to name.
        if let Some(parent) = crate::host::own_cgroup()
            && let Ok(cage) = crate::Cage::builder()
                .empty_rootfs()
                .command("/bin/true")
                .cgroup_parent(parent)
                .cgroup_limit(limit)
                .build()
        {
            let placed = cage.resolved_cgroup();
            assert!(matches!(placed, Some(ResolvedCgroup::Applied { .. })));
            assert_eq!(placed, cage.resolved_inputs().cgroup);
        }
    }

    /// As for a sandbox, of a restriction.
    #[cfg(feature = "hardening")]
    #[test]
    fn a_restrictions_cgroup_alone_is_the_one_its_record_holds() {
        let (limit, unapplied) = unapplied_limit();
        // Limits on a restriction need its writes and its connections to unix
        // sockets governed, which takes Landlock's right over them, and `clone3`
        // refused, which takes the filter.
        if !ferroday_cage_testkit::require::landlock_resolve_unix(
            crate::host::landlock_abi(),
            crate::host::landlock_enforces_fs(crate::FsAccess::RESOLVE_UNIX),
        ) {
            return;
        }
        let plain = crate::Restriction::builder()
            .command("/bin/true")
            .landlock_fs(crate::FsAccess::READ, "/usr")
            .seccomp(crate::SeccompPolicy::Rules(crate::SeccompRules::curated()));
        let limited = plain.clone().cgroup_limit(limit).cgroup_required(false);
        for (builder, expected) in [(plain, None), (limited, unapplied)] {
            let restriction = builder.build().expect("the restriction builds");
            assert_eq!(restriction.resolved_cgroup(), expected);
            assert_eq!(restriction.resolved_inputs().cgroup, expected);
        }
    }

    /// A `NAME=value` entry, as the builder freezes them.
    fn entry(text: &str) -> CString {
        CString::new(text).unwrap()
    }

    #[test]
    fn a_rootfs_relative_target_is_reported_as_an_absolute_path() {
        // Targets are frozen relative to the rootfs, because that is what the
        // sandbox stage resolves them against; a consumer reading the record
        // wants the path as the command sees it.
        assert_eq!(sandbox_path(&entry("dev/pts")), PathBuf::from("/dev/pts"));
        assert_eq!(sandbox_path(&entry("tmp")), PathBuf::from("/tmp"));
    }

    #[test]
    fn an_unset_raw_field_reads_back_as_absent() {
        assert_eq!(optional(&entry("")), None);
        assert_eq!(optional(&entry("tmpfs")), Some(OsString::from("tmpfs")));
    }
}

#[cfg(all(test, feature = "serde"))]
mod serde_tests;
