//! The errors a configuration is refused with, before anything is launched.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::{fmt, io};

use super::OverlayLayer;
use crate::cgroup::CgroupReach;
use crate::command::is_command_name;
use crate::spec::{HOST_ROOT_HIDDEN, HOST_ROOT_REPLACED};

/// A configuration refused before anything is launched.
///
/// [`CageBuilder::build`] returns one through [`Error::Config`], and so does a
/// launch or a further command ([`Running::exec`]) whose request cannot be
/// carried out as it is stated. `RestrictedProfile`'s conversion from a builder
/// returns one directly.
// The sentence links a feature-gated item, so its doc text is gated on the
// feature, as the variants below gate theirs.
#[cfg_attr(
    feature = "hardening",
    doc = "
[`RestrictionBuilder::build`](crate::RestrictionBuilder::build) returns one
through [`Error::Config`](crate::Error::Config) too."
)]
///
/// [`CageBuilder::build`]: crate::CageBuilder::build
/// [`Error::Config`]: crate::Error::Config
/// [`Running::exec`]: crate::Running::exec
#[derive(Debug)]
#[non_exhaustive]
pub enum ConfigError {
    /// No root was provided: no rootfs, no overlay, no empty root, and not the
    /// host's own root.
    RootfsMissing,
    /// More than one of a plain rootfs, an overlay root, an empty root, and the
    /// host's own root was configured, where exactly one root can be in force.
    ///
    /// The builder's setters keep them exclusive — each of [`rootfs`],
    /// [`overlay`], [`empty_rootfs`], and [`host_rootfs`] clears the others —
    /// so this arises from a profile that carries more than one of their keys.
    /// Honoring one silently would discard the others' configuration.
    ///
    /// [`rootfs`]: crate::CageBuilder::rootfs
    /// [`overlay`]: crate::CageBuilder::overlay
    /// [`empty_rootfs`]: crate::CageBuilder::empty_rootfs
    /// [`host_rootfs`]: crate::CageBuilder::host_rootfs
    RootContradiction,
    /// The rootfs path could not be resolved and opened as a directory.
    #[non_exhaustive]
    RootfsUnusable {
        /// The rootfs path as it was given to the builder.
        path: PathBuf,
        /// The error encountered while resolving or opening it.
        source: io::Error,
    },
    /// The rootfs is the host's root directory: it resolves to `/`, or it is
    /// that directory under another path, as a bind mount of `/` is.
    RootfsIsHostRoot,
    /// No command was provided, or the path given names nothing.
    ///
    /// A cage built without a command is one to start, with `Cage::start`, and
    /// is refused this by a launch that runs the cage's own command, `run`,
    /// `spawn` and their kin; a restriction is refused it at build. An empty
    /// path is refused at build, by both: it is not a command that could not be
    /// found, it is the absence of one written down. Every later check reads it
    /// as something else — it carries no slash, so a path lookup takes it for a
    /// bare name and joining it onto a `PATH` entry yields that entry — so it is
    /// refused where the command is read rather than deferred to an `execve` of
    /// a directory.
    CommandMissing,
    /// The command path is not absolute.
    ///
    /// The message names the remedy that fits: a bare command name — the most
    /// common form of this mistake — is resolvable with
    /// [`path_lookup`](crate::CageBuilder::path_lookup) where the builder
    /// offers it, while a relative path is never searched and must be made
    /// absolute. That includes `.` and `..`, which carry no slash but name
    /// directories rather than commands.
    #[non_exhaustive]
    CommandNotAbsolute {
        /// The command path as it was given to the builder.
        command: PathBuf,
        /// Whether the builder that refused it resolves a bare name by path
        /// lookup: `true` for a [`CageBuilder`](crate::CageBuilder), and
        /// `false` for a restriction, which never searches `PATH`.
        lookup_offered: bool,
    },
    /// The managed mount profile was opted out of, while one of its mounts was
    /// explicitly asked for. The two cannot both be honored.
    #[non_exhaustive]
    ManagedMountsContradiction {
        /// The builder method naming the mount that was explicitly requested.
        toggle: &'static str,
    },
    /// Path lookup was requested, but the `PATH` in force holds no absolute
    /// directory to search, so the command could not resolve to any candidate.
    #[non_exhaustive]
    SearchPathUnusable {
        /// The `PATH` the lookup would have searched.
        path: std::ffi::OsString,
    },
    /// A bind-mount source could not be resolved on the host.
    #[non_exhaustive]
    BindSourceUnusable {
        /// The source path as it was given to the builder.
        path: PathBuf,
        /// The error encountered while resolving it.
        source: io::Error,
    },
    /// A mount target is not a normal absolute path inside the rootfs.
    ///
    /// A bind or raw-mount target, and a symlink's path, must be absolute, must
    /// not be `/` itself, and must not contain a `..` component. A `.`
    /// component names the directory it is in, and is dropped.
    #[non_exhaustive]
    MountTargetInvalid {
        /// The target path as it was given to the builder.
        path: PathBuf,
    },
    /// A symbolic link's target is empty, or too long for a path.
    #[non_exhaustive]
    SymlinkTargetInvalid {
        /// The link's path inside the sandbox, as it was given to the builder.
        path: PathBuf,
        /// The target as it was given to the builder.
        target: PathBuf,
    },
    /// A raw mount's flags do not fit the kernel's mount-flags word.
    #[non_exhaustive]
    MountFlagsInvalid {
        /// The raw mount's target, as it was given to the builder.
        target: PathBuf,
        /// The flags as they were given to the builder.
        flags: u64,
    },
    /// The working directory is not a normal absolute path: it is relative, or
    /// has a component other than a plain name, such as `..`.
    #[non_exhaustive]
    WorkdirNotAbsolute {
        /// The working directory as it was given to the builder.
        path: PathBuf,
    },
    /// The hostname is empty, longer than 64 bytes, or contains a NUL byte.
    #[non_exhaustive]
    HostnameInvalid {
        /// The hostname as it was given to the builder.
        name: std::ffi::OsString,
    },
    /// An environment variable name is empty, contains `=`, or contains a NUL
    /// byte.
    #[non_exhaustive]
    EnvNameInvalid {
        /// The offending variable name.
        name: std::ffi::OsString,
    },
    /// A configured path, argument, or value contains an interior NUL byte,
    /// which nothing the kernel is handed can carry.
    ///
    /// A hostname and an environment variable's name are reported by their own
    /// variants, [`HostnameInvalid`](Self::HostnameInvalid) and
    /// [`EnvNameInvalid`](Self::EnvNameInvalid).
    #[non_exhaustive]
    EmbeddedNul {
        /// The configured value holding the NUL, as it was given.
        value: std::ffi::OsString,
    },
    /// A seccomp policy could not be compiled into a BPF program.
    #[non_exhaustive]
    SeccompInvalid {
        /// What the compiler reported.
        reason: String,
    },
    /// Seccomp filtering is not available for the host architecture.
    #[non_exhaustive]
    SeccompUnsupportedArch {
        /// The host architecture, as `std::env::consts::ARCH` reports it.
        arch: String,
    },
    /// A seccomp program is longer than the kernel's instruction ceiling.
    ///
    /// The kernel accepts a classic BPF filter of at most `BPF_MAXINSNS`
    /// (4096) instructions. A precompiled `SeccompPolicy::Program` escape
    /// hatch that exceeds it is rejected here rather than being silently
    /// truncated when the filter is installed.
    #[non_exhaustive]
    SeccompProgramTooLong {
        /// The program's instruction count.
        len: usize,
        /// The kernel's maximum instruction count.
        max: usize,
    },
    /// A Landlock grant path is not a normal absolute path.
    ///
    /// A grant path must be absolute and must not contain a `..` component. A
    /// `.` component names the directory it is in, and is accepted. In a cage
    /// it is a sandbox path, resolved after the pivot; in a restriction it is a
    /// host path.
    #[non_exhaustive]
    LandlockPathInvalid {
        /// The grant path as it was given to the builder.
        path: PathBuf,
    },
    /// A Landlock grant names no access at all.
    ///
    /// An empty access set is not "grant nothing here": a grant denies
    /// everything of its own kind that no grant allows, and the kernel skips a
    /// rule that permits nothing — so an empty grant is a total denial of the
    /// class it belongs to. That is never what an author means by naming a path
    /// or a port, so it is refused rather than silently applied.
    #[non_exhaustive]
    LandlockGrantEmpty {
        /// The grant as it was written: the path of a filesystem grant, or
        /// `tcp:<port>` for a network grant.
        grant: String,
    },
    /// A restriction names no Landlock grant and no seccomp policy.
    ///
    /// A restriction exists to confine the command; with nothing to enforce
    /// it would launch a plain process while appearing to sandbox it, so an
    /// empty restriction is rejected instead.
    RestrictionEmpty,
    /// A restriction's Landlock grants cannot be enforced on this host.
    ///
    /// A restriction is confined only by what the running kernel enforces, so
    /// its build refuses a grant the kernel would drop rather than launch
    /// without it. That is every Landlock grant where the Landlock LSM is
    /// absent, and every network grant on a kernel below ABI 4, whatever
    /// filesystem grants accompany it. A sandbox in the same case keeps its
    /// namespace isolation, so this is specific to the restriction fallback;
    /// a network stack attaching to such a sandbox refuses the grant itself.
    #[non_exhaustive]
    RestrictionLandlockUnenforceable {
        /// The kernel's supported Landlock ABI, or `None` when the LSM is
        /// absent.
        abi: Option<i32>,
    },
    /// A host-network cage requests a Landlock network grant the kernel cannot
    /// enforce.
    ///
    /// Under [`Network::Host`](crate::Network::Host) there is no network
    /// namespace, so a Landlock network grant is the only network boundary.
    /// When the kernel's Landlock ABI is below 4 (network rights first appear
    /// there) or the LSM is absent, the grant governs nothing and the command
    /// would reach the host network unrestricted, so the build is refused. A
    /// [`Isolated`](crate::Network::Isolated) or [`None`](crate::Network::None)
    /// cage builds: its network namespace remains the boundary until a network
    /// stack attaches, and the attachment is where such a grant is refused.
    #[non_exhaustive]
    HostNetworkLandlockUnenforceable {
        /// The kernel's supported Landlock ABI, or `None` when the LSM is
        /// absent.
        abi: Option<i32>,
    },
    /// A Landlock scope that is the only bound on its reach cannot be enforced
    /// on this host.
    ///
    /// A sandbox's namespaces bound the reaches the scopes confine: a PID
    /// namespace hides the host's processes from a signal, and a network
    /// namespace hides the host's abstract sockets. Where none stands behind a
    /// requested scope, the scope is the boundary, and the build is refused on
    /// a kernel that cannot enforce it: one below Landlock ABI 6, or one without
    /// the LSM. That is `signal` under
    /// [`pid_namespace(false)`](crate::CageBuilder::pid_namespace),
    /// `abstract-unix-socket` under [`Network::Host`](crate::Network::Host),
    /// and any scope a restriction names explicitly. A restriction's default
    /// scopes are dropped on such a kernel instead.
    #[non_exhaustive]
    LandlockScopeUnenforceable {
        /// The scope, as a profile names it: `signal` or
        /// `abstract-unix-socket`.
        scope: &'static str,
        /// The kernel's supported Landlock ABI, or `None` when the LSM is
        /// absent.
        abi: Option<i32>,
    },
    /// A profile loaded under the restricted policy uses an operation only a
    /// trusted profile may.
    ///
    /// Deserializing a profile straight into a `CageBuilder` trusts it as
    /// code-equivalent configuration. A profile from an untrusted source is
    /// loaded under the restricted policy instead.
    // The paragraph links a feature-gated item, so its doc text is gated on the
    // feature: present in the canonical all-features build, absent — link and
    // all — from a build without `serde`, where no profile is loaded at all.
    #[cfg_attr(
        feature = "serde",
        doc = "
[`RestrictedProfile`](crate::RestrictedProfile) lists what the policy refuses,
in the words `operation` names it by.

Returned by [`RestrictedProfile::try_from`](crate::RestrictedProfile) on a
[`CageBuilder`](crate::CageBuilder). Deserializing a `RestrictedProfile`
directly reports the same refusal through the serde format's own error,
rendered as text.
"
    )]
    #[non_exhaustive]
    ProfileOperationForbidden {
        /// The forbidden operation, as a short phrase.
        operation: &'static str,
    },
    /// A launch attaches a conduit to a standard stream the sandbox was built
    /// to send somewhere else.
    ///
    /// [`Stdio::Inherit`](crate::Stdio::Inherit) states no destination, so a
    /// launch is free to supply one and this never arises against it.
    /// [`Stdio::Null`](crate::Stdio::Null) and
    /// [`Stdio::from_fd`](crate::Stdio::from_fd) state one, and a launch that
    /// would supply its own is refused rather than silently overriding what the
    /// caller said. Two launches supply one: an [`Observer`](crate::Observer)'s
    /// capture pipes, on the output pair, and a terminal launch's
    /// pseudoterminal replica, on all three at once.
    ///
    /// Reported by the launch rather than by
    /// [`build`](crate::CageBuilder::build): the contradiction is between the
    /// frozen sandbox and one particular launch of it, and the same sandbox
    /// launches without contradiction through an entry point that attaches
    /// nothing.
    #[non_exhaustive]
    StreamAttachmentConflict {
        /// The stream whose disposition the attachment contradicts, as a short
        /// phrase — `"standard input"`, `"standard output"`, or
        /// `"standard error"`.
        stream: &'static str,
        /// What the launch attaches to it, as a short phrase.
        attachment: &'static str,
    },
    /// An identity map's ranges are structurally invalid.
    ///
    /// The kernel's rules are enforced here so an unwritable map is a typed
    /// configuration error: both lists non-empty, inside-id 0 mapped, no
    /// zero-count or wrapping extents, no overlaps, and at most 340 extents.
    #[non_exhaustive]
    IdentityMapInvalid {
        /// What makes the map unwritable.
        reason: String,
    },
    /// No identity-map delegate can satisfy the requested range map.
    ///
    /// The fallback is between delegates, never between tiers: a range
    /// request that no delegate can establish is refused rather than
    /// silently downgraded to the single-identity map. The reason carries
    /// each delegate's refusal. The subordinate delegate refuses a host its
    /// helpers cannot work on with the condition
    /// [`host::range_map_blocker`](crate::host::range_map_blocker) names.
    #[non_exhaustive]
    IdentityMapUnavailable {
        /// Why each delegate refused, each refusal rendered with its causes.
        ///
        /// The message includes it only for the bundled chain. A configured
        /// delegate's refusal is the `source`, which a renderer reaches on its
        /// own, so repeating it here would print it twice.
        reason: String,
        /// The refusal of the delegate configured with
        /// [`id_mapper`](crate::CageBuilder::id_mapper), which is the whole
        /// chain when one is configured. `None` for the bundled chain, whose
        /// `reason` collects a refusal from each of its delegates.
        source: Option<crate::IdMapError>,
    },
    /// A run-as id is not contained in a range identity map.
    ///
    /// Every id the command runs as must be representable in the sandbox's
    /// user namespace, and a range map contains what its extents say. The
    /// single-identity map's case is
    /// [`RunAsOutsideSingleMap`](Self::RunAsOutsideSingleMap).
    #[non_exhaustive]
    RunAsUnmapped {
        /// The unmapped id.
        id: u32,
        /// Which id it is: `"uid"`, `"gid"`, or `"supplementary group"`.
        space: &'static str,
    },
    /// A run-as id is not the single-identity map's one id.
    ///
    /// That map holds one id, the caller, which the command sees as uid and
    /// gid 0, or as the identity [`present_as`](crate::CageBuilder::present_as)
    /// names. There is no other id to switch to. Presenting the caller as an
    /// id is how the command runs as it under this map.
    #[non_exhaustive]
    RunAsOutsideSingleMap {
        /// The run-as id.
        id: u32,
        /// Which id it is: `"uid"` or `"gid"`.
        space: &'static str,
        /// The id the command sees the caller as, in the same space.
        presented: u32,
    },
    /// A presented identity is configured with a range identity map.
    ///
    /// [`present_as`](crate::CageBuilder::present_as) changes which id the
    /// single-identity map's one id, the caller, appears as. A range map has
    /// ids of its own, and [`run_as`](crate::CageBuilder::run_as) switches the
    /// command to one of them.
    PresentAsWithRangeMap,
    /// A presented identity's uid is 0.
    ///
    /// The command runs as the presented uid in a user namespace it is the
    /// creator of, so uid 0 there is root inside the sandbox with every
    /// capability across its `execve`, which is what a sandbox with no
    /// presented identity already gives it. [`PresentedIdentity::Own`]
    /// resolves to 0 for a caller that is the host's root. A presented gid of 0
    /// carries no capability and is accepted.
    ///
    /// [`PresentedIdentity::Own`]: crate::PresentedIdentity::Own
    #[non_exhaustive]
    PresentAsRoot {
        /// The presented identity as it was configured.
        identity: crate::PresentedIdentity,
    },
    /// A run-as identity names supplementary groups under the
    /// single-identity map's gid map: the caller's own gid alone.
    ///
    /// The single-identity map has that gid map, and so does a range map whose
    /// gid list is that one extent. Establishing it without privilege over the
    /// parent namespace denies `setgroups`, as the kernel and the shadow
    /// helpers do, so no group list can be set inside it. Supplementary groups
    /// need a gid map that maps more than the caller's own gid.
    RunAsGroupsWithSingleMap,
    /// The profile mounts no procfs the nested user namespace's identity map
    /// can be established through.
    ///
    /// Every container enters a nested user namespace before it hardens, which
    /// is what locks the flags of the mounts it inherited — without it the
    /// command is root of the namespace those mounts belong to and may lift any
    /// restriction they carry. Establishing that namespace's map reaches for a
    /// procfs by path from inside the sandbox, so a sandbox with no procfs has
    /// no way to establish one.
    ///
    /// The map files are written, and named from a procfs's root, so a procfs
    /// that cannot take the write does not count. That is one that ends up
    /// read-only, through a read-only bind, `MS_RDONLY` on a raw mount, a later
    /// read-only remount, a path made read-only at or above it, or a source
    /// mounted read-only, which
    /// [`NestedUsernsProcfsReadOnly`](Self::NestedUsernsProcfsReadOnly) reports
    /// where it is the only reason. It is also a bind of a
    /// tree inside a procfs, such as `/proc/sys`, rather than of its root.
    ///
    /// Reachable only from a profile that opts out of the managed mounts with
    /// [`managed_mounts(false)`](crate::CageBuilder::managed_mounts) (or
    /// [`mount_proc(false)`](crate::CageBuilder::mount_proc)) and mounts no
    /// procfs of its own, and then only where the map's route reads one. The
    /// single-identity map's command writes its own map files, and a bind of
    /// the host's procfs serves it — every instance resolves `self` for its
    /// reader. A range [`identity_map`](crate::CageBuilder::identity_map) is
    /// written by a delegate, and where the sandbox has a PID namespace that
    /// delegate is inside it and needs a *fresh* procfs, since it names the
    /// command by an in-namespace pid a bound procfs does not index. Where the
    /// sandbox has no PID namespace the delegate is outside it and reads the
    /// host's own `/proc`, so no procfs is required at all.
    NestedUsernsNeedsProcfs,
    /// A retained set-id capability alongside a non-root run-as identity.
    ///
    /// The securebits that preserve kept capabilities across the identity
    /// switch also mean a command holding `CAP_SETUID`, `CAP_SETGID`, or
    /// `CAP_SETPCAP` could return to the mapped uid 0, making the non-root
    /// identity no boundary at all. The combination is rejected by name
    /// rather than shipped as a claim the configuration does not keep.
    #[non_exhaustive]
    SetidCapWithNonRootIdentity {
        /// The offending capability.
        capability: &'static str,
    },
    /// An overlay stacks more lowers than a launch can hand the kernel.
    ///
    /// Before Linux 6.13 the layers reach the kernel in one option string, which
    /// `mount(2)` passes on whole only up to a page. The bound holds on every
    /// kernel, so a configuration builds the same wherever it runs.
    #[non_exhaustive]
    OverlayTooManyLowers {
        /// The number of lowers, the base included.
        count: usize,
        /// The most lowers an overlay may stack.
        max: usize,
        /// The sandbox path the overlay is mounted at, or `None` for an overlay
        /// root.
        target: Option<PathBuf>,
    },
    /// An overlay names no lower layer.
    ///
    /// The first lower is the base the overlay is laid over, an overlay root's
    /// root filesystem, so an overlay carrying only an upper has nothing to
    /// merge; [`Overlay::lower`](crate::Overlay::lower) is required.
    #[non_exhaustive]
    OverlayLowerMissing {
        /// The sandbox path the overlay is mounted at, or `None` for an overlay
        /// root.
        target: Option<PathBuf>,
    },
    /// An overlay names no upper layer.
    ///
    /// An overlay with only lowers is a read-only merge; the sandbox needs
    /// somewhere for its writes to land, so
    /// [`Overlay::upper`](crate::Overlay::upper) is required.
    #[non_exhaustive]
    OverlayUpperMissing {
        /// The sandbox path the overlay is mounted at, or `None` for an overlay
        /// root.
        target: Option<PathBuf>,
    },
    /// An overlay layer directory could not be prepared.
    ///
    /// Every layer is canonicalized, since the launch opens the layers by
    /// their absolute paths; the upper and work directories are additionally created when
    /// absent, while a stacked lower must already exist. This reports a host
    /// failure at either step: a path that does not resolve, a permission
    /// refusal, or a path that resolves to something other than a usable
    /// directory.
    #[non_exhaustive]
    OverlayDirUnusable {
        /// Which layer directory failed.
        layer: OverlayLayer,
        /// The directory that could not be prepared.
        path: PathBuf,
        /// The error the preparation failed with.
        source: io::Error,
    },
    /// An overlay layer directory the library would have created was already
    /// there, and is not a directory the calling user owns.
    ///
    /// The upper and work directories are created if absent, and the caller may
    /// name them under a directory it shares with other local users. An entry
    /// already at the path is adopted only when it is a directory belonging to
    /// the calling user: a symbolic link — which would send every write the
    /// sandbox makes to a destination of whoever planted it, and hand that
    /// destination back to the caller as the layer its run produced — or a
    /// directory owned by someone else is refused instead of used.
    #[non_exhaustive]
    OverlayDirUnowned {
        /// Which layer directory was refused.
        layer: OverlayLayer,
        /// The path that was already occupied.
        path: PathBuf,
    },
    /// An overlay's upper or work directory is the filesystem root, or another
    /// path that names no directory inside a parent, such as one ending in
    /// `..`.
    ///
    /// The library creates both directories inside their parents, and the
    /// upper's parent also holds the work directory the library derives and
    /// the host overlay preflight's scratch entries. `/` has no parent, and an
    /// upper there would put the sandbox's writes over the whole host root.
    #[non_exhaustive]
    OverlayLayerIsRoot {
        /// Which layer directory the path was given for.
        layer: OverlayLayer,
        /// The offending path.
        path: PathBuf,
    },
    /// Two of an overlay's layers are not disjoint: one is the other, or lies
    /// beneath it.
    ///
    /// The kernel mounts an upper or a work directory beneath a lower, and
    /// every write the sandbox makes then lands inside that lower, so the build
    /// refuses it before it creates anything. It refuses the overlaps the kernel
    /// refuses at mount too, rather than leave them to an `ELOOP` or `EINVAL`
    /// from a mount the caller never issued: a lower that is, or lies beneath,
    /// the upper or the work directory; the upper and the work directory the
    /// same or nested; and two lowers the same or nested. The paths are
    /// compared as the launch opens them, with every symbolic link above
    /// a layer resolved. A directory a bind mount presents at a second path is
    /// not recognised there.
    #[non_exhaustive]
    OverlayLayersOverlap {
        /// The layer that is, or lies beneath, the other. A lower is any of the
        /// overlay's lowers, the rootfs included.
        layer: OverlayLayer,
        /// That layer's path, as the launch opens it.
        path: PathBuf,
        /// The layer it is, or lies beneath.
        within: OverlayLayer,
        /// That layer's path, as the launch opens it.
        within_path: PathBuf,
    },
    /// An overlay-rooted cage was requested on a host that cannot establish an
    /// unprivileged overlay mount.
    ///
    /// The overlay preflight names what is missing: the running kernel may
    /// predate unprivileged overlay-in-a-user-namespace (Linux 5.11), the upper
    /// layer may sit on an overlay itself, or its filesystem may not support the `user.*` extended-attribute
    /// namespace an unprivileged overlay records its metadata in — which tmpfs
    /// gained only in Linux 6.6, so an on-disk upper (ext4, xfs, btrfs) is the
    /// portable choice.
    #[non_exhaustive]
    OverlayUnavailable {
        /// The host blocker the overlay preflight identified.
        blocker: crate::host::OverlayBlocker,
    },
    /// A resource limit names a soft value above its hard value.
    ///
    /// The kernel refuses such a pair with `EINVAL`; it is caught here so the
    /// mistake is a typed configuration error rather than a launch failure.
    #[non_exhaustive]
    RlimitInvalid {
        /// The resource the limit governs.
        resource: crate::limits::Resource,
        /// The soft limit as it was given.
        soft: crate::limits::Limit,
        /// The hard limit as it was given.
        hard: crate::limits::Limit,
    },
    /// A mount target the [host's own root](crate::CageBuilder::host_rootfs)
    /// would need created is not there, or could not be looked up there.
    ///
    /// That root is the host's tree, read-only, and a launch creates nothing in
    /// it. A target must already exist on the host, or lie inside a filesystem
    /// the sandbox mounts itself, such as a hidden directory or the managed
    /// `/tmp`, where it is created. A symbolic link of the caller's is
    /// [`SymlinkInHostRoot`](Self::SymlinkInHostRoot)'s case.
    ///
    /// The message says the target is not in the host's root only where the
    /// lookup found nothing there, `ENOENT`, or found a file where a directory
    /// above the target should be, `ENOTDIR`.
    #[non_exhaustive]
    MountTargetMissing {
        /// The target, as the mount names it inside the sandbox.
        target: PathBuf,
        /// What looking the target up on the host answered.
        source: io::Error,
    },
    /// [`CageBuilder::reveal`](crate::CageBuilder::reveal) names a path the
    /// root does not hide by default: one outside the
    /// [host's own root](crate::CageBuilder::host_rootfs)'s list, which holds
    /// the host's `/proc`, `/dev` or `/tmp` only where the managed profile
    /// mounts none of its own there, or any path for another kind of root.
    #[non_exhaustive]
    RevealUnhidden {
        /// The path as it was given.
        path: PathBuf,
    },
    /// The unix-socket restriction was asked for on a kernel that cannot
    /// enforce it: one below Landlock ABI 9, or one without the Landlock LSM.
    ///
    /// The restriction is the only bound on the pathname sockets a sandbox's
    /// mounts do not hide, so a request for it is refused rather than dropped.
    /// Where the library applies it by default, under the
    /// [host's own root](crate::CageBuilder::host_rootfs), such a kernel runs
    /// without it instead.
    #[non_exhaustive]
    LandlockResolveUnixUnenforceable {
        /// The kernel's supported Landlock ABI, or `None` when the LSM is
        /// absent.
        abi: Option<i32>,
    },
    /// A Landlock grant allows only connecting to unix sockets, where no
    /// unix-socket restriction applies to allow them past.
    ///
    /// Without the restriction a pathname socket is reachable wherever the
    /// command can name it, so the grant would allow nothing, and turning the
    /// restriction on is what the grant reads as meaning.
    #[non_exhaustive]
    ResolveUnixUnhandled {
        /// The grant, as `access on path`.
        grant: String,
    },
    /// The only procfs the sandbox mounts that could serve its nested user
    /// namespace is read-only.
    ///
    /// The [`NestedUsernsNeedsProcfs`](Self::NestedUsernsNeedsProcfs) refusal,
    /// where read-only is the one reason the procfs at `target` does not count:
    /// the identity map of the nested user namespace is written through it.
    /// A procfs bound read-only, a fresh one mounted read-only, one a later
    /// remount makes read-only, and one beneath a path made read-only are each
    /// such a procfs.
    #[non_exhaustive]
    NestedUsernsProcfsReadOnly {
        /// Where the read-only procfs is mounted inside the sandbox.
        target: PathBuf,
    },
    /// A cgroup setting is not one a launch can carry out: a limit without a
    /// parent to create the sandbox's cgroup beneath, a parent that is not an
    /// absolute path, or a value the kernel does not take.
    #[non_exhaustive]
    CgroupLimitInvalid {
        /// What is wrong with it.
        reason: String,
    },
    /// A restriction with a cgroup leaves its command a way to lift the
    /// cgroup's limits or to leave the cgroup.
    ///
    /// A restriction carrying a cgroup parent or a limit builds only where its
    /// Landlock domain keeps every write off the cgroup v2 hierarchy and its
    /// seccomp policy lets no call of `clone3` run; [`CgroupReach`] says
    /// which of those does not hold.
    // The sentence links a feature-gated item, so its doc text is gated on the
    // feature, as a restriction is.
    #[cfg_attr(
        feature = "hardening",
        doc = "Limits that are not [required](crate::RestrictionBuilder::cgroup_required) \
               are refused the same way."
    )]
    #[non_exhaustive]
    RestrictionCgroupReachable {
        /// What the command could reach the cgroup through.
        reach: CgroupReach,
    },
    /// A symbolic link of the caller's would be made in the
    /// [host's own root](crate::CageBuilder::host_rootfs), where the host's
    /// tree does not already hold it.
    ///
    /// That root is the host's tree, read-only, and a launch makes nothing in
    /// it, so a link is made only inside a filesystem the sandbox mounts
    /// itself, such as a hidden directory or the managed `/tmp`. Where the same
    /// link already stands on the host, the launch leaves it as it is.
    #[non_exhaustive]
    SymlinkInHostRoot {
        /// The link's path inside the sandbox.
        path: PathBuf,
        /// What the link points at, as it was given to the builder.
        target: PathBuf,
    },
    /// An overlay's work directory is on another filesystem than its upper.
    ///
    /// The overlay moves files between the two, so the kernel requires them on
    /// one filesystem. The work directory a caller names is compared with the
    /// upper once both exist, and refused here, with both named, rather than
    /// left to the mount's `EXDEV`.
    #[non_exhaustive]
    OverlayWorkOnAnotherFilesystem {
        /// The work directory, as the launch opens it.
        work: PathBuf,
        /// The upper, as the launch opens it.
        upper: PathBuf,
    },
    /// [`resolv_conf(false)`](crate::CageBuilder::resolv_conf) declines the
    /// sandbox's managed `resolv.conf`, and
    /// [`nameservers`](crate::CageBuilder::nameservers) names the servers for
    /// one. Either side winning quietly would hand back a sandbox other than the
    /// one described.
    ResolvConfContradiction,
    /// [`nameservers`](crate::CageBuilder::nameservers) names more servers than
    /// the C libraries read from a `resolv.conf`, which is three.
    #[non_exhaustive]
    TooManyNameservers {
        /// How many it names.
        count: usize,
        /// The most a `resolv.conf` is read for.
        max: usize,
    },
    /// [`nameservers`](crate::CageBuilder::nameservers) names an address that
    /// is no server.
    #[non_exhaustive]
    NameserverInvalid {
        /// The address as it was given to the builder.
        nameserver: IpAddr,
        /// What makes it no server.
        reason: &'static str,
    },
    /// A size was given for a managed tmpfs that is turned off.
    #[non_exhaustive]
    TmpfsSizeContradiction {
        /// The builder method naming the size:
        /// [`tmp_size`](crate::CageBuilder::tmp_size) or
        /// [`shm_size`](crate::CageBuilder::shm_size).
        setting: &'static str,
        /// The builder method that turned the mount off.
        toggle: &'static str,
    },
    /// The size given for a managed tmpfs is one the kernel holds none to.
    #[non_exhaustive]
    TmpfsSizeInvalid {
        /// The builder method naming the size:
        /// [`tmp_size`](crate::CageBuilder::tmp_size) or
        /// [`shm_size`](crate::CageBuilder::shm_size).
        setting: &'static str,
        /// The size as it was given, in bytes.
        size: u64,
        /// What makes it no limit.
        reason: &'static str,
    },
    /// A restriction's Landlock grant names a host path that could not be
    /// resolved.
    ///
    /// A restriction freezes each grant's canonical path at build and opens
    /// it at launch without following a link, so that what it judged is what
    /// every launch grants. A path that does not resolve has no canonical
    /// form to freeze.
    #[non_exhaustive]
    LandlockGrantUnresolved {
        /// The grant's path as it was given to the builder.
        path: PathBuf,
        /// The error encountered while resolving it.
        source: io::Error,
    },
    /// A process-count limit was set on a command whose host user is root,
    /// which the kernel exempts from it.
    ///
    /// The kernel lets a process whose real user is the host's root fork past
    /// [`Resource::Processes`](crate::Resource::Processes) in whatever user
    /// namespace it runs, so the limit would hold nothing. A root caller's
    /// command runs as that user under the single-identity map, and under a
    /// restriction. A cgroup's `pids-max` bounds the process count instead.
    #[non_exhaustive]
    RlimitRootExempt {
        /// The limit the kernel would not apply.
        resource: crate::Resource,
    },
    /// A seccomp policy's refusals were to be reported, and no seccomp policy
    /// is set; see
    /// `CageBuilder::seccomp_reports`.
    SeccompReportsUnfiltered,
    /// A seccomp policy's refusals were to be reported, and the precompiled
    /// program returns a computed value: its refusals cannot be told from its
    /// other answers before it runs, so none can be turned into a report.
    SeccompReportsUnrewritable,
    /// A seccomp policy's refusals were to be reported, and the policy refuses
    /// the `sendmsg` that hands the reports' listener to the caller, or decides
    /// it by an argument the launch does not state: the message's address, or
    /// one `sendmsg` does not take.
    ///
    /// The command stage installs the filter, which makes the listener, and
    /// then sends it; a filter refusing the send would hold the stage waiting
    /// for an answer only the listener it holds could give.
    SeccompReportsUndelivered,
    /// A further command was to run in a restriction, through
    /// `Running::exec`. A restriction creates no namespaces for a second
    /// command to join, so there is nothing to run it in; launching the
    /// restriction again with the other command is the same thing.
    ExecIntoRestriction,
    /// A sandbox was to start with no command of its own, through
    /// `Cage::start`, without a PID namespace. The init that holds such a
    /// sandbox is its PID namespace's, so without one there is nothing to hold
    /// it.
    StartWithoutPidNamespace,
    /// A sandbox with a cgroup was to show its command the host's cgroup v2
    /// hierarchy where the command could leave the cgroup through it.
    ///
    /// The cgroup namespace a sandbox creates is rooted at its cgroup's leaf,
    /// so a cgroup filesystem the command mounts shows it nothing above. A host
    /// path the sandbox shows can bring the host's mount of the hierarchy with
    /// it: the host's own root does, and so does a bind of a directory at,
    /// above or beneath a mount of it. Through that view the command names the
    /// cgroups above its own, and `clone3` with `CLONE_INTO_CGROUP` starts a
    /// process in a cgroup named by a descriptor of its directory, which a
    /// read-only mount does not refuse, since the kernel judges the cgroup's
    /// files, and they are the caller's. A hierarchy mounted `nsdelegate`, as
    /// systemd mounts it, holds the move to the sandbox's cgroup namespace.
    /// Without that, only a seccomp policy that lets no call of `clone3` run
    /// does, as the curated policy and the mount filter answer it with
    /// `ENOSYS`. A launch with a cgroup builds only where one of them holds.
    #[non_exhaustive]
    CgroupHierarchyInView {
        /// The host path the sandbox shows: the source of a bind, the rootfs,
        /// or `/` for the host's own root. A raw mount's source is named as it
        /// was given and judged by where it leads, and one that leads nowhere
        /// when the sandbox is built is taken to reach the hierarchy.
        view: PathBuf,
        /// The mount of the hierarchy it reaches, or `None` where this
        /// process's mount table cannot be read, so that neither where the
        /// hierarchy is mounted nor whether `nsdelegate` holds can be told.
        mount: Option<PathBuf>,
    },
    /// A restriction's Landlock grant resolves into the building process's own
    /// entry of `/proc`, as one of `/proc/self` does.
    ///
    /// A restriction freezes each grant's canonical path at build. `/proc/self`
    /// leads each process to its own directory, so what the build froze is the
    /// caller's, and the command would be granted that rather than its own. A
    /// grant of `/proc` covers the command's.
    #[non_exhaustive]
    LandlockGrantOwnProcess {
        /// The grant's path as it was given to the builder.
        path: PathBuf,
        /// The path in this process's entry that it resolves to.
        resolved: PathBuf,
    },
    /// A seccomp policy's refusals were to be reported under a limit on open
    /// files that leaves no room for the reports' listener.
    ///
    /// The command stage sets the limit on open files once it has opened
    /// everything else a launch needs. The listener is the exception: installing
    /// the policy's filter makes it, and the filter can refuse the call that
    /// would set the limit after. The soft limit therefore has to hold the
    /// descriptors the stage has at that point and the listener. Without
    /// reports a launch sets any limit.
    #[non_exhaustive]
    SeccompReportsDescriptorLimit {
        /// The soft limit configured.
        limit: crate::Limit,
        /// The least soft limit the launch builds with.
        needed: u64,
    },
    /// A mount target's path runs through a procfs's `self`, or through
    /// `thread-self`, `mounts` or `net`, which lead through it.
    ///
    /// A procfs resolves each of them to the entry of the process that reads
    /// it. The sandbox's init lays the mounts out, so the target would be the
    /// init's own entry, and the command, which reads its own, would find it
    /// as it was: a hide of `/proc/self/mountinfo` would hide nothing of the
    /// command's. No mount covers an entry of the command's own, whose process
    /// id the setup does not know. A target a symbolic link of a tree leads
    /// into a procfs is refused at launch instead, at
    /// [`SetupStep::FollowMountTargetIntoProc`](crate::SetupStep::FollowMountTargetIntoProc).
    #[non_exhaustive]
    MountTargetOwnProcess {
        /// The target, as an absolute path inside the sandbox.
        target: PathBuf,
    },
    /// The sandbox names more mounts, hides, paths made read-only and links
    /// than it takes.
    ///
    /// The build and the launch place each against those before it, so their
    /// cost grows with the square of the count, and a profile nothing vouches
    /// for chooses it. The bound is far above what a sandbox needs.
    #[non_exhaustive]
    TooManyMounts {
        /// How many the sandbox names.
        count: usize,
        /// The most it takes.
        max: usize,
    },
    /// [`noexec_writable`](crate::CageBuilder::noexec_writable) is set beside a
    /// setting that leaves the command a writable mount that runs programs.
    ///
    /// A plain or an overlay root is writable unless
    /// [`read_only_rootfs`](crate::CageBuilder::read_only_rootfs) says
    /// otherwise, and a program written into it runs. A command
    /// [`mount_filter(false)`](crate::CageBuilder::mount_filter) leaves free to
    /// mount runs programs from a filesystem of its own.
    #[non_exhaustive]
    NoexecWritableContradiction {
        /// The builder method to change: `read_only_rootfs`, which must be on,
        /// or `mount_filter`, which must not be off.
        setting: &'static str,
    },
    /// A [raw mount](crate::RawMount) would let the command run a file it
    /// writes, under [`noexec_writable`](crate::CageBuilder::noexec_writable).
    ///
    /// The kernel receives a raw mount's flags as they are given, so the build
    /// refuses one whose flags leave it running programs rather than adding to
    /// them.
    #[non_exhaustive]
    NoexecWritableRawMount {
        /// The mount's target as it was given to the builder.
        target: PathBuf,
        /// What leaves it running programs, and what to use in its place.
        reason: &'static str,
    },
    /// The command could write a host directory or file through one mount and
    /// run it through another, under
    /// [`noexec_writable`](crate::CageBuilder::noexec_writable).
    ///
    /// `noexec` is a property of a mount rather than of what is in it, so a
    /// program written through a writable bind runs where a read-only bind, or
    /// the root, shows the same directory. Hide the second view, mount something
    /// over it, or bind the first read-only.
    #[non_exhaustive]
    NoexecWritableAliased {
        /// The host path in view twice.
        path: PathBuf,
        /// Where the sandbox shows it writable.
        written_at: PathBuf,
        /// Where the sandbox shows it and runs programs from it.
        run_at: PathBuf,
    },
    /// [`resolver_wait`](crate::CageBuilder::resolver_wait) sets how long the
    /// sandbox's resolver waits for the servers
    /// [`nameservers`](crate::CageBuilder::nameservers) names, and it names none.
    ResolverWaitWithoutNameservers,
    /// A sandbox with no cgroup of its own was to be paused or resumed, through
    /// [`Running::pause`](crate::Running::pause). It is its cgroup that stops
    /// every process of it at once, and
    /// [`cgroup_parent`](crate::CageBuilder::cgroup_parent) gives it one.
    PauseWithoutCgroup,
    /// The names a [`HideMatching`](crate::HideMatching) gives are none, or hold
    /// one that is no pattern of an entry's name or that can be read two ways.
    #[non_exhaustive]
    HideMatchingInvalid {
        /// The directory inside the sandbox it hides entries beneath.
        directory: PathBuf,
        /// What is wrong with the names.
        reason: String,
    },
    /// A directory a [`HideMatching`](crate::HideMatching) looks for names in
    /// could not be read, so an entry that matches could be left in view.
    ///
    /// Hide the directory itself, ahead of the pattern, and it is not looked
    /// into.
    #[non_exhaustive]
    HideMatchingUnread {
        /// The directory, inside the sandbox.
        directory: PathBuf,
        /// What kept the build from reading it.
        reason: &'static str,
    },
    /// More entries match what a [`HideMatching`](crate::HideMatching) hides than
    /// the sandbox has room for among its mounts.
    #[non_exhaustive]
    HideMatchingTooMany {
        /// The directory inside the sandbox it hides entries beneath.
        directory: PathBuf,
        /// The most mounts, hides, paths made read-only and links a sandbox
        /// takes.
        max: usize,
    },
}

/// Names the overlay mounted at `target` in the sandbox, or an overlay root.
fn write_overlay(f: &mut fmt::Formatter<'_>, target: Option<&Path>) -> fmt::Result {
    match target {
        Some(target) => write!(f, "the overlay at {target:?}"),
        None => f.write_str("the overlay root"),
    }
}

impl fmt::Display for ConfigError {
    // Every path and value named here is configuration, and configuration can
    // come from a profile nothing vouches for: a `RestrictedProfile`'s command,
    // working directory, and hidden paths, or whatever a consumer
    // composes one with. Each is named with `{:?}`, as the `failure` module
    // states, so a control character in one reaches a terminal as an escape.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::RootfsMissing => f.write_str(
                "no root was provided: set a rootfs, an overlay, an empty rootfs, or the \
                     host's own root",
            ),
            ConfigError::RootContradiction => f.write_str(
                "more than one of a rootfs, an overlay root, an empty rootfs, and the host's own \
                 root is configured, but exactly one root is in force; keep one",
            ),
            ConfigError::RootfsUnusable { path, .. } => {
                write!(f, "cannot use {path:?} as the rootfs")
            }
            ConfigError::RootfsIsHostRoot => {
                f.write_str("the host root directory cannot be the rootfs")
            }
            ConfigError::CommandMissing => f.write_str("no command was provided"),
            // A bare name is the usual case, and `path_lookup` is exactly its
            // remedy where the builder has it. A relative path is never
            // searched, and a restriction searches nothing, so pointing at path
            // lookup for either would be misdirection.
            ConfigError::CommandNotAbsolute {
                command,
                lookup_offered: true,
            } if is_command_name(command) => write!(
                f,
                "the command path {command:?} is not absolute; give an absolute path, or enable \
                 path lookup to resolve a bare command name against the sandbox's PATH",
            ),
            ConfigError::CommandNotAbsolute {
                command,
                lookup_offered: false,
            } if is_command_name(command) => write!(
                f,
                "the command path {command:?} is not absolute; a restriction never searches PATH \
                 for a bare command name, so give an absolute path",
            ),
            ConfigError::CommandNotAbsolute { command, .. } => {
                write!(f, "the command path {command:?} is not absolute")
            }
            ConfigError::ManagedMountsContradiction { toggle } => write!(
                f,
                "managed_mounts(false) suppresses every mount the library establishes, \
                 but {toggle} explicitly asks for one; drop one of the two",
            ),
            ConfigError::SearchPathUnusable { path } => write!(
                f,
                "path lookup has nothing to search: PATH {path:?} holds no absolute directory",
            ),
            ConfigError::BindSourceUnusable { path, .. } => {
                write!(f, "cannot use {path:?} as a bind-mount source")
            }
            ConfigError::LandlockGrantUnresolved { path, .. } => {
                write!(f, "cannot resolve the Landlock grant path {path:?}")
            }
            ConfigError::LandlockGrantOwnProcess { path, resolved } => write!(
                f,
                "the Landlock grant path {path:?} resolves to {resolved:?}, this process's own \
                 entry of /proc and not the command's; grant /proc, which holds the command's",
            ),
            ConfigError::RlimitRootExempt { resource } => write!(
                f,
                "the command would run as the host's root user, whom the kernel exempts from \
                 {resource}, so the limit would hold nothing; a cgroup's pids-max bounds the \
                 process count instead",
            ),
            ConfigError::SeccompReportsUnfiltered => f.write_str(
                "seccomp reports are on, and no seccomp policy is set to refuse anything",
            ),
            ConfigError::SeccompReportsUnrewritable => f.write_str(
                "seccomp reports are on, and the precompiled program returns a computed value, \
                 so its refusals cannot be reported",
            ),
            ConfigError::SeccompReportsUndelivered => f.write_str(
                "seccomp reports are on, and the policy refuses the sendmsg that hands the \
                 reports' listener to the caller, or decides it by an argument the launch does \
                 not state; allow sendmsg whatever its arguments, or turn the reports off",
            ),
            ConfigError::StartWithoutPidNamespace => f.write_str(
                "a sandbox started with no command of its own needs a PID namespace, whose init \
                 holds it",
            ),
            ConfigError::ExecIntoRestriction => f.write_str(
                "a restriction has no namespaces for a further command to join; launch the \
                 restriction again with that command instead",
            ),
            ConfigError::PauseWithoutCgroup => f.write_str(
                "a sandbox is paused through a cgroup of its own, and this one has none; name \
                 a cgroup parent to launch it beneath",
            ),
            ConfigError::MountTargetInvalid { path } => write!(
                f,
                "the mount target {path:?} is not a normal absolute path inside the rootfs",
            ),
            ConfigError::SymlinkTargetInvalid { path, target } => write!(
                f,
                "the symlink at {path:?} has an empty target, or one too long for a path: \
                 {target:?}",
            ),
            ConfigError::MountFlagsInvalid { target, flags } => write!(
                f,
                "the flags {flags:#x} of the raw mount at {target:?} do not fit the kernel's \
                 mount-flags word",
            ),
            ConfigError::WorkdirNotAbsolute { path } => write!(
                f,
                "the working directory {path:?} is not a normal absolute path",
            ),
            ConfigError::HostnameInvalid { name } => write!(
                f,
                "the hostname {name:?} is empty, longer than 64 bytes, or contains a NUL byte",
            ),
            ConfigError::EnvNameInvalid { name } => write!(
                f,
                "the environment variable name {:?} is empty or contains '=' or a NUL byte",
                name,
            ),
            ConfigError::EmbeddedNul { value } => {
                write!(
                    f,
                    "the configured value {value:?} contains an interior NUL byte"
                )
            }
            ConfigError::SeccompInvalid { reason } => {
                write!(f, "the seccomp policy could not be compiled: {reason}")
            }
            ConfigError::SeccompUnsupportedArch { arch } => write!(
                f,
                "seccomp filtering is not available for the {arch} architecture",
            ),
            ConfigError::SeccompProgramTooLong { len, max } => write!(
                f,
                "the seccomp program is {len} instructions, over the kernel maximum of {max}",
            ),
            ConfigError::LandlockGrantEmpty { grant } => write!(
                f,
                "the Landlock grant on {grant} names no access; a grant denies everything \
                 of its kind no grant allows, so an empty one denies the whole class",
            ),
            ConfigError::LandlockPathInvalid { path } => write!(
                f,
                "the Landlock grant path {path:?} is not a normal absolute path",
            ),
            ConfigError::RestrictionLandlockUnenforceable { abi } => match abi {
                Some(abi) => write!(
                    f,
                    "the restriction's Landlock network grant needs Landlock ABI 4, and the \
                     kernel supports ABI {abi}"
                ),
                None => f.write_str(
                    "the restriction requests Landlock confinement, but the kernel offers no \
                     Landlock LSM",
                ),
            },
            ConfigError::HostNetworkLandlockUnenforceable { abi } => match abi {
                Some(abi) => write!(
                    f,
                    "a host-network cage's Landlock network grant falls outside the kernel's \
                     supported Landlock ABI ({abi}); a network grant needs ABI 4, and host \
                     networking has no network namespace to fall back on"
                ),
                None => f.write_str(
                    "a host-network cage requests a Landlock network grant, but the kernel offers \
                     no Landlock LSM to enforce it, and host networking has no network namespace \
                     to fall back on",
                ),
            },
            ConfigError::LandlockScopeUnenforceable { scope, abi } => match abi {
                Some(abi) => write!(
                    f,
                    "the Landlock scope {scope} needs Landlock ABI 6, and the kernel supports ABI \
                     {abi}; no namespace bounds the reach it confines"
                ),
                None => write!(
                    f,
                    "the Landlock scope {scope} needs the Landlock LSM, which the kernel does not \
                     offer; no namespace bounds the reach it confines"
                ),
            },
            ConfigError::ProfileOperationForbidden { operation } => write!(
                f,
                "this profile uses {operation}, which the restricted policy reserves for a \
                 trusted profile"
            ),
            ConfigError::StreamAttachmentConflict { stream, attachment } => write!(
                f,
                "this launch attaches {attachment} to the command's {stream}, which the sandbox \
                 directs elsewhere"
            ),
            ConfigError::RestrictionEmpty => {
                f.write_str("the restriction names no Landlock grant or seccomp policy")
            }
            ConfigError::IdentityMapInvalid { reason } => {
                write!(f, "the identity map is invalid: {reason}")
            }
            // A configured delegate's refusal is the source, which `reason`
            // only renders; the bundled chain's reason collects one from each
            // delegate and has no single error to return.
            ConfigError::IdentityMapUnavailable {
                source: Some(_), ..
            } => f.write_str("no delegate can establish the requested identity map"),
            ConfigError::IdentityMapUnavailable {
                reason,
                source: None,
            } => write!(
                f,
                "no delegate can establish the requested identity map: {reason}"
            ),
            ConfigError::RunAsUnmapped { id, space } => {
                write!(
                    f,
                    "the run-as {space} {id} is not contained in the identity map"
                )
            }
            ConfigError::RunAsOutsideSingleMap {
                id,
                space,
                presented,
            } => write!(
                f,
                "the single-identity map holds one id, the caller, which the command sees as \
                 {space} {presented}, so the command cannot run as {space} {id}; present the \
                 caller as {space} {id} instead",
            ),
            ConfigError::PresentAsWithRangeMap => f.write_str(
                "a presented identity applies only to the single-identity map; under a range \
                 map, run the command as one of the map's own ids instead",
            ),
            ConfigError::PresentAsRoot { identity } => {
                match identity {
                    crate::PresentedIdentity::Own => {
                        f.write_str("the presented identity `own` is the caller's uid, 0")?
                    }
                    crate::PresentedIdentity::Ids { .. } => {
                        write!(f, "the presented identity {identity} has uid 0")?
                    }
                }
                f.write_str(
                    ", which is root inside the sandbox with every capability; present a \
                     non-root uid, or none for a root command",
                )
            }
            ConfigError::RunAsGroupsWithSingleMap => f.write_str(
                "run-as supplementary groups require a gid map wider than the caller's own gid; \
                 a gid map of that gid alone, the single-identity map's, denies setgroups",
            ),
            ConfigError::NestedUsernsNeedsProcfs => f.write_str(
                "the sandbox mounts no procfs the nested user namespace that locks its mount \
                 flags can establish its identity map through; mount one, or leave the \
                 managed profile's own in place. A range identity map inside a PID namespace \
                 of the sandbox's own needs a fresh procfs rather than a bind of the host's, \
                 which the sandbox's pids do not index; without a PID namespace it needs none, \
                 because its map is written from outside",
            ),
            ConfigError::SetidCapWithNonRootIdentity { capability } => write!(
                f,
                "keeping {capability} alongside a non-root run-as identity would let the \
                 command return to uid 0; drop the capability or run as root inside",
            ),
            ConfigError::OverlayTooManyLowers { count, max, target } => {
                write_overlay(f, target.as_deref())?;
                write!(
                    f,
                    " stacks {count} lowers, more than the {max} a launch can mount"
                )
            }
            ConfigError::OverlayLowerMissing { target } => {
                write_overlay(f, target.as_deref())?;
                f.write_str(" names no lower layer to mount over")
            }
            ConfigError::OverlayUpperMissing { target } => {
                write_overlay(f, target.as_deref())?;
                f.write_str(" names no upper layer for its writes")
            }
            ConfigError::OverlayDirUnusable { layer, path, .. } => {
                write!(f, "cannot use {path:?} as the overlay {layer} directory")
            }
            ConfigError::OverlayDirUnowned { layer, path } => write!(
                f,
                "cannot use {path:?} as the overlay {layer} directory: something is already there \
                 that is not a directory the calling user owns; the layer directories are created \
                 fresh, and adopting an entry another user could have planted would send the \
                 sandbox's writes wherever it pointed",
            ),
            ConfigError::OverlayLayersOverlap {
                layer,
                path,
                within,
                within_path,
            } => {
                match (path == within_path, layer == within) {
                    (true, true) => {
                        write!(f, "the overlay names {path:?} as two of its {layer}s")
                    }
                    (true, false) => write!(
                        f,
                        "the overlay names {path:?} as both its {within} and its {layer}",
                    ),
                    (false, _) => write!(
                        f,
                        "the overlay's {layer} {path:?} lies inside its {within} {within_path:?}",
                    ),
                }?;
                f.write_str("; an overlay's layers must be disjoint")
            }
            ConfigError::OverlayLayerIsRoot { layer, path } => write!(
                f,
                "cannot use {path:?} as the overlay {layer} directory: it names no directory \
                 inside a parent, and the {layer} is created in one",
            ),
            ConfigError::OverlayUnavailable { blocker } => {
                write!(f, "an overlay cannot be mounted: {blocker}")
            }
            ConfigError::RlimitInvalid {
                resource,
                soft,
                hard,
            } => write!(
                f,
                "the {resource} soft limit {soft} is above its hard limit {hard}",
            ),
            // Only a lookup that found nothing at the target says it is not
            // there; any other failure says no more than that it was not found.
            ConfigError::MountTargetMissing { target, source }
                if matches!(
                    source.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                write!(
                    f,
                    "the mount target {target:?} is not in the host's root, where a launch \
                     creates nothing (mount over a path that exists, or beneath a filesystem the \
                     sandbox mounts, such as a hidden directory or /tmp)",
                )
            }
            ConfigError::MountTargetMissing { target, .. } => write!(
                f,
                "the mount target {target:?} could not be looked up in the host's root, where a \
                 launch creates nothing",
            ),
            ConfigError::LandlockResolveUnixUnenforceable { abi } => match abi {
                Some(abi) => write!(
                    f,
                    "the unix-socket restriction needs Landlock ABI 9, and the kernel supports \
                     ABI {abi}"
                ),
                None => f.write_str(
                    "the unix-socket restriction needs Landlock, which the kernel does not offer",
                ),
            },
            ConfigError::ResolveUnixUnhandled { grant } => write!(
                f,
                "the Landlock grant {grant} allows only connecting to unix sockets, which nothing \
                 restricts unless the unix-socket restriction is on"
            ),
            // The hidden paths are read from the list the build hides, so the
            // message cannot name a list the root no longer has.
            ConfigError::RevealUnhidden { path } => {
                write!(
                    f,
                    "{path:?} is not a path the root hides by default, so revealing it is a \
                     mistake (the host's own root hides "
                )?;
                let hidden = HOST_ROOT_HIDDEN;
                for (at, hidden_path) in hidden.iter().enumerate() {
                    match at {
                        0 => {}
                        at if at + 1 == hidden.len() => f.write_str(", and ")?,
                        _ => f.write_str(", ")?,
                    }
                    f.write_str(hidden_path)?;
                }
                f.write_str(", and the host's own ")?;
                let replaced = HOST_ROOT_REPLACED;
                for (at, replaced_path) in replaced.iter().enumerate() {
                    match at {
                        0 => {}
                        at if at + 1 == replaced.len() => f.write_str(" or ")?,
                        _ => f.write_str(", ")?,
                    }
                    f.write_str(replaced_path)?;
                }
                f.write_str(" where the managed profile mounts none of its own)")
            }
            ConfigError::CgroupLimitInvalid { reason } => {
                write!(f, "the cgroup settings cannot be carried out: {reason}")
            }
            ConfigError::SeccompReportsDescriptorLimit { limit, needed } => write!(
                f,
                "the open-files soft limit {limit} leaves no room for the listener a seccomp \
                 policy's reports arrive on, which the launch opens under it; raise it to \
                 {needed} or more, or leave the reports off",
            ),
            ConfigError::NoexecWritableContradiction { setting } => {
                let leaves = match *setting {
                    "mount_filter" => {
                        "lets the command mount a filesystem of its own that runs them"
                    }
                    _ => "leaves a root that is writable and runs them",
                };
                write!(
                    f,
                    "noexec_writable keeps every mount the command can write from running programs, \
                     but {setting}(false) {leaves}; set {setting}(true) or drop noexec_writable",
                )
            }
            ConfigError::NoexecWritableRawMount { target, reason } => write!(
                f,
                "the raw mount at {target:?} would run what is written to it, which \
                 noexec_writable refuses: {reason}",
            ),
            ConfigError::NoexecWritableAliased {
                path,
                written_at,
                run_at,
            } => write!(
                f,
                "the command could write {path:?} at {written_at:?} and run it at {run_at:?}, which \
                 noexec_writable refuses; hide the second, or bind the first read-only",
            ),
            ConfigError::TooManyMounts { count, max } => write!(
                f,
                "{count} mounts, hides, read-only paths and links are named, and a sandbox \
                 takes {max} at most",
            ),
            ConfigError::MountTargetOwnProcess { target } => write!(
                f,
                "the mount target {target:?} runs through a procfs's self, which leads the \
                 sandbox's init to its own entry and the command to another; no mount covers \
                 the command's own entry",
            ),
            ConfigError::CgroupHierarchyInView { view, mount } => {
                f.write_str("the sandbox's command could leave its cgroup: ")?;
                match mount {
                    Some(mount) => write!(
                        f,
                        "{view:?} brings the cgroup v2 hierarchy mounted at {mount:?} into its \
                         view, the hierarchy is not mounted nsdelegate",
                    )?,
                    None => write!(
                        f,
                        "this process's mount table cannot be read, so {view:?} may bring an \
                         undelegated cgroup v2 hierarchy into its view",
                    )?,
                }
                f.write_str(
                    ", and nothing refuses clone3, which starts a process in any cgroup the \
                     command can name there; the curated seccomp policy answers clone3 with \
                     ENOSYS",
                )
            }
            ConfigError::RestrictionCgroupReachable { reach } => write!(
                f,
                "the restriction's command could lift its cgroup's limits or leave its cgroup: \
                 {reach}"
            ),
            ConfigError::SymlinkInHostRoot { path, target } => write!(
                f,
                "the host's root holds no symbolic link at {path:?} to {target:?}, and a launch \
                 makes nothing there (make the link beneath a filesystem the sandbox mounts, such \
                 as a hidden directory or /tmp)",
            ),
            ConfigError::OverlayWorkOnAnotherFilesystem { work, upper } => write!(
                f,
                "the overlay work directory {work:?} is on another filesystem than its upper \
                 {upper:?}; the overlay moves files between the two, so they share one",
            ),
            ConfigError::ResolvConfContradiction => f.write_str(
                "resolv_conf(false) declines the sandbox's resolv.conf, but nameservers names \
                 the servers for one; drop one of the two",
            ),
            ConfigError::TooManyNameservers { count, max } => write!(
                f,
                "{count} nameservers are named, and a resolv.conf is read for the first {max} alone",
            ),
            ConfigError::NameserverInvalid { nameserver, reason } => {
                write!(f, "cannot name {nameserver} as a nameserver: {reason}")
            }
            ConfigError::ResolverWaitWithoutNameservers => f.write_str(
                "resolver_wait sets how long the sandbox's resolver waits for the servers \
                 nameservers names, but it names none; name them, or drop the wait",
            ),
            ConfigError::HideMatchingInvalid { directory, reason } => write!(
                f,
                "cannot hide entries beneath {directory:?} by name: {reason}",
            ),
            ConfigError::HideMatchingUnread { directory, reason } => write!(
                f,
                "cannot tell which entries of {directory:?} to hide by name: {reason}; hide the \
                 whole of it first, or leave it out of the sandbox",
            ),
            ConfigError::HideMatchingTooMany { directory, max } => write!(
                f,
                "the names to hide beneath {directory:?} match more entries than fit among the \
                 {max} mounts, hides, read-only paths and links a sandbox takes; name fewer, or \
                 hide the directories that hold them",
            ),
            ConfigError::TmpfsSizeContradiction { setting, toggle } => write!(
                f,
                "{toggle}(false) declines the tmpfs {setting} gives a size; drop one of the two",
            ),
            ConfigError::TmpfsSizeInvalid {
                setting,
                size,
                reason,
            } => write!(
                f,
                "cannot hold a tmpfs to {size} bytes, as {setting} asks: {reason}"
            ),
            ConfigError::NestedUsernsProcfsReadOnly { target } => write!(
                f,
                "the procfs at {target:?} is read-only, and the nested user namespace that locks \
                 the sandbox's mount flags writes its identity map through it; keep one procfs \
                 writable, neither mounted read-only nor beneath a path made read-only",
            ),
        }
    }
}

impl std::error::Error for ConfigError {
    /// The failure underneath, for the refusals that have one: an OS failure
    /// for the five that resolve a host path, and a configured identity-map
    /// delegate's own error.
    ///
    /// Every other variant is a request the builder refused on its own terms —
    /// a contradiction, a missing field, a path that is not the shape it has to
    /// be — where nothing failed and there is nothing to return.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::RootfsUnusable { source, .. }
            | ConfigError::BindSourceUnusable { source, .. }
            | ConfigError::OverlayDirUnusable { source, .. }
            | ConfigError::MountTargetMissing { source, .. }
            | ConfigError::LandlockGrantUnresolved { source, .. } => Some(source),
            ConfigError::IdentityMapUnavailable {
                source: Some(source),
                ..
            } => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_command_name_is_told_about_path_lookup() {
        let err = ConfigError::CommandNotAbsolute {
            command: PathBuf::from("sh"),
            lookup_offered: true,
        };
        let message = err.to_string();
        assert!(
            message.contains("the command path \"sh\" is not absolute"),
            "{message}"
        );
        assert!(message.contains("enable path lookup"), "{message}");
    }

    #[test]
    fn a_bare_command_name_is_not_offered_path_lookup_a_builder_lacks() {
        // A restriction runs a host command and searches no `PATH`, so the
        // remedy a sandbox's builder offers would be one this builder has not.
        let err = ConfigError::CommandNotAbsolute {
            command: PathBuf::from("sh"),
            lookup_offered: false,
        };
        let message = err.to_string();
        assert!(
            message.contains("the command path \"sh\" is not absolute"),
            "{message}"
        );
        assert!(message.contains("never searches PATH"), "{message}");
        assert!(!message.contains("path lookup"), "{message}");
    }

    #[test]
    fn a_relative_command_path_is_not_told_about_path_lookup() {
        // Path lookup never searches a path containing a slash, so naming it
        // here would send the caller down a road that does not lead anywhere.
        for lookup_offered in [true, false] {
            let err = ConfigError::CommandNotAbsolute {
                command: PathBuf::from("./bin/sh"),
                lookup_offered,
            };
            let message = err.to_string();
            assert_eq!(message, "the command path \"./bin/sh\" is not absolute");
        }
    }

    /// A target the host's root lacks is said to be missing from it; a lookup
    /// that failed otherwise is not, since nothing says the target is absent.
    #[test]
    fn a_mount_target_is_called_missing_only_where_the_lookup_found_nothing() {
        let missing = |errno: i32| {
            ConfigError::MountTargetMissing {
                target: PathBuf::from("/srv/data"),
                source: io::Error::from_raw_os_error(errno),
            }
            .to_string()
        };
        // ENOENT and ENOTDIR.
        for errno in [2, 20] {
            assert!(
                missing(errno).contains("is not in the host's root"),
                "{}",
                missing(errno)
            );
        }
        // EACCES.
        let denied = missing(13);
        assert!(!denied.contains("is not in"), "{denied}");
        assert!(denied.contains("could not be looked up"), "{denied}");
    }

    #[test]
    fn a_reveal_of_an_unhidden_path_names_what_the_host_root_hides() {
        let message = ConfigError::RevealUnhidden {
            path: PathBuf::from("/srv"),
        }
        .to_string();
        assert!(
            message.ends_with(
                "(the host's own root hides /home, /root, /run, /var/run, and /var/tmp, and \
                 the host's own /proc, /dev or /tmp where the managed profile mounts none of \
                 its own)"
            ),
            "{message}"
        );
    }
}
