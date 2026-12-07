//! The frozen launch plan: what the build marshals before a launch, so that
//! the processes forked for it prepare nothing themselves.
//!
//! [`LaunchPlan`] is the whole of it, and the types it is made of say how each
//! part of the sandbox is to be established: what confines the command
//! ([`Confinement`]), how the identity maps are written ([`IdentityPlan`],
//! [`NestedPlan`]), the root ([`RootPlan`], [`OverlayPlan`]), each standard
//! stream ([`StdioPlan`]), the resource limits, the identities the command runs
//! as and is presented as, and the mount targets the launch creates and removes
//! again ([`ManagedPlaceholders`]). [`JoinTarget`] names the running sandbox a
//! further command's launch joins.

use std::ffi::{CStr, CString, OsStr};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::RawMode;
use rustix::mount::{MountAttrFlags, MountFlags, MountPropagationFlags};
use rustix::thread::UnshareFlags;

use crate::idmap::{IdMapper, ResolvedMap};

/// What the launch stages build around the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Confinement {
    /// The container: namespaces, identity maps, the mount profile, and the
    /// pivot into the rootfs.
    Container,
    /// The restriction fallback: a plain child process on the host, confined
    /// by the hardening plan alone. No namespaces are created, and the
    /// namespace and mount fields of the plan are empty and unused.
    #[cfg(feature = "hardening")]
    Restriction,
}

/// How the launch establishes the sandbox's identity map.
///
/// The tier is a property of the plan, decided at build time: the map files
/// are write-once, so whichever party applies the map must apply all of it,
/// once.
#[derive(Debug, Clone)]
pub(crate) enum IdentityPlan {
    /// The single-identity map, written by stage A in process under the
    /// kernel's unprivileged one-id exception. No gate.
    Single,
    /// A range map, written from outside the new namespace by the resolved
    /// delegate while stage A blocks at the map gate.
    Ranged {
        /// The delegate that applies the map.
        mapper: Arc<dyn IdMapper>,
        /// The extents, resolved at build time.
        map: ResolvedMap,
    },
}

impl IdentityPlan {
    /// Whether this plan's map is written by a delegate through the map
    /// gate.
    pub(crate) fn is_ranged(&self) -> bool {
        matches!(self, IdentityPlan::Ranged { .. })
    }
}

/// How the command's nested user namespace gets its identity map, and the
/// procfs paths that way of getting it names.
///
/// The tier mirrors the sandbox's own: the single-identity map is one extent of
/// one id and the command writes it in process, and a range map is written from
/// outside the nested namespace by a delegate — here a delegate inside the
/// sandbox, because the party that writes it must be root of the namespace the
/// nested one is a child of.
///
/// Each variant carries the paths its own route needs and no others, so a
/// configuration that names none — a delegated map whose delegate is outside
/// the sandbox — records that rather than a path nothing opens.
#[derive(Debug, Clone)]
pub(crate) enum NestedMap {
    /// The command writes its own map, under the kernel's unprivileged one-id
    /// exception: `setgroups` is denied first, which is what permits the write.
    ///
    /// The files are reached after the pivot, through the procfs the mount
    /// profile establishes, by `self`, which every procfs resolves for its
    /// reader. A further command joining the sandbox reaches them the same way.
    SelfWritten {
        /// The procfs's path inside the sandbox, absolute.
        procfs: CString,
    },
    /// A delegate — the process that forked the command — writes the map while
    /// the command blocks at a gate. `setgroups` stays at `allow`, so the
    /// supplementary groups a run-as identity names still work.
    Delegated {
        /// The mount op whose procfs a delegate inside the sandbox writes the
        /// command's map files through, by the descriptor the setup keeps of
        /// the mount that op made.
        ///
        /// `None` where the sandbox has no PID namespace: the delegate is then
        /// the launch stage, which is outside and opens the host's `/proc`
        /// before the pivot, so the profile's own procfs is never consulted and
        /// a profile that mounts none still works.
        procfs_op: Option<usize>,
    },
}

/// The nested user namespace the command enters before the hardening layer,
/// composed and frozen at build time.
///
/// A read-only bind is established by the sandbox setup inside the user
/// namespace that setup created, and the kernel locks a mount's flags only when
/// it copies the mount tree *into* a new user namespace. Root of the namespace
/// that owns a mount may therefore remount it read-write — so the command, root
/// of its own namespace, could clear the very flag the bind was for. Entering a
/// nested user namespace has the kernel do the copy, and with it the locking:
/// past the entry no mount the command inherited can have a restriction lifted.
///
/// The map is the identity reflection of the sandbox's own (see
/// [`reflect_inside`](crate::idmap::reflect_inside)), so the command's view of
/// itself is unchanged one namespace deeper.
///
/// Present for every container; `None` for the restriction fallback, which
/// creates no user namespace to nest inside.
#[derive(Debug, Clone)]
pub(crate) struct NestedPlan {
    /// Who writes the map, and the procfs paths that route names.
    pub(crate) map: NestedMap,
    /// The `uid_map` content, formatted at build time.
    pub(crate) uid_lines: Vec<u8>,
    /// The `gid_map` content, formatted at build time.
    pub(crate) gid_lines: Vec<u8>,
}

/// The root a launch pivots into, as the build froze it.
#[derive(Debug, Clone)]
pub(crate) enum RootPlan {
    /// No root swap: a restriction's command runs against the host's own
    /// filesystem, and the sandbox stage that would use a root never runs.
    ///
    /// Only a restriction builds it, and restrictions come with the
    /// `hardening` feature; the readers of a plan match it in every build.
    #[cfg_attr(not(feature = "hardening"), expect(dead_code))]
    Host,
    /// The canonical rootfs, bound onto itself.
    ///
    /// The sandbox stage opens the path anew inside its own mount namespace,
    /// without following a link: a descriptor opened before `unshare` still
    /// references the original namespace's mounts, and a mount refuses sources
    /// and targets that are not attached in the caller's namespace.
    Bind(CString),
    /// An overlay mounted over the canonical rootfs, which is its read-only
    /// base lower, so writes land in a disposable upper. The path is opened
    /// anew as [`Bind`](Self::Bind)'s is.
    Overlay {
        /// The canonical rootfs the overlay is mounted over.
        base: CString,
        /// The overlay's frozen layers.
        overlay: OverlayPlan,
    },
    /// A tmpfs of the sandbox's own, holding only what the mount profile
    /// creates in it and made read-only once the profile is in place.
    Empty,
    /// The host's own mount tree, cloned inside the sandbox's mount namespace
    /// and read-only throughout. The launch creates nothing in it.
    HostReadOnly,
}

/// How an overlay-rooted cage's root is assembled.
///
/// The base is the read-only lower and the path the overlay is mounted over
/// both. Every layer is frozen as a canonical path, which the sandbox stage
/// opens without following a link and hands to the kernel as a descriptor;
/// see [`overlay::mount_overlay`].
///
/// [`overlay::mount_overlay`]: crate::mechanism::overlay::mount_overlay
#[derive(Debug, Clone)]
pub(crate) struct OverlayPlan {
    /// The lower layers, the base the overlay mounts over first.
    pub(crate) lower: Vec<CString>,
    /// The upper layer, where the sandbox's writes land.
    pub(crate) upper: CString,
    /// The work directory the overlay requires beside the upper.
    pub(crate) work: CString,
}

impl OverlayPlan {
    /// The lower layers as paths, base first.
    pub(crate) fn lower_paths(&self) -> Vec<PathBuf> {
        self.lower
            .iter()
            .map(|lower| frozen_path(lower).to_path_buf())
            .collect()
    }

    /// The upper layer as a path.
    pub(crate) fn upper_path(&self) -> &Path {
        frozen_path(&self.upper)
    }

    /// The work directory as a path.
    pub(crate) fn work_path(&self) -> &Path {
        frozen_path(&self.work)
    }
}

/// The host path a layer was frozen as.
fn frozen_path(layer: &CStr) -> &Path {
    Path::new(OsStr::from_bytes(layer.to_bytes()))
}

/// How the command stage wires one standard stream, frozen at build time.
///
/// The descriptor form holds the caller's descriptor for the plan's lifetime,
/// shared so a clonable plan can launch repeatedly against it.
#[derive(Debug, Clone, Default)]
pub(crate) enum StdioPlan {
    /// Leave the stream's descriptor as the launch inherited it.
    #[default]
    Inherit,
    /// Redirect the stream to `/dev/null`.
    Null,
    /// Redirect the stream to a caller-supplied descriptor.
    Fd(Arc<OwnedFd>),
}

impl StdioPlan {
    /// Lowers a public disposition into the plan's own form.
    pub(crate) fn of(stdio: &crate::Stdio) -> StdioPlan {
        match stdio {
            crate::Stdio::Inherit => StdioPlan::Inherit,
            crate::Stdio::Null => StdioPlan::Null,
            crate::Stdio::Fd(fd) => StdioPlan::Fd(Arc::clone(fd)),
        }
    }

    /// The caller's descriptor, for the one variant that names one.
    ///
    /// The launch keeps these through the descriptor sweep and wires them onto
    /// the command's standard streams; every other variant names no descriptor
    /// of the caller's.
    pub(crate) fn caller_fd(&self) -> Option<BorrowedFd<'_>> {
        match self {
            StdioPlan::Fd(fd) => Some(fd.as_fd()),
            StdioPlan::Inherit | StdioPlan::Null => None,
        }
    }

    /// Whether this disposition names a destination of its own, which a
    /// launch-time attachment — capture pipes — would contradict.
    ///
    /// [`Inherit`](Self::Inherit) states no destination, so it is not a
    /// contradiction: the launch is free to supply one.
    pub(crate) fn names_a_destination(&self) -> bool {
        !matches!(self, StdioPlan::Inherit)
    }
}

/// One frozen resource limit, in the kernel's own terms.
///
/// Validated and translated at build time, so the command stage only replays
/// a `prlimit64` per entry.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RlimitPlan {
    /// The resource as the caller named it.
    ///
    /// Carried beside the kernel's own, rather than recovered from it, so that
    /// [`ResolvedInputs`](crate::ResolvedInputs) reports the resource a
    /// provenance record is asked about instead of searching for one that
    /// translates to the same kernel number. It joins `op_labels`, `exec_label`
    /// and `rlimit_labels` as caller-side data the sandbox stages never read.
    pub(crate) resource: crate::Resource,
    /// The kernel resource the limit is applied against.
    pub(crate) kernel: rustix::process::Resource,
    /// The soft and hard values, with `None` meaning `RLIM_INFINITY`.
    pub(crate) limit: rustix::process::Rlimit,
}

/// The frozen non-root identity the command switches to before `execve`.
///
/// The ids are sandbox-inside ids, validated against the identity map at
/// build time, so the switch itself replays frozen values.
#[derive(Debug, Clone)]
pub(crate) struct RunAsPlan {
    /// The uid the command runs as.
    pub(crate) uid: rustix::thread::Uid,
    /// The gid the command runs as.
    pub(crate) gid: rustix::thread::Gid,
    /// The supplementary groups, set verbatim — an empty list clears the
    /// caller's inherited groups — or `None` where the gid map cannot carry a
    /// list and the inherited one stands.
    pub(crate) groups: Option<Vec<rustix::thread::Gid>>,
}

/// The identity the single-identity map presents the caller to the command as,
/// resolved at build time.
///
/// The presentation itself is the nested map's inside ids, which
/// [`NestedPlan`] already carries as formatted lines. This is what the rest of
/// the launch asks about it: whether to set no-new-privileges, and what a
/// resolved-inputs record reports.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PresentPlan {
    /// The uid the command sees the caller as.
    pub(crate) uid: u32,
    /// The gid the command sees the caller as.
    pub(crate) gid: u32,
}

/// The mount targets a launch has to create as empty files in the root, and the
/// writable layer each is created in.
///
/// A file bind needs its target to exist before anything can be mounted onto it,
/// so a root shipping none gets an empty file created. Left behind, that file is
/// content the root did not have — a resolver configuration, an empty binary —
/// which an export carries into whatever is made of the tree. The caller side
/// removes each one once the sandbox is gone instead: the sandbox owns what it
/// creates.
///
/// Only the targets the caller side can name are listed: one under an earlier
/// mount is created inside that mount rather than in a layer of the caller's,
/// and one the root already ships — an entry of any kind at the path — is not
/// the launch's to remove. The list is what a launch *may* create. Which of them
/// it did is what the setup reports as it creates each one, as a
/// [`CreatedTarget`]: a target another launch created first, on a root two
/// sandboxes share, is found rather than created, and is not this launch's.
///
/// An overlay mounted at a path is the one earlier mount whose targets the
/// caller side can name: what is created beneath it lands in its upper, a
/// directory of the caller's, as what an overlay root's launch creates lands in
/// the root's upper. Its targets are listed against that upper.
///
/// The paths are held layer-relative, with the layer named apart, so the removal
/// can resolve them the way the sandbox stage resolves its mount targets:
/// against a descriptor for the layer, with `RESOLVE_IN_ROOT`. Joined into
/// absolute host paths instead, a rootfs-internal symbolic link — which an
/// untrusted unpacked tree is entitled to contain — would resolve against the
/// *host's* root on this side of the fork, and the removal could land outside
/// the rootfs entirely.
///
/// Caller-side only, and never touched by the sandbox stages: inside the sandbox
/// each path is under its bind, where unlinking it is `EBUSY`.
///
/// [`CreatedTarget`]: crate::mechanism::protocol::CreatedTarget
#[derive(Debug, Clone, Default)]
pub(crate) struct ManagedPlaceholders {
    /// The targets, in the order of the ops that create them.
    pub(crate) targets: Vec<ManagedTarget>,
}

/// One mount target a launch may create in a writable layer of the caller's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManagedTarget {
    /// The root-relative file the creating op's
    /// [`create_file`](MountOp::create_file) names, by which a setup report
    /// is matched to it.
    pub(crate) file: PathBuf,
    /// The writable layer the launch creates it in: the rootfs itself, an
    /// overlay root's upper, or the upper of an overlay mounted at a path
    /// above it. Canonical, so a layer the caller named relatively does not
    /// re-resolve against whatever directory the process happens to be in when
    /// the handle drops.
    pub(crate) layer: PathBuf,
    /// The target, relative to [`layer`](Self::layer).
    pub(crate) path: PathBuf,
    /// Whether the layer, an overlay's upper, held a whiteout at the path
    /// before the launch, which the removal puts back.
    ///
    /// Creating the target over a whiteout replaces the whiteout, so removing
    /// the target alone would bring back the entry a lower layer holds there,
    /// which the upper had deleted.
    pub(crate) whiteout: bool,
}

#[cfg(test)]
impl ManagedPlaceholders {
    /// Whether the launch creates no mount target the caller side has to remove.
    pub(crate) fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    /// The one layer every target lands in, or the empty path where there are
    /// none.
    ///
    /// # Panics
    ///
    /// Where the targets land in more than one layer.
    pub(crate) fn layer(&self) -> PathBuf {
        let layer = self.targets.first().map(|target| target.layer.clone());
        assert!(
            self.targets
                .iter()
                .all(|target| Some(&target.layer) == layer.as_ref()),
            "the targets land in one layer: {self:?}"
        );
        layer.unwrap_or_default()
    }

    /// The targets' paths within their layers.
    pub(crate) fn paths(&self) -> Vec<PathBuf> {
        self.targets
            .iter()
            .map(|target| target.path.clone())
            .collect()
    }

    /// The targets' paths where a whiteout stood before the launch.
    pub(crate) fn whiteouts(&self) -> Vec<PathBuf> {
        self.targets
            .iter()
            .filter(|target| target.whiteout)
            .map(|target| target.path.clone())
            .collect()
    }
}

/// The frozen launch plan: everything the sandbox stages need, marshaled by
/// [`CageBuilder::build`] so that the post-fork windows perform no fallible
/// or allocating preparation of their own.
///
/// [`CageBuilder::build`]: crate::CageBuilder::build
#[derive(Debug, Clone)]
pub(crate) struct LaunchPlan {
    /// What the stages build around the command: the full container, or the
    /// restriction fallback's plain confined process.
    pub(crate) confinement: Confinement,
    /// How the sandbox's identity map is established; unused in a
    /// restriction, which creates no user namespace.
    pub(crate) identity: IdentityPlan,
    /// The nested user namespace the command enters before the hardening
    /// layer, which is what locks the flags of every mount it inherited.
    /// `None` in a restriction, which creates no namespace to nest inside.
    pub(crate) nested: Option<NestedPlan>,
    /// The identity the command switches to before `execve`; `None` leaves
    /// it running as root inside, or as its presented identity. Always `None`
    /// in a restriction.
    pub(crate) run_as: Option<RunAsPlan>,
    /// The identity the single-identity map presents the caller to the
    /// command as, when one is configured. Always `None` under a range map and
    /// in a restriction.
    pub(crate) present_as: Option<PresentPlan>,
    /// The command path, executed after the root swap in a container and
    /// against the host filesystem in a restriction. When
    /// [`program_search`](Self::program_search) is non-empty this is the bare
    /// command name, used as `argv[0]`, and the search list holds the paths to
    /// try.
    pub(crate) program: CString,
    /// Candidate absolute paths to `execve` in order, resolved from the
    /// sandbox's `PATH` when the caller opts into path lookup for a command
    /// with no slash. Empty for the ordinary case, where
    /// [`program`](Self::program) is executed directly.
    pub(crate) program_search: Vec<CString>,
    /// The command's arguments, excluding the conventional `argv[0]`.
    pub(crate) args: Vec<CString>,
    /// Whether the launch runs the command. `false` where the sandbox is
    /// started with no command of its own, by `Cage::start`: the init then
    /// sets the sandbox up, forks nothing, and holds it for further commands
    /// until it is ended. A cage built without a command carries `false`, and
    /// only starts.
    pub(crate) runs_command: bool,
    /// The command's complete environment, as frozen `NAME=value` entries.
    pub(crate) env: Vec<CString>,
    /// The root the sandbox stage pivots into, validated at build time.
    pub(crate) root: RootPlan,
    /// The namespaces the launch stage unshares into.
    pub(crate) unshare: UnshareFlags,
    /// Whether the sandbox gets its own PID namespace, and with it the
    /// library init and namespace-wide teardown.
    pub(crate) pid_namespace: bool,
    /// How the command's standard input is wired.
    pub(crate) stdin: StdioPlan,
    /// How the command's standard output is wired, when the launch captures
    /// nothing. A capturing launch supplies its own pipe, and a plan that names
    /// a destination of its own is refused against one.
    pub(crate) stdout: StdioPlan,
    /// How the command's standard error is wired, on the same terms as
    /// [`stdout`](Self::stdout).
    pub(crate) stderr: StdioPlan,
    /// Whether the launch stage starts a new session, so the sandbox has no
    /// controlling terminal.
    ///
    /// Derived from [`stdin`](Self::stdin) alone: it is the stream whose
    /// inheritance carries the caller's session with it. A command that
    /// inherits the caller's standard input has been handed the caller's
    /// terminal along with it and stays in the caller's session; one that does
    /// not inherit it gets a session of its own, in which `/dev/tty` names
    /// nothing and `TIOCSTI` is refused. That closes what is reached through
    /// the session; the output pair is closed by its own disposition. See
    /// [`Stdio`](crate::Stdio).
    pub(crate) own_session: bool,
    /// Whether the supervisor stops the sandbox when the control socket
    /// hangs up — the caller exited or dropped the last handle.
    pub(crate) stop_with_caller: bool,
    /// The hostname to set inside the UTS namespace, when configured.
    pub(crate) hostname: Option<CString>,
    /// Whether to bring up loopback in the isolated network namespace.
    pub(crate) configure_loopback: bool,
    /// The network posture the sandbox was built with.
    ///
    /// Carried rather than reconstructed from [`unshare`](Self::unshare) and
    /// [`configure_loopback`](Self::configure_loopback), which encode it
    /// between them: `resolved_inputs` reports it, and a record derived from
    /// two flags would go quietly wrong the first time a third posture did not
    /// map onto them. A restriction creates no network namespace, so it carries
    /// [`Network::Host`](crate::Network::Host) — the caller's, which is what it
    /// runs in.
    pub(crate) network: crate::Network,
    /// The working directory inside the sandbox; `None` means `/`.
    pub(crate) workdir: Option<CString>,
    /// The mount profile, lowered into frozen ops the sandbox stage executes
    /// in order between binding the rootfs and pivoting into it.
    pub(crate) ops: Vec<MountOp>,
    /// Caller-side labels parallel to `ops`, naming each mount in a setup
    /// error. Never touched by the sandbox stages.
    pub(crate) op_labels: Vec<String>,
    /// The mount targets the launch has to create as empty files, removed once
    /// the sandbox that needed them is gone.
    pub(crate) managed_placeholders: ManagedPlaceholders,
    /// The caller-side label naming the command in a failed exec step: the
    /// program path, or the bare name and the candidates a path lookup tried.
    /// Never touched by the sandbox stages.
    pub(crate) exec_label: String,
    /// The resource limits applied to the command process before the
    /// hardening layer, in a deterministic order.
    pub(crate) rlimits: Vec<RlimitPlan>,
    /// Caller-side labels parallel to `rlimits`, naming each limit in a setup
    /// error. Never touched by the sandbox stages.
    pub(crate) rlimit_labels: Vec<String>,
    /// The cgroup each launch creates for the sandbox, where one is asked for.
    /// The caller creates it before the fork; the launch stage only joins it,
    /// through a descriptor the context carries.
    pub(crate) cgroup: Option<crate::cgroup::CgroupPlan>,
    /// The cgroup limits a launch runs without: set, not required, and with no
    /// parent named. Caller-side, for the resolved inputs to report.
    pub(crate) cgroup_unapplied: Vec<crate::cgroup::CgroupLimit>,
    /// The frozen hardening plan applied in the command stage before exec.
    /// Present only with the `hardening` feature.
    #[cfg(feature = "hardening")]
    pub(crate) hardening: HardeningPlan,
}

impl LaunchPlan {
    /// Whether a launch of this plan gives the sandbox a process group of its
    /// own in the caller's session: a launch that keeps the caller's session,
    /// with a PID namespace. `terminal` is whether the launch is a terminal
    /// launch, which is a property of the launch rather than of the plan.
    ///
    /// A launch that does not keep the caller's session gets a session of its
    /// own, which is a process group of its own already: any standard input
    /// but [`Inherit`](StdioPlan::Inherit), and every terminal launch. Without a
    /// PID namespace the command shares the caller's PID space and can name
    /// the caller's processes directly, so a group of its own would bound
    /// nothing there; the hardening layer's `LandlockScope::Signal` is that
    /// reach's bound.
    pub(crate) fn own_process_group(&self, terminal: bool) -> bool {
        self.pid_namespace && !self.own_session && !terminal
    }
}

/// A single BPF instruction, the unit of a compiled seccomp program.
///
/// Layout-compatible with the kernel's `struct sock_filter`.
#[cfg_attr(
    feature = "hardening",
    doc = "A caller building a program with an external compiler passes a \
           `Vec<SockFilter>` through \
           [`SeccompPolicy::Program`](crate::SeccompPolicy::Program)."
)]
// Every build carries the type, since every sandbox with a network namespace
// of its own installs `seccomp::NetworkFilter`. Only the `hardening` feature
// exports it, and only there does a caller have a program to hand the crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct SockFilter {
    /// The instruction opcode.
    pub code: u16,
    /// Jump offset when the test is true.
    pub jt: u8,
    /// Jump offset when the test is false.
    pub jf: u8,
    /// The generic argument.
    pub k: u32,
}

// The kernel reads a program as an array of these, so a layout that drifts
// from `struct sock_filter` must fail the build rather than misissue every
// instruction of every filter.
const _: () = assert!(size_of::<SockFilter>() == 8);

/// One frozen Landlock grant: an absolute path and the kernel
/// `LANDLOCK_ACCESS_FS_*` bitmask allowed beneath it. The command stage masks
/// the access to the running kernel's ABI and opens the path, a sandbox's
/// after the pivot, without following a symbolic link.
#[cfg(feature = "hardening")]
#[derive(Debug, Clone)]
pub(crate) struct LandlockRule {
    /// The grant's target: a sandbox's absolute path, resolved inside the
    /// pivoted root, or a restriction's canonical host path, which the build
    /// froze.
    pub(crate) path: CString,
    /// The unmasked `LANDLOCK_ACCESS_FS_*` rights allowed beneath the path.
    pub(crate) access: u64,
}

/// One frozen Landlock network grant: a TCP port and the kernel
/// `LANDLOCK_ACCESS_NET_*` bitmask allowed on it. The command stage masks the
/// access to the running kernel's ABI. The port is host-order and fits a
/// `u16`, so the kernel's rejection of ports above 65535 cannot arise.
#[cfg(feature = "hardening")]
#[derive(Debug, Clone)]
pub(crate) struct LandlockNetRule {
    /// The TCP port the grant governs.
    pub(crate) port: u16,
    /// The unmasked `LANDLOCK_ACCESS_NET_*` rights allowed on the port.
    pub(crate) access: u64,
}

/// The frozen hardening plan: Landlock rules, a compiled seccomp program, and
/// the capability set to retain, all applied in the command stage between the
/// stdio wiring and `execve`. Every field is empty in a sandbox that requests
/// no hardening.
#[cfg(feature = "hardening")]
#[derive(Debug, Default, Clone)]
pub(crate) struct HardeningPlan {
    /// Landlock filesystem grants; an empty list means the ruleset governs no
    /// filesystem access.
    pub(crate) landlock: Vec<LandlockRule>,
    /// The `handled_access_fs` mask the ruleset governs, masked to the kernel
    /// ABI in the child: the ABI 5 set where a grant names a file right, and
    /// `RESOLVE_UNIX` where the unix-socket restriction applies. Zero when
    /// neither does. A ruleset is built when it is non-zero, grants or none,
    /// since the unix-socket restriction needs a domain as a scope does.
    pub(crate) landlock_handled: u64,
    /// Landlock network grants; an empty list means the ruleset governs no
    /// network access. A ruleset is built when either grant list is non-empty.
    pub(crate) landlock_net: Vec<LandlockNetRule>,
    /// The `handled_access_net` mask the ruleset governs — the full modeled
    /// set, masked to the kernel ABI in the child. Zero when no network grant
    /// applies.
    pub(crate) landlock_net_handled: u64,
    /// The `LANDLOCK_SCOPE_*` flags the ruleset scopes, masked to the kernel
    /// ABI in the child. Zero when no scope applies. A ruleset is built when it
    /// is non-zero even with no grant at all, since a scope needs a domain to
    /// confine its reach to. A scope the mask would drop where nothing else
    /// bounds its reach was refused at build, so the mask only ever narrows a
    /// scope a namespace stands behind.
    pub(crate) landlock_scoped: u64,
    /// Caller-side labels naming each Landlock rule in a setup error:
    /// [`landlock`](Self::landlock)'s grants first, then
    /// [`landlock_net`](Self::landlock_net)'s, in the order the command stage
    /// adds them. Never touched by the sandbox stages.
    pub(crate) landlock_labels: Vec<String>,
    /// The compiled seccomp program, installed verbatim when present. Where
    /// the refusals are reported, this is the notifying program, which holds
    /// each refused call for the listener.
    pub(crate) seccomp: Option<Vec<SockFilter>>,
    /// Where the seccomp program's refusals are reported: what the listener
    /// answers each held call by. The command stage installs the filter with a
    /// listener and hands it over on the listener channel, and the caller
    /// serves it.
    pub(crate) reported: Option<ReportedFilter>,
    /// The capability bits to retain across the drop; `None` leaves the
    /// namespaced capability set untouched.
    pub(crate) keep_caps: Option<u64>,
    /// Whether to lock `SECBIT_NO_SETUID_FIXUP` before the identity switch,
    /// so a kept capability set survives it. Set only when a non-root
    /// run-as identity is combined with a capability keep set.
    pub(crate) set_securebits: bool,
}

/// The receiving end of a seccomp filter's reports.
#[cfg(feature = "hardening")]
pub(crate) type SeccompReports = crate::reports::Reports<crate::hardening::SeccompReport>;

/// What the listener of a filter whose refusals are reported answers by: the
/// policy as compiled, before its refusals became notifications, and the audit
/// architecture its calls are made under.
#[cfg(feature = "hardening")]
#[derive(Debug, Clone)]
pub(crate) struct ReportedFilter {
    /// The policy as compiled, each refusal answered with its errno.
    pub(crate) answers: std::sync::Arc<[SockFilter]>,
    /// The audit architecture the filter is compiled for, the build's own.
    pub(crate) arch: u32,
}

#[cfg(feature = "hardening")]
impl HardeningPlan {
    /// Whether the command stage has any hardening to apply.
    ///
    /// `set_securebits` is included for completeness even though it never holds
    /// alone: it is set only alongside a capability keep set, so `keep_caps`
    /// already forces a non-empty plan. Checking it keeps the invariant
    /// enforced by the code rather than by that coupling.
    pub(crate) fn is_empty(&self) -> bool {
        self.landlock.is_empty()
            && self.landlock_net.is_empty()
            && self.landlock_scoped == 0
            && self.landlock_handled == 0
            && self.seccomp.is_none()
            && self.keep_caps.is_none()
            && !self.set_securebits
    }

    /// Checks that the plan's Landlock grants can be enforced on a kernel at
    /// `abi`, the probed Landlock ABI, or `None` where the LSM is absent.
    ///
    /// For the restriction fallback, whose only filesystem and network boundary
    /// is Landlock: when the plan requests a grant but this host's Landlock ABI
    /// (or the absence of the LSM) leaves that grant governing nothing — every
    /// right of it masked away, as a network grant is on a kernel below ABI 4 —
    /// the command would run unconfined for that access kind. Refuse at build
    /// time rather than silently drop the confinement.
    ///
    /// The check is per access kind: a filesystem grant that survives the ABI
    /// must not paper over a network grant the same ABI masks away, or a
    /// restriction configured to "apply these filesystem grants and connect only
    /// to port 443" would enforce the filesystem side while leaving the network
    /// unrestricted. A plan with no Landlock grant passes; a cage does not call
    /// this — for its filesystem grants and for an isolated-network cage the
    /// namespace isolation remains the boundary — but see
    /// [`ensure_sandbox_enforceable`](Self::ensure_sandbox_enforceable) for
    /// what a cage must check.
    pub(crate) fn ensure_landlock_enforceable(
        &self,
        abi: Option<i32>,
    ) -> Result<(), crate::error::ConfigError> {
        if self.landlock.is_empty() && self.landlock_net.is_empty() {
            return Ok(());
        }
        let unenforceable = match abi {
            None => true,
            Some(abi) => {
                crate::hardening::fs_grant_masked_away(self.landlock_handled, abi)
                    || crate::hardening::net_grant_masked_away(self.landlock_net_handled, abi)
            }
        };
        if unenforceable {
            return Err(crate::error::ConfigError::RestrictionLandlockUnenforceable { abi });
        }
        Ok(())
    }

    /// Checks that a sandbox's Landlock requests can be enforced wherever no
    /// namespace of the sandbox stands behind them, asking `landlock_abi` for
    /// the kernel's Landlock ABI only when there is such a request.
    ///
    /// `host_network` is a sandbox under [`Network::Host`](crate::Network::Host),
    /// which has no network namespace, and `host_pids` one without a PID
    /// namespace. Each leaves Landlock the only boundary on one reach:
    ///
    /// - Under host networking, a network grant bounds the command's TCP
    ///   sockets on the host network, so a kernel that masks it away (below
    ///   ABI 4, or without the LSM) is refused with
    ///   `HostNetworkLandlockUnenforceable`. So is
    ///   [`LandlockScope::AbstractUnixSocket`](crate::LandlockScope::AbstractUnixSocket),
    ///   the only bound on the host's abstract sockets. The grant governs no
    ///   other socket: the network filter refuses MPTCP and SMC, the two others
    ///   that reach a TCP service, and UDP and every other family stay the
    ///   host's.
    /// - Without a PID namespace,
    ///   [`LandlockScope::Signal`](crate::LandlockScope::Signal) is the only
    ///   bound on signalling the host's processes.
    ///
    /// A scope refused here is `LandlockScopeUnenforceable`, on a kernel below
    /// ABI 6 or without the LSM. Anything a namespace also bounds is additive
    /// hardening, so the command stage narrows it best-effort instead: the
    /// filesystem grants, behind the swapped root; a network grant or the
    /// socket scope in a network namespace of the sandbox's own; the signal
    /// scope in a PID namespace.
    ///
    /// A network namespace stops bounding a network grant once a network stack
    /// attaches to it, which the build cannot see. `NetStack::attach` asks
    /// [`net_grant_unenforced`](Self::net_grant_unenforced) for that case.
    pub(crate) fn ensure_sandbox_enforceable(
        &self,
        host_network: bool,
        host_pids: bool,
        landlock_abi: impl FnOnce() -> Option<i32>,
    ) -> Result<(), crate::error::ConfigError> {
        use crate::hardening::scope;

        let net_grant = host_network && !self.landlock_net.is_empty();
        let mut unbounded = 0;
        if host_network {
            unbounded |= scope::ABSTRACT_UNIX_SOCKET;
        }
        if host_pids {
            unbounded |= scope::SIGNAL;
        }
        let scoped = self.landlock_scoped & unbounded;
        if !net_grant && scoped == 0 {
            return Ok(());
        }

        let abi = landlock_abi();
        if net_grant && Self::net_grant_unenforced(self.landlock_net_handled, abi) {
            return Err(crate::error::ConfigError::HostNetworkLandlockUnenforceable { abi });
        }
        crate::hardening::ensure_scopes_enforceable(scoped, abi)
    }

    /// Whether a kernel at `abi` leaves a Landlock network grant whose handled
    /// mask is `net_handled` governing nothing: a kernel below ABI 4, which
    /// masks every network right away, or one without the LSM (`None`). A zero
    /// mask is no grant, and nothing is lost.
    ///
    /// The rule for every place a network grant is the only bound on a reach:
    /// a host-network sandbox at build
    /// ([`ensure_sandbox_enforceable`](Self::ensure_sandbox_enforceable)), and
    /// a sandbox a network stack attaches to, whose namespace the stack gives
    /// outbound TCP (`NetStack::attach`).
    pub(crate) fn net_grant_unenforced(net_handled: u64, abi: Option<i32>) -> bool {
        net_handled != 0
            && abi.is_none_or(|abi| crate::hardening::net_grant_masked_away(net_handled, abi))
    }
}

/// One frozen mount operation.
///
/// Every target path is a rootfs-relative `CString` the sandbox stage
/// resolves with `RESOLVE_IN_ROOT`, so rootfs-internal absolute symlinks
/// cannot escape into the host during the pre-pivot window: against the
/// new-root descriptor, or, beneath an earlier op's mount, against that mount's
/// descriptor, from the part of the path beneath that op's target. Which op
/// that is follows from the paths alone, as [`spec::covers`](crate::spec::covers)
/// answers it, which is how the build reads the profile too.
#[derive(Debug, Clone)]
pub(crate) struct MountOp {
    /// Mount-target directories to create first, outermost first. Existing
    /// entries are left alone.
    pub(crate) dirs: Vec<MountDir>,
    /// A rootfs-relative file to create (empty, mode 0644) as the target of
    /// a file bind. An entry the root already ships at that path is left
    /// exactly as it is, whatever kind it is.
    ///
    /// Unlike a mount point directory, it does not outlive the sandbox: the
    /// setup reports each one it creates, and the caller side removes it; see
    /// [`LaunchPlan::managed_placeholders`].
    pub(crate) create_file: Option<CString>,
    /// The mount action itself.
    pub(crate) action: MountAction,
}

/// One mount-target directory to create, and the mode to create it at.
///
/// A mount point the sandbox creates outlives the sandbox: it persists in the
/// rootfs directory on the host, and a provisioned tree carries it into
/// whatever is made of the tree afterwards. Its mode is therefore part of what
/// a launch contributes, and is stated here rather than left to the mount that
/// covers it — which hides the mode for as long as it is mounted.
#[derive(Debug, Clone)]
pub(crate) struct MountDir {
    /// The rootfs-relative directory to create it in; the empty string is the
    /// rootfs itself.
    pub(crate) parent: CString,
    /// The directory's own name.
    pub(crate) leaf: CString,
    /// The mode to create it at, applied exactly.
    pub(crate) mode: RawMode,
}

/// A filesystem instance the launch creates for the sandbox, as the mount API
/// takes one: the type `fsopen` opens a context for, the parameters `fsconfig`
/// sets on it, and the attributes `fsmount` gives the mount it makes.
///
/// The mount is made detached and attached onto its target's descriptor, so
/// nothing resolves a path to place it, and the launch holds a descriptor of
/// the mount itself; see `child::fresh_mount`. Each one the launch makes is a
/// constant: the managed profile's, the launch's own tmpfs, and the procfs a
/// probe mounts as a launch does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FreshFs {
    /// The filesystem type.
    pub(crate) fstype: &'static CStr,
    /// The parameters, in the order they are set.
    pub(crate) params: &'static [FsParam],
    /// The attributes of the mount.
    pub(crate) attributes: MountAttrFlags,
}

/// One parameter `fsconfig` sets on a filesystem context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FsParam {
    /// A flag, set with `FSCONFIG_SET_FLAG`.
    Flag(&'static CStr),
    /// A key and its value, set with `FSCONFIG_SET_STRING`.
    String(&'static CStr, &'static CStr),
}

impl FreshFs {
    /// The `MS_*` flags that give a mount these attributes, as a report of the
    /// mount states them.
    pub(crate) fn mount_flags(&self) -> MountFlags {
        [
            (MountAttrFlags::MOUNT_ATTR_RDONLY, MountFlags::RDONLY),
            (MountAttrFlags::MOUNT_ATTR_NOSUID, MountFlags::NOSUID),
            (MountAttrFlags::MOUNT_ATTR_NODEV, MountFlags::NODEV),
            (MountAttrFlags::MOUNT_ATTR_NOEXEC, MountFlags::NOEXEC),
            (MountAttrFlags::MOUNT_ATTR_NOATIME, MountFlags::NOATIME),
            (
                MountAttrFlags::MOUNT_ATTR_STRICTATIME,
                MountFlags::STRICTATIME,
            ),
            (
                MountAttrFlags::MOUNT_ATTR_NODIRATIME,
                MountFlags::NODIRATIME,
            ),
        ]
        .into_iter()
        .filter(|(attribute, _)| self.attributes.contains(*attribute))
        .fold(MountFlags::empty(), |flags, (_, flag)| flags | flag)
    }

    /// The parameters as the data string `mount(2)` takes, as a report of the
    /// mount states them: comma-separated, a flag by its name and a value as
    /// `key=value`.
    pub(crate) fn data(&self) -> String {
        let mut data = String::new();
        for param in self.params {
            if !data.is_empty() {
                data.push(',');
            }
            match param {
                FsParam::Flag(key) => data.push_str(&key.to_string_lossy()),
                FsParam::String(key, value) => {
                    data.push_str(&key.to_string_lossy());
                    data.push('=');
                    data.push_str(&value.to_string_lossy());
                }
            }
        }
        data
    }
}

/// The action a [`MountOp`] performs once its target exists.
#[derive(Debug, Clone)]
pub(crate) enum MountAction {
    /// Mount a tmpfs of the sandbox's own.
    Tmpfs {
        /// Rootfs-relative mount target.
        target: CString,
        /// The tmpfs.
        fs: FreshFs,
    },
    /// Mount a fresh procfs instance, presenting the sandbox's own PID
    /// namespace: [`FRESH_PROCFS`](crate::mechanism::procfs::FRESH_PROCFS),
    /// which the procfs probe mounts too.
    Procfs {
        /// Rootfs-relative mount target.
        target: CString,
    },
    /// Mount a fresh devpts instance.
    Devpts {
        /// Rootfs-relative mount target.
        target: CString,
        /// The devpts instance.
        fs: FreshFs,
    },
    /// Recursively bind a host path onto a rootfs target.
    Bind {
        /// Absolute host source path, canonicalized at build time and
        /// opened by the sandbox stage before the pivot, while the host view
        /// is still mounted, without following a link.
        source: CString,
        /// Rootfs-relative mount target.
        target: CString,
        /// Whether to remount the bind read-only.
        read_only: bool,
    },
    /// Perform a raw mount: everything but the target goes to the kernel
    /// verbatim.
    Raw {
        /// The mount source, as given; empty when none was.
        source: CString,
        /// Rootfs-relative mount target.
        target: CString,
        /// The filesystem type, as given; empty when none was.
        fstype: CString,
        /// The raw mount flags, as given.
        flags: MountFlags,
        /// The filesystem data string, as given; empty when none was.
        data: CString,
    },
    /// Create a symlink inside the rootfs.
    Symlink {
        /// Rootfs-relative directory holding the link.
        parent: CString,
        /// The link's name inside `parent`.
        leaf: CString,
        /// The link's content.
        content: CString,
    },
    /// Hide what is at a path: an empty tmpfs over a directory, made read-only
    /// once the profile is in place, or an empty read-only file over anything
    /// else. A path with nothing at it hides nothing, unless it is `required`.
    Hide {
        /// Rootfs-relative path to hide.
        target: CString,
        /// Whether the launch fails where it finds nothing at the path: the
        /// path lies inside a directory bound into the sandbox, which held an
        /// entry there at build.
        required: bool,
    },
    /// Place a read-only file of the launch's own, holding `contents`, over a
    /// file target: the `resolv.conf` naming a caller's nameservers.
    File {
        /// Rootfs-relative path of the file it covers, which must exist.
        target: CString,
        /// What the file holds.
        contents: Vec<u8>,
    },
    /// Bind the tree at a path onto itself, read-only, with every mount
    /// beneath it, and hold its name once the profile is in place.
    ReadOnly {
        /// Rootfs-relative path to make read-only.
        target: CString,
        /// The rootfs-relative directory the path's name is in, empty where
        /// that is the root: where the walk that holds the name starts.
        parent: CString,
    },
    /// Mount an overlay of host layers onto a rootfs target, through
    /// [`overlay::mount_overlay`] as the overlay root is mounted.
    ///
    /// [`overlay::mount_overlay`]: crate::mechanism::overlay::mount_overlay
    Overlay {
        /// The layers, each a canonical host path the stage opens before the
        /// pivot, without following a link.
        overlay: OverlayPlan,
        /// Rootfs-relative mount target.
        target: CString,
    },
}

/// What a [`MountAction`] brings to rest on its target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arrival {
    /// A filesystem instance of its own, which nothing outside the sandbox
    /// holds: a tmpfs, a procfs, a devpts, or a raw mount of a filesystem type.
    Fresh,
    /// A tree that already stood elsewhere, bound or moved onto the target:
    /// what is written under it lands wherever that tree lives.
    Tree,
    /// An overlay of trees that stand elsewhere: what is beneath the target is
    /// theirs, as under a [`Tree`](Self::Tree), and what is written there,
    /// a mount point the launch creates included, lands in the overlay's
    /// upper, a directory of the caller's.
    Overlay,
}

/// `MS_REMOUNT`. rustix keeps the flag to its own remount call, and a raw
/// mount carries the caller's bits verbatim.
pub(crate) const MS_REMOUNT: u32 = 0x20;
/// `MS_MOVE`, kept to rustix's own move call for the same reason.
const MS_MOVE: u32 = 0x2000;
/// `MS_MGC_VAL`, the magic number `mount(2)` once required in the high half of
/// its flags word.
const MS_MGC_VAL: u32 = 0xC0ED_0000;
/// `MS_MGC_MSK`, the half of the flags word the magic number occupies.
const MS_MGC_MSK: u32 = 0xFFFF_0000;

/// A raw mount's flags as `mount(2)` acts on them: the legacy magic number
/// discarded where the high half of the word is exactly that number.
///
/// The kernel's `path_mount` strips it before it reads a single flag, and the
/// magic's bits overlap `MS_PRIVATE` and `MS_SLAVE`. Read as given, a raw mount
/// carrying it looks like a propagation change while the kernel performs a
/// fresh mount, so every reading of a raw mount's flags goes through this.
pub(crate) fn raw_mount_flags(flags: MountFlags) -> u32 {
    let flags = flags.bits();
    if flags & MS_MGC_MSK == MS_MGC_VAL {
        flags & !MS_MGC_MSK
    } else {
        flags
    }
}

impl Arrival {
    /// What a raw mount carrying `flags` brings to rest on its target, or
    /// `None` where it brings none.
    ///
    /// Read the way `mount(2)` reads its flags, in the order the kernel tests
    /// them, after [`raw_mount_flags`] has discarded the legacy magic. A
    /// remount changes a mount already standing and brings none. `MS_BIND`
    /// binds a tree, whatever else is set. A propagation change brings none.
    /// `MS_MOVE` moves a mount standing elsewhere onto the target, and anything
    /// else mounts a fresh filesystem of the type named.
    pub(crate) fn of_raw(flags: MountFlags) -> Option<Arrival> {
        let propagation = (MountPropagationFlags::SHARED
            | MountPropagationFlags::PRIVATE
            | MountPropagationFlags::DOWNSTREAM
            | MountPropagationFlags::UNBINDABLE)
            .bits();
        let flags = raw_mount_flags(flags);
        if flags & MS_REMOUNT != 0 {
            None
        } else if flags & MountFlags::BIND.bits() != 0 {
            Some(Arrival::Tree)
        } else if flags & propagation != 0 {
            None
        } else if flags & MS_MOVE != 0 {
            Some(Arrival::Tree)
        } else {
            Some(Arrival::Fresh)
        }
    }
}

impl MountAction {
    /// The rootfs-relative path this action brings a mount to rest on, and
    /// what arrives there, or `None` for an action that brings none.
    ///
    /// A path under one of these is inside that mount once the action has run,
    /// not in the rootfs directory on the host, which is what decides whether
    /// a target the launch creates has a host path at all. It also decides
    /// what an earlier mount at the same place still shows. A raw action is
    /// read through [`Arrival::of_raw`].
    pub(crate) fn arrival(&self) -> Option<(&CStr, Arrival)> {
        match self {
            MountAction::Tmpfs { target, .. }
            | MountAction::Procfs { target }
            | MountAction::Devpts { target, .. }
            | MountAction::Hide { target, .. }
            | MountAction::File { target, .. } => Some((target, Arrival::Fresh)),
            MountAction::Bind { target, .. } | MountAction::ReadOnly { target, .. } => {
                Some((target, Arrival::Tree))
            }
            MountAction::Raw { target, flags, .. } => {
                Arrival::of_raw(*flags).map(|arrival| (target.as_c_str(), arrival))
            }
            MountAction::Overlay { target, .. } => Some((target, Arrival::Overlay)),
            MountAction::Symlink { .. } => None,
        }
    }

    /// The rootfs-relative path whose anchor the launch resolves this
    /// action's paths from: its target, or the directory a link is made in,
    /// empty at the root's top level.
    ///
    /// Every path an op names lies at or beneath it: the target, the
    /// directories made on the way to it, a file bind's target, and the
    /// directory a path made read-only has its name in.
    pub(crate) fn anchored_path(&self) -> &CStr {
        match self {
            MountAction::Symlink { parent, .. } => parent,
            MountAction::Tmpfs { target, .. }
            | MountAction::Procfs { target }
            | MountAction::Devpts { target, .. }
            | MountAction::Bind { target, .. }
            | MountAction::Raw { target, .. }
            | MountAction::Hide { target, .. }
            | MountAction::File { target, .. }
            | MountAction::ReadOnly { target, .. }
            | MountAction::Overlay { target, .. } => target,
        }
    }
}

/// The running sandbox a further command's launch joins.
#[derive(Clone, Copy)]
pub(crate) struct JoinTarget<'a> {
    /// A pidfd of the process holding the sandbox's namespaces: its init, or
    /// without a PID namespace the launch stage that supervises its first
    /// command from outside.
    pub(crate) holder: BorrowedFd<'a>,
    /// The holder's pid in the caller's PID namespace, which names its
    /// namespaces under `/proc` for a kernel that joins none through a pidfd.
    pub(crate) pid: u32,
}
