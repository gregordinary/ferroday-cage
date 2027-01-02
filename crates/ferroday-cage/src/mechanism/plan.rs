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

mod hardening;
mod mount;

pub use hardening::SockFilter;
#[cfg(feature = "hardening")]
pub(crate) use hardening::{
    HardeningPlan, LandlockNetRule, LandlockRule, ReportedFilter, SeccompReports,
};
pub(crate) use mount::{
    Arrival, FreshFs, FsParam, MS_REMOUNT, MountAction, MountDir, MountOp, MountProfile,
    TmpfsLimits, raw_mount_flags,
};

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::thread::UnshareFlags;

use crate::command::ComposedEnv;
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
    Bind {
        /// The canonical rootfs.
        rootfs: CString,
        /// Whether the root is made read-only once the profile is in place, and
        /// every mount its tree carries before that.
        read_only: bool,
    },
    /// An overlay mounted over the canonical rootfs, which is its read-only
    /// base lower, so writes land in a disposable upper. The path is opened
    /// anew as [`Bind`](Self::Bind)'s is.
    Overlay {
        /// The canonical rootfs the overlay is mounted over.
        base: CString,
        /// The overlay's frozen layers.
        overlay: OverlayPlan,
        /// Whether the overlay is made read-only once the profile is in place.
        read_only: bool,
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

/// A path the plan froze for a system call, as the caller's own code names one:
/// a host path as it stands, or a mount target relative to the sandbox's root.
///
/// `spec::sandbox_path` answers the absolute path inside the sandbox that such
/// a target names.
pub(crate) fn frozen_path(frozen: &CStr) -> &Path {
    crate::path::from_bytes(frozen.to_bytes())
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
    /// translates to the same kernel number. The command stage reads it too, to
    /// tell the limit on open files, which it sets after the others.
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
    pub(crate) env: ComposedEnv,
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
    /// Whether the command can use vsock, which the network filter refuses
    /// otherwise, under every network.
    pub(crate) allow_vsock: bool,
    /// The working directory inside the sandbox; `None` means `/`.
    pub(crate) workdir: Option<CString>,
    /// The mount profile, lowered into frozen ops the sandbox stage executes
    /// in order between binding the rootfs and pivoting into it.
    pub(crate) ops: MountProfile,
    /// Whether the command carries the mount filter: its profile rests on a
    /// name in a tree the command can write, or lets no writable mount run a
    /// program, and the caller left the filter on.
    ///
    /// Settled at build rather than read from [`ops`](Self::ops), which a
    /// further command's plan empties: what the sandbox's mounts rest on holds
    /// every command run in it.
    pub(crate) mount_filter: bool,
    /// Whether no mount the command can write runs a program: every bind and
    /// overlay of the profile that is not read-only is made `noexec`, and the
    /// command carries the mount filter and the memfd filter.
    ///
    /// Each op states the flag for the mount it makes. A further command's plan
    /// keeps this, though it holds no mounts.
    pub(crate) noexec_writable: bool,
    /// Caller-side labels parallel to `ops`, naming each mount in a setup
    /// error. Never touched by the sandbox stages.
    pub(crate) op_labels: Vec<String>,
    /// The builder setting each op came from, parallel to `ops`, which an
    /// explanation of a path names. Never touched by the sandbox stages.
    pub(crate) op_origins: Vec<crate::explain::Setting>,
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
    ///
    /// The stages ask it after the fork: it reads the plan and allocates
    /// nothing.
    pub(crate) fn own_process_group(&self, terminal: bool) -> bool {
        self.pid_namespace && !self.own_session && !terminal
    }

    /// Whether a launch of this plan sets the no-new-privileges flag on its
    /// command.
    ///
    /// Three places set it after the fork, each where the kernel requires it:
    /// the identity switch, for a run-as or a presented identity
    /// (`child::command::switch_identity`); the hardening layer, wherever the
    /// plan holds a control (`harden::apply_pre_switch`); and, for a
    /// restriction, the step before any filter installs
    /// (`child::keyring::admit_filter_install`). This states the three
    /// together, for a resolved-inputs record to read. A restriction is stated
    /// for itself, though its plan always holds a control, the capability
    /// drop: what the launch does is not left to rest on that.
    ///
    /// A command also inherits the flag from the thread that launches it,
    /// which is no part of the plan.
    pub(crate) fn sets_no_new_privileges(&self) -> bool {
        #[cfg(feature = "hardening")]
        let hardened =
            matches!(self.confinement, Confinement::Restriction) || !self.hardening.is_empty();
        #[cfg(not(feature = "hardening"))]
        let hardened = false;
        self.run_as.is_some() || self.present_as.is_some() || hardened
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
