//! The build: a builder's configuration checked and lowered into the plan a
//! launch performs. The checks of a command (its program, environment, working
//! directory and resource limits) are made here for every way of running one.

use std::ffi::{CString, OsStr};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};
use rustix::thread::UnshareFlags;

use super::host_root::{HOST_ROOT_HIDDEN, HOST_ROOT_REPLACED, settle_host_root_targets};
use super::lowering::{
    Lowering, claims_resolv_conf, ensure_tmpfs_size, refuse_own_entry_targets, require_found_hides,
    rests_on_a_name,
};
use super::mount::{Hide, Mount};
use super::nested::build_nested_plan;
use super::network::Network;
use super::overlay::{
    CreatedDirs, Place, ProbedFilesystems, ResolvedOverlay, check_overlays_apart, create_overlay,
    resolve_overlay,
};
use super::target::sandbox_target;
use super::{Cage, CageBuilder};
use crate::command::{
    BASE_ENV, BASE_ENV_UNPRIVILEGED, CommandRequest, LoweredCommand, cstring, ensure_rlimits_hold,
    lower_rlimits, validate_workdir,
};
use crate::error::{ConfigError, Error};
use crate::idmap::{self, Identity, IdentityMap, PresentedIdentity};
#[cfg(feature = "hardening")]
use crate::mechanism::HardeningPlan;
use crate::mechanism::{
    Confinement, IdentityPlan, LaunchPlan, MountOp, MountProfile, PresentPlan, RootPlan, RunAsPlan,
    StdioPlan,
};
use crate::placeholder::created_file_targets;

/// The most nameservers a `resolv.conf` names that the C libraries read: glibc
/// and musl both stop at three (`MAXNS`).
const MAX_NAMESERVERS: usize = 3;

/// The most mounts, hides, paths made read-only and links a sandbox takes of
/// its caller.
///
/// The build places each against those before it, where they come to rest and
/// what each path leads to, and so does the launch, which can allocate nothing
/// to index them by. Both grow with the square of the count, and a profile
/// nothing vouches for chooses the count: in a debug build four thousand hides
/// took about a second to build and as long again to launch, and twice as many
/// took four times as long. A sandbox needs a few dozen.
pub(crate) const MAX_MOUNTS: usize = 4096;

/// The build: the configuration checked and frozen into a [`Cage`].
impl CageBuilder {
    /// Validates the configuration and freezes it into a [`Cage`].
    ///
    /// All fallible and allocating preparation happens here, in the calling
    /// process: the rootfs and bind sources are resolved, the mount profile
    /// is lowered into a frozen op list, and the command line and
    /// environment are marshaled into their final form. After `build`
    /// succeeds, what is left to refuse is how the cage is launched: a launch
    /// that runs its command where none was configured
    /// ([`ConfigError::CommandMissing`]), one that starts it without a command
    /// and without a PID namespace ([`ConfigError::StartWithoutPidNamespace`]),
    /// and one that attaches to a stream the configuration wires elsewhere
    /// ([`ConfigError::StreamAttachmentConflict`]).
    ///
    /// What the host holds is read as it stands now, and a cage launched later,
    /// or repeatedly, is launched on that reading. The host's
    /// `/etc/resolv.conf` is resolved here to the file it leads to, for one, so
    /// a host that points it elsewhere afterwards, as it can when it changes
    /// networks, has the sandbox reading the file it led to, or the launch
    /// failing where that file is gone. Build a long-lived cage anew to read
    /// the host again.
    ///
    /// An overlay root's upper and work directories are the one thing `build`
    /// creates on the host. It creates them once the rest of the configuration
    /// has been accepted, and removes what it created if the overlay is then
    /// refused, so a refused build leaves nothing behind.
    pub fn build(self) -> Result<Cage, Error> {
        // What the configuration says of itself, held to its own terms before
        // the host is read for any of it.
        self.check_contradictions()?;
        let rootfs = self.named_root()?;
        let command = self.lower_command()?;
        let (rlimits, rlimit_labels) = lower_rlimits(&self.rlimits)?;
        let cgroup = self.cgroup.plan()?;
        let cgroup_unapplied = self.cgroup.unapplied();
        let hostname = self
            .hostname
            .as_deref()
            .map(validate_hostname)
            .transpose()?;
        let workdir = self
            .workdir
            .as_deref()
            .map(validate_workdir)
            .transpose()?
            .flatten();
        let (unshare, configure_loopback) = self.namespaces();

        // What the host holds of it: the root, what the mounts are made from,
        // the identity map, and what this kernel enforces.
        let (canonical, held_root) = rootfs.map(canonical_rootfs).transpose()?.unzip();
        let mut lowering = self.lower_mounts()?;
        let SettledIdentity {
            identity,
            present_as,
            run_as,
        } = self.settle_identity()?;
        // The nested user namespace the command enters before it hardens, which
        // is what locks the flags of every mount the sandbox established. Its
        // map reflects the one resolved above, and the procfs it is written
        // through is the profile's, so both are settled here and the command
        // stage replays frozen bytes.
        let nested = build_nested_plan(&identity, present_as, &lowering.ops, self.pid_namespace)?;
        #[cfg(feature = "hardening")]
        let hardening = self.settle_hardening(present_as)?;
        #[cfg(feature = "hardening")]
        if hardening.reported.is_some() {
            let targets = lowering.ops.iter().filter(|op| op.create_file.is_some());
            let held = if self.pid_namespace {
                0
            } else {
                targets.count()
            };
            crate::command::ensure_listener_fits(&self.rlimits, held)?;
        }

        // What the build creates on the host, once everything else has been
        // accepted, and kept only once nothing is left to refuse.
        let (root_overlay, created) =
            self.create_overlays(canonical.as_deref(), &lowering.overlays)?;
        let root = self.plan_root(canonical.as_deref(), root_overlay)?;
        // Each hide by pattern becomes the hides it stands for, now that every
        // tree it looks into is known. That leaves where each of the profile's
        // paths leads, read once the whole profile is known and for everything
        // that follows from it: a target that runs through a procfs's `self` is
        // refused; a hide inside a
        // bound directory that leads to an entry now must find one at launch;
        // every mount target the launch has to create in a layer of the
        // caller's is taken away once the sandbox is gone, since a file the
        // sandbox creates only to mount over is not part of the root; a
        // directory the command can write through one mount and run programs of
        // through another is refused where no writable mount is to run one; and
        // a mount that rests on a name the command can change keeps the command
        // in its mount namespace.
        let as_caller = matches!(identity, IdentityPlan::Single);
        let landings = lowering.settle_matching(&root, held_root, self.mounts.len(), as_caller)?;
        refuse_own_entry_targets(&lowering.ops, &landings)?;
        require_found_hides(&mut lowering.ops, &landings);
        let managed_placeholders = created_file_targets(&lowering.ops, &landings);
        if self.noexec_writable
            && let Some(aliased) = landings.executable_alias(&lowering.ops)
        {
            return Err(aliased.into());
        }
        let mount_filter = self.get_mount_filter()
            && (self.noexec_writable || rests_on_a_name(&lowering.ops, &root, &landings));
        if cgroup.is_some() {
            ensure_cgroup_kept(
                mount_filter || self.clone3_never_runs(),
                || host_views(&root, &lowering.ops),
                crate::host::mount_table,
            )?;
        }
        created.keep();

        Ok(Cage {
            plan: Arc::new(LaunchPlan {
                confinement: Confinement::Container,
                identity,
                nested: Some(nested),
                run_as,
                present_as,
                runs_command: command.runs_command,
                program: command.program,
                program_search: command.program_search,
                args: command.args,
                env: command.env,
                root,
                unshare,
                pid_namespace: self.pid_namespace,
                // Lower each disposition into the plan's own form; the descriptor
                // variant carries the shared descriptor through unchanged.
                stdin: StdioPlan::of(&self.stdin),
                stdout: StdioPlan::of(&self.stdout),
                stderr: StdioPlan::of(&self.stderr),
                // The session follows standard input alone: it is the stream
                // whose inheritance carries the caller's session with it.
                own_session: self.stdin.takes_own_session(),
                stop_with_caller: self.stop_with_caller.unwrap_or(false),
                hostname,
                configure_loopback,
                network: self.network,
                allow_vsock: self.get_allow_vsock(),
                workdir,
                ops: MountProfile::of(lowering.ops),
                mount_filter,
                noexec_writable: self.noexec_writable,
                op_labels: lowering.labels,
                managed_placeholders,
                exec_label: command.exec_label,
                rlimits,
                rlimit_labels,
                cgroup,
                cgroup_unapplied,
                #[cfg(feature = "hardening")]
                hardening,
            }),
            stated_tie: self.stop_with_caller,
        })
    }

    /// Refuses a configuration that contradicts itself, reading nothing from
    /// the host: a managed mount asked for with the profile declined, and
    /// nameservers with no `resolv.conf` to go in, more of them than are read,
    /// or one that names no server, a wait for none, a tmpfs's size with no
    /// tmpfs or that is no size, writable mounts that run no program beside a
    /// setting that leaves one that does, and more mounts than a sandbox takes.
    fn check_contradictions(&self) -> Result<(), ConfigError> {
        // Opting out of the managed mounts while explicitly asking for one of
        // them is a contradiction. Refuse it rather than let either side win
        // quietly: a consumer that wrote both wants something the sandbox
        // cannot deliver, and silently dropping one of the two would hand back
        // a sandbox that differs from the one described.
        if self.managed_mounts == Some(false) {
            for (toggle, name) in [
                (self.mount_proc, "mount_proc"),
                (self.mount_dev, "mount_dev"),
                (self.mount_tmp, "mount_tmp"),
                (self.resolv_conf, "resolv_conf"),
                (
                    (!self.nameservers.is_empty()).then_some(true),
                    "nameservers",
                ),
                (self.tmp_size.map(|_| true), "tmp_size"),
                (self.shm_size.map(|_| true), "shm_size"),
            ] {
                if toggle == Some(true) {
                    return Err(ConfigError::ManagedMountsContradiction { toggle: name });
                }
            }
        }
        // The same contradiction one switch down: the managed `resolv.conf`
        // declined, and the servers for it named.
        if self.resolv_conf == Some(false) && !self.nameservers.is_empty() {
            return Err(ConfigError::ResolvConfContradiction);
        }
        // A size for a tmpfs the profile does not mount, or one that would not
        // hold it.
        for (size, setting, mounted, toggle) in [
            (self.tmp_size, "tmp_size", self.mount_tmp, "mount_tmp"),
            (self.shm_size, "shm_size", self.mount_dev, "mount_dev"),
        ] {
            let Some(size) = size else { continue };
            if mounted == Some(false) {
                return Err(ConfigError::TmpfsSizeContradiction { setting, toggle });
            }
            ensure_tmpfs_size(setting, size)?;
        }
        // A root the command can write runs what it writes there, and without the
        // mount filter it mounts a filesystem that does. Only a root the
        // configuration names is writable; the others are read-only as they are.
        if self.noexec_writable {
            let writable_root =
                (self.rootfs.is_some() || self.overlay.is_some()) && !self.read_only_rootfs;
            for (left_open, setting) in [
                (writable_root, "read_only_rootfs"),
                (self.mount_filter == Some(false), "mount_filter"),
            ] {
                if left_open {
                    return Err(ConfigError::NoexecWritableContradiction { setting });
                }
            }
        }
        if self.mounts.len() > MAX_MOUNTS {
            return Err(ConfigError::TooManyMounts {
                count: self.mounts.len(),
                max: MAX_MOUNTS,
            });
        }
        if self.nameservers.len() > MAX_NAMESERVERS {
            return Err(ConfigError::TooManyNameservers {
                count: self.nameservers.len(),
                max: MAX_NAMESERVERS,
            });
        }
        if let Some(&nameserver) = self.nameservers.iter().find(|ns| ns.is_unspecified()) {
            return Err(ConfigError::NameserverInvalid {
                nameserver,
                reason: "the unspecified address names no server",
            });
        }
        // The wait is a line of the file that names the servers. A file of the
        // caller's in its place is theirs to write one in.
        if self.resolver_wait.is_some()
            && self.nameservers.is_empty()
            && !self.mounts.iter().any(claims_resolv_conf)
        {
            return Err(ConfigError::ResolverWaitWithoutNameservers);
        }
        Ok(())
    }

    /// The host directory the root is made from: a plain rootfs, or the first
    /// lower of an overlay, the base the overlay mounts over. `None` for an
    /// empty root and for the host's own, which have no host path of the
    /// caller's.
    fn named_root(&self) -> Result<Option<&Path>, ConfigError> {
        // Exactly one root is in force: a plain rootfs, an overlay whose first
        // lower is the base the overlay mounts over, or an empty root, which
        // has no host path at all. The builder's setters keep them exclusive,
        // but a deserialized profile can carry several keys; taking one would
        // silently discard the others' configuration, so a profile that names
        // two is refused.
        let named = [
            self.rootfs.is_some(),
            self.overlay.is_some(),
            self.empty_rootfs,
            self.host_rootfs,
        ];
        if named.into_iter().filter(|&named| named).count() > 1 {
            return Err(ConfigError::RootContradiction);
        }
        match (&self.rootfs, &self.overlay) {
            (Some(rootfs), _) => Ok(Some(rootfs)),
            (None, Some(overlay)) => match overlay.lower.first() {
                Some(base) => Ok(Some(base)),
                None => Err(ConfigError::OverlayLowerMissing { target: None }),
            },
            (None, None) if self.empty_rootfs || self.host_rootfs => Ok(None),
            (None, None) => Err(ConfigError::RootfsMissing),
        }
    }

    /// Lowers the command: the program and the candidates a bare name is
    /// executed through, the environment over the base its identity starts
    /// from, the label a failed exec reports, and the arguments, by the one
    /// lowering every way of running a command goes through.
    fn lower_command(&self) -> Result<LoweredCommand, Error> {
        // With the base opted out of, the caller's pairs are the whole
        // environment; the library contributes nothing, in this release or a
        // later one. A command that runs as another identity than uid 0 gets
        // no `HOME`: a presented identity is never uid 0, and a run-as one is
        // where it names another uid.
        let runs_as_root = self.present_as.is_none()
            && self
                .run_as
                .as_ref()
                .is_none_or(|identity| identity.uid == 0);
        let base_env: &[(&str, &str)] = match (self.get_base_env(), runs_as_root) {
            (false, _) => &[],
            (true, true) => &BASE_ENV,
            (true, false) => &BASE_ENV_UNPRIVILEGED,
        };
        // A cage built without a command is a sandbox to start, with
        // `Cage::start`, and to run further commands in, and a launch that runs
        // the cage's own command refuses it then. A command given empty is no
        // command, and is refused here as one.
        CommandRequest {
            command: self.command.as_deref(),
            path_lookup: Some(self.path_lookup),
            args: &self.args,
            base_env,
            env: &self.env,
        }
        .lower_optional()
    }

    /// The namespaces the sandbox unshares, and whether the launch configures
    /// the loopback interface of a network namespace of its own.
    fn namespaces(&self) -> (UnshareFlags, bool) {
        let mut unshare = UnshareFlags::NEWUSER
            | UnshareFlags::NEWNS
            | UnshareFlags::NEWUTS
            | UnshareFlags::NEWIPC
            | UnshareFlags::NEWCGROUP;
        if self.pid_namespace {
            unshare |= UnshareFlags::NEWPID;
        }
        let configure_loopback = match self.network {
            Network::Isolated => {
                unshare |= UnshareFlags::NEWNET;
                true
            }
            Network::None => {
                unshare |= UnshareFlags::NEWNET;
                false
            }
            Network::Host => false,
        };
        (unshare, configure_loopback)
    }

    /// Lowers the mount profile into the ops a launch performs, in the order
    /// it performs them: the managed profile, the host root's hides, the
    /// caller's mounts and the managed `resolv.conf`, with every overlay
    /// mounted at a path resolved and none created. The host is read for what
    /// a mount is made from.
    fn lower_mounts(&self) -> Result<Lowering, Error> {
        // The managed profile resolved to plain booleans through the accessors
        // that report it: each is the caller's explicit choice or the
        // documented default, and none survives opting out of the profile as a
        // whole. The `resolv.conf` bind also folds in the caller's own claim on
        // the target: a mount of theirs at it, or a tree of theirs over it,
        // replaces the bind.
        let mount_proc = self.get_mount_proc();
        let mount_dev = self.get_mount_dev();
        let mount_tmp = self.get_mount_tmp();
        let resolv_conf = self.get_resolv_conf();

        // The managed profile, each mount resolved through `managed` so that
        // opting out of the profile as a whole suppresses every one of them —
        // including any added to this list in a later release.
        let mut lowering = Lowering::new(self.noexec_writable);
        if mount_proc {
            if self.pid_namespace {
                lowering.push_proc_fresh()?;
            } else {
                lowering.push_proc_bind()?;
            }
        }
        if mount_dev {
            lowering.push_dev(self.shm_size)?;
        }
        if mount_tmp {
            lowering.push_tmp(self.tmp_size)?;
        }
        self.hide_host_root_defaults(&mut lowering, [mount_proc, mount_dev, mount_tmp])?;
        // The caller's mounts in declaration order, every kind in one pass.
        // The managed profile above goes first because it establishes the tree
        // these land in; among the caller's own, the order is theirs.
        for mount in &self.mounts {
            match mount {
                Mount::Bind(bind) => lowering.push_bind(bind)?,
                Mount::Raw(raw) => lowering.push_raw(raw)?,
                Mount::Symlink(symlink) => lowering.push_symlink(symlink)?,
                Mount::Hide(hide) => lowering.push_hide(hide)?,
                Mount::ReadOnly(read_only) => lowering.push_read_only(read_only)?,
                Mount::Overlay(overlay) => lowering.push_overlay(overlay)?,
                Mount::HideMatching(matching) => lowering.push_hide_matching(matching)?,
            }
        }
        // The managed `resolv.conf`, which `resolv_conf` above already
        // withholds where the caller mounted something of their own at that
        // target, or a tree of their own over it. Theirs was pushed by the loop
        // above and this would land on top of it, which takes back the "among
        // the caller's own, the order is theirs" rule for the one mount they
        // were most deliberate about. A caller who mounts it has replaced the
        // managed one as surely as `resolv_conf(false)` declines it. It is
        // pushed before the host root's targets are settled, so a file placed
        // beneath a hidden path is created in that path's tmpfs.
        if resolv_conf {
            if !self.nameservers.is_empty() {
                lowering.push_nameservers(
                    &self.nameservers,
                    self.resolver_wait,
                    self.host_rootfs,
                    &self.mounts,
                )?;
            } else if matches!(self.network, Network::Host) && !self.host_rootfs {
                lowering.push_resolv_conf()?;
            }
        }
        // The host's own root is read-only and the launch creates nothing in
        // it, so every target outside a filesystem the sandbox mounts must
        // already be there.
        if self.host_rootfs {
            settle_host_root_targets(&mut lowering.ops)?;
        }
        Ok(lowering)
    }

    /// Hides what the host's own root hides by default, and refuses a path
    /// taken back from nothing. `replaced` is whether the managed profile
    /// mounts each of [`HOST_ROOT_REPLACED`].
    fn hide_host_root_defaults(
        &self,
        lowering: &mut Lowering,
        replaced: [bool; 3],
    ) -> Result<(), Error> {
        // The host root's default hides, part of the managed profile, less the
        // ones the caller took back. A path taken back from nothing is refused
        // rather than ignored: it is most likely a misspelling of one that is
        // hidden. Each of `/proc`, `/dev` and `/tmp` the profile mounts nothing
        // of the sandbox's own at is hidden with them, or the host's would show
        // through the read-only clone.
        let hidden_by_default = HOST_ROOT_HIDDEN
            .iter()
            .chain(
                HOST_ROOT_REPLACED
                    .iter()
                    .zip(replaced)
                    .filter(|(_, mounted)| !mounted)
                    .map(|(hidden, _)| hidden),
            )
            .map(|hidden| Ok((*hidden, sandbox_target(Path::new(hidden))?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let mut revealed = Vec::with_capacity(self.reveal.len());
        for path in &self.reveal {
            let target = sandbox_target(path).ok().filter(|target| {
                self.host_rootfs && hidden_by_default.iter().any(|(_, hidden)| hidden == target)
            });
            match target {
                Some(target) => revealed.push(target),
                None => return Err(ConfigError::RevealUnhidden { path: path.clone() }.into()),
            }
        }
        if self.host_rootfs && self.get_managed_mounts() {
            for (hidden, target) in &hidden_by_default {
                if !revealed.contains(target) {
                    lowering.push_hide(&Hide::new(hidden))?;
                }
            }
        }
        Ok(())
    }

    /// Settles who the command is: the presented identity, the identity map,
    /// resolved through its delegate, and the run-as identity under it, with a
    /// resource limit the command's host user is exempt from refused.
    fn settle_identity(&self) -> Result<SettledIdentity, Error> {
        // The presented identity: the single-identity map's one id as the
        // command will see it. A range map refuses one before its delegate is
        // consulted, since a range map has ids of its own to run as.
        let present_as = match (self.present_as, &self.identity_map) {
            (None, _) => None,
            (Some(presented), IdentityMap::Single) => Some(validate_present_as(presented)?),
            (Some(_), _) => return Err(ConfigError::PresentAsWithRangeMap.into()),
        };

        // The identity plan: validate the requested map, resolve a range
        // request through the delegate seam, and validate the run-as
        // identity against the ranges that result — so an identity the map
        // cannot represent is a configuration error here, not a launch
        // failure.
        let identity = match &self.identity_map {
            IdentityMap::Single => IdentityPlan::Single,
            request => {
                // A configured delegate is the whole chain: its refusal is
                // final. Without one, the bundled delegates are tried in turn.
                let (mapper, map) = idmap::resolve_delegate(request, self.id_mapper.as_ref())?;
                IdentityPlan::Ranged { mapper, map }
            }
        };
        let run_as = self
            .run_as
            .as_ref()
            .map(|identity_request| validate_run_as(identity_request, &identity, present_as))
            .transpose()?;
        let inside_uid = self
            .run_as
            .as_ref()
            .map(|identity| identity.uid)
            .or(present_as.map(|presented| presented.uid))
            .unwrap_or(0);
        if let Some(host_uid) = command_host_uid(&identity, inside_uid) {
            ensure_rlimits_hold(&self.rlimits, host_uid)?;
        }
        Ok(SettledIdentity {
            identity,
            present_as,
            run_as,
        })
    }

    /// Lowers the hardening request and holds it to what the sandbox and this
    /// kernel enforce, through [`settle_sandbox`](crate::hardening::settle_sandbox).
    /// `present_as` is the presented identity the build settled.
    #[cfg(feature = "hardening")]
    fn settle_hardening(
        &self,
        present_as: Option<PresentPlan>,
    ) -> Result<HardeningPlan, ConfigError> {
        // Whether the command switches from root inside to a non-root id.
        // A presented identity is never root inside, and a run-as identity
        // under one is the identity the command already holds, so there is
        // no switch for the securebits to carry capabilities across and no
        // mapped uid 0 for a kept set-id capability to return to.
        let switches_from_root =
            present_as.is_none() && matches!(&self.run_as, Some(identity) if identity.uid != 0);
        crate::hardening::settle_sandbox(
            &self.hardening,
            &crate::hardening::Sandbox {
                host_rootfs: self.host_rootfs,
                host_network: matches!(self.network, Network::Host),
                host_pids: !self.pid_namespace,
                switches_from_root,
            },
            crate::mechanism::probe_landlock_abi,
        )
    }

    /// Whether the sandbox's seccomp policy lets no call of `clone3` run. A
    /// build without the `hardening` feature has no policy, which lets every
    /// call run.
    fn clone3_never_runs(&self) -> bool {
        #[cfg(feature = "hardening")]
        return crate::cgroup::clone3_never_runs(self.hardening.seccomp());
        #[cfg(not(feature = "hardening"))]
        return false;
    }

    /// Resolves the root's overlay, holds every overlay the sandbox mounts
    /// apart from the others, and creates the upper and work directory of
    /// each, returning the root's overlay and what was created.
    ///
    /// `canonical` is the root as the host resolves it, and `mounted` the
    /// overlays mounted at a path. What was created is removed again unless the
    /// caller [keeps](CreatedDirs::keep) it, so a refusal here, or of anything
    /// the build checks after, leaves the host as it was.
    fn create_overlays(
        &self,
        canonical: Option<&Path>,
        mounted: &[ResolvedOverlay],
    ) -> Result<(Option<ResolvedOverlay>, CreatedDirs), Error> {
        // Every overlay the sandbox mounts, its root among them, resolved, held
        // apart from each other, and its upper and work directory created. This
        // is the one step that creates anything on the host, so it runs once
        // every other part of the configuration has been accepted: a build
        // refused for any other reason leaves no layer directory behind, and
        // one refused here removes what it created. A host that cannot
        // establish an unprivileged overlay is refused now, before any launch,
        // by a probe that mounts one in a child of its own.
        // An overlay root's `canonical` is the base lower the overlay mounts
        // over, and any further lowers are resolved beside it.
        let root_overlay = match (canonical, &self.overlay) {
            (Some(canonical), Some(overlay)) => {
                Some(resolve_overlay(Place::Root(canonical), overlay)?)
            }
            _ => None,
        };
        let overlays: Vec<&ResolvedOverlay> = root_overlay.iter().chain(mounted).collect();
        check_overlays_apart(&overlays)?;
        let mut created = CreatedDirs::default();
        let mut probed = ProbedFilesystems::default();
        if let Some(overlay) = root_overlay.as_ref().filter(|_| self.overlay_probed) {
            probed.assume(overlay);
        }
        for overlay in &overlays {
            create_overlay(overlay, &mut created, &mut probed)?;
        }
        Ok((root_overlay, created))
    }

    /// The root a launch pivots into. `canonical` is the root as the host
    /// resolves it, and `overlay` the root's overlay. An empty root is the
    /// sandbox's own, and the host's has no path of the caller's.
    fn plan_root(
        &self,
        canonical: Option<&Path>,
        overlay: Option<ResolvedOverlay>,
    ) -> Result<RootPlan, Error> {
        Ok(match (canonical, overlay) {
            (None, _) if self.host_rootfs => RootPlan::HostReadOnly,
            (None, _) => RootPlan::Empty,
            (Some(canonical), None) => RootPlan::Bind {
                rootfs: cstring(canonical.as_os_str())?,
                read_only: self.read_only_rootfs,
            },
            (Some(canonical), Some(overlay)) => RootPlan::Overlay {
                base: cstring(canonical.as_os_str())?,
                overlay: overlay.plan,
                read_only: self.read_only_rootfs,
            },
        })
    }
}

/// Who a sandbox's command is, as [`CageBuilder::build`] settles it.
struct SettledIdentity {
    /// The identity map of the sandbox's user namespace.
    identity: IdentityPlan,
    /// The identity the single-identity map presents its one id as.
    present_as: Option<PresentPlan>,
    /// The identity the command switches to before it executes.
    run_as: Option<RunAsPlan>,
}

/// Resolves a presented identity and checks it, through [`present_plan`].
fn validate_present_as(presented: PresentedIdentity) -> Result<PresentPlan, Error> {
    let (uid, gid) = presented.resolve();
    present_plan(presented, uid, gid)
}

/// Checks the ids `presented` resolved to, and freezes them.
///
/// The ids become the inside ids of the command's nested map, and the kernel
/// refuses the id `(u32)-1` in any map, so it is refused here, as the
/// identity-map error it would otherwise surface as at launch. A uid of 0 is
/// refused too, with [`ConfigError::PresentAsRoot`]: the nested map would then
/// read `0 0 1`, and the command would be root inside with every capability
/// across its `execve`.
fn present_plan(presented: PresentedIdentity, uid: u32, gid: u32) -> Result<PresentPlan, Error> {
    for (id, space) in [(uid, "uid"), (gid, "gid")] {
        if id == u32::MAX {
            return Err(ConfigError::IdentityMapInvalid {
                reason: format!("the presented {space} {id} is one no identity map can carry"),
            }
            .into());
        }
    }
    if uid == 0 {
        return Err(ConfigError::PresentAsRoot {
            identity: presented,
        }
        .into());
    }
    Ok(PresentPlan { uid, gid })
}

/// Validates a run-as identity against the identity plan and freezes it.
///
/// Every id must be contained in the map the command will see. Under the
/// single-identity map that is one id, the caller, as uid and gid 0 or as the
/// presented identity, so a run-as identity there names the identity the
/// command already holds. Supplementary groups require a gid map wider than the
/// caller's own gid. The
/// single-identity map's gid map is that gid alone, and is established by
/// denying `setgroups`, so no group list can ever be set inside it. A range
/// map whose gid list is that one extent is held to the same rule, since the
/// shadow helpers deny `setgroups` when they write it; see
/// [`idmap::is_own_gid_alone`]. Under either, the plan carries no group list,
/// and the command keeps the one it inherited.
fn validate_run_as(
    identity: &Identity,
    plan: &IdentityPlan,
    present_as: Option<PresentPlan>,
) -> Result<RunAsPlan, Error> {
    let unmapped =
        |id: u32, space: &'static str| Error::from(ConfigError::RunAsUnmapped { id, space });
    let settable = match plan {
        IdentityPlan::Single => {
            let (uid, gid) = present_as.map_or((0, 0), |presented| (presented.uid, presented.gid));
            let outside = |id: u32, space: &'static str, presented: u32| {
                Error::from(ConfigError::RunAsOutsideSingleMap {
                    id,
                    space,
                    presented,
                })
            };
            if identity.uid != uid {
                return Err(outside(identity.uid, "uid", uid));
            }
            if identity.gid != gid {
                return Err(outside(identity.gid, "gid", gid));
            }
            false
        }
        IdentityPlan::Ranged { map, .. } => {
            if !idmap::maps_inside_id(map.uid(), identity.uid) {
                return Err(unmapped(identity.uid, "uid"));
            }
            if !idmap::maps_inside_id(map.gid(), identity.gid) {
                return Err(unmapped(identity.gid, "gid"));
            }
            for &group in &identity.groups {
                if !idmap::maps_inside_id(map.gid(), group) {
                    return Err(unmapped(group, "supplementary group"));
                }
            }
            !idmap::is_own_gid_alone(map.gid())
        }
    };
    if !settable && !identity.groups.is_empty() {
        return Err(ConfigError::RunAsGroupsWithSingleMap.into());
    }
    // `from_raw_unchecked` is the safe constructor without the debug assert
    // against the sentinel -1; the kernel rejects unusable ids at the
    // switch, and the map validation above has already bounded these.
    Ok(RunAsPlan {
        uid: rustix::thread::Uid::from_raw_unchecked(identity.uid),
        gid: rustix::thread::Gid::from_raw_unchecked(identity.gid),
        groups: settable.then(|| {
            identity
                .groups
                .iter()
                .map(|&group| rustix::thread::Gid::from_raw_unchecked(group))
                .collect()
        }),
    })
}

/// Validates a hostname: non-empty, at most 64 bytes, no NUL.
fn validate_hostname(name: &OsStr) -> Result<CString, Error> {
    let invalid = || {
        Error::from(ConfigError::HostnameInvalid {
            name: name.to_os_string(),
        })
    };
    if name.is_empty() || name.len() > 64 {
        return Err(invalid());
    }
    CString::new(name.as_bytes()).map_err(|_| invalid())
}

/// A host path whose tree a sandbox shows its command.
#[derive(Debug, PartialEq, Eq)]
struct HostView {
    /// The path as the sandbox names it.
    named: PathBuf,
    /// The path with no link on it, or `None` where it cannot be resolved now.
    resolved: Option<PathBuf>,
}

/// The host paths whose trees a sandbox of `root` and `ops` shows its command:
/// the host's own root, a rootfs bound onto itself, and the source of every
/// bind, a raw mount's that binds or moves a tree among them. Every bind brings
/// the mounts beneath its source, and a raw one may. An overlay's layers bring
/// none, since the kernel reads a layer as a directory and not as the mounts
/// beneath it.
///
/// A raw mount's source goes to the kernel as it was given, which follows it
/// through links and `..`, so it is resolved here for what it names. The others
/// were resolved when the build took them.
fn host_views(root: &RootPlan, ops: &[MountOp]) -> Vec<HostView> {
    use crate::mechanism::{Arrival, MountAction};

    let path = |bytes: &std::ffi::CStr| PathBuf::from(OsStr::from_bytes(bytes.to_bytes()));
    let settled = |path: PathBuf| HostView {
        named: path.clone(),
        resolved: Some(path),
    };
    let root = match root {
        RootPlan::HostReadOnly => Some(PathBuf::from("/")),
        RootPlan::Bind { rootfs, .. } => Some(path(rootfs)),
        RootPlan::Host | RootPlan::Overlay { .. } | RootPlan::Empty => None,
    };
    let binds = ops.iter().filter_map(|op| match &op.action {
        MountAction::Bind { source, .. } => Some(settled(path(source))),
        MountAction::Raw { source, flags, .. }
            if Arrival::of_raw(*flags) == Some(Arrival::Tree) =>
        {
            let named = path(source);
            Some(HostView {
                resolved: std::fs::canonicalize(&named).ok(),
                named,
            })
        }
        _ => None,
    });
    root.map(settled).into_iter().chain(binds).collect()
}

/// Refuses a sandbox with a cgroup whose command could leave the cgroup
/// through `views`, the host paths whose trees it shows: one that reaches a
/// mount of the cgroup v2 hierarchy in `mountinfo`, a `/proc/self/mountinfo`
/// table, where the hierarchy is not mounted `nsdelegate`, unless
/// `clone3_refused`, which a seccomp policy that lets no call of `clone3` run
/// makes so. [`ConfigError::CgroupHierarchyInView`] says why each condition is
/// the one that matters.
///
/// The views and the table are each read once they decide something, since a
/// view costs a resolution and the table can hold thousands of mounts.
///
/// A table that cannot be read leaves every view in doubt, and the first one
/// is named. A view that cannot be resolved is one that may reach the first
/// mount by the launch.
fn ensure_cgroup_kept(
    clone3_refused: bool,
    views: impl FnOnce() -> Vec<HostView>,
    mountinfo: impl FnOnce() -> Option<Vec<u8>>,
) -> Result<(), ConfigError> {
    if clone3_refused {
        return Ok(());
    }
    let views = views();
    let Some(first) = views.first() else {
        return Ok(());
    };
    let Some(mountinfo) = mountinfo() else {
        return Err(ConfigError::CgroupHierarchyInView {
            view: first.named.clone(),
            mount: None,
        });
    };
    let mounts: Vec<_> = crate::host::cgroup2_mounts(&mountinfo).collect();
    if mounts.iter().any(|mount| mount.has_option(b"nsdelegate")) {
        return Ok(());
    }
    let points: Vec<PathBuf> = mounts.into_iter().map(|mount| mount.mount_point).collect();
    for view in &views {
        let reached = match &view.resolved {
            Some(resolved) => crate::cgroup::hierarchy_reached(resolved, &points),
            None => points.first(),
        };
        if let Some(mount) = reached {
            return Err(ConfigError::CgroupHierarchyInView {
                view: view.named.clone(),
                mount: Some(mount.clone()),
            });
        }
    }
    Ok(())
}

/// Resolves a configured rootfs to the canonical directory a launch roots on,
/// and proves it can be opened as one, so a missing or unusable rootfs is a
/// typed configuration error at build rather than a launch failure. The
/// directory is returned open with its path, for the build to read through.
///
/// The host's root is refused by its path and as the directory it is: a bind
/// mount of `/` at another path resolves to that path, and is `/`'s own inode
/// on `/`'s own device. A host's root reached as some other filesystem, as a
/// container may show its host's at a path of its own, is a directory like any
/// other here.
///
/// The launch resolves the canonical path again inside the new mount
/// namespace, where a descriptor opened here could not anchor the mounts.
fn canonical_rootfs(rootfs: &Path) -> Result<(PathBuf, OwnedFd), Error> {
    let unusable = |source: std::io::Error| ConfigError::RootfsUnusable {
        path: rootfs.to_path_buf(),
        source,
    };
    let canonical = std::fs::canonicalize(rootfs).map_err(unusable)?;
    if canonical.parent().is_none() {
        return Err(ConfigError::RootfsIsHostRoot.into());
    }
    let held = rustix::fs::open(
        &canonical,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| unusable(errno.into()))?;
    let stat = rustix::fs::fstat(&held).map_err(|errno| unusable(errno.into()))?;
    let root = rustix::fs::stat("/").map_err(|errno| unusable(errno.into()))?;
    if (stat.st_dev, stat.st_ino) == (root.st_dev, root.st_ino) {
        return Err(ConfigError::RootfsIsHostRoot.into());
    }
    Ok((canonical, held))
}

/// The host uid the command of a cage whose identity plan is `identity` runs
/// as, where `inside` is its uid inside: the caller's effective uid, which the
/// single-identity map maps its one id to, or the host id a range map's extent
/// gives it.
///
/// The single map's answer ignores `inside` rather than reading it through
/// [`idmap::outside_id`]: there `inside` is root or a presented uid, which the
/// command's nested map sends to the single map's one id, so the command is the
/// caller on the host whichever it is.
fn command_host_uid(identity: &IdentityPlan, inside: u32) -> Option<u32> {
    match identity {
        IdentityPlan::Single => Some(rustix::process::geteuid().as_raw()),
        IdentityPlan::Ranged { map, .. } => idmap::outside_id(map.uid(), inside),
    }
}

#[cfg(test)]
mod tests;
