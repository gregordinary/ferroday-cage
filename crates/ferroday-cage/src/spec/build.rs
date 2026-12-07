//! The build: a builder's configuration checked and lowered into the plan a
//! launch performs. The checks of a command (its program, environment, working
//! directory and resource limits) are made here for every way of running one.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustix::fs::{Mode, OFlags};
use rustix::thread::UnshareFlags;

use super::host_root::{HOST_ROOT_HIDDEN, HOST_ROOT_REPLACED, settle_host_root_targets};
use super::lowering::{Lowering, require_found_hides, rests_on_a_name};
use super::mount::{Hide, Mount};
use super::nested::build_nested_plan;
use super::network::Network;
use super::overlay::{
    CreatedDirs, ResolvedOverlay, check_overlays_apart, create_overlay, resolve_overlay,
};
use super::stdio::Stdio;
use super::target::sandbox_target;
use super::{Cage, CageBuilder, cstring, embedded_nul};
use crate::cgroup::{CgroupLimit, CgroupPlan};
use crate::error::{ConfigError, Error};
use crate::idmap::{self, Identity, IdentityMap, PresentedIdentity};
use crate::limits::{Limit, Resource};
#[cfg(feature = "hardening")]
use crate::mechanism::HardeningPlan;
use crate::mechanism::{
    Confinement, IdentityPlan, LaunchPlan, ManagedPlaceholders, MountOp, PresentPlan, RlimitPlan,
    RootPlan, RunAsPlan, StdioPlan,
};
use crate::path;
use crate::placeholder::{RootLayers, created_file_targets};

/// The deterministic base `PATH`, shared by the cage's and the restriction's
/// base environments.
pub(crate) const BASE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The base environment a sandboxed command starts with, where it runs as
/// uid 0 of its namespace.
///
/// Deterministic: nothing is read from the host. Caller-supplied variables
/// are added on top and override these on collision. `HOME` is `/root`,
/// root's home. A command running as another identity starts from
/// [`BASE_ENV_UNPRIVILEGED`] instead.
const BASE_ENV: [(&str, &str); 2] = [("PATH", BASE_PATH), ("HOME", "/root")];

/// The base environment of a command running as an identity other than uid 0:
/// a [presented identity](CageBuilder::present_as), or a non-root
/// [run-as identity](CageBuilder::run_as).
///
/// It carries no `HOME`. The library cannot know where that identity's home is
/// in the sandbox, and contributes nothing rather than something wrong: a
/// program that needs one falls back to its passwd entry, and the caller sets
/// `HOME` where it knows better. `USER` and `LOGNAME` are the caller's to set
/// for every identity.
const BASE_ENV_UNPRIVILEGED: [(&str, &str); 1] = [("PATH", BASE_PATH)];

/// The most nameservers a `resolv.conf` names that the C libraries read: glibc
/// and musl both stop at three (`MAXNS`).
const MAX_NAMESERVERS: usize = 3;

/// The build: the configuration checked and frozen into a [`Cage`].
impl CageBuilder {
    /// Validates the configuration and freezes it into a [`Cage`].
    ///
    /// All fallible and allocating preparation happens here, in the calling
    /// process: the rootfs and bind sources are resolved, the mount profile
    /// is lowered into a frozen op list, and the command line and
    /// environment are marshaled into their final form. After `build`
    /// succeeds, launching performs no work that can fail for configuration
    /// reasons.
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
        let canonical = rootfs.map(canonical_rootfs).transpose()?;
        let lowering = self.lower_mounts()?;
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

        // What the build creates on the host, once everything else has been
        // accepted, and kept only once nothing is left to refuse.
        let (root_overlay, created) =
            self.create_overlays(canonical.as_deref(), &lowering.overlays)?;
        let (root, managed_placeholders) =
            self.plan_root(canonical.as_deref(), root_overlay, &lowering.ops)?;
        let mount_filter = self.get_mount_filter() && rests_on_a_name(&lowering.ops, &root);
        created.keep();

        Ok(Cage {
            plan: Arc::new(LaunchPlan {
                confinement: Confinement::Container,
                identity,
                nested: Some(nested),
                run_as,
                present_as,
                runs_command: command.program.is_some(),
                program: command.program.unwrap_or_default(),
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
                own_session: !matches!(self.stdin, Stdio::Inherit),
                stop_with_caller: self.stop_with_caller.unwrap_or(false),
                hostname,
                configure_loopback,
                network: self.network,
                workdir,
                ops: lowering.ops,
                mount_filter,
                op_labels: lowering.labels,
                managed_placeholders,
                exec_label: command.exec_label,
                rlimits: command.rlimits,
                rlimit_labels: command.rlimit_labels,
                cgroup: command.cgroup,
                cgroup_unapplied: command.cgroup_unapplied,
                #[cfg(feature = "hardening")]
                hardening,
            }),
            stated_tie: self.stop_with_caller,
        })
    }

    /// Refuses a configuration that contradicts itself, reading nothing from
    /// the host: a managed mount asked for with the profile declined, and
    /// nameservers with no `resolv.conf` to go in, more of them than are read,
    /// or one that names no server.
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
                None => Err(ConfigError::OverlayLowerMissing),
            },
            (None, None) if self.empty_rootfs || self.host_rootfs => Ok(None),
            (None, None) => Err(ConfigError::RootfsMissing),
        }
    }

    /// Lowers the command and what it runs with: the program and the
    /// candidates a bare name is executed through, the environment, the label
    /// a failed exec reports, the resource limits, the cgroup and the
    /// arguments, each checked in that order.
    fn lower_command(&self) -> Result<LoweredCommand, Error> {
        // A cage built without a command is a sandbox to start, with
        // `Cage::start`, and to run further commands in, and a launch that runs
        // the cage's own command refuses it then. A command given empty is no
        // command, and is refused here as one.
        let command = self
            .command
            .clone()
            .map(|command| validate_command(Some(command), Some(self.path_lookup)))
            .transpose()?;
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
        let base: &[(&str, &str)] = match (self.get_base_env(), runs_as_root) {
            (false, _) => &[],
            (true, true) => &BASE_ENV,
            (true, false) => &BASE_ENV_UNPRIVILEGED,
        };
        // Composed before the search below, so a NUL in `PATH` is reported
        // against the value that carries it rather than a candidate built
        // from it.
        let env = compose_env(base, &self.env)?;
        let program_search = match &command {
            Some(command) => lookup_candidates(command, &env)?,
            None => Vec::new(),
        };
        // The label a failed exec step reports. `ENOENT` from `execve` means
        // either "no such binary" or "no such ELF interpreter", so naming the
        // command — and, for a path lookup, every candidate that was tried —
        // is what makes the report actionable.
        let exec_label = command
            .as_ref()
            .map(|command| exec_label(&command.path, &program_search))
            .unwrap_or_default();
        let (rlimits, rlimit_labels) = lower_rlimits(&self.rlimits)?;
        let cgroup = self.cgroup.plan()?;
        let cgroup_unapplied = self.cgroup.unapplied();
        let args = self
            .args
            .iter()
            .map(|arg| cstring(arg))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(LoweredCommand {
            program: command.map(|command| command.program),
            program_search,
            exec_label,
            args,
            env,
            rlimits,
            rlimit_labels,
            cgroup,
            cgroup_unapplied,
        })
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
        let mut lowering = Lowering::default();
        if mount_proc {
            if self.pid_namespace {
                lowering.push_proc_fresh()?;
            } else {
                lowering.push_proc_bind()?;
            }
        }
        if mount_dev {
            lowering.push_dev()?;
        }
        if mount_tmp {
            lowering.push_tmp()?;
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
                lowering.push_nameservers(&self.nameservers, self.host_rootfs, &self.mounts)?;
            } else if matches!(self.network, Network::Host) && !self.host_rootfs {
                lowering.push_resolv_conf()?;
            }
        }
        // A hide inside a bound directory that holds an entry at its path now
        // must find one at launch.
        require_found_hides(&mut lowering.ops);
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
    /// kernel enforce, so the command stage only replays frozen data.
    /// `present_as` is the presented identity the build settled.
    #[cfg(feature = "hardening")]
    fn settle_hardening(&self, present_as: Option<PresentPlan>) -> Result<HardeningPlan, Error> {
        // The host's own root restricts unix sockets unless the caller
        // says otherwise: it leaves the host's sockets connectable through
        // the read-only tree wherever no hide covers them.
        let mut hardening = self.hardening.lower(self.host_rootfs)?;
        // Whether the command switches from root inside to a non-root id.
        // A presented identity is never root inside, and a run-as identity
        // under one is the identity the command already holds, so there is
        // no switch for the securebits to carry capabilities across and no
        // mapped uid 0 for a kept set-id capability to return to.
        let switches_from_root =
            present_as.is_none() && matches!(&self.run_as, Some(identity) if identity.uid != 0);
        // A kept set-id capability would let a non-root command return
        // to the mapped uid 0 under the securebits below; refuse the
        // combination rather than ship an identity that is not a
        // boundary.
        if let Some(keep) = hardening.keep_caps
            && switches_from_root
        {
            use rustix::thread::CapabilitySet;
            for (capability, name) in [
                (CapabilitySet::SETUID, "CAP_SETUID"),
                (CapabilitySet::SETGID, "CAP_SETGID"),
                (CapabilitySet::SETPCAP, "CAP_SETPCAP"),
            ] {
                if keep & capability.bits() != 0 {
                    return Err(
                        ConfigError::SetidCapWithNonRootIdentity { capability: name }.into(),
                    );
                }
            }
        }
        // The securebits that carry a kept capability set across the
        // identity switch. An explicitly empty keep set needs them too:
        // its bounding-set narrowing runs after the switch, which would
        // otherwise have cleared the CAP_SETPCAP it requires.
        hardening.set_securebits = switches_from_root && hardening.keep_caps.is_some();
        // Where no namespace of the sandbox stands behind a reach (the host
        // network under host networking, the host's processes without a
        // PID namespace), a Landlock request is that reach's only boundary.
        // Refuse a build whose request this kernel cannot enforce rather
        // than run without it, the posture the restriction fallback takes
        // for its Landlock-only confinement. The ABI is probed only when
        // such a request exists.
        hardening.ensure_sandbox_enforceable(
            matches!(self.network, Network::Host),
            !self.pid_namespace,
            crate::mechanism::probe_landlock_abi,
        )?;
        // The unix-socket restriction is refused where the caller asked
        // for it and the kernel cannot enforce it, and dropped where it is
        // the host root's default.
        crate::hardening::settle_resolve_unix(
            &mut hardening,
            self.hardening.resolve_unix() == Some(true),
            crate::mechanism::probe_landlock_abi,
        )?;
        Ok(hardening)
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
        // establish an unprivileged overlay is refused now, before any fork.
        // An overlay root's `canonical` is the base lower the overlay mounts
        // over, and any further lowers are resolved beside it.
        let root_overlay = match (canonical, &self.overlay) {
            (Some(canonical), Some(overlay)) => Some(resolve_overlay(Some(canonical), overlay)?),
            _ => None,
        };
        let overlays: Vec<&ResolvedOverlay> = root_overlay.iter().chain(mounted).collect();
        check_overlays_apart(&overlays)?;
        let mut created = CreatedDirs::default();
        for overlay in &overlays {
            create_overlay(overlay, &mut created)?;
        }
        Ok((root_overlay, created))
    }

    /// The root a launch pivots into, with the mount targets the launch
    /// creates in a layer of the caller's. `canonical` is the root as the host
    /// resolves it, `overlay` the root's overlay, and `ops` the lowered mounts.
    fn plan_root(
        &self,
        canonical: Option<&Path>,
        overlay: Option<ResolvedOverlay>,
        ops: &[MountOp],
    ) -> Result<(RootPlan, ManagedPlaceholders), Error> {
        // The root, with every mount target the launch has to create in a
        // layer of the caller's as an empty file, as the host path it comes to
        // rest at. A file the sandbox creates only to mount over is not part of
        // the root, so the caller side takes it away once the sandbox is gone.
        // Writes land in the root filesystem itself for a plain root, in the
        // upper for an overlay root, whose pivoted root is the merged view, and
        // in an overlay mount's upper beneath its target. Each is a canonical
        // path, so a root the caller named relatively does not leave a path
        // that re-resolves against whatever directory the process happens to
        // be in when the handle drops. An empty root is the sandbox's own, and
        // the host's is read-only: what the launch creates in either outside
        // an overlay mount goes with the sandbox, and none of it has a host
        // path.
        Ok(match (canonical, overlay) {
            (None, _) if self.host_rootfs => (
                RootPlan::HostReadOnly,
                created_file_targets(ops, &RootLayers::Own),
            ),
            (None, _) => (RootPlan::Empty, created_file_targets(ops, &RootLayers::Own)),
            (Some(canonical), None) => (
                RootPlan::Bind(cstring(canonical.as_os_str())?),
                created_file_targets(ops, &RootLayers::Plain(canonical)),
            ),
            (Some(canonical), Some(overlay)) => {
                let lower = overlay.plan.lower_paths();
                let layers = RootLayers::Overlay {
                    upper: overlay.plan.upper_path(),
                    lower: &lower,
                };
                let placeholders = created_file_targets(ops, &layers);
                (
                    RootPlan::Overlay {
                        base: cstring(canonical.as_os_str())?,
                        overlay: overlay.plan,
                    },
                    placeholders,
                )
            }
        })
    }
}

/// A command lowered for a launch, with what it runs with: what
/// [`CageBuilder::build`] freezes of both into the plan.
struct LoweredCommand {
    /// The command as `execve` is handed it, and as `argv[0]`. `None` for a
    /// cage built without one.
    program: Option<CString>,
    /// The candidates a bare name is executed through, in order.
    program_search: Vec<CString>,
    /// The label a failed exec step reports as its subject.
    exec_label: String,
    /// The arguments after `argv[0]`.
    args: Vec<CString>,
    /// The environment, as sorted `NAME=value` strings.
    env: Vec<CString>,
    /// The resource limits, in their resources' order.
    rlimits: Vec<RlimitPlan>,
    /// What names each limit in a setup error.
    rlimit_labels: Vec<String>,
    /// The cgroup the launch creates for the sandbox, where it creates one.
    cgroup: Option<CgroupPlan>,
    /// The cgroup limits the launch runs without.
    cgroup_unapplied: Vec<CgroupLimit>,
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

/// Composes a command's environment: the given deterministic base plus the
/// caller's variables, later entries overriding earlier ones, frozen as
/// sorted `NAME=value` strings.
pub(crate) fn compose_env(
    base: &[(&str, &str)],
    vars: &[(OsString, OsString)],
) -> Result<Vec<CString>, Error> {
    let mut env: BTreeMap<OsString, OsString> = base
        .iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)))
        .collect();
    for (name, value) in vars {
        // A NUL in the name is the name's fault, and is reported against it; a
        // NUL in the value is reported as the value it is.
        if name.is_empty() || name.as_bytes().contains(&b'=') || cstring(name).is_err() {
            return Err(ConfigError::EnvNameInvalid { name: name.clone() }.into());
        }
        cstring(value)?;
        env.insert(name.clone(), value.clone());
    }
    env.iter()
        .map(|(name, value)| {
            let mut entry = Vec::with_capacity(name.len() + value.len() + 1);
            entry.extend_from_slice(name.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            CString::new(entry).map_err(|err| embedded_nul(err.into_vec()).into())
        })
        .collect()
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

/// Validates a working directory: an absolute path of plain components, as
/// [`path::absolute_components`] holds every configured absolute path, with no
/// NUL. Returns `None` for the root, where no `chdir` is needed.
///
/// A `..` is refused rather than left to `chdir`, as it is in a mount target:
/// nothing composes a working directory with one on purpose.
pub(crate) fn validate_workdir(path: &Path) -> Result<Option<CString>, Error> {
    let components =
        path::absolute_components(path).map_err(|_| ConfigError::WorkdirNotAbsolute {
            path: path.to_path_buf(),
        })?;
    if components.is_empty() {
        return Ok(None);
    }
    Ok(Some(cstring(path.as_os_str())?))
}

/// Resolves a configured rootfs to the canonical directory a launch roots on,
/// and proves it can be opened as one, so a missing or unusable rootfs is a
/// typed configuration error at build rather than a launch failure.
///
/// The launch resolves the canonical path again inside the new mount
/// namespace, where a descriptor opened here could not anchor the mounts.
fn canonical_rootfs(rootfs: &Path) -> Result<PathBuf, Error> {
    let unusable = |source: std::io::Error| ConfigError::RootfsUnusable {
        path: rootfs.to_path_buf(),
        source,
    };
    let canonical = std::fs::canonicalize(rootfs).map_err(unusable)?;
    if canonical.parent().is_none() {
        return Err(ConfigError::RootfsIsHostRoot.into());
    }
    rustix::fs::open(
        &canonical,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| unusable(errno.into()))?;
    Ok(canonical)
}

/// Refuses a process-count limit on a command whose host user, `host_uid`, is
/// root: the kernel lets such a process fork past `RLIMIT_NPROC` in whatever
/// user namespace it runs, and a limit that holds nothing is refused rather
/// than set. An unlimited one asks for nothing and passes.
pub(crate) fn ensure_rlimits_hold(
    rlimits: &BTreeMap<Resource, (Limit, Limit)>,
    host_uid: u32,
) -> Result<(), ConfigError> {
    match rlimits.get(&Resource::Processes) {
        Some((soft, hard))
            if host_uid == 0 && (soft.amount().is_some() || hard.amount().is_some()) =>
        {
            Err(ConfigError::RlimitRootExempt {
                resource: Resource::Processes,
            })
        }
        _ => Ok(()),
    }
}

/// The host uid the command of a cage whose identity plan is `identity` runs
/// as, where `inside` is its uid inside: the caller's effective uid, which the
/// single-identity map maps its one id to, or the host id a range map's extent
/// gives it.
fn command_host_uid(identity: &IdentityPlan, inside: u32) -> Option<u32> {
    match identity {
        IdentityPlan::Single => Some(rustix::process::geteuid().as_raw()),
        IdentityPlan::Ranged { map, .. } => idmap::outside_id(map.uid(), inside),
    }
}

/// Validates the configured resource limits and lowers them into the plan's
/// frozen form, paired with the labels that name each in a setup error.
///
/// The map's iteration order is the resource's own, so the applied order does
/// not depend on the order the caller configured them in.
pub(crate) fn lower_rlimits(
    rlimits: &BTreeMap<Resource, (Limit, Limit)>,
) -> Result<(Vec<RlimitPlan>, Vec<String>), Error> {
    let mut plans = Vec::with_capacity(rlimits.len());
    let mut labels = Vec::with_capacity(rlimits.len());
    for (resource, (soft, hard)) in rlimits {
        if !soft.fits_within(*hard) {
            return Err(ConfigError::RlimitInvalid {
                resource: *resource,
                soft: *soft,
                hard: *hard,
            }
            .into());
        }
        plans.push(RlimitPlan {
            resource: *resource,
            kernel: resource.to_kernel(),
            limit: rustix::process::Rlimit {
                current: soft.amount(),
                maximum: hard.amount(),
            },
        });
        labels.push(format!("{resource} soft {soft}, hard {hard}"));
    }
    Ok((plans, labels))
}

/// The label a failed exec step reports as its subject.
///
/// For an ordinary command it is the path that was executed. For a path lookup
/// it is the bare name followed by every candidate the search tried, since the
/// reported errno is the search's verdict rather than any one candidate's.
///
/// Each is named with `{:?}`, as every configured path a setup error names is:
/// a profile nothing vouches for can supply the command and the `PATH` the
/// candidates come from.
pub(crate) fn exec_label(command: &Path, search: &[CString]) -> String {
    if search.is_empty() {
        return format!("{command:?}");
    }
    let candidates: Vec<String> = search
        .iter()
        .map(|candidate| format!("{:?}", Path::new(OsStr::from_bytes(candidate.as_bytes()))))
        .collect();
    format!("{command:?}, searched {}", candidates.join(", "))
}

/// A command validated for execution.
pub(crate) struct ValidCommand {
    /// The command as it was configured, for the label a failed exec reports.
    pub(crate) path: PathBuf,
    /// The command as `execve` is handed it, and as `argv[0]`.
    pub(crate) program: CString,
    /// Whether the command is a bare name, resolved against the sandbox's
    /// `PATH` rather than executed as a path.
    pub(crate) searched: bool,
}

/// Validates the command a builder was given: present, not empty, holding no
/// NUL, and either an absolute path or a bare name that `path_lookup` resolves.
///
/// [`CageBuilder::build`] and `RestrictionBuilder::build` both read their
/// command through this, so the two accept the same commands. `path_lookup` is
/// the builder's setting, or `None` for a builder that has none: a restriction
/// never searches the host's `PATH`, and its refusal of a bare name says so
/// rather than offering a lookup it cannot do.
///
/// An empty path is the absence of a command written down, and every later
/// check reads it as something else: it carries no slash, so a path lookup takes
/// it for a bare name to search, and joining it onto a `PATH` entry yields that
/// entry. What would survive is an `execve` of a directory at launch, reported
/// as a failure of the sandbox rather than of the configuration.
///
/// A bare name is one ordinary path component, as
/// [`path::is_ordinary_component`] defines it. `.` and `..` carry no slash and
/// are still not names: joined onto a `PATH` entry, each names a directory,
/// which `execve` refuses only at launch. They are relative paths, and are
/// refused as one whether path lookup is on or not.
pub(crate) fn validate_command(
    command: Option<PathBuf>,
    path_lookup: Option<bool>,
) -> Result<ValidCommand, Error> {
    let command = command.ok_or(ConfigError::CommandMissing)?;
    if command.as_os_str().is_empty() {
        return Err(ConfigError::CommandMissing.into());
    }
    let program = cstring(command.as_os_str())?;
    // The execvp rule plus the absolute-path requirement: a bare name is
    // resolved against `PATH` only when path lookup is opted into, and anything
    // else must be absolute. A relative path is never searched.
    let searched = path_lookup == Some(true) && is_command_name(&command);
    if !command.is_absolute() && !searched {
        return Err(ConfigError::CommandNotAbsolute {
            command,
            lookup_offered: path_lookup.is_some(),
        }
        .into());
    }
    Ok(ValidCommand {
        path: command,
        program,
        searched,
    })
}

/// Whether a command is a bare name, which path lookup resolves against `PATH`,
/// rather than a path naming a location.
pub(crate) fn is_command_name(command: &Path) -> bool {
    path::is_ordinary_component(command.as_os_str().as_bytes())
}

/// The candidates a command is executed through: none for a command given as a
/// path, and for a bare name one per absolute directory of the `PATH` its
/// composed environment carries, in order.
///
/// The `PATH` searched is the one the command's own environment will carry, so
/// lookup and the running command agree on it: the caller's last, or the base
/// environment's, or none where the base is opted out of and the caller set
/// none. A `PATH` with no absolute entry leaves nothing to search, and is
/// refused with [`ConfigError::SearchPathUnusable`] rather than fall through to
/// an `execve` of the bare name, which the kernel would resolve against the
/// sandbox's working directory, the relative resolution path lookup exists to
/// avoid.
pub(crate) fn lookup_candidates(
    command: &ValidCommand,
    env: &[CString],
) -> Result<Vec<CString>, Error> {
    if !command.searched {
        return Ok(Vec::new());
    }
    let path = env_pairs(env)
        .into_iter()
        .find(|(name, _)| name == "PATH")
        .map(|(_, value)| value)
        .unwrap_or_default();
    let candidates = search_candidates(&path, &command.path)?;
    if candidates.is_empty() {
        return Err(ConfigError::SearchPathUnusable { path }.into());
    }
    Ok(candidates)
}

/// The variables of a composed environment, each `NAME=value` entry split at
/// its first `=`, which no composed name contains; see [`compose_env`].
pub(crate) fn env_pairs(env: &[CString]) -> Vec<(OsString, OsString)> {
    env.iter()
        .map(|entry| {
            let bytes = entry.as_bytes();
            let split = bytes
                .iter()
                .position(|&byte| byte == b'=')
                .unwrap_or(bytes.len());
            let (name, value) = bytes.split_at(split);
            (
                OsStr::from_bytes(name).to_os_string(),
                OsStr::from_bytes(value.get(1..).unwrap_or_default()).to_os_string(),
            )
        })
        .collect()
}

/// The candidate absolute paths a bare `command` resolves to: one per absolute
/// directory in `path`, in order. Empty and relative `PATH` entries are
/// skipped rather than resolved against the working directory, so lookup never
/// depends on the sandbox's current directory. The candidates are executed in
/// order by the command stage.
///
/// The list may come back empty, when `path` holds no absolute entry at all;
/// [`CageBuilder::build`] turns that into a configuration error rather than
/// letting the command stage fall back to the bare name.
fn search_candidates(path: &OsStr, command: &Path) -> Result<Vec<CString>, ConfigError> {
    path.as_bytes()
        .split(|byte| *byte == b':')
        .filter_map(|entry| {
            let dir = Path::new(OsStr::from_bytes(entry));
            dir.is_absolute()
                .then(|| cstring(dir.join(command).as_os_str()))
        })
        .collect()
}

#[cfg(test)]
mod tests;
