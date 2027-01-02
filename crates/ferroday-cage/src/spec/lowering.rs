//! The mount profile lowered into the frozen ops a launch performs: the
//! managed profile first, then the caller's own mounts, and the checks of
//! what the managed `resolv.conf` and the profile's other paths claim.

use std::ffi::{CStr, CString, OsStr};
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use rustix::fs::RawMode;
use rustix::mount::{MountAttrFlags, MountFlags};

use super::build::MAX_MOUNTS;
use super::landing::{Landings, Unmatched, Wanted};
use super::mount::{Bind, Hide, HideMatching, Mount, OverlayMount, RawMount, ReadOnly, Symlink};
use super::nested::brings_procfs_root;
use super::overlay::{Place, ResolvedOverlay, resolve_overlay};
use super::target::{
    covers, join_target, rel_cstring, sandbox_path, sandbox_path_components, sandbox_target,
};
use crate::command::{cstring, embedded_nul};
use crate::error::{ConfigError, Error};
use crate::explain::{Setting, SettingKind};
use crate::glob::NamePattern;
use crate::mechanism::{
    self, Arrival, FreshFs, FsParam, MountAction, MountDir, MountOp, RootPlan, TmpfsLimits,
    latest_cover,
};
use crate::path;

/// The character devices bound from the host into the sandbox's `/dev`.
///
/// `mknod` for character devices is denied in an unprivileged user
/// namespace, so the minimal device set is bind-mounted from the host.
///
/// `tty` is device `5:0`, whose open returns the opening process's controlling
/// terminal rather than the inode the bind carries, so binding it conveys no
/// terminal of its own: what a sandbox reaches through it follows from its
/// session. See [`Stdio`], which decides that.
///
/// [`Stdio`]: crate::spec::stdio::Stdio
const DEV_DEVICES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];

/// The mode a mount point the sandbox creates is given, and the mode of any
/// ancestor directory created on the way to one.
///
/// A mount point outlives the sandbox — it persists in the rootfs directory on
/// the host — so the profile states the mode rather than leaving it to the
/// process umask. This is the conventional directory mode, and what a
/// distribution ships `/dev` and `/proc` as.
pub(super) const DIR_MODE: RawMode = 0o755;

/// The sandbox path the host's resolver configuration is bound onto, and the
/// one a caller's own mount there replaces.
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// [`RESOLV_CONF`] as the root-relative target the lowered ops carry.
const RESOLV_CONF_TARGET: &CStr = c"etc/resolv.conf";

/// The `timeout` the managed `resolv.conf` can state, in seconds: from the C
/// libraries' own default, below which a caller asking for a wait would shorten
/// it, to the most musl reads. glibc reads 30 at most.
const RESOLVER_TIMEOUT: RangeInclusive<u64> = 5..=60;

/// The `attempts` it states beside a `timeout`. glibc and Go wait the timeout for
/// each, so four of glibc's most are two minutes, and musl spreads them over it.
const RESOLVER_ATTEMPTS: u32 = 4;

/// Whether a mount of the caller's claims the sandbox's [`RESOLV_CONF`], so
/// the managed bind there yields to it.
///
/// A mount at the target itself claims it, whatever its kind. What the managed
/// mount yields to is the caller having claimed the target, and a
/// [`Mount::Raw`] carries a source and the kernel's own flags, so a bind
/// spelled through the escape hatch is the more deliberate spelling of the
/// claim, not a weaker one.
///
/// A mount over a directory above the target claims it too when what arrives
/// there is a tree that already stood elsewhere: a bind, or a raw bind or move.
/// So does a [`Mount::Symlink`] at a directory above it, which sends the
/// target's path wherever the link points. A path made read-only claims
/// nothing: it brings no tree, and the managed file is made part of the one it
/// finds; see [`Lowering::push_managed_file`].
/// The managed bind's target would otherwise be created inside that tree, which
/// is the caller's host directory: an empty file left there for good, or a
/// launch that fails where the bind is read-only. A fresh filesystem mounted
/// above the target is the sandbox's own, and the target is created in it as
/// it would be in the root.
///
/// A target is read through [`path::absolute_components`] and compared as the
/// launch freezes it, through [`covers`], so `/etc//resolv.conf` and
/// `/etc/./resolv.conf` are the same target here as they will be at launch. A
/// mount whose target or flags [`build`](crate::spec::CageBuilder::build)
/// refuses claims nothing, since no sandbox is built with it.
pub(super) fn claims_resolv_conf(mount: &Mount) -> bool {
    claims_target(mount, RESOLV_CONF_TARGET)
}

/// Whether a mount of the caller's claims the root-relative file `file`, by
/// the rule [`claims_resolv_conf`] states for `/etc/resolv.conf`: a mount at
/// it, or a tree, a link or an overlay at a directory above it, where a path
/// made read-only is neither.
fn claims_target(mount: &Mount, file: &CStr) -> bool {
    let arrival = match mount {
        // A link at the target or above it decides what the path names, as a
        // tree mounted there would.
        Mount::Bind(_) | Mount::Symlink(_) => Some(Arrival::Tree),
        // Neither brings a mount to the path it names.
        Mount::ReadOnly(_) | Mount::HideMatching(_) => None,
        // The lowers' trees, merged.
        Mount::Overlay(_) => Some(Arrival::Overlay),
        // A hidden directory is a tmpfs of the sandbox's own, as a fresh
        // filesystem mounted above the target is.
        Mount::Hide(_) => Some(Arrival::Fresh),
        Mount::Raw(raw) => u32::try_from(raw.flags)
            .ok()
            .and_then(|flags| Arrival::of_raw(MountFlags::from_bits_retain(flags))),
    };
    let target = sandbox_target(mount.get_target());
    let (Some(arrival), Ok(target)) = (arrival, target) else {
        return false;
    };
    target.as_c_str() == file || (arrival != Arrival::Fresh && covers(&target, file))
}

/// The mode of a mount point standing in for a world-writable sticky
/// directory: `/tmp` and `/dev/shm`, which the profile covers with a
/// `mode=1777` tmpfs.
///
/// The mount hides the mode for as long as it is established, so this is what
/// the directory is for every other purpose — including a rootfs provisioned
/// through a sandbox and then deployed, where a `/tmp` no unprivileged process
/// can write to is a broken image.
const STICKY_DIR_MODE: RawMode = 0o1777;

/// The managed `/dev`: a tmpfs whose root has an ordinary directory's mode,
/// `nosuid`, `nodev` and `noexec`; see [`Lowering::push_dev`].
///
/// It holds mount points and links alone. Its limits leave a program that puts
/// a small file or a node of its own there room to, and bound what is written
/// there by one that takes it for a place to keep data.
const DEV_TMPFS: FreshFs = FreshFs {
    fstype: c"tmpfs",
    params: &[
        FsParam::String(c"mode", c"0755"),
        FsParam::String(c"size", c"1048576"),
        FsParam::String(c"nr_inodes", c"1024"),
    ],
    limits: None,
    attributes: MountAttrFlags::MOUNT_ATTR_NOSUID
        .union(MountAttrFlags::MOUNT_ATTR_NODEV)
        .union(MountAttrFlags::MOUNT_ATTR_NOEXEC),
};

/// The managed `/tmp` and `/dev/shm`: a world-writable sticky tmpfs, `nosuid`
/// and `nodev`, which [`sticky_tmpfs`] gives the size the caller chose.
const STICKY_TMPFS: FreshFs = FreshFs {
    fstype: c"tmpfs",
    params: &[FsParam::String(c"mode", c"1777")],
    limits: None,
    attributes: MountAttrFlags::MOUNT_ATTR_NOSUID.union(MountAttrFlags::MOUNT_ATTR_NODEV),
};

/// The entries a sized tmpfs may hold beyond one for each 4 KiB of its size, so
/// that a small one still holds a tree of directories and links.
const SPARE_INODES: u64 = 1024;

/// [`STICKY_TMPFS`], held to `size` bytes where the caller chose a size, which
/// [`ensure_tmpfs_size`] has accepted, and made `noexec` where `noexec` asks.
///
/// tmpfs bounds the entries it holds apart from their bytes, at half the
/// machine's pages unless told, so a size alone would leave empty files to fill
/// the kernel's memory. A file with content takes a page at least. Trees of
/// source and of packages hold a quarter to a half as many entries as pages, so
/// one entry for each 4 KiB is never what stops one.
fn sticky_tmpfs(size: Option<u64>, noexec: bool) -> Result<FreshFs, Error> {
    // More entries than this is a value the kernel refuses.
    let most = usize::MAX as u64 / 1024;
    let decimal = |value: u64| cstring(OsStr::new(&value.to_string()));
    let limits = size
        .map(|size| {
            Ok::<_, Error>(TmpfsLimits {
                size: decimal(size)?,
                inodes: decimal((size.div_ceil(4096) + SPARE_INODES).min(most))?,
            })
        })
        .transpose()?;
    let mut fs = FreshFs {
        limits,
        ..STICKY_TMPFS
    };
    fs.attributes.set(MountAttrFlags::MOUNT_ATTR_NOEXEC, noexec);
    Ok(fs)
}

/// Why a raw mount carrying `flags` may run a file the command writes, or `None`
/// where it runs none: a filesystem mounted `noexec` or read-only, and a change
/// of propagation, which leaves a mount's flags as they are.
///
/// `mount(2)` reads no other flag of a call that binds or moves a tree, so such
/// a mount runs what it holds whatever its flags say. A remount replaces the
/// flags of the mount it names, which may be one the profile made `noexec`.
fn runs_what_is_written(flags: MountFlags) -> Option<&'static str> {
    let given = mechanism::raw_mount_flags(flags);
    let holds = |flag: MountFlags| given & flag.bits() != 0;
    match Arrival::of_raw(flags) {
        Some(Arrival::Tree | Arrival::Overlay) => {
            Some("the kernel reads no noexec flag of a raw bind or move; use bind or bind_ro")
        }
        Some(Arrival::Fresh) if holds(MountFlags::NOEXEC) || holds(MountFlags::RDONLY) => None,
        Some(Arrival::Fresh) => Some("it is writable without MS_NOEXEC; add the flag"),
        None if given & mechanism::MS_REMOUNT != 0 && !holds(MountFlags::NOEXEC) => {
            Some("a remount without MS_NOEXEC takes the flag from the mount; add the flag")
        }
        None => None,
    }
}

/// Refuses a size no tmpfs is held to: zero, which the kernel reads as no limit
/// at all, and one whose pages the kernel cannot count, which can round to it.
pub(super) fn ensure_tmpfs_size(setting: &'static str, size: u64) -> Result<(), ConfigError> {
    let reason = if size == 0 {
        "the kernel reads a size of zero as no limit"
    } else if size > i64::MAX as u64 || usize::try_from(size.div_ceil(4096)).is_err() {
        "it is more than the kernel can hold a tmpfs to"
    } else {
        return Ok(());
    };
    Err(ConfigError::TmpfsSizeInvalid {
        setting,
        size,
        reason,
    })
}

/// The managed `/dev/pts`: a devpts instance of the sandbox's own, `nosuid`
/// and `noexec`.
///
/// No `gid` parameter: the conventional tty group is not mapped under the
/// default single-identity map, and an unmapped gid fails the mount.
const DEVPTS: FreshFs = FreshFs {
    fstype: c"devpts",
    params: &[
        FsParam::Flag(c"newinstance"),
        FsParam::String(c"ptmxmode", c"0666"),
        FsParam::String(c"mode", c"0620"),
    ],
    limits: None,
    attributes: MountAttrFlags::MOUNT_ATTR_NOSUID.union(MountAttrFlags::MOUNT_ATTR_NOEXEC),
};

/// The symlinks created inside the sandbox's `/dev`, as (name, content).
const DEV_SYMLINKS: [(&str, &str); 5] = [
    ("stdin", "/proc/self/fd/0"),
    ("stdout", "/proc/self/fd/1"),
    ("stderr", "/proc/self/fd/2"),
    ("fd", "/proc/self/fd"),
    ("ptmx", "pts/ptmx"),
];

/// Lowers the mount profile into the frozen op list the child process
/// executes.
///
/// Each op carries every path it needs as a rootfs-relative `CString`, with
/// mount-target directory chains precomputed as [`MountDir`]s, so the child
/// process performs no path manipulation. The label list is parallel to the ops
/// and caller-side only: it names the mount in a setup error. A configured path
/// is named there with `{:?}`, since a profile nothing vouches for can supply a
/// hidden path or one made read-only, and every kind is named the same way.
#[derive(Default)]
pub(super) struct Lowering {
    pub(super) ops: Vec<MountOp>,
    pub(super) labels: Vec<String>,
    /// The builder setting each op came from, parallel to the ops as the
    /// labels are, for an explanation of a path to name. Caller-side only.
    pub(super) origins: Vec<Setting>,
    /// The overlays mounted at a path, resolved and not yet created, in the
    /// order of their ops; the build creates each once the whole configuration
    /// has been accepted.
    pub(super) overlays: Vec<ResolvedOverlay>,
    /// Whether each mount the command can write is made `noexec`, and one that
    /// cannot be is refused; see
    /// [`CageBuilder::noexec_writable`](crate::CageBuilder::noexec_writable).
    noexec_writable: bool,
    /// The hides by pattern, in order, which become hides once the root is
    /// known; see [`settle_matching`](Self::settle_matching).
    matching: Vec<Matching>,
}

/// A hide by pattern, in its place among the ops.
struct Matching {
    /// How many of the ops come before it.
    before: usize,
    /// The directory it names, as the launch would freeze it.
    directory: CString,
    /// The patterns, each checked.
    names: Vec<String>,
    /// The directory as the caller named it, which names the setting.
    asked: PathBuf,
}

impl Lowering {
    /// A profile with no op yet, whose writable mounts run no program where
    /// `noexec_writable`.
    pub(super) fn new(noexec_writable: bool) -> Lowering {
        Lowering {
            noexec_writable,
            ..Lowering::default()
        }
    }

    fn push(&mut self, op: MountOp, label: String, origin: Setting) {
        self.ops.push(op);
        self.labels.push(label);
        self.origins.push(origin);
    }

    /// Adds `op`, which puts a file of the managed profile's own at `file`,
    /// after the caller's mounts, but before those that make a path at `file` or
    /// above it read-only.
    ///
    /// The launch creates the file's target where the tree holds none, which a
    /// tree made read-only refuses, and the path made read-only takes in every
    /// mount beneath it, the file's among them. A mount that covers the file
    /// with another tree stays before it, so the file is in that one.
    fn push_managed_file(&mut self, file: &CStr, op: MountOp, label: String, origin: Setting) {
        let over_file = |op: &MountOp| {
            let over = op.action.arrival().filter(|(over, _)| covers(over, file));
            over.map(|_| matches!(op.action, MountAction::ReadOnly { .. }))
        };
        let covered = self.ops.iter().rposition(|op| over_file(op) == Some(false));
        let begin = covered.map_or(0, |at| at + 1);
        let at = self.ops[begin..]
            .iter()
            .position(|op| over_file(op) == Some(true))
            .map_or(self.ops.len(), |at| begin + at);
        self.ops.insert(at, op);
        self.labels.insert(at, label);
        self.origins.insert(at, origin);
        for matching in &mut self.matching {
            matching.before += usize::from(matching.before > at);
        }
    }

    /// A fresh procfs instance, presenting the sandbox's own PID namespace.
    pub(super) fn push_proc_fresh(&mut self) -> Result<(), Error> {
        self.push(
            MountOp {
                dirs: dir_chain(&["proc"], DIR_MODE)?,
                create_file: None,
                action: MountAction::Procfs {
                    target: rel_cstring(&["proc"])?,
                },
            },
            "/proc".to_string(),
            Setting::new(SettingKind::MountProc, "true"),
        );
        Ok(())
    }

    /// The host's procfs, bind-mounted: without a new PID namespace a fresh
    /// procfs instance would present the same processes — and the kernel
    /// refuses one in a user namespace when the host /proc carries
    /// overmounts (a systemd binfmt_misc automount, for example). The bind
    /// carries those submounts along.
    ///
    /// It is `noexec` wherever a writable mount is, as a fresh instance always
    /// is.
    pub(super) fn push_proc_bind(&mut self) -> Result<(), Error> {
        self.push(
            MountOp {
                dirs: dir_chain(&["proc"], DIR_MODE)?,
                create_file: None,
                action: MountAction::Bind {
                    source: cstring(OsStr::new("/proc"))?,
                    target: rel_cstring(&["proc"])?,
                    read_only: false,
                    noexec: self.noexec_writable,
                },
            },
            "/proc".to_string(),
            Setting::new(SettingKind::MountProc, "true"),
        );
        Ok(())
    }

    /// The minimal `/dev`, its `/dev/shm` held to `shm_size` bytes where the
    /// caller chose a size.
    pub(super) fn push_dev(&mut self, shm_size: Option<u64>) -> Result<(), Error> {
        // The /dev tmpfs is `nosuid`, `nodev` and `noexec`. The device nodes are bound
        // from the host rather than made (`mknod` of a device is refused to an
        // unprivileged process, in a user namespace too), and each bind is a
        // mount of its own: the kernel asks whether a device may be opened of
        // the mount the node is reached through, which is the bind, carrying
        // the host `/dev`'s flags. The tmpfs's own flags hold for what is made
        // in the tmpfs itself, and nothing else. A device holds no program, so
        // its bind keeps those flags under `noexec_writable` too: `noexec` would
        // refuse only an executable mapping of `/dev/zero`, which is memory.
        self.push(
            MountOp {
                dirs: dir_chain(&["dev"], DIR_MODE)?,
                create_file: None,
                action: MountAction::Tmpfs {
                    target: rel_cstring(&["dev"])?,
                    fs: DEV_TMPFS,
                },
            },
            "/dev".to_string(),
            Setting::new(SettingKind::MountDev, "true"),
        );
        for device in DEV_DEVICES {
            // Canonical, as every bind source is, since the launch opens it
            // without following a link. A device the host lacks keeps its
            // name, and the launch fails at its bind.
            let source = PathBuf::from(format!("/dev/{device}"));
            let source = std::fs::canonicalize(&source).unwrap_or(source);
            self.push(
                MountOp {
                    dirs: Vec::new(),
                    create_file: Some(rel_cstring(&["dev", device])?),
                    action: MountAction::Bind {
                        source: cstring(source.as_os_str())?,
                        target: rel_cstring(&["dev", device])?,
                        read_only: false,
                        noexec: false,
                    },
                },
                format!("/dev/{device}"),
                Setting::new(SettingKind::MountDev, "true"),
            );
        }
        for (name, content) in DEV_SYMLINKS {
            self.push(
                MountOp {
                    dirs: Vec::new(),
                    create_file: None,
                    action: MountAction::Symlink {
                        parent: rel_cstring(&["dev"])?,
                        leaf: cstring(OsStr::new(name))?,
                        content: cstring(OsStr::new(content))?,
                    },
                },
                format!("/dev/{name}"),
                Setting::new(SettingKind::MountDev, "true"),
            );
        }
        self.push(
            MountOp {
                // The mount point is an ordinary directory: devpts's `mode=` is
                // the mode of the pseudo-terminals it allocates, not of its
                // own root, so there is nothing here to mirror.
                dirs: dir_chain(&["dev", "pts"], DIR_MODE)?,
                create_file: None,
                action: MountAction::Devpts {
                    target: rel_cstring(&["dev", "pts"])?,
                    fs: DEVPTS,
                },
            },
            "/dev/pts".to_string(),
            Setting::new(SettingKind::MountDev, "true"),
        );
        self.push(
            MountOp {
                dirs: dir_chain(&["dev", "shm"], STICKY_DIR_MODE)?,
                create_file: None,
                action: MountAction::Tmpfs {
                    target: rel_cstring(&["dev", "shm"])?,
                    fs: sticky_tmpfs(shm_size, self.noexec_writable)?,
                },
            },
            "/dev/shm".to_string(),
            Setting::new(SettingKind::MountDev, "true"),
        );
        Ok(())
    }

    /// The managed `/tmp`, held to `size` bytes where the caller chose a size.
    pub(super) fn push_tmp(&mut self, size: Option<u64>) -> Result<(), Error> {
        self.push(
            MountOp {
                dirs: dir_chain(&["tmp"], STICKY_DIR_MODE)?,
                create_file: None,
                action: MountAction::Tmpfs {
                    target: rel_cstring(&["tmp"])?,
                    fs: sticky_tmpfs(size, self.noexec_writable)?,
                },
            },
            "/tmp".to_string(),
            Setting::new(SettingKind::MountTmp, "true"),
        );
        Ok(())
    }

    pub(super) fn push_bind(&mut self, bind: &Bind) -> Result<(), Error> {
        let source = std::fs::canonicalize(&bind.source).map_err(|err| {
            Error::from(ConfigError::BindSourceUnusable {
                path: bind.source.clone(),
                source: err,
            })
        })?;
        let source_is_dir = source.is_dir();
        let components = sandbox_path_components(&bind.target)?;

        let (dirs, create_file) = if source_is_dir {
            (dir_chain(&components, DIR_MODE)?, None)
        } else {
            // A file bind creates the parent directories and then the
            // target file itself.
            let parents = &components[..components.len() - 1];
            (
                dir_chain(parents, DIR_MODE)?,
                Some(rel_cstring(&components)?),
            )
        };

        let label = format!(
            "{source:?} at {:?}{}{}",
            bind.target,
            if bind.read_only { ", read-only" } else { "" },
            if bind.noexec { ", noexec" } else { "" },
        );
        self.push(
            MountOp {
                dirs,
                create_file,
                action: MountAction::Bind {
                    source: cstring(source.as_os_str())?,
                    target: rel_cstring(&components)?,
                    read_only: bind.read_only,
                    noexec: bind.noexec || (self.noexec_writable && !bind.read_only),
                },
            },
            label,
            Setting::new(SettingKind::Bind, bind.target.to_string_lossy()),
        );
        Ok(())
    }

    /// An overlay mounted at a path, its layers resolved and checked here and
    /// created by the build later. Its target is a directory, created where
    /// missing as a directory bind's is.
    pub(super) fn push_overlay(&mut self, mount: &OverlayMount) -> Result<(), Error> {
        let overlay = resolve_overlay(Place::At(&mount.target), &mount.overlay)?;
        let components = sandbox_path_components(&mount.target)?;
        let label = format!(
            "an overlay of {:?} at {:?}, writing into {:?}",
            overlay.plan.lower_paths(),
            mount.target,
            overlay.plan.upper_path(),
        );
        self.push(
            MountOp {
                dirs: dir_chain(&components, DIR_MODE)?,
                create_file: None,
                action: MountAction::Overlay {
                    overlay: overlay.plan.clone(),
                    target: rel_cstring(&components)?,
                    noexec: self.noexec_writable,
                },
            },
            label,
            Setting::new(SettingKind::OverlayAt, mount.target.to_string_lossy()),
        );
        self.overlays.push(overlay);
        Ok(())
    }

    pub(super) fn push_raw(&mut self, raw: &RawMount) -> Result<(), Error> {
        let components = sandbox_path_components(&raw.target)?;
        let flags = u32::try_from(raw.flags).map_err(|_| ConfigError::MountFlagsInvalid {
            target: raw.target.clone(),
            flags: raw.flags,
        })?;
        let flags = MountFlags::from_bits_retain(flags);
        if self.noexec_writable
            && let Some(reason) = runs_what_is_written(flags)
        {
            return Err(ConfigError::NoexecWritableRawMount {
                target: raw.target.clone(),
                reason,
            }
            .into());
        }
        let source = match &raw.source {
            Some(path) => cstring(path.as_os_str())?,
            None => CString::default(),
        };
        let fstype = match &raw.fstype {
            Some(fstype) => cstring(OsStr::new(fstype))?,
            None => CString::default(),
        };
        let data = match &raw.data {
            Some(data) => cstring(OsStr::new(data))?,
            None => CString::default(),
        };
        self.push(
            MountOp {
                dirs: dir_chain(&components, DIR_MODE)?,
                create_file: None,
                action: MountAction::Raw {
                    source,
                    target: rel_cstring(&components)?,
                    fstype,
                    flags,
                    data,
                },
            },
            format!("raw mount at {:?}", raw.target),
            Setting::new(SettingKind::RawMount, raw.target.to_string_lossy()),
        );
        Ok(())
    }

    /// A hidden path. It creates nothing: what is at the path when the launch
    /// reaches it decides how it is hidden, and nothing there hides nothing.
    pub(super) fn push_hide(&mut self, hide: &Hide) -> Result<(), Error> {
        let origin = Setting::new(SettingKind::Hide, hide.target.to_string_lossy());
        self.hide(hide, origin)
    }

    /// Hides the host's own `hide`, one of the paths a sandbox on the host's
    /// root hides unless its caller takes it back.
    pub(super) fn push_default_hide(&mut self, hide: &Hide) -> Result<(), Error> {
        let origin = Setting::new(SettingKind::HostRootfs, hide.target.to_string_lossy());
        self.hide(hide, origin)
    }

    /// Adds the hide of `hide`, which the setting `origin` asked for: a hide
    /// by its path, one a pattern matched, or one of a host root's own.
    fn hide(&mut self, hide: &Hide, origin: Setting) -> Result<(), Error> {
        self.push(
            MountOp {
                dirs: Vec::new(),
                create_file: None,
                action: MountAction::Hide {
                    target: sandbox_target(&hide.target)?,
                    // Settled once the whole profile is lowered; see
                    // `require_found_hides`.
                    required: false,
                },
            },
            format!("hiding {:?}", hide.target),
            origin,
        );
        Ok(())
    }

    /// A hide by pattern, held to what it says of itself. What it hides is
    /// settled over the root, by [`settle_matching`](Self::settle_matching).
    pub(super) fn push_hide_matching(&mut self, matching: &HideMatching) -> Result<(), Error> {
        let directory = sandbox_target(&matching.target)?;
        let refused = |reason| {
            Error::from(ConfigError::HideMatchingInvalid {
                directory: matching.target.clone(),
                reason,
            })
        };
        if matching.names.is_empty() {
            return Err(refused("no name is given".to_string()));
        }
        // A pattern is held to what a name is: no entry is named by an empty
        // one, a `.` or `..`, or one with a slash or a NUL in it.
        let ordinary = |name: &&String| path::is_ordinary_component(name.as_bytes());
        if let Some(name) = matching.names.iter().find(|name| !ordinary(name)) {
            return Err(refused(format!(
                "{name:?} is no pattern of an entry's name, which is one name with no slash, \
                 matched at any depth"
            )));
        }
        // Read one way, a set with a `\` in it leaves in view what it hides read
        // the other, and nothing would say so.
        let unclear = |name: &&String| {
            NamePattern::first(name.as_bytes())
                .0
                .has_backslash_in_a_set()
        };
        if let Some(name) = matching.names.iter().find(unclear) {
            return Err(refused(format!(
                "{name:?} holds a \\ inside [...], which implementations of fnmatch(3) read \
                 differently: a ] is a member where it comes first in the set, and a - where it \
                 comes first or last"
            )));
        }
        self.matching.push(Matching {
            before: self.ops.len(),
            directory,
            names: matching.names.clone(),
            asked: matching.target.clone(),
        });
        Ok(())
    }

    /// Puts a hide in place of each hide by pattern for every entry it matches,
    /// as the ops before it leave the sandbox over `root`, and returns where the
    /// ops then come to rest.
    ///
    /// `held` is the directory a plain root is, where the build has it open.
    /// `named` is how many mounts the caller named, which what is found adds to,
    /// and `as_caller` whether the command has the caller's identity alone; see
    /// [`Wanted::as_caller`].
    pub(super) fn settle_matching(
        &mut self,
        root: &RootPlan,
        held: Option<OwnedFd>,
        named: usize,
        as_caller: bool,
    ) -> Result<Landings, Error> {
        let mut landings = Landings::over(root);
        if let Some(held) = held {
            landings.hold_root(held);
        }
        let count = self.ops.len();
        let lowered = std::mem::take(&mut self.ops).into_iter();
        let lowered = lowered.zip(std::mem::take(&mut self.labels));
        let mut lowered = lowered.zip(std::mem::take(&mut self.origins));
        let mut matching = std::mem::take(&mut self.matching).into_iter().peekable();
        let mut room = MAX_MOUNTS.saturating_sub(named);
        for at in 0..=count {
            while let Some(found) = matching.next_if(|matching| matching.before == at) {
                let names: Vec<NamePattern<'_>> = found
                    .names
                    .iter()
                    .map(|name| NamePattern::first(name.as_bytes()).0)
                    .collect();
                let wanted = Wanted {
                    names: &names,
                    most: room,
                    as_caller,
                };
                let hidden = landings
                    .matching(&self.ops, &found.directory, &wanted)
                    .map_err(|unmatched| match unmatched {
                        Unmatched::Unread { directory, reason } => {
                            ConfigError::HideMatchingUnread {
                                directory: sandbox_path(&directory),
                                reason,
                            }
                        }
                        Unmatched::TooMany => ConfigError::HideMatchingTooMany {
                            directory: sandbox_path(&found.directory),
                            max: MAX_MOUNTS,
                        },
                    })?;
                room -= hidden.len();
                let origin = Setting::new(SettingKind::HideMatching, found.asked.to_string_lossy());
                for target in hidden {
                    self.hide(&Hide::new(sandbox_path(&target)), origin.clone())?;
                    let (op, earlier) = self.ops.split_last().expect("one was just pushed");
                    landings.add(earlier, op);
                }
            }
            if let Some(((op, label), origin)) = lowered.next() {
                landings.add(&self.ops, &op);
                self.push(op, label, origin);
            }
        }
        Ok(landings)
    }

    /// A path made read-only where it stands, its name held from the directory
    /// it is in. It creates nothing: a path that is missing when the launch
    /// reaches it fails the launch.
    pub(super) fn push_read_only(&mut self, read_only: &ReadOnly) -> Result<(), Error> {
        self.push(
            MountOp {
                dirs: Vec::new(),
                create_file: None,
                action: MountAction::ReadOnly {
                    target: sandbox_target(&read_only.target)?,
                },
            },
            format!("{:?} made read-only", read_only.target),
            Setting::new(SettingKind::ReadOnly, read_only.target.to_string_lossy()),
        );
        Ok(())
    }

    /// A caller's symbolic link, made in whatever holds its parent directory
    /// once the ops before it have run.
    pub(super) fn push_symlink(&mut self, symlink: &Symlink) -> Result<(), Error> {
        let components = sandbox_path_components(&symlink.path)?;
        let (leaf, parents) = components
            .split_last()
            .expect("a mount target names at least one component");
        // The kernel refuses an empty target, and one that does not fit a path
        // with its terminator, so either is refused here with its name. The
        // launch reads an existing link back into a buffer of this size, which
        // a target filling it could not be told apart from a longer one in.
        let target = symlink.target.as_os_str();
        if target.is_empty() || target.len() >= mechanism::bounds::LINK_BUF {
            return Err(ConfigError::SymlinkTargetInvalid {
                path: symlink.path.clone(),
                target: symlink.target.clone(),
            }
            .into());
        }
        self.push(
            MountOp {
                dirs: dir_chain(parents, DIR_MODE)?,
                create_file: None,
                action: MountAction::Symlink {
                    parent: rel_cstring(parents)?,
                    leaf: cstring(leaf)?,
                    content: cstring(target)?,
                },
            },
            format!("symlink at {:?} to {:?}", symlink.path, symlink.target),
            Setting::new(SettingKind::Symlink, symlink.path.to_string_lossy()),
        );
        Ok(())
    }

    /// The sandbox's `resolv.conf` as a file of the launch's own naming
    /// `nameservers`, with the options that have a resolver wait at least
    /// `wait` seconds for them where one is given, placed at the path the
    /// sandbox reads it through: `/etc/resolv.conf`, or under the host's own
    /// root, the file the host's leads to. Nothing is pushed where a mount of
    /// the caller's claims that file.
    ///
    /// The target is created where the root ships nothing there, and removed
    /// once the sandbox is gone, as the host's bind's is; see
    /// [`push_resolv_conf`](Self::push_resolv_conf).
    pub(super) fn push_nameservers(
        &mut self,
        nameservers: &[IpAddr],
        wait: Option<u64>,
        host_rootfs: bool,
        mounts: &[Mount],
    ) -> Result<(), Error> {
        // The host's own root shows the host's `/etc`, so the sandbox reads its
        // `resolv.conf` through whatever link the host keeps there, commonly one
        // into the hidden `/run`. The file goes where the link leads, created in
        // the hidden path's tmpfs. Where nothing stands at the link's end, the
        // file is named `/etc/resolv.conf` here, and settling the host root's
        // targets follows the link to place it, or refuses one that leads into
        // the host's own tree, a host without the file among them.
        let target = if host_rootfs {
            std::fs::canonicalize(RESOLV_CONF).unwrap_or_else(|_| PathBuf::from(RESOLV_CONF))
        } else {
            PathBuf::from(RESOLV_CONF)
        };
        let components = path::absolute_components(&target)
            .expect("the resolv.conf path, and any path canonicalize returns, is absolute");
        let Some((_, directories)) = components.split_last() else {
            return Ok(());
        };
        let file = rel_cstring(&components)?;
        // A link at `/etc/resolv.conf` leads elsewhere only under the host's
        // root, where a mount of the caller's over where it leads claims the
        // file as one at `/etc/resolv.conf` does.
        if mounts.iter().any(|mount| claims_target(mount, &file)) {
            return Ok(());
        }
        let servers = nameservers
            .iter()
            .map(|nameserver| format!("nameserver {nameserver}\n"));
        let options = wait.map(|wait| {
            let timeout = wait.clamp(*RESOLVER_TIMEOUT.start(), *RESOLVER_TIMEOUT.end());
            format!("options timeout:{timeout} attempts:{RESOLVER_ATTEMPTS}\n")
        });
        let contents = servers.chain(options).collect::<String>().into_bytes();
        self.push_managed_file(
            &file,
            MountOp {
                dirs: dir_chain(directories, DIR_MODE)?,
                create_file: Some(file.clone()),
                action: MountAction::File {
                    target: file.clone(),
                    contents,
                },
            },
            target.to_string_lossy().into_owned(),
            Setting::new(SettingKind::Nameservers, ""),
        );
        Ok(())
    }

    /// The host's `resolv.conf`, bound read-only over the rootfs's own.
    ///
    /// Resolving the host's `resolv.conf` can fail — it is commonly a symlink
    /// into a resolver's runtime directory, which need not exist — and a host
    /// without a usable one simply gets no bind.
    ///
    /// A bind needs its target to exist before anything can be mounted onto it,
    /// so a root shipping no `resolv.conf` gets an empty one created. That file
    /// would otherwise outlive the sandbox as a resolver configuration the root
    /// never had, which an export carries into whatever is made of the tree;
    /// [`created_file_targets`] picks it up from the finished op list, along
    /// with every other target the launch creates, and the caller side removes
    /// it once the sandbox is gone.
    ///
    /// [`created_file_targets`]: crate::placeholder::created_file_targets
    pub(super) fn push_resolv_conf(&mut self) -> Result<(), Error> {
        let Ok(source) = std::fs::canonicalize(RESOLV_CONF) else {
            return Ok(());
        };
        if !source.is_file() {
            return Ok(());
        }
        self.push_managed_file(
            RESOLV_CONF_TARGET,
            MountOp {
                dirs: dir_chain(&["etc"], DIR_MODE)?,
                create_file: Some(RESOLV_CONF_TARGET.to_owned()),
                action: MountAction::Bind {
                    source: cstring(source.as_os_str())?,
                    target: RESOLV_CONF_TARGET.to_owned(),
                    read_only: true,
                    noexec: self.noexec_writable,
                },
            },
            RESOLV_CONF.to_string(),
            Setting::new(SettingKind::ResolvConf, "true"),
        );
        Ok(())
    }
}

/// The names at a procfs's root that lead to the entry of the process reading
/// them: `self`, and the links that lead through it. The kernel has made the
/// last two links to `self/mounts` and `self/net` since before any kernel the
/// crate runs on.
const OWN_ENTRY_NAMES: [&[u8]; 4] = [b"self", b"thread-self", b"mounts", b"net"];

/// Refuses an op whose target, or the directory a link is made in, lies in a
/// procfs through one of [`OWN_ENTRY_NAMES`], with
/// [`ConfigError::MountTargetOwnProcess`].
///
/// The path is judged as the profile names it, and as [`Landings`] places it,
/// past the links the trees hold at the build: the root's `/etc/mtab` is a
/// link to `../proc/mounts` in many. Each is judged against the mount it lies
/// in by name once the ops before it are in place, looked through a path made
/// read-only, which shows the tree it found. A link the build cannot see, in a
/// tree changed since or a procfs of the host's bound in, is the launch's to
/// refuse; see `Profile::reach`.
///
/// The names are asked first: they settle it for nearly every path, and what a
/// bind brings takes a look at its source.
pub(super) fn refuse_own_entry_targets(
    ops: &[MountOp],
    landings: &Landings,
) -> Result<(), ConfigError> {
    let through_own_entry = |rest: &CStr| {
        let names = path::tree_components(rest.to_bytes(), path::LeadingSlash::Refused);
        let first = names.ok().and_then(|names| names.first().copied());
        first.is_some_and(|name| OWN_ENTRY_NAMES.contains(&name))
    };
    for (at, op) in ops.iter().enumerate() {
        let path = op.action.anchored_path();
        let named = latest_cover(&ops[..at], path, |cover| {
            !matches!(cover.op.action, MountAction::ReadOnly { .. })
        })
        .is_some_and(|cover| through_own_entry(cover.rest) && brings_procfs_root(cover.op));
        let placed = landings.found(at).is_some_and(|found| {
            through_own_entry(found.rest())
                && found
                    .within()
                    .and_then(|within| ops.get(within))
                    .is_some_and(brings_procfs_root)
        });
        if named || placed {
            let target = match &op.action {
                MountAction::Symlink { parent, leaf, .. } => join_target(parent, leaf),
                _ => path.to_owned(),
            };
            return Err(ConfigError::MountTargetOwnProcess {
                target: sandbox_path(&target),
            });
        }
    }
    Ok(())
}

/// Marks each hide the launch must find something at: one whose path lies
/// beneath a directory bound into the sandbox, or leads into one, and leads to
/// an entry now.
///
/// A hide of nothing hides nothing, so one list of paths serves trees that hold
/// different subsets of them. Inside a tree the caller binds in, though, the
/// build can look, and an entry there that is gone at launch was moved or
/// removed meanwhile: by a command an earlier launch of the same sandbox ran,
/// renaming the directory it is in, for one, which leaves the entry under
/// another name the hide does not reach. The launch fails there rather than
/// hide nothing.
///
/// What the path leads to is [`Landings`]' answer, as the launch will look it
/// up: a link is followed, out of the bind where it leaves it, so a link that
/// leads nowhere is no entry here either. A path made read-only between the bind
/// and the hide shows the bind's own tree, and is looked through. Beneath
/// anything else, a filesystem of the sandbox's own, an overlay, a raw mount or
/// the root itself, a hide is left as it is.
pub(super) fn require_found_hides(ops: &mut [MountOp], landings: &Landings) {
    for at in 0..ops.len() {
        let MountAction::Hide { target, .. } = &ops[at].action else {
            continue;
        };
        let is_bind = |op: &MountOp| matches!(op.action, MountAction::Bind { .. });
        let named_in_bind = latest_cover(&ops[..at], target, |cover| {
            !matches!(cover.op.action, MountAction::ReadOnly { .. })
        })
        .is_some_and(|cover| is_bind(cover.op) && !cover.rest.is_empty());
        let found = landings.found(at).is_some_and(|found| {
            let leads_into_bind = !found.is_mount_root()
                && found.within().is_some_and(|within| is_bind(&ops[within]));
            found.is_there() && (named_in_bind || leads_into_bind)
        });
        if let MountAction::Hide { required, .. } = &mut ops[at].action {
            *required = found;
        }
    }
}

/// Whether what `ops` establish over `root` rests on a name in a tree the
/// command can write, so the command is to be kept in the mount namespace the
/// name is held in; see [`MOUNT_FILTER`](crate::mechanism::seccomp::MOUNT_FILTER).
///
/// A mount stands at an entry, and the kernel keeps the entry's name only from a
/// process of the namespace the mount is in. In a tree the command can write,
/// one outside it replaces the entry, for whatever reads the tree by name
/// afterwards. Where the tree is the sandbox's own, or read-only, there is no
/// name to lose. So these rest on one:
///
/// - A path made read-only, whatever it lies in: its name is held wherever the
///   path leads.
/// - A hidden path in a tree the command can write, a root that is not read-only
///   included. Moved to another name, what it hides is in the next sandbox's
///   view.
/// - Any other mount inside a tree bound, mounted or layered onto a path of the
///   sandbox: a bind over an entry of it keeps the entry from the command as much
///   as it shows the command another. Not one in the root itself, whose contents
///   are the command's to change.
///
/// Which tree a mount stands in is [`Landings`]' answer: the latest earlier
/// mount above where this one comes to rest, with every link on either's path
/// followed. `/lib/app/key` hidden in a root whose `lib` leads to `usr/lib`
/// stands in a tree bound at `/usr/lib/app`, and one hidden at `/run/work/key`
/// in a tree bound at `/var/run/work`. A path the trees cannot be read far
/// enough to place is taken to lie in a tree the command can write wherever the
/// profile brings one.
pub(super) fn rests_on_a_name(ops: &[MountOp], root: &RootPlan, landings: &Landings) -> bool {
    let root_writable = match root {
        RootPlan::Bind { read_only, .. } | RootPlan::Overlay { read_only, .. } => !read_only,
        RootPlan::Empty | RootPlan::HostReadOnly | RootPlan::Host => false,
    };
    ops.iter().enumerate().any(|(at, op)| {
        let hidden = match &op.action {
            MountAction::ReadOnly { .. } => return true,
            MountAction::Hide { .. } => true,
            MountAction::Bind { .. }
            | MountAction::Raw { .. }
            | MountAction::Overlay { .. }
            | MountAction::File { .. } => false,
            // Each is mounted by the managed profile, before any tree of the
            // caller's.
            MountAction::Tmpfs { .. }
            | MountAction::Procfs { .. }
            | MountAction::Devpts { .. }
            // A link is no mount, and a file the command can replace anyway.
            | MountAction::Symlink { .. } => return false,
        };
        landings
            .in_tree(ops, at, brings_writable)
            .unwrap_or(root_writable && hidden)
    })
}

/// Whether `op` brings a tree the command can write that is not the sandbox's
/// own, so the names in it outlive the sandbox: a directory bound writable, a raw
/// bind or move, an overlay, or a raw mount of a filesystem that stands on
/// another.
fn brings_writable(op: &MountOp) -> bool {
    /// The filesystems an unprivileged mount makes an instance of that holds
    /// nothing from outside it. What a raw mount of any other brings may stand
    /// elsewhere, as an overlay's layers and a FUSE server's files do.
    const OWN: [&CStr; 10] = [
        c"tmpfs",
        c"ramfs",
        c"proc",
        c"sysfs",
        c"devpts",
        c"mqueue",
        c"cgroup",
        c"cgroup2",
        c"bpf",
        c"binfmt_misc",
    ];
    match &op.action {
        // A file is bound onto one the launch creates, and has no names in it,
        // as each of the managed `/dev`'s devices has none.
        MountAction::Bind { read_only, .. } => !read_only && op.create_file.is_none(),
        MountAction::Overlay { .. } => true,
        MountAction::Raw { fstype, flags, .. } => match Arrival::of_raw(*flags) {
            Some(Arrival::Tree | Arrival::Overlay) => true,
            Some(Arrival::Fresh) => !OWN.contains(&fstype.as_c_str()),
            None => false,
        },
        MountAction::Tmpfs { .. }
        | MountAction::Procfs { .. }
        | MountAction::Devpts { .. }
        | MountAction::Symlink { .. }
        | MountAction::Hide { .. }
        | MountAction::File { .. }
        | MountAction::ReadOnly { .. } => false,
    }
}

/// Builds the mount-target directory chain for a rootfs-relative path: one
/// [`MountDir`] per component, the first parent being the empty string, meaning
/// the rootfs itself.
///
/// The mount point itself — the last component — is created at `leaf_mode`,
/// the mode of the directory it stands for once the mount that covers it is
/// gone. Every ancestor created on the way to it is an ordinary directory.
pub(super) fn dir_chain<S: AsRef<OsStr>>(
    components: &[S],
    leaf_mode: RawMode,
) -> Result<Vec<MountDir>, Error> {
    let mut chain = Vec::with_capacity(components.len());
    let mut parent: Vec<u8> = Vec::new();
    for (depth, component) in components.iter().enumerate() {
        chain.push(MountDir {
            parent: CString::new(parent.clone()).map_err(|err| embedded_nul(err.into_vec()))?,
            leaf: cstring(component.as_ref())?,
            // Only the mount point itself carries the profile's mode; an
            // ancestor created on the way to it is an ordinary directory.
            mode: if depth + 1 == components.len() {
                leaf_mode
            } else {
                DIR_MODE
            },
        });
        if !parent.is_empty() {
            parent.push(b'/');
        }
        parent.extend_from_slice(component.as_ref().as_bytes());
    }
    Ok(chain)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::mechanism::OverlayPlan;
    use crate::placeholder::created_file_targets;
    use crate::spec::fixture::{placed_file, sh_in};
    use crate::spec::network::Network;

    /// A mount hides its own target and what sits beneath it, aligned on whole
    /// components, and every question of that shape reads the same answer: a
    /// sibling sharing a prefix is not beneath it, at the managed
    /// `resolv.conf` bind as at the placeholder bookkeeping.
    #[test]
    fn a_mount_covers_its_target_and_what_lies_beneath_it() {
        assert!(covers(c"etc", c"etc"));
        assert!(covers(c"etc", c"etc/resolv.conf"));
        assert!(!covers(c"et", c"etc/resolv.conf"));
        assert!(!covers(c"etc/resolv.conf", c"etc"));
        assert!(!covers(c"etc/resolv", c"etc/resolv.conf"));

        // A bind over a sibling whose name shares the prefix claims nothing,
        // and the managed bind stands.
        let sibling = Mount::Bind(Bind::new("/tmp", "/et"));
        assert!(!claims_resolv_conf(&sibling));
        assert!(claims_resolv_conf(&Mount::Bind(Bind::new("/tmp", "/etc"))));
    }

    #[test]
    fn named_nameservers_are_a_file_of_the_launchs_own_under_every_network() {
        let servers = [IpAddr::from([10, 0, 2, 3]), "fd00::3".parse().unwrap()];
        for network in [Network::Isolated, Network::Host, Network::None] {
            let cage = sh_in("/tmp")
                .network(network)
                .nameservers(servers)
                .build()
                .unwrap();
            assert_eq!(
                placed_file(&cage, "/etc/resolv.conf").as_deref(),
                Some("nameserver 10.0.2.3\nnameserver fd00::3\n"),
                "{network:?}",
            );
            // In place of the host's bind, not beside it.
            let host_bind = cage.plan.ops.iter().any(|op| {
                matches!(&op.action, MountAction::Bind { target, .. } if target.as_c_str() == RESOLV_CONF_TARGET)
            });
            assert!(!host_bind, "{network:?}");
            assert!(
                cage.resolved_inputs()
                    .mounts
                    .contains(&crate::ResolvedMount::File {
                        target: PathBuf::from("/etc/resolv.conf"),
                        contents: "nameserver 10.0.2.3\nnameserver fd00::3\n".to_string(),
                    }),
                "the provenance record names the file and what it holds",
            );
        }
        // A wait is a line beside them, within what the resolvers read.
        for (wait, timeout) in [(0, 5), (5, 5), (6, 6), (60, 60), (61, 60), (u64::MAX, 60)] {
            let wait = Duration::from_secs(wait);
            let cage = sh_in("/tmp").nameservers(servers).resolver_wait(wait);
            let named = "nameserver 10.0.2.3\nnameserver fd00::3\n";
            assert_eq!(
                placed_file(&cage.build().unwrap(), "/etc/resolv.conf"),
                Some(format!("{named}options timeout:{timeout} attempts:4\n")),
                "{wait:?}",
            );
        }
        // An empty list names none, and the host's bind stays the default.
        let none = sh_in("/tmp").nameservers([]).build().unwrap();
        assert_eq!(placed_file(&none, "/etc/resolv.conf"), None);
    }

    #[test]
    fn a_target_created_over_a_whiteout_puts_the_whiteout_back() {
        // The build records a target whose name the upper had whited out, and
        // the teardown, once the launch's empty file is gone, recreates the
        // whiteout: the upper goes on recording the deletion it held.
        let scratch = Scratch::new("whiteout-restore");
        let (upper, base) = (scratch.join("upper"), scratch.join("base"));
        std::fs::create_dir_all(upper.join("etc")).unwrap();
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::write(base.join("etc/shipped"), b"shipped").unwrap();
        if !ferroday_cage_testkit::overlay::whiteout(&upper.join("etc/shipped")) {
            return;
        }
        let mut lowering = Lowering::default();
        lowering
            .push_bind(&Bind::new("/etc/hostname", "/etc/shipped"))
            .unwrap();
        let frozen = |path: &Path| cstring(path.as_os_str()).unwrap();
        let root = RootPlan::Overlay {
            base: frozen(&base),
            overlay: OverlayPlan {
                lower: vec![frozen(&base)],
                upper: frozen(&upper),
                work: frozen(&scratch.join("work")),
            },
            read_only: false,
        };
        let landings = Landings::read(&lowering.ops, &root);
        let placeholders = created_file_targets(&lowering.ops, &landings);
        assert_eq!(placeholders.paths(), [Path::new("etc/shipped")]);
        assert_eq!(placeholders.whiteouts(), [Path::new("etc/shipped")]);

        // What the launch does: the target replaces the whiteout, and the
        // setup reports the file it created.
        std::fs::remove_file(upper.join("etc/shipped")).unwrap();
        std::fs::write(upper.join("etc/shipped"), b"").unwrap();
        let file = rustix::fs::lstat(upper.join("etc/shipped")).unwrap();
        let created = [crate::mechanism::CreatedTarget {
            op: lowering
                .ops
                .iter()
                .position(|op| op.create_file.is_some())
                .expect("the bind creates its target"),
            ino: file.st_ino,
        }];
        drop(crate::placeholder::PlaceholderGuard::of(
            &placeholders,
            &lowering.ops,
            &created,
            None,
        ));
        assert!(
            ferroday_cage_testkit::overlay::is_whiteout(&upper.join("etc/shipped")),
            "the whiteout is back",
        );
    }
}
