//! The mount profile lowered into the frozen ops a launch performs: the
//! managed profile first, then the caller's own mounts, and the checks of
//! what the managed `resolv.conf` and the profile's other paths claim.

use std::ffi::{CStr, CString, OsStr};
use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use rustix::fs::{Mode, OFlags, RawMode};
use rustix::mount::{MountAttrFlags, MountFlags};

use super::landing::Landings;
use super::mount::{Bind, Hide, Mount, OverlayMount, RawMount, ReadOnly, Symlink};
use super::overlay::{ResolvedOverlay, resolve_overlay};
use super::target::{covers, join_target, rel_cstring, sandbox_path_components, sandbox_target};
use crate::command::{cstring, embedded_nul};
use crate::error::{ConfigError, Error};
use crate::mechanism::{
    self, Arrival, Cover, FreshFs, FsParam, MountAction, MountDir, MountOp, RootPlan, latest_cover,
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
const DIR_MODE: RawMode = 0o755;

/// The sandbox path the host's resolver configuration is bound onto, and the
/// one a caller's own mount there replaces.
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// [`RESOLV_CONF`] as the root-relative target the lowered ops carry.
const RESOLV_CONF_TARGET: &CStr = c"etc/resolv.conf";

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
/// target's path wherever the link points.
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
/// it, or a tree, a link, a path made read-only or an overlay at a directory
/// above it.
fn claims_target(mount: &Mount, file: &CStr) -> bool {
    let arrival = match mount {
        // A link at the target or above it decides what the path names, as a
        // tree mounted there would. A path made read-only is a tree bound onto
        // itself.
        Mount::Bind(_) | Mount::Symlink(_) | Mount::ReadOnly(_) => Some(Arrival::Tree),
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
/// `nosuid` and `nodev`; see [`Lowering::push_dev`].
const DEV_TMPFS: FreshFs = FreshFs {
    fstype: c"tmpfs",
    params: &[FsParam::String(c"mode", c"0755")],
    attributes: MountAttrFlags::MOUNT_ATTR_NOSUID.union(MountAttrFlags::MOUNT_ATTR_NODEV),
};

/// The managed `/tmp` and `/dev/shm`: a world-writable sticky tmpfs, `nosuid`
/// and `nodev`.
const STICKY_TMPFS: FreshFs = FreshFs {
    fstype: c"tmpfs",
    params: &[FsParam::String(c"mode", c"1777")],
    attributes: MountAttrFlags::MOUNT_ATTR_NOSUID.union(MountAttrFlags::MOUNT_ATTR_NODEV),
};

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
    /// The overlays mounted at a path, resolved and not yet created, in the
    /// order of their ops; the build creates each once the whole configuration
    /// has been accepted.
    pub(super) overlays: Vec<ResolvedOverlay>,
}

impl Lowering {
    fn push(&mut self, op: MountOp, label: String) {
        self.ops.push(op);
        self.labels.push(label);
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
        );
        Ok(())
    }

    /// The host's procfs, bind-mounted: without a new PID namespace a fresh
    /// procfs instance would present the same processes — and the kernel
    /// refuses one in a user namespace when the host /proc carries
    /// overmounts (a systemd binfmt_misc automount, for example). The bind
    /// carries those submounts along.
    pub(super) fn push_proc_bind(&mut self) -> Result<(), Error> {
        self.push(
            MountOp {
                dirs: dir_chain(&["proc"], DIR_MODE)?,
                create_file: None,
                action: MountAction::Bind {
                    source: cstring(OsStr::new("/proc"))?,
                    target: rel_cstring(&["proc"])?,
                    read_only: false,
                },
            },
            "/proc".to_string(),
        );
        Ok(())
    }

    pub(super) fn push_dev(&mut self) -> Result<(), Error> {
        // The /dev tmpfs is `nosuid` and `nodev`. The device nodes are bound
        // from the host rather than made (`mknod` of a device is refused to an
        // unprivileged process, in a user namespace too), and each bind is a
        // mount of its own: the kernel asks whether a device may be opened of
        // the mount the node is reached through, which is the bind, carrying
        // the host `/dev`'s flags. `nodev` on the tmpfs refuses a node made in
        // the tmpfs itself, and nothing else.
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
                    },
                },
                format!("/dev/{device}"),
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
        );
        self.push(
            MountOp {
                dirs: dir_chain(&["dev", "shm"], STICKY_DIR_MODE)?,
                create_file: None,
                action: MountAction::Tmpfs {
                    target: rel_cstring(&["dev", "shm"])?,
                    fs: STICKY_TMPFS,
                },
            },
            "/dev/shm".to_string(),
        );
        Ok(())
    }

    pub(super) fn push_tmp(&mut self) -> Result<(), Error> {
        self.push(
            MountOp {
                dirs: dir_chain(&["tmp"], STICKY_DIR_MODE)?,
                create_file: None,
                action: MountAction::Tmpfs {
                    target: rel_cstring(&["tmp"])?,
                    fs: STICKY_TMPFS,
                },
            },
            "/tmp".to_string(),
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
            "{source:?} at {:?}{}",
            bind.target,
            if bind.read_only { ", read-only" } else { "" },
        );
        self.push(
            MountOp {
                dirs,
                create_file,
                action: MountAction::Bind {
                    source: cstring(source.as_os_str())?,
                    target: rel_cstring(&components)?,
                    read_only: bind.read_only,
                },
            },
            label,
        );
        Ok(())
    }

    /// An overlay mounted at a path, its layers resolved and checked here and
    /// created by the build later. Its target is a directory, created where
    /// missing as a directory bind's is.
    pub(super) fn push_overlay(&mut self, mount: &OverlayMount) -> Result<(), Error> {
        let overlay = resolve_overlay(None, &mount.overlay)?;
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
                },
            },
            label,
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
                    flags: MountFlags::from_bits_retain(flags),
                    data,
                },
            },
            format!("raw mount at {:?}", raw.target),
        );
        Ok(())
    }

    /// A hidden path. It creates nothing: what is at the path when the launch
    /// reaches it decides how it is hidden, and nothing there hides nothing.
    pub(super) fn push_hide(&mut self, hide: &Hide) -> Result<(), Error> {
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
        );
        Ok(())
    }

    /// A path made read-only where it stands, its name held from the directory
    /// it is in. It creates nothing: a path that is missing when the launch
    /// reaches it fails the launch.
    pub(super) fn push_read_only(&mut self, read_only: &ReadOnly) -> Result<(), Error> {
        let components = sandbox_path_components(&read_only.target)?;
        let (_, parents) = components
            .split_last()
            .expect("a mount target names at least one component");
        self.push(
            MountOp {
                dirs: Vec::new(),
                create_file: None,
                action: MountAction::ReadOnly {
                    target: rel_cstring(&components)?,
                    parent: rel_cstring(parents)?,
                },
            },
            format!("{:?} made read-only", read_only.target),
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
        );
        Ok(())
    }

    /// The sandbox's `resolv.conf` as a file of the launch's own naming
    /// `nameservers`, placed at the path the sandbox reads it through:
    /// `/etc/resolv.conf`, or under the host's own root, the file the host's
    /// leads to. Nothing is pushed where a mount of the caller's claims that
    /// file.
    ///
    /// The target is created where the root ships nothing there, and removed
    /// once the sandbox is gone, as the host's bind's is; see
    /// [`push_resolv_conf`](Self::push_resolv_conf).
    pub(super) fn push_nameservers(
        &mut self,
        nameservers: &[IpAddr],
        host_rootfs: bool,
        mounts: &[Mount],
    ) -> Result<(), Error> {
        // The host's own root shows the host's `/etc`, so the sandbox reads its
        // `resolv.conf` through whatever link the host keeps there, commonly one
        // into the hidden `/run`. The file goes where the link leads, created in
        // the hidden path's tmpfs. A host without the file leads nowhere, and
        // settling the host root's targets refuses the one named here.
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
        let contents = nameservers
            .iter()
            .map(|nameserver| format!("nameserver {nameserver}\n"))
            .collect::<String>()
            .into_bytes();
        self.push(
            MountOp {
                dirs: dir_chain(directories, DIR_MODE)?,
                create_file: Some(file.clone()),
                action: MountAction::File {
                    target: file,
                    contents,
                },
            },
            target.to_string_lossy().into_owned(),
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
        self.push(
            MountOp {
                dirs: dir_chain(&["etc"], DIR_MODE)?,
                create_file: Some(RESOLV_CONF_TARGET.to_owned()),
                action: MountAction::Bind {
                    source: cstring(source.as_os_str())?,
                    target: RESOLV_CONF_TARGET.to_owned(),
                    read_only: true,
                },
            },
            RESOLV_CONF.to_string(),
        );
        Ok(())
    }
}

/// Marks each hide the launch must find something at: one whose path lies
/// beneath a directory bound into the sandbox, where the bind's source holds an
/// entry at that path now.
///
/// A hide of nothing hides nothing, so one list of paths serves trees that hold
/// different subsets of them. Inside a tree the caller binds in, though, the
/// build can look, and an entry there that is gone at launch was moved or
/// removed meanwhile: by a command an earlier launch of the same sandbox ran,
/// renaming the directory it is in, for one, which leaves the entry under
/// another name the hide does not reach. The launch fails there rather than
/// hide nothing.
///
/// The path is looked up as the launch looks it up, from the source as a root,
/// following a link at the leaf inside it, so a link that leads nowhere is no
/// entry here either. A path made read-only between the bind and the hide shows
/// the bind's own tree, and is looked through. Beneath anything else, a
/// filesystem of the sandbox's own, an overlay, a raw mount or the root itself,
/// a hide is left as it is.
pub(super) fn require_found_hides(ops: &mut [MountOp]) {
    for at in 0..ops.len() {
        let MountAction::Hide { target, .. } = &ops[at].action else {
            continue;
        };
        let cover = latest_cover(&ops[..at], target, |cover| {
            !matches!(cover.op.action, MountAction::ReadOnly { .. })
        });
        let found = match cover {
            Some(Cover {
                op:
                    MountOp {
                        action: MountAction::Bind { source, .. },
                        ..
                    },
                rest,
                ..
            }) => !rest.is_empty() && found_beneath(source, rest),
            _ => false,
        };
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
/// - A hidden path in a tree the command can write, the root included. Moved to
///   another name, what it hides is in the next sandbox's view.
/// - Any other mount inside a tree bound, mounted or layered onto a path of the
///   sandbox: a bind over an entry of it keeps the entry from the command as much
///   as it shows the command another. Not one in the root itself, whose contents
///   are the command's to change.
///
/// A mount beneath an earlier one by the paths the profile names is in that
/// mount, where the launch resolves it from. Any other is looked up from the
/// root, through the links the root's own tree holds, so where the profile
/// brings a tree the command can write, [`Landings`] follows them to the tree
/// the mount comes to rest in: `/lib/app/key` hidden in a root whose `lib`
/// leads to `usr/lib` stands in a tree bound at `/usr/lib/app`. A path through
/// a link the profile makes, or one the root cannot be read far enough to
/// place, is taken to lie in a tree the command can write wherever the profile
/// brings one.
pub(super) fn rests_on_a_name(ops: &[MountOp], root: &RootPlan) -> bool {
    let root_writable = match root {
        RootPlan::Bind(_) | RootPlan::Overlay { .. } => true,
        RootPlan::Empty | RootPlan::HostReadOnly | RootPlan::Host => false,
    };
    // Read once, and only for a profile that brings a tree the command can
    // write: it is the root's tree read a name at a time.
    let landings = std::cell::OnceCell::new();
    ops.iter().enumerate().any(|(at, op)| {
        let (target, hidden) = match &op.action {
            MountAction::ReadOnly { .. } => return true,
            MountAction::Hide { target, .. } => (target, true),
            MountAction::Bind { target, .. }
            | MountAction::Raw { target, .. }
            | MountAction::Overlay { target, .. }
            | MountAction::File { target, .. } => (target, false),
            // Each is mounted by the managed profile, before any tree of the
            // caller's.
            MountAction::Tmpfs { .. }
            | MountAction::Procfs { .. }
            | MountAction::Devpts { .. }
            // A link is no mount, and a file the command can replace anyway.
            | MountAction::Symlink { .. } => return false,
        };
        let earlier = &ops[..at];
        let linked = earlier.iter().any(|op| match &op.action {
            MountAction::Symlink { parent, leaf, .. } => covers(&join_target(parent, leaf), target),
            _ => false,
        });
        if linked {
            return root_writable || earlier.iter().any(brings_writable);
        }
        // The mount the target lies inside: the latest whose own target is above
        // it. One at the target itself is what this one covers, and stands at
        // the same entry. A path made read-only shows the tree it found.
        let within = latest_cover(earlier, target, |cover| {
            !matches!(cover.op.action, MountAction::ReadOnly { .. })
                && cover.over != target.as_c_str()
        });
        match within {
            Some(cover) => brings_writable(cover.op),
            None => {
                (root_writable && hidden)
                    || (earlier.iter().any(brings_writable)
                        && landings.get_or_init(|| Landings::read(ops, root)).in_tree(
                            ops,
                            at,
                            brings_writable,
                        ))
            }
        }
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

/// Whether `relative` names an entry inside the directory `source`, resolved
/// as the launch resolves a path beneath a bind of it: with `RESOLVE_IN_ROOT`
/// from the directory, following a link at the leaf. A lookup that fails for
/// any reason finds nothing.
fn found_beneath(source: &CStr, relative: &CStr) -> bool {
    let Ok(source) = rustix::fs::open(
        source,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return false;
    };
    mechanism::resolve::openat2(
        std::os::fd::AsFd::as_fd(&source),
        relative,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        rustix::fs::ResolveFlags::IN_ROOT | rustix::fs::ResolveFlags::NO_MAGICLINKS,
    )
    .is_ok()
}

/// Builds the mount-target directory chain for a rootfs-relative path: one
/// [`MountDir`] per component, the first parent being the empty string, meaning
/// the rootfs itself.
///
/// The mount point itself — the last component — is created at `leaf_mode`,
/// the mode of the directory it stands for once the mount that covers it is
/// gone. Every ancestor created on the way to it is an ordinary directory.
fn dir_chain<S: AsRef<OsStr>>(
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

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::placeholder::{RootLayers, created_file_targets};
    use crate::provision::rooted::Rooted;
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
        let lower = [base.clone()];
        let placeholders = created_file_targets(
            &lowering.ops,
            &RootLayers::Overlay {
                upper: &upper,
                lower: &lower,
            },
        );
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
        let stat = rustix::fs::lstat(upper.join("etc/shipped")).expect("the name is taken");
        assert!(Rooted::is_whiteout(&stat), "the whiteout is back");
    }
}
