//! The mount profile as the build freezes it.
//!
//! A [`MountOp`] is one step: the mount-target directories and the file-bind
//! target to create first, and the [`MountAction`] to perform once the target
//! exists. Every target is a root-relative C string, which the setup resolves
//! inside the new root. [`FreshFs`] describes a filesystem instance of the
//! sandbox's own as the mount API takes one, and [`Arrival`] says what an
//! action brings to rest on its target: an instance of its own, a tree that
//! stands elsewhere, or an overlay of such trees.

use std::ffi::{CStr, CString};

use rustix::fs::RawMode;
use rustix::mount::{MountAttrFlags, MountFlags, MountPropagationFlags};

use super::OverlayPlan;
use crate::spec::covers;

/// The mount profile, frozen: its ops in the order they run, and what their
/// paths say of one another, which the setup asks at every op.
///
/// The answers are pure functions of the ops, settled once here, where they can
/// be allocated, rather than by each launch after its fork. The ops are fixed
/// from then on, so the two cannot come apart: it dereferences to the ops and
/// gives nobody a mutable one.
#[derive(Debug, Clone, Default)]
pub(crate) struct MountProfile {
    /// The ops.
    ops: Vec<MountOp>,
    /// For each op, the earlier ones whose target its path lies at or beneath,
    /// the latest first.
    above: Vec<Vec<usize>>,
    /// For each op, the last later one whose path lies at or beneath its
    /// target.
    last_beneath: Vec<Option<usize>>,
    /// The last op whose path a link can lead out of the mount it lies in.
    last_led: Option<usize>,
}

impl MountProfile {
    /// Freezes `ops`, in the order they run.
    pub(crate) fn of(ops: Vec<MountOp>) -> MountProfile {
        let mut above = Vec::with_capacity(ops.len());
        let mut last_beneath = vec![None; ops.len()];
        for (index, op) in ops.iter().enumerate() {
            let path = op.action.anchored_path();
            let over: Vec<usize> = (0..index)
                .rev()
                .filter(|at| {
                    let arrival = ops[*at].action.arrival();
                    arrival.is_some_and(|(target, _)| covers(target, path))
                })
                .collect();
            for at in &over {
                last_beneath[*at] = Some(index);
            }
            above.push(over);
        }
        MountProfile {
            last_led: last_led(&ops),
            ops,
            above,
            last_beneath,
        }
    }

    /// The ops before the `index`th whose target the `index`th's path lies at
    /// or beneath, the latest first, or `None` where there is no `index`th op.
    ///
    /// A directory on the way to that path lies at or beneath no other target
    /// of an earlier op, though it need not lie beneath each of these.
    pub(crate) fn above(&self, index: usize) -> Option<&[usize]> {
        self.above.get(index).map(Vec::as_slice)
    }

    /// Whether an op later than the `after`th resolves a path beneath what the
    /// `index`th mounts.
    pub(crate) fn anchors_after(&self, index: usize, after: usize) -> bool {
        let last = self.last_beneath.get(index).copied().flatten();
        last.is_some_and(|last| last > after)
    }

    /// The last op whose path lies in a tree a link can lead it out of: one an
    /// earlier op brought from elsewhere, or one past a link an earlier op made.
    pub(crate) fn last_led(&self) -> Option<usize> {
        self.last_led
    }
}

impl std::ops::Deref for MountProfile {
    type Target = [MountOp];

    fn deref(&self) -> &[MountOp] {
        &self.ops
    }
}

/// The last of `ops` whose path lies in a tree a link can lead it out of: one an
/// earlier op brought from elsewhere, or one past a link an earlier op made.
///
/// A filesystem of the launch's own holds no link but those. One a raw mount
/// names can hold any.
fn last_led(ops: &[MountOp]) -> Option<usize> {
    (1..ops.len()).rev().find(|at| {
        let Some(path) = ops.get(*at).map(|op| op.action.anchored_path()) else {
            return false;
        };
        ops.iter().take(*at).any(|op| match &op.action {
            MountAction::Symlink { parent, .. } => covers_strictly(parent, path),
            MountAction::Raw { target, flags, .. } => {
                Arrival::of_raw(*flags).is_some() && covers_strictly(target, path)
            }
            action => action.arrival().is_some_and(|(over, arrival)| {
                arrival != Arrival::Fresh && covers_strictly(over, path)
            }),
        })
    })
}

/// Whether `path` lies beneath `over`, rather than at it. The root's top, the
/// empty path, is above every other.
fn covers_strictly(over: &CStr, path: &CStr) -> bool {
    over != path && (over.is_empty() || covers(over, path))
}

/// One frozen mount operation.
///
/// Every target path is a rootfs-relative `CString` the sandbox stage resolves
/// to what the command reaches at it, with every symbolic link followed inside
/// the new root, so none leads out into the host during the pre-pivot window:
/// against the new-root descriptor, or, beneath an earlier op's mount, against
/// that mount's descriptor, from the part of the path beneath that op's target.
/// Which op that is follows from the paths alone, as [`latest_cover`] answers
/// it, which is how the build reads the profile too.
///
/// [`latest_cover`]: crate::mechanism::latest_cover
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
    ///
    /// [`LaunchPlan::managed_placeholders`]: crate::mechanism::plan::LaunchPlan::managed_placeholders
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
/// probe mounts as a launch does. The limits of a tmpfs whose size the caller
/// chose are the one part that is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FreshFs {
    /// The filesystem type.
    pub(crate) fstype: &'static CStr,
    /// The parameters, in the order they are set.
    pub(crate) params: &'static [FsParam],
    /// What a tmpfs may hold, where the caller chose it; `None` leaves the
    /// kernel's default, or what `params` states.
    pub(crate) limits: Option<TmpfsLimits>,
    /// The attributes of the mount.
    pub(crate) attributes: MountAttrFlags,
}

/// What a tmpfs may hold, each a parameter's value in decimal, composed by the
/// build so that the launch formats nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TmpfsLimits {
    /// `size`: the bytes its files may take.
    pub(crate) size: CString,
    /// `nr_inodes`: the entries it may hold.
    pub(crate) inodes: CString,
}

impl TmpfsLimits {
    /// The parameters, by the key each is set under.
    pub(crate) fn params(&self) -> [(&'static CStr, &CStr); 2] {
        [(c"size", &self.size), (c"nr_inodes", &self.inodes)]
    }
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
        let value = |key: &CStr, value: &CStr| {
            format!("{}={}", key.to_string_lossy(), value.to_string_lossy())
        };
        let params = self.params.iter().map(|param| match param {
            FsParam::Flag(key) => key.to_string_lossy().into_owned(),
            FsParam::String(key, given) => value(key, given),
        });
        let limits = self.limits.iter().flat_map(TmpfsLimits::params);
        params
            .chain(limits.map(|(key, given)| value(key, given)))
            .collect::<Vec<_>>()
            .join(",")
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
        /// Whether to make the bind `noexec`, every mount beneath it included.
        /// A bind of the caller's that asks for it, and under
        /// [`LaunchPlan::noexec_writable`] each one that is not read-only, and
        /// the managed `/proc` and `resolv.conf`.
        ///
        /// [`LaunchPlan::noexec_writable`]: crate::mechanism::plan::LaunchPlan::noexec_writable
        noexec: bool,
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
        /// Whether to make the mount `noexec`.
        noexec: bool,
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
///
/// Arithmetic on the word alone, so the stages read a raw mount through it
/// after the fork as the build does before it.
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
    ///
    /// Flag tests alone, so the stages ask it after the fork as well.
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
    ///
    /// It allocates nothing, and the stages ask it after the fork.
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
    /// Every other path an op names leads to it: the directories made on the way
    /// to it, and a file bind's target.
    ///
    /// A borrow of the frozen action, which the stages ask after the fork.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mechanism::latest_cover;

    fn op(action: MountAction) -> MountOp {
        MountOp {
            dirs: Vec::new(),
            create_file: None,
            action,
        }
    }

    fn hide(target: &CStr) -> MountOp {
        op(MountAction::Hide {
            target: target.into(),
            required: false,
        })
    }

    fn bind(target: &CStr) -> MountOp {
        op(MountAction::Bind {
            source: c"/srv".into(),
            target: target.into(),
            read_only: false,
            noexec: false,
        })
    }

    #[test]
    fn a_frozen_profile_answers_as_its_ops_do() {
        // Every pair of an op and a path it names, its own and each directory
        // above it: what the build settled is what a walk of the ops finds.
        let profile = MountProfile::of(vec![
            bind(c"work"),
            hide(c"work/a/b"),
            op(MountAction::Symlink {
                parent: c"work/a".into(),
                leaf: c"link".into(),
                content: c"b".into(),
            }),
            bind(c"work/a"),
            hide(c"work/a/b/c"),
            hide(c"workshop"),
            bind(c"work"),
            hide(c"work/a/b/c"),
        ]);
        for (index, op) in profile.iter().enumerate() {
            let named = op.action.anchored_path();
            let above = profile.above(index).expect("the op is there");
            let paths = profile.iter().map(|op| op.action.anchored_path());
            for path in paths.filter(|path| covers(path, named)) {
                let walked = std::cell::RefCell::new(Vec::new());
                latest_cover(&profile[..index], path, |cover| {
                    walked.borrow_mut().push(cover.at);
                    false
                });
                let settled: Vec<usize> = above
                    .iter()
                    .copied()
                    .filter(|at| {
                        let arrival = profile[*at].action.arrival();
                        arrival.is_some_and(|(target, _)| covers(target, path))
                    })
                    .collect();
                assert_eq!(settled, walked.into_inner(), "op {index} at {path:?}");
            }
            for after in index..profile.len() {
                let walked = op.action.arrival().is_some_and(|(target, _)| {
                    let later = profile.iter().skip(after + 1);
                    let mut paths = later.map(|later| later.action.anchored_path());
                    paths.any(|path| covers(target, path))
                });
                assert_eq!(
                    profile.anchors_after(index, after),
                    walked,
                    "op {index} after {after}"
                );
            }
        }
        assert_eq!(profile.above(profile.len()), None);
    }
}
