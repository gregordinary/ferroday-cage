//! The nested user namespace's plan: the map it takes, and the procfs through
//! which that map is established, required of the profile exactly where the
//! chosen route reaches for one.

use std::ffi::CStr;

use rustix::fs::{Mode, OFlags};
use rustix::mount::MountFlags;

use super::target::{covers, sandbox_path};
use crate::command::cstring;
use crate::error::{ConfigError, Error};
use crate::idmap;
use crate::mechanism::{
    self, Arrival, IdentityPlan, MountAction, MountOp, NestedMap, NestedPlan, PresentPlan,
};

/// Composes the nested user namespace's plan: the map it takes, and the procfs
/// paths through which that map is established.
///
/// The map is the identity reflection of the sandbox's own, so the command sees
/// the same ids one namespace deeper; the tier follows the sandbox's, because
/// the kernel's one-id exception is what lets a process write its own map and
/// nothing richer. A presented identity is the one departure: the single
/// tier's one extent then gives the sandbox's root the presented ids inside,
/// which the same exception admits, since it constrains only the outside id.
///
/// A procfs is required exactly where the chosen route reaches for one, and a
/// profile that mounts none is then refused here rather than at launch, where
/// the failure would be an `ENOENT` on a path nobody asked for. Two of the
/// three routes reach for one: a self-written map, whose command names its own
/// map files by path after the pivot, and a delegated map inside a PID
/// namespace, whose delegate is inside the sandbox. The third — a delegated map
/// without a PID namespace — is written by the launch stage, outside, through
/// the host's own `/proc`, and needs nothing of the profile.
pub(super) fn build_nested_plan(
    identity: &IdentityPlan,
    present_as: Option<PresentPlan>,
    ops: &[MountOp],
    pid_namespace: bool,
) -> Result<NestedPlan, Error> {
    let (map, uid, gid) = match identity {
        // The single-identity tier collapses to one extent of one id, which is
        // all it ever had, and which the command may write for itself. Any
        // procfs serves: a process writing its own map reaches it through
        // `self`, which every instance resolves for its reader.
        IdentityPlan::Single => {
            let (_, procfs_target) =
                visible_procfs(ops, false).ok_or_else(|| procfs_refusal(ops, false))?;
            // The one extent names the sandbox's root, the writer's own id,
            // as the command is to see it: 0, or the presented identity.
            let (uid, gid) = present_as.map_or((0, 0), |presented| (presented.uid, presented.gid));
            let root = |inside| {
                vec![idmap::IdRange {
                    inside,
                    outside: 0,
                    count: 1,
                }]
            };
            (
                NestedMap::SelfWritten {
                    // The procfs as the command names it after the pivot:
                    // absolute, at the profile's own procfs target.
                    procfs: cstring(sandbox_path(procfs_target).as_os_str())?,
                },
                root(uid),
                root(gid),
            )
        }
        IdentityPlan::Ranged { map, .. } => {
            // Inside a PID namespace the delegate is the sandbox's own init and
            // reads the profile's procfs, which must then exist and be a *fresh*
            // instance: the delegate names the command's map files by the pid
            // its `fork` returned, an in-namespace pid a bound procfs from
            // outside does not index. See `procfs_op_target`.
            let procfs_op = if pid_namespace {
                let (op, _) = visible_procfs(ops, true).ok_or_else(|| procfs_refusal(ops, true))?;
                Some(op)
            } else {
                None
            };
            (
                NestedMap::Delegated { procfs_op },
                idmap::reflect_inside(map.uid()),
                idmap::reflect_inside(map.gid()),
            )
        }
    };

    Ok(NestedPlan {
        map,
        uid_lines: idmap::format_map(&uid),
        gid_lines: idmap::format_map(&gid),
    })
}

/// The op that mounts the procfs the sandbox ends up with, and its
/// rootfs-relative target, or `None` when the profile mounts none the nested
/// map can be established through.
///
/// The ops execute in order, so a later mount can hide an earlier one; the scan
/// follows the same order and drops a procfs another mount comes to rest on top
/// of. Where a profile mounts more than one, the last still visible is taken —
/// any of them would serve. An op that brings no mount to rest, such as a
/// remount or a propagation change, hides nothing; see
/// [`MountAction::arrival`]. Nor does a path made read-only, which binds the
/// tree it finds onto itself, a procfs within it included. Either can still
/// make a procfs unusable, by leaving it read-only, and one that does drops it
/// as a cover would.
fn visible_procfs(ops: &[MountOp], needs_fresh: bool) -> Option<(usize, &CStr)> {
    standing_procfs(ops, needs_fresh, Writable::Required)
}

/// Whether a procfs search holds candidates to being writable.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Writable {
    /// A read-only procfs is no candidate: the search the nested map rests on.
    Required,
    /// A read-only procfs is a candidate too: the search that tells a profile
    /// whose only procfs is read-only from one that has none.
    Ignored,
}

/// The refusal for a profile whose nested map finds no procfs to be written
/// through: the read-only one where read-only is the only reason one does not
/// count, and the plain refusal otherwise.
fn procfs_refusal(ops: &[MountOp], needs_fresh: bool) -> ConfigError {
    match standing_procfs(ops, needs_fresh, Writable::Ignored) {
        Some((_, target)) => ConfigError::NestedUsernsProcfsReadOnly {
            target: sandbox_path(target),
        },
        None => ConfigError::NestedUsernsNeedsProcfs,
    }
}

/// The search behind [`visible_procfs`] and [`procfs_refusal`]: the last
/// procfs candidate no later mount comes to rest on, and its op's index, with
/// `writable` deciding whether a read-only one counts.
fn standing_procfs(
    ops: &[MountOp],
    needs_fresh: bool,
    writable: Writable,
) -> Option<(usize, &CStr)> {
    // Walked backwards, because what is wanted is the *last* one still visible:
    // a candidate qualifies when nothing after it comes to rest on top of it.
    // Carrying only the most recent candidate forward instead would report no
    // procfs at all for a profile that mounted two and covered the second,
    // though the first is still standing.
    for (at, op) in ops.iter().enumerate().rev() {
        let Some(target) = procfs_op_target(op, needs_fresh, writable) else {
            continue;
        };
        let later = &ops[at + 1..];
        // A path made read-only brings the tree it finds back to rest where it
        // stood, the procfs with it, so it covers nothing; it leaves the
        // procfs read-only instead.
        let covered = later
            .iter()
            .filter(|later| !matches!(later.action, MountAction::ReadOnly { .. }))
            .filter_map(|later| later.action.arrival())
            .any(|(over, _)| covers(over, target));
        let read_only = writable == Writable::Required && left_read_only(later, target);
        if !covered && !read_only {
            return Some((at, target));
        }
    }
    None
}

/// Whether the last op among `later` that sets the read-only flag of the mount
/// at `target` leaves it read-only.
///
/// A remount acts on the mount standing at exactly its target, and sets the
/// flag to what it names. A path made read-only at `target` or above it makes
/// every mount within its tree read-only, this one included. The last of them
/// decides; a remount at another path leaves this mount as it was.
fn left_read_only(later: &[MountOp], target: &CStr) -> bool {
    later
        .iter()
        .rev()
        .find_map(|op| match &op.action {
            MountAction::Raw {
                target: at, flags, ..
            } if at.as_c_str() == target => {
                let flags = mechanism::raw_mount_flags(*flags);
                (flags & mechanism::MS_REMOUNT != 0)
                    .then_some(flags & MountFlags::RDONLY.bits() != 0)
            }
            MountAction::ReadOnly { target: at, .. } if covers(at, target) => Some(true),
            _ => None,
        })
        .unwrap_or(false)
}

/// The rootfs-relative target an op mounts a usable procfs on, or `None` for
/// every other op.
///
/// A fresh procfs instance is mounted by the stage that performs the setup, so
/// it presents the sandbox's own PID namespace whatever that namespace is. A
/// bind carries whichever namespace its source presents instead, which matters
/// in exactly one case: a delegate names the command's map files by the pid its
/// `fork` returned, which is a pid of the sandbox's own PID namespace, and a
/// bound procfs from outside that namespace does not index it. Everything else
/// is served by either kind, because a process writing its *own* map reaches it
/// through `self`, which every procfs instance resolves for its reader.
///
/// A raw mount is read by what the kernel will do with it rather than by what it
/// says, through [`MountAction::arrival`]: `mount(2)` ignores `fstype` entirely
/// when `MS_BIND` or `MS_MOVE` is set, so a raw op carrying either flag brings a
/// tree that already stood elsewhere however it spells its filesystem, and is
/// held to the bind rule rather than to the fresh-instance one. Reading it the
/// other way would let `RawMount::new("/proc").source("/proc").fstype("proc")
/// .flags(MS_BIND)` satisfy a requirement it does not meet, and the failure
/// would arrive at launch instead of as the typed build error this machinery
/// exists to give. A remount or a propagation change mounts nothing.
///
/// The map files are written, so a procfs that arrives read-only serves no
/// route: a read-only bind, a raw procfs carrying `MS_RDONLY`, and a bind of a
/// source mounted read-only. A bound tree must also be a procfs's root, since
/// the map files are named from there. A bind of `/proc/sys` or `/proc/1`
/// carries the procfs magic number and holds no `self` to name them under. A
/// bind of a file, which the build found to be one and creates its target as,
/// brings no directory at all, so nothing is asked of its source.
/// [`Writable::Ignored`] admits a procfs that arrives read-only, and nothing
/// else.
fn procfs_op_target(op: &MountOp, needs_fresh: bool, writable: Writable) -> Option<&CStr> {
    let admits = |procfs_writable: bool| procfs_writable || writable == Writable::Ignored;
    match (&op.action, op.action.arrival()?) {
        (MountAction::Procfs { target }, _) => Some(target),
        (
            MountAction::Bind {
                source,
                target,
                read_only,
                ..
            },
            _,
        ) => (!needs_fresh
            && op.create_file.is_none()
            && procfs_root_writable(source).is_some_and(|w| admits(w && !read_only)))
        .then_some(target.as_c_str()),
        (MountAction::Raw { source, target, .. }, (_, Arrival::Tree)) => (!needs_fresh
            && procfs_root_writable(source).is_some_and(admits))
        .then_some(target.as_c_str()),
        (
            MountAction::Raw {
                target,
                fstype,
                flags,
                ..
            },
            (_, Arrival::Fresh),
        ) => {
            let read_only = mechanism::raw_mount_flags(*flags) & MountFlags::RDONLY.bits() != 0;
            (fstype.as_bytes() == b"proc" && admits(!read_only)).then_some(target.as_c_str())
        }
        _ => None,
    }
}

/// Whether `op` brings the root of a procfs into view, of any kind and
/// read-only too: the procfs whose `self` a mount target beneath it would run
/// through. See [`lowering::refuse_own_entry_targets`](super::lowering::refuse_own_entry_targets).
pub(super) fn brings_procfs_root(op: &MountOp) -> bool {
    procfs_op_target(op, false, Writable::Ignored).is_some()
}

/// The inode number of a procfs's root directory, `PROC_ROOT_INO`, which every
/// procfs instance gives its root and nothing else in it.
const PROC_ROOT_INO: u64 = 1;

/// Whether the bind source is the root of a procfs, and then whether it is
/// mounted writable, by the filesystem's own magic number rather than by its
/// path: the managed profile binds `/proc`, and a caller is free to bind a
/// procfs mounted anywhere else. The number settles it for nearly every source,
/// so the rest is asked of a procfs alone.
///
/// A bind takes its source mount's flags, and `mount(2)` ignores `MS_RDONLY` on
/// the bind itself, so a source mounted read-only arrives read-only whatever the
/// op says. All three questions go to one descriptor, so they describe one
/// object.
///
/// A source that cannot be interrogated is not one, which is the safe answer:
/// the build then refuses rather than composing paths into a filesystem that
/// holds no map files. Where its mount flags cannot be read it is read-only,
/// for the same reason.
fn procfs_root_writable(source: &CStr) -> Option<bool> {
    let source = rustix::fs::open(source, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).ok()?;
    let procfs =
        rustix::fs::fstatfs(&source).is_ok_and(|stat| stat.f_type == rustix::fs::PROC_SUPER_MAGIC);
    let root = procfs && rustix::fs::fstat(&source).is_ok_and(|stat| stat.st_ino == PROC_ROOT_INO);
    root.then(|| {
        rustix::fs::fstatvfs(&source)
            .is_ok_and(|stat| !stat.f_flag.contains(rustix::fs::StatVfsMountFlags::RDONLY))
    })
}
