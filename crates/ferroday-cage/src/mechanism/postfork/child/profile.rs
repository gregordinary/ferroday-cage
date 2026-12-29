//! The mount profile as the setup executes it.
//!
//! [`Profile`] is the frozen ops, the new root their paths are resolved
//! against, and a [`MountSlot`] per op, where the setup keeps what the op
//! mounted for as long as a later step needs it. A path beneath an earlier
//! mount is resolved from that mount's descriptor, its [`Anchor`], so that it
//! lands in the mount whatever renames the directories above it meanwhile. A
//! mount a later op covers anchors nothing from there on.
//! [`execute_op`] runs one op: it creates what the op asks for, resolves the
//! target, and performs the action. Every path is resolved to what the command
//! reaches at it, by [`Profile::reach`]. [`hold_name`] then holds the name of a
//! path made read-only, so that renaming a directory above it cannot carry the
//! mount away.

use std::cell::Cell;
use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, ResolveFlags, StatxFlags};
use rustix::io::Errno;
use rustix::mount;

use super::super::resolve;
use super::mount::{
    Setattr, attach, bind, clone_tree, links_to, mount_fresh, mount_overlay_at, read_only_in_place,
};
use super::reach::{Ahead, Own, Reached, parent_and_name};
use super::stack::{StackBuf, fd_path};
use super::targets::{create_mount_dir, hide, hold_file_target, place_file};
use crate::error::SetupStep;
use crate::mechanism::bounds::LINK_BUF;
use crate::mechanism::postfork::cover::Cover;
use crate::mechanism::{MountAction, MountOp, MountProfile, latest_cover, latest_cover_among};
use crate::provision::containment::{self, MAX_FOLLOWS};
use crate::spec::{beneath, covers};

/// The mount profile as the setup executes it: the frozen ops, the new root
/// their paths are resolved against, and a slot per op, where the setup keeps
/// what the op mounted for as long as it needs it again.
///
/// A path beneath an earlier mount is resolved from that mount's descriptor
/// rather than from the root, and so lands in that mount, which is where the
/// build places it, or where a link in that mount leads the command out of it
/// (see [`reach`](Self::reach)). Resolved from the root, the path would follow
/// whatever holds its directories when its step runs. A process writing a root
/// two sandboxes share could rename a mount point between two steps: the mount
/// moves with the directory it stands on, and a hide or a path made read-only
/// beneath it would land on nothing, or on an entry of that process's own, while
/// the command found the mount under the new name with nothing hidden in it.
///
/// A lookup that starts at a mount's root does not cross a mount stacked on
/// that root, which a step reaching the same place by another path makes: the
/// host root's `/var/run` hide, which follows the host's link to `/run` and
/// lands on the `/run` hide. So each step that brings a mount to rest on the
/// root of one the setup holds records it there (see [`MountSlot`]), and a path
/// beneath that root is resolved from the mount on top, which is what the
/// command sees.
///
/// A step covers a mount from further up as well, with the directory it stands
/// beneath, and where one of the two is spelled through a link, the paths do
/// not say so: `/work/l/b` made read-only over a bind at `/work/a/b/x`, where
/// `l` is a link to `a`. What the command sees there is a copy of the bind, or
/// nothing of it. So such a step is recorded too, and a later path beneath the
/// covered mount's target is resolved as if that mount were not there, from the
/// one it was made in, through what covers it.
///
/// That is recorded of a mount a later path of the profile lies beneath by name.
/// A link can lead a path into any other, so while a later step can meet such a
/// link (see [`MountProfile::last_led`]) every directory mounted is held, and
/// whether the one a link leads to is still in view is asked when it is met, by
/// [`settle_view`](Self::settle_view).
pub(super) struct Profile<'a> {
    /// The new root.
    pub(super) root: BorrowedFd<'a>,
    /// What the new root is, once a step has asked; see
    /// [`root_identity`](Self::root_identity).
    root_identity: Cell<Option<Identity>>,
    /// The ops, in the order they run.
    pub(super) ops: &'a MountProfile,
    /// One slot per op, allocated by the caller.
    pub(super) slots: &'a [MountSlot],
    /// The op whose procfs the command's nested identity map is written
    /// through, by a delegate inside the sandbox, which the setup keeps.
    pub(super) procfs: Option<usize>,
    /// What an `ENOSYS` from `mount_setattr` means for the ops that make a
    /// mount read-only.
    pub(super) setattr: Setattr,
    /// Whether [`reach`](Self::reach) refused a path that a link leads into a
    /// procfs, which its `ELOOP` alone does not tell from a path of too many
    /// links.
    pub(super) led_into_procfs: Cell<bool>,
}

/// What the setup keeps of one op of the mount profile, in a slot the caller
/// allocates, since the setup cannot.
#[derive(Default)]
pub(in crate::mechanism) struct MountSlot {
    /// What the op mounted, while a later step resolves a path beneath it or
    /// stacks onto it, and a hidden directory's tmpfs until it is made
    /// read-only.
    mount: Cell<Option<OwnedFd>>,
    /// The root of [`mount`](Self::mount), asked once, when the mount is kept,
    /// and `None` exactly where nothing is.
    ///
    /// It stays true for as long as the mount is held. A mount keeps its id from
    /// its creation until its last reference goes, whatever attaches it, moves
    /// it, remounts it or takes it out of the tree, and the descriptor is such a
    /// reference, so no other mount takes the id meanwhile. The directory a
    /// mount is rooted at is fixed when it is made.
    root: Cell<Option<Identity>>,
    /// The later op whose mount came to rest on this one's root and stands
    /// over its whole tree.
    covered_by: Cell<Option<usize>>,
    /// The first later op whose mount came to rest on a directory this one
    /// stands beneath, and covers it along with the rest of that directory.
    out_of_view_by: Cell<Option<usize>>,
}

impl MountSlot {
    /// Keeps `mount`, whose root is `root`.
    fn keep(&self, mount: OwnedFd, root: Identity) {
        self.mount.set(Some(mount));
        self.root.set(Some(root));
    }

    /// Gives up the mount, where the slot holds one.
    pub(super) fn release(&self) -> Option<OwnedFd> {
        self.root.set(None);
        self.mount.take()
    }

    /// The root of the mount the slot holds, or `None` where it holds none.
    pub(super) fn root(&self) -> Option<Identity> {
        self.root.get()
    }

    /// Calls `f` with the mount the slot holds, or answers `None` where it holds
    /// none.
    ///
    /// The mount is out of the slot for the call, so `f` does not reach the slot
    /// again.
    pub(super) fn lend<R>(&self, f: impl FnOnce(BorrowedFd<'_>) -> R) -> Option<R> {
        let mount = self.mount.take()?;
        let done = f(mount.as_fd());
        self.mount.set(Some(mount));
        Some(done)
    }
}

/// Where a path of an op is resolved from: beneath the target of the `op`th
/// op, which is what [`covers`] places it beneath, from the mount of the
/// `held`th, which stands on top of that target's mount.
#[derive(Clone, Copy)]
pub(super) struct Anchor {
    /// The op whose target the path lies at or beneath.
    pub(super) op: usize,
    /// The op whose mount the path is resolved from.
    pub(super) held: usize,
}

impl<'a> Profile<'a> {
    /// The profile `ops` of the root `root`, with no op of it run, and `slots`
    /// for what each will mount. `procfs` and `setattr` are the fields'.
    pub(super) fn new(
        root: BorrowedFd<'a>,
        ops: &'a MountProfile,
        slots: &'a [MountSlot],
        procfs: Option<usize>,
        setattr: Setattr,
    ) -> Profile<'a> {
        Profile {
            root,
            root_identity: Cell::new(None),
            ops,
            slots,
            procfs,
            setattr,
            led_into_procfs: Cell::new(false),
        }
    }

    /// The directory the sandbox's root is, asked of the kernel once: the
    /// profile holds the root for as long as it lives, and the root is attached
    /// before the first op runs, so the answer stays true as a slot's does.
    pub(super) fn root_identity(&self) -> Result<Identity, Errno> {
        if let Some(root) = self.root_identity.get() {
            return Ok(root);
        }
        let root = Identity::of(self.root)?;
        self.root_identity.set(Some(root));
        Ok(root)
    }

    /// What `reached` is: the root of a mount the setup holds, or whatever its
    /// descriptor names.
    fn identity(&self, reached: &Reached) -> Result<Identity, Errno> {
        let held = reached.on.and_then(|on| self.slots.get(on)?.root());
        match held {
            Some(root) => Ok(root),
            None => Identity::of(reached.fd.as_fd()),
        }
    }

    /// Where a path the `before`th op names is resolved from: the latest op
    /// before it whose mount stands at or above `path`, of those whose mount
    /// the setup holds, or `None` where there is none and `path` is resolved
    /// from the root.
    ///
    /// A hide that found nothing mounted nothing and holds no slot, so a path
    /// beneath it lands where it would with no hide, as the build reads it.
    pub(super) fn anchor(&self, before: usize, path: &CStr) -> Option<Anchor> {
        self.anchor_where(before, path, |_| true)
    }

    /// [`anchor`](Self::anchor), of the mounts that stand strictly above
    /// `path`: a lookup of `path` from one crosses by name whatever is mounted
    /// at `path` itself.
    pub(super) fn anchor_above(&self, before: usize, path: &CStr) -> Option<Anchor> {
        self.anchor_where(before, path, |target| target != path)
    }

    /// The latest op before the `before`th whose mount the setup holds, with no
    /// op before that one having put it out of view, and whose target covers
    /// `path` and is one `admits` takes, and the mount on top of it of those an
    /// op before the `before`th made.
    fn anchor_where(
        &self,
        before: usize,
        path: &CStr,
        admits: impl Fn(&CStr) -> bool,
    ) -> Option<Anchor> {
        let ops: &[MountOp] = self.ops;
        let admits = |cover: &Cover<'_, '_>| {
            admits(cover.over) && self.in_view(cover.at, before) && self.holds(cover.at)
        };
        // Every path an op names is its anchored path or leads to it, so what
        // covers it is among what covers that one, which the build settled. A
        // path a link names is looked for among them all.
        let named = ops.get(before).map(|op| op.action.anchored_path());
        let above = match named.is_some_and(|named| covers(path, named)) {
            true => self.ops.above(before),
            false => None,
        };
        let cover = match above {
            Some(above) => latest_cover_among(ops, above.iter().copied(), path, admits),
            None => latest_cover(ops.get(..before).unwrap_or(ops), path, admits),
        };
        let op = cover?.at;
        // Each cover is a later op, so the walk ends.
        let mut held = op;
        while let Some(over) = self.slots.get(held).and_then(|slot| slot.covered_by.get())
            && over < before
            && self.holds(over)
        {
            held = over;
        }
        Some(Anchor { op, held })
    }

    /// Whether no op before the `before`th has put the mount the `at`th made out
    /// of view.
    fn in_view(&self, at: usize, before: usize) -> bool {
        self.slots.get(at).is_some_and(|slot| {
            slot.out_of_view_by
                .get()
                .is_none_or(|covering| covering >= before)
        })
    }

    /// Records the mounts the setup holds that the mount rooted at `over`, which
    /// the `index`th op brought to rest in the mount `place` lies in, has put out
    /// of view: those that stand beneath the directory it came to rest on.
    ///
    /// One whose target this op's covers needs no record. This op is the later
    /// of the two, so a path beneath both is resolved from its mount. Nor does
    /// one no op after this one resolves a path beneath, and a mount of a file
    /// covers nothing. Nor does the mount `place` lies in: this op's stands on a
    /// directory of that mount, and climbing out of a mount never comes back to
    /// a directory within it.
    fn put_out_of_view(&self, index: usize, over: Identity, place: Identity) -> Result<(), Errno> {
        let Some((target, _)) = self.ops.get(index).and_then(|op| op.action.arrival()) else {
            return Ok(());
        };
        if !over.directory {
            return Ok(());
        }
        for (at, slot) in self.slots.iter().enumerate().take(index) {
            let Some(held) = slot.root() else {
                continue;
            };
            if slot.out_of_view_by.get().is_some()
                || !self.ops.anchors_after(at, index)
                || held.shares_mount(place)
            {
                continue;
            }
            let covered_by_path = self
                .ops
                .get(at)
                .and_then(|op| op.action.arrival())
                .is_some_and(|(earlier, _)| covers(target, earlier));
            if covered_by_path {
                continue;
            }
            let beneath = slot.lend(|mount| self.stands_beneath(mount, held, over));
            if beneath.transpose()? == Some(true) {
                slot.out_of_view_by.set(Some(index));
            }
        }
        Ok(())
    }

    /// Puts out of view each mount `path` lies in by name that an op before the
    /// `before`th has covered by another, until one is left that is in view or
    /// none is.
    ///
    /// [`put_out_of_view`](Self::put_out_of_view) asks the same of the mounts a
    /// later path lies beneath by name, as each is covered. This asks it of one
    /// a link has led to, which no name in the profile told of.
    pub(super) fn settle_view(&self, before: usize, path: &CStr) -> Result<(), Errno> {
        while let Some(Anchor { op, .. }) = self.anchor(before, path) {
            let Some(slot) = self.slots.get(op) else {
                return Ok(());
            };
            let mut covered = false;
            for later in op.saturating_add(1)..before {
                let over = self.slots.get(later).and_then(MountSlot::root);
                let Some(over) = over.filter(|over| over.directory) else {
                    continue;
                };
                let Some(held) = slot.root() else {
                    continue;
                };
                let beneath = slot.lend(|mount| self.stands_beneath(mount, held, over));
                if beneath.transpose()? == Some(true) {
                    slot.out_of_view_by.set(Some(later));
                    covered = true;
                    break;
                }
            }
            if !covered {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Whether `mount`, rooted at `held`, stands beneath the directory that the
    /// mount rooted at `over` came to rest on: climbing from it arrives at
    /// `over`, as a `..` into a covered directory arrives in what covers it.
    ///
    /// A mount of a file has no directory to climb from, and no path lies
    /// beneath it. One that a process renaming the directories above it has
    /// taken out of the root, where the climb ends short of the root or cannot
    /// go on, is beneath nothing the command sees.
    fn stands_beneath(
        &self,
        mount: BorrowedFd<'_>,
        held: Identity,
        over: Identity,
    ) -> Result<bool, Errno> {
        if !held.directory {
            return Ok(false);
        }
        let root = self.root_identity()?;
        let mut below = held;
        let mut dir = fs::openat(
            mount,
            c".",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        for _ in 0..MAX_HELD_DIRECTORIES {
            let up = match fs::openat(
                &dir,
                c"..",
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(up) => up,
                Err(Errno::NOENT) => return Ok(false),
                Err(errno) => return Err(errno),
            };
            let above = Identity::of(up.as_fd())?;
            if above.is(over) {
                return Ok(true);
            }
            if above.is(root) || above.is(below) {
                return Ok(false);
            }
            (dir, below) = (up, above);
        }
        Err(Errno::LOOP)
    }

    /// Whether the setup holds the mount the `at`th op made.
    fn holds(&self, at: usize) -> bool {
        self.slots.get(at).is_some_and(|slot| slot.root().is_some())
    }

    /// Whether the `at`th op mounts a tmpfs of the launch's own, which nothing
    /// outside the sandbox holds.
    fn is_own_tmpfs(&self, at: usize) -> bool {
        let action = self.ops.get(at).map(|op| &op.action);
        matches!(
            action,
            Some(MountAction::Tmpfs { .. } | MountAction::Hide { .. })
        )
    }

    /// The part of `path` beneath the target of the op `anchor` names, empty
    /// where `path` is that target, or `None` where `path` is not at or beneath
    /// it.
    pub(super) fn beneath<'p>(&self, anchor: Anchor, path: &'p CStr) -> Option<&'p CStr> {
        let (target, _) = self.ops.get(anchor.op)?.action.arrival()?;
        beneath(target, path)
    }

    /// Calls `f` with the descriptor a path beneath `anchor` is resolved from:
    /// the mount it names.
    ///
    /// The descriptor is lent out of its slot for the call, so `f` does not ask
    /// the profile for an anchor of its own. A slot that holds nothing is a
    /// defect, since [`anchor`](Self::anchor) names only one that does, and is
    /// reported as a bad descriptor, since this process must not panic.
    pub(super) fn within<R>(
        &self,
        anchor: Anchor,
        f: impl FnOnce(BorrowedFd<'_>) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        let slot = self.slots.get(anchor.held).ok_or(Errno::BADF)?;
        slot.lend(f).ok_or(Errno::BADF)?
    }

    /// The op before the `before`th whose mount the setup holds and has its
    /// root at `place`, if any: the mount a step that brings its own to rest at
    /// `place` stacks onto.
    fn held_at(&self, before: usize, place: Identity) -> Option<usize> {
        let earlier = self.slots.get(..before).unwrap_or(self.slots);
        earlier
            .iter()
            .rposition(|slot| slot.root().is_some_and(|root| place.is(root)))
    }
}

/// The directory of a mount a descriptor names, to tell it from another.
///
/// The mount is told by its id, which `statx` reports from Linux 5.8. Before
/// it, or where `statx` is refused, two names of one directory are taken for
/// one place: a tmpfs of the launch's own is one mount wherever it is named,
/// and a bind's root is its source's, which only another bind of that source
/// shares.
#[derive(Clone, Copy)]
pub(super) struct Identity {
    mount: Option<u64>,
    device: (u32, u32),
    inode: u64,
    /// Whether it is a directory at all, rather than a file a mount stands on or
    /// is rooted at.
    pub(super) directory: bool,
}

impl Identity {
    /// The directory of a mount `fd` names, or the file.
    pub(super) fn of(fd: BorrowedFd<'_>) -> Result<Identity, Errno> {
        let flags = StatxFlags::TYPE | StatxFlags::INO | StatxFlags::MNT_ID;
        match fs::statx(fd, c"", AtFlags::EMPTY_PATH, flags) {
            Ok(stat) => {
                let reported = StatxFlags::from_bits_retain(stat.stx_mask);
                Ok(Identity {
                    mount: reported
                        .contains(StatxFlags::MNT_ID)
                        .then_some(stat.stx_mnt_id),
                    device: (stat.stx_dev_major, stat.stx_dev_minor),
                    inode: stat.stx_ino,
                    directory: is_directory(stat.stx_mode.into()),
                })
            }
            Err(Errno::NOSYS | Errno::PERM) => {
                let stat = fs::fstat(fd)?;
                Ok(Identity {
                    mount: None,
                    device: (fs::major(stat.st_dev), fs::minor(stat.st_dev)),
                    inode: stat.st_ino,
                    directory: is_directory(stat.st_mode),
                })
            }
            Err(errno) => Err(errno),
        }
    }

    /// Whether the two name the same directory of the same mount.
    pub(super) fn is(self, other: Identity) -> bool {
        let mounts = match (self.mount, other.mount) {
            (Some(ours), Some(theirs)) => ours == theirs,
            _ => true,
        };
        mounts && (self.device, self.inode) == (other.device, other.inode)
    }

    /// Whether the two are known to lie in one mount, which a kernel that
    /// reports no mount id does not say.
    fn shares_mount(self, other: Identity) -> bool {
        self.mount.is_some() && self.mount == other.mount
    }
}

/// Whether `mode` is a directory's.
fn is_directory(mode: fs::RawMode) -> bool {
    FileType::from_raw_mode(mode) == FileType::Directory
}

/// Where an op brought a mount of its own to rest.
enum Place {
    /// Nowhere: a link, a hide of nothing, a raw remount or propagation change.
    Nowhere,
    /// On what the op's target leads to.
    At {
        /// The op whose mount that is the root of, where the path names the
        /// target of an earlier op whose mount the setup holds.
        on: Option<usize>,
        /// What it is, asked before the mount came to rest on it.
        target: Identity,
    },
}

/// Executes the profile's `index`th op, and keeps what it mounted where the
/// setup needs it again: where a later step resolves beneath it, can be led into
/// it by a link, or stacks onto its root, the procfs a delegate writes the
/// nested map through, and a hidden directory's tmpfs, to make it read-only
/// once the profile is in place.
///
/// What it mounted is told by its [`Identity`], asked once here, after the last
/// call that makes the mount: it is attached already, and carries its flags.
///
/// Every path the op names, its target, the directories made on the way to it
/// and the file a bind needs there, is resolved to what the command reaches at
/// it, from the mount it lies in (see [`Profile::reach`]). A raw mount is made
/// by path, which leaves no descriptor of what it mounted, so where the setup
/// needs it again, its target is opened once it is mounted, by name from the
/// nearest mount above it, which crosses into it. A later step lands in it as
/// long as nothing renames the directories between the two in that moment.
///
/// A path that a link leads into a procfs fails the op at a step of its own,
/// whichever of the op's steps met it.
pub(super) fn execute_op(
    profile: &Profile<'_>,
    index: usize,
    report_fd: BorrowedFd<'_>,
) -> Result<(), (SetupStep, Errno)> {
    execute(profile, index, report_fd).map_err(|(step, errno)| {
        if errno == Errno::LOOP && profile.led_into_procfs.get() {
            (SetupStep::FollowMountTargetIntoProc, errno)
        } else {
            (step, errno)
        }
    })
}

/// [`execute_op`], with each failure at the step that met it.
fn execute(
    profile: &Profile<'_>,
    index: usize,
    report_fd: BorrowedFd<'_>,
) -> Result<(), (SetupStep, Errno)> {
    let Some(op) = profile.ops.get(index) else {
        return Ok(());
    };
    let path = op.action.anchored_path();
    make_targets(profile, index, op, report_fd)
        .map_err(|errno| (SetupStep::CreateMountTarget, errno))?;
    let (place, mut mounted) = perform(profile, index, &op.action)?;

    let Place::At { on, target } = place else {
        return Ok(());
    };

    let failed = |errno| (SetupStep::OpenMountTarget, errno);
    // The mount this one came to rest on the root of, if the setup holds it.
    let stacked = on.or_else(|| profile.held_at(index, target));
    // The kernel mounts a directory on a directory alone, and a file on a file,
    // which has nothing beneath it for a link to lead to.
    let led_to = target.directory && profile.ops.last_led().is_some_and(|last| last > index);
    let kept = stacked.is_some()
        || profile.procfs == Some(index)
        || led_to
        || profile.ops.anchors_after(index, index);
    if matches!(op.action, MountAction::Raw { .. })
        && (kept || (target.directory && (0..index).any(|at| profile.holds(at))))
    {
        let reached = profile
            .reach(index, path, OFlags::PATH, Own::Crossed)
            .map_err(failed)?;
        mounted = Some(reached.fd);
    }
    let Some(mount) = mounted.filter(|_| kept || target.directory) else {
        return Ok(());
    };
    let root = Identity::of(mount.as_fd()).map_err(failed)?;
    profile
        .put_out_of_view(index, root, target)
        .map_err(failed)?;
    // A hidden directory is made read-only once the profile is in place.
    if (kept || matches!(op.action, MountAction::Hide { .. }))
        && let Some(slot) = profile.slots.get(index)
    {
        slot.keep(mount, root);
        if let Some(under) = stacked.and_then(|under| profile.slots.get(under)) {
            under.covered_by.set(Some(index));
        }
    }
    Ok(())
}

/// Makes what the `index`th op, `op`, needs at its target: the missing
/// directories on the way to it, and the file a file bind covers.
fn make_targets(
    profile: &Profile<'_>,
    index: usize,
    op: &MountOp,
    report_fd: BorrowedFd<'_>,
) -> Result<(), Errno> {
    const DIRECTORY: OFlags = OFlags::PATH.union(OFlags::DIRECTORY);
    let anchor = profile.anchor(index, op.action.anchored_path());
    // The directory a file bind's target is named in, and its name there.
    let mut directory = StackBuf::<LINK_BUF>::new();
    let file = op.create_file.as_deref().map(|file| {
        let (parent, name) = parent_and_name(file);
        directory.push(parent);
        (file, name)
    });
    // The last directory to make: the file's, or the target itself.
    let last = match file {
        Some(_) => directory.as_cstr(),
        None => op.action.anchored_path(),
    };
    // One directory at a time, beneath the mount the target lies in: those at
    // and above that mount's own target stood when its step resolved that
    // target through them. Each parent is resolved first, so a symlinked
    // component is followed as the command follows it, and an existing entry,
    // directory or symlink, is left alone. Where the last of them is there, so
    // are the rest.
    let dirs = match op.dirs.is_empty() || profile.stands(anchor, last) {
        true => &[],
        false => op.dirs.as_slice(),
    };
    for dir in dirs {
        if anchor.is_some_and(|anchor| profile.beneath(anchor, &dir.parent).is_none()) {
            continue;
        }
        let parent = profile.reach(index, &dir.parent, DIRECTORY, Own::Held)?;
        create_mount_dir(parent.fd.as_fd(), &dir.leaf, Mode::from_raw_mode(dir.mode))?;
    }

    // The target of a file bind must exist before a file can be bound onto
    // it; create it empty where the tree holds nothing at that path. One that
    // is an earlier mount's own target is a mount, there already.
    let Some((file, name)) = file else {
        return Ok(());
    };
    if anchor.is_some_and(|anchor| profile.beneath(anchor, file).is_none_or(CStr::is_empty)) {
        return Ok(());
    }
    if directory.dropped() {
        return Err(Errno::NAMETOOLONG);
    }
    let parent = profile.reach(index, directory.as_cstr(), DIRECTORY, Own::Held)?;
    // In a tmpfs of the launch's own, a file made is no other sandbox's to
    // remove, and none of the caller's either.
    let shared = !parent.on.is_some_and(|on| profile.is_own_tmpfs(on));
    let report = shared.then_some(report_fd);
    hold_file_target(parent.fd.as_fd(), name, index, report, || {
        profile
            .reach(index, file, OFlags::PATH, Own::Held)
            .map(|reached| reached.fd)
    })
}

/// What an op's target leads to, for a mount to come to rest on.
struct Target {
    /// A descriptor of it.
    fd: OwnedFd,
    /// The op whose mount it is the root of, as [`Reached::on`] says.
    on: Option<usize>,
    /// What it is.
    is: Identity,
}

impl Target {
    /// Where a mount made on it has come to rest.
    fn place(self) -> Place {
        Place::At {
            on: self.on,
            target: self.is,
        }
    }
}

/// Performs `action`, the `index`th op's, on its target, and returns where it
/// brought a mount to rest, with that mount where it holds a descriptor of it:
/// every action but a raw mount, which `mount(2)` makes by path.
fn perform(
    profile: &Profile<'_>,
    index: usize,
    action: &MountAction,
) -> Result<(Place, Option<OwnedFd>), (SetupStep, Errno)> {
    let (root, setattr) = (profile.root, profile.setattr);
    let reach = |oflags| {
        let reached = profile.reach(index, action.anchored_path(), oflags, Own::Held)?;
        let target = profile.identity(&reached)?;
        // A link can lead to the root itself, which is no place for a mount: one
        // there would cover every mount the profile has made.
        if target.is(profile.root_identity()?) {
            return Err(Errno::BUSY);
        }
        Ok(Target {
            fd: reached.fd,
            on: reached.on,
            is: target,
        })
    };
    let open = |oflags| reach(oflags).map_err(|errno| (SetupStep::OpenMountTarget, errno));
    let (target, mount) = match action {
        MountAction::Hide { required, .. } => {
            let target = match reach(OFlags::PATH) {
                Ok(target) => target,
                // Nothing at the path hides nothing, whether a name on it is
                // missing or one above its end is a file.
                Err(Errno::NOENT | Errno::NOTDIR) if !required => {
                    return Ok((Place::Nowhere, None));
                }
                Err(errno) => return Err((SetupStep::OpenMountTarget, errno)),
            };
            let directory = target.is.directory;
            let mount = hide(root, target.fd.as_fd(), directory, setattr)?;
            (target, mount)
        }
        MountAction::File { contents, .. } => {
            let target = open(OFlags::PATH)?;
            let mount = place_file(root, target.fd.as_fd(), contents, setattr)?;
            (target, mount)
        }
        MountAction::ReadOnly { .. } => {
            let target = open(OFlags::PATH)?;
            let mount = read_only_in_place(target.fd.as_fd(), setattr)?;
            (target, mount)
        }
        // A procfs is made from inside the new PID namespace, so the instance
        // presents the sandbox's processes and nothing else.
        MountAction::Tmpfs { fs, .. } => {
            let target = open(OFlags::PATH | OFlags::DIRECTORY)?;
            let mount = mount_fresh(target.fd.as_fd(), fs, SetupStep::MountTmpfs)?;
            (target, mount)
        }
        MountAction::Devpts { fs, .. } => {
            let target = open(OFlags::PATH | OFlags::DIRECTORY)?;
            let mount = mount_fresh(target.fd.as_fd(), fs, SetupStep::MountDevpts)?;
            (target, mount)
        }
        MountAction::Procfs { .. } => {
            let target = open(OFlags::PATH | OFlags::DIRECTORY)?;
            let fs = &crate::mechanism::procfs::FRESH_PROCFS;
            let mount = mount_fresh(target.fd.as_fd(), fs, SetupStep::MountProc)?;
            (target, mount)
        }
        MountAction::Bind {
            source,
            read_only,
            noexec,
            ..
        } => {
            let target = open(OFlags::PATH)?;
            let mount = bind(source, target.fd.as_fd(), *read_only, *noexec, setattr)?;
            (target, mount)
        }
        MountAction::Overlay {
            overlay, noexec, ..
        } => {
            let target = open(OFlags::PATH | OFlags::DIRECTORY)?;
            let mount = mount_overlay_at(overlay, target.fd.as_fd(), *noexec)?;
            (target, mount)
        }
        MountAction::Raw {
            source,
            fstype,
            flags,
            data,
            ..
        } => {
            // Only the target is interpreted: resolved like every other
            // target. Source, type, flags, and data pass through.
            let target = open(OFlags::PATH)?;
            mount::mount(
                source.as_c_str(),
                fd_path(&target.fd).as_cstr(),
                fstype.as_c_str(),
                *flags,
                data.as_c_str(),
            )
            .map_err(|errno| (SetupStep::MountRaw, errno))?;
            let place = match crate::mechanism::Arrival::of_raw(*flags) {
                Some(_) => target.place(),
                None => Place::Nowhere,
            };
            return Ok((place, None));
        }
        MountAction::Symlink { leaf, content, .. } => {
            // No mount, so the root itself is as good a place as any.
            let oflags = OFlags::PATH | OFlags::DIRECTORY;
            let dir = profile
                .reach(index, action.anchored_path(), oflags, Own::Held)
                .map_err(|errno| (SetupStep::OpenMountTarget, errno))?
                .fd;
            return match fs::symlinkat(content.as_c_str(), dir.as_fd(), leaf.as_c_str()) {
                Ok(()) => Ok((Place::Nowhere, None)),
                // The link this op makes, made by an earlier launch over the
                // same persistent root.
                Err(Errno::EXIST) if links_to(dir.as_fd(), leaf, content) => {
                    Ok((Place::Nowhere, None))
                }
                Err(errno) => Err((SetupStep::CreateSymlink, errno)),
            };
        }
    };
    Ok((target.place(), Some(mount)))
}

/// The most directories [`hold_name`] binds for one path: more than a path the
/// kernel resolves can hold, so reaching it means the walk never met a root.
const MAX_HELD_DIRECTORIES: usize = 4096;

/// Holds the name of a path made read-only: every directory between the
/// nearest mount above the path and the path itself is bound onto itself, a
/// mount point of its own, so renaming or removing one fails with `EBUSY`.
///
/// The read-only bind refuses a write, and a rename or removal of the path
/// itself, which is its mount point. The kernel asks only of the entry renamed
/// whether a mount stands on it, though, so renaming a directory above the
/// path would carry the bind away with it and leave the name free for a new
/// entry, which whatever reads the tree by name later reads instead: the
/// caller's own git, reading a working tree after the command.
///
/// `path` is the `index`th op's target, root-relative. Where a symbolic link is
/// at the path, the name held is the one the link leads to as well, where the
/// read-only bind stands: the link is an entry of its own, which no mount
/// holds. A directory that is an earlier op's own target is a mount root
/// already.
///
/// Each hold is a clone of the directory's tree with every mount beneath it,
/// so the read-only bind and each hold below stay in view, and runs after the
/// empty root and every hidden directory are made read-only, so a hold cloned
/// from one of them is as read-only as it. A hold above an earlier mount of the
/// profile covers that mount with its copy. A path in it made read-only is still
/// held, in the mount covered: the kernel refuses to rename a directory any
/// mount of the namespace stands on, whichever mount it is reached through and
/// whether that mount is in view.
pub(super) fn hold_name(
    profile: &Profile<'_>,
    index: usize,
    path: &CStr,
) -> Result<(), (SetupStep, Errno)> {
    let opened = |errno| (SetupStep::OpenMountTarget, errno);
    let mut path = Ahead::of(path).map_err(opened)?;
    let mut target = [0u8; LINK_BUF];
    for _ in 0..=MAX_FOLLOWS {
        let (parent, name) = parent_and_name(path.as_cstr());
        let mut directory = StackBuf::<LINK_BUF>::new();
        directory.push(parent);
        let reach = || {
            let oflags = OFlags::PATH | OFlags::DIRECTORY;
            profile
                .reach(index, directory.as_cstr(), oflags, Own::Held)
                .map_err(opened)
        };
        hold_directories(|| {
            reach().map(|reached| match reached.on {
                Some(_) => None,
                None => Some(reached.fd),
            })
        })?;
        match containment::read_link(reach()?.fd.as_fd(), name, &mut target) {
            Ok(Some(link)) => {
                let mut led = Ahead::of(c"").map_err(opened)?;
                led.lead(link).map_err(opened)?;
                if link.first() != Some(&b'/') {
                    led.lead(parent).map_err(opened)?;
                }
                path = led;
            }
            Ok(None) => return Err(opened(Errno::NAMETOOLONG)),
            // No link, so the entry the read-only bind stands at.
            Err(Errno::INVAL) => return Ok(()),
            Err(errno) => return Err(opened(errno)),
        }
    }
    Err(opened(Errno::LOOP))
}

/// Binds the directory `resolve` opens, and each above it up to the nearest
/// mount root, onto itself, the topmost first. `resolve` opening nothing names
/// a mount root.
///
/// The directories are counted by climbing from the lowest. Each is then reached
/// for its own hold by resolving the lowest anew and climbing as many: a
/// resolution crosses the holds made before it, so every hold is made in the one
/// above it. Made from the lowest up instead, the holds would all be made in the
/// one mount, and each would clone those below it along with what they cover,
/// twice as many mounts at every directory. From the top down, a hold clones the
/// mounts that stood beneath its directory and no other hold of the path, so a
/// path adds a mount for each directory held and a copy of every mount beneath
/// that directory.
///
/// Every resolution opens the directory the first one did, or the hold fails
/// with `ESTALE`: a process writing a root two sandboxes share can rename what
/// the path runs through between two of them.
fn hold_directories(
    resolve: impl Fn() -> Result<Option<OwnedFd>, (SetupStep, Errno)>,
) -> Result<(), (SetupStep, Errno)> {
    let held = |errno| (SetupStep::HoldReadOnlyName, errno);
    let identity = |dir: &OwnedFd| {
        fs::fstat(dir)
            .map(|stat| (stat.st_dev, stat.st_ino))
            .map_err(held)
    };
    let Some(mut dir) = resolve()? else {
        return Ok(());
    };
    let first = identity(&dir)?;
    let mut count = 0;
    while let Some(up) = directory_above(&dir).map_err(held)? {
        if count == MAX_HELD_DIRECTORIES {
            return Err(held(Errno::LOOP));
        }
        count = count.saturating_add(1);
        dir = up;
    }
    for climbs in (0..count).rev() {
        let mut dir = resolve()?.ok_or(held(Errno::STALE))?;
        if identity(&dir)? != first {
            return Err(held(Errno::STALE));
        }
        for _ in 0..climbs {
            dir = directory_above(&dir)
                .map_err(held)?
                .ok_or(held(Errno::STALE))?;
        }
        let tree = clone_tree(dir.as_fd()).map_err(held)?;
        attach(tree.as_fd(), dir.as_fd()).map_err(held)?;
    }
    Ok(())
}

/// Opens the directory above `dir`, or answers `None` where `dir` is the root
/// of its mount, which that mount holds in place, or of the sandbox.
///
/// `RESOLVE_NO_XDEV` refuses a `..` out of a mount, which tells a mount root
/// from a directory inside one on every kernel with `openat2`. The sandbox's
/// root has nothing above it where its mount stands on `/`, the process's own
/// root, and a `..` there opens the same directory.
fn directory_above(dir: &OwnedFd) -> Result<Option<OwnedFd>, Errno> {
    let up = match resolve::openat2(
        dir.as_fd(),
        c"..",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_XDEV,
    ) {
        Ok(up) => up,
        Err(Errno::XDEV) => return Ok(None),
        Err(errno) => return Err(errno),
    };
    let (below, above) = (fs::fstat(dir)?, fs::fstat(&up)?);
    let same = (below.st_dev, below.st_ino) == (above.st_dev, above.st_ino);
    Ok((!same).then_some(up))
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::mechanism::FreshFs;
    use crate::mechanism::postfork::child::fixture::{
        c_path, contents, op, open_root, run_profile,
    };
    use crate::mechanism::postfork::child::mount::{read_only_beneath, read_only_mount};
    use crate::mechanism::postfork::child::setup::finish_profile;

    /// A slot holding a descriptor, as one whose op mounted something.
    fn held_slot() -> MountSlot {
        let slot = MountSlot::default();
        let held =
            fs::open(c"/", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).expect("the root opens");
        let root = Identity::of(held.as_fd()).expect("the root is asked of");
        slot.keep(held, root);
        slot
    }

    #[test]
    fn a_path_is_resolved_from_the_latest_held_mount_above_it() {
        let ops = MountProfile::of(vec![
            op(MountAction::Tmpfs {
                target: c"work".into(),
                fs: FreshFs {
                    fstype: c"tmpfs",
                    params: &[],
                    limits: None,
                    attributes: mount::MountAttrFlags::empty(),
                },
            }),
            op(MountAction::Hide {
                target: c"work/secrets".into(),
                required: false,
            }),
            op(MountAction::Bind {
                source: c"/srv/tree".into(),
                target: c"work/tree".into(),
                read_only: false,
                noexec: false,
            }),
            op(MountAction::Symlink {
                parent: c"work/tree".into(),
                leaf: c"link".into(),
                content: c"target".into(),
            }),
        ]);
        // The hide found nothing, so it holds no slot.
        let slots = [
            held_slot(),
            MountSlot::default(),
            held_slot(),
            MountSlot::default(),
        ];
        let root = open_root(std::path::Path::new("/"));
        let profile = Profile::new(root.as_fd(), &ops, &slots, None, Setattr::Offered);
        let anchored = |before, path: &CStr| {
            let anchor = profile.anchor(before, path)?;
            Some((anchor.op, profile.beneath(anchor, path)?.to_owned()))
        };

        // Beneath the hide of nothing, the tmpfs under it.
        assert_eq!(
            anchored(2, c"work/secrets/key"),
            Some((0, c"secrets/key".into())),
        );
        // The bind is later, and nearer.
        assert_eq!(anchored(3, c"work/tree/a/b"), Some((2, c"a/b".into())),);
        // A target that is a mount's own is that mount, with nothing beneath.
        assert_eq!(anchored(3, c"work/tree"), Some((2, c"".into())));
        // Only the ops before the one asking count.
        assert_eq!(anchored(2, c"work/tree/a"), Some((0, c"tree/a".into())));
        // A path no mount covers is the root's whole, and so is a sibling
        // whose name only begins like a target.
        assert_eq!(anchored(4, c"etc/x"), None);
        assert_eq!(anchored(4, c"workshop"), None);
        // Strictly above: the mount at the path itself is crossed by name.
        let above = profile
            .anchor_above(4, c"work/tree")
            .expect("the tmpfs stands above it");
        assert_eq!(above.op, 0);
        assert_eq!(profile.beneath(above, c"work/tree"), Some(c"tree"));
    }

    #[test]
    fn a_path_beneath_a_mount_resolves_from_whatever_stacked_on_its_root() {
        let ops = MountProfile::of(vec![
            op(MountAction::Hide {
                target: c"run".into(),
                required: false,
            }),
            op(MountAction::Hide {
                target: c"var/run".into(),
                required: false,
            }),
        ]);
        let slots = [held_slot(), held_slot()];
        // The second hide reached the first's root through a link.
        slots[0].covered_by.set(Some(1));
        let root = open_root(std::path::Path::new("/"));
        let profile = Profile::new(root.as_fd(), &ops, &slots, None, Setattr::Offered);
        let anchor = profile.anchor(2, c"run/x").expect("the hide covers it");
        // Beneath the first hide's target, from the second's mount.
        assert_eq!((anchor.op, anchor.held), (0, 1));
        assert_eq!(profile.beneath(anchor, c"run/x"), Some(c"x"));
        // An op that ran before the cover resolves from the first.
        let anchor = profile.anchor(1, c"run/x").expect("the hide covers it");
        assert_eq!((anchor.op, anchor.held), (0, 0));
    }

    #[test]
    fn a_directory_stands_only_where_no_link_leads_to_it() {
        // One found so needs none of the directories on the way made. A link on
        // the way is left to the walk that makes them, which refuses one that
        // leads into a procfs.
        let dir = Scratch::new("stands");
        std::fs::create_dir_all(dir.join("work/sub")).unwrap();
        std::os::unix::fs::symlink("work", dir.join("link")).unwrap();
        std::os::unix::fs::symlink("sub", dir.join("work/link")).unwrap();
        let root = open_root(dir.path());
        let ops = MountProfile::of(vec![
            op(MountAction::ReadOnly {
                target: c"work".into(),
            }),
            op(MountAction::ReadOnly {
                target: c"work/sub".into(),
            }),
        ]);
        let slots = [MountSlot::default(), MountSlot::default()];
        let profile = Profile::new(root.as_fd(), &ops, &slots, None, Setattr::Offered);
        for (path, stands) in [
            (c"work/sub", true),
            (c"work/none", false),
            (c"link/sub", false),
            (c"work/link", false),
        ] {
            assert_eq!(profile.stands(None, path), stands, "{path:?} from the root");
        }
        let work = open_root(&dir.join("work"));
        let is = Identity::of(work.as_fd()).expect("the directory is asked of");
        slots[0].keep(work, is);
        let anchor = profile.anchor(1, c"work/sub");
        assert!(anchor.is_some());
        for (path, stands) in [
            (c"work", true),
            (c"work/sub", true),
            (c"work/none", false),
            (c"work/link", false),
            (c"elsewhere", false),
        ] {
            assert_eq!(profile.stands(anchor, path), stands, "{path:?} from `work`");
        }
    }

    #[test]
    fn a_root_s_carried_mounts_are_read_only_before_the_root_itself_is() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // A tree bound as a root is, with a mount standing in it, as a rootfs
        // carries one the host has beneath it.
        let dir = Scratch::new("read-only-beneath");
        let base = std::fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        let root = base.join("root");
        std::fs::create_dir_all(root.join("new")).unwrap();
        let made = |fd: BorrowedFd<'_>, at: &CStr| {
            fs::mkdirat(fd, at, Mode::RWXU).map_err(|errno| errno == Errno::ROFS)
        };
        for read_only in [false, true] {
            let tree = base.join(format!("tree-{read_only}"));
            std::fs::create_dir_all(tree.join("carried")).unwrap();
            let ops = [
                op(MountAction::Bind {
                    source: c_path(&tree),
                    target: c"new".into(),
                    read_only,
                    noexec: false,
                }),
                op(MountAction::Tmpfs {
                    target: c"new/carried".into(),
                    fs: FreshFs {
                        fstype: c"tmpfs",
                        params: &[],
                        limits: None,
                        attributes: mount::MountAttrFlags::empty(),
                    },
                }),
            ];
            let code = run_profile(
                &c_path(&root),
                &ops,
                None,
                || {},
                |profile| {
                    let Some(top) = profile.slots.first().and_then(MountSlot::release) else {
                        return 1;
                    };
                    let top = top.as_fd();
                    if made(top, c"carried/before") != Ok(()) {
                        return 2;
                    }
                    if read_only_beneath(top, profile.setattr).is_err() {
                        return 3;
                    }
                    // Below Linux 5.12 the kernel makes only the top read-only.
                    if profile.setattr == Setattr::Offered
                        && made(top, c"carried/after") != Err(true)
                    {
                        return 4;
                    }
                    // A mount point is still made in the root, unless its own
                    // mount was read-only to begin with.
                    let expected = if read_only { Err(true) } else { Ok(()) };
                    if made(top, c"point") != expected {
                        return 5;
                    }
                    if read_only_mount(top, profile.setattr).is_err() {
                        return 6;
                    }
                    if made(top, c"late") != Err(true) {
                        return 7;
                    }
                    0
                },
            );
            assert_eq!(code, Some(0), "a tree bound read-only: {read_only}");
            assert_eq!(tree.join("point").exists(), !read_only);
        }
    }

    #[test]
    fn a_rename_between_two_ops_cannot_move_a_later_one_out_of_the_mount_above_it() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // Another process writing the root renames the bind's mount point after
        // the bind and before the ops beneath it, and puts entries of its own
        // under the old name. The bind moves with its mount point, and the
        // hide and the path made read-only follow it there.
        let dir = Scratch::new("anchored-rename");
        let base = std::fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        let (root, project) = (base.join("root"), base.join("project"));
        std::fs::create_dir_all(root.join("work")).unwrap();
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::write(project.join(".env"), b"secret").unwrap();
        std::fs::write(project.join(".git/config"), b"config").unwrap();

        let ops = [
            op(MountAction::Bind {
                source: c_path(&project),
                target: c"work".into(),
                read_only: false,
                noexec: false,
            }),
            op(MountAction::Hide {
                target: c"work/.env".into(),
                required: false,
            }),
            op(MountAction::ReadOnly {
                target: c"work/.git".into(),
            }),
        ];
        let moved_env = c_path(&root.join("moved/.env"));
        let moved_config = c_path(&root.join("moved/.git/config"));
        let decoy_env = c_path(&root.join("work/.env"));
        let decoy_config = c_path(&root.join("work/.git/config"));
        let code = run_profile(
            &c_path(&root),
            &ops,
            None,
            || {
                std::fs::rename(root.join("work"), root.join("moved")).unwrap();
                std::fs::create_dir_all(root.join("work/.git")).unwrap();
                std::fs::write(root.join("work/.env"), b"decoy").unwrap();
                std::fs::write(root.join("work/.git/config"), b"decoy").unwrap();
            },
            |_| {
                let writable = |path: &CStr| {
                    fs::open(path, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty()).map(drop)
                };
                match contents(&moved_env) {
                    Some((_, 0)) => {}
                    _ => return 1,
                }
                match contents(&decoy_env) {
                    Some((buf, 5)) if &buf[..5] == b"decoy" => {}
                    _ => return 2,
                }
                if writable(&moved_config) != Err(Errno::ROFS) {
                    return 3;
                }
                if writable(&decoy_config).is_err() {
                    return 4;
                }
                0
            },
        );
        assert_eq!(
            code,
            Some(0),
            "1: the bound .env was not hidden; 2: the root's own .env was; 3: the bound \
             .git was left writable; 4: the root's own .git was made read-only; 100 and \
             up: the child could not set up",
        );
    }

    #[test]
    fn a_rename_cannot_move_what_a_link_out_of_a_mount_leads_to() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // The bound `.env` is an absolute link back into the bind, and `up` one
        // that climbs out of it into another, so each hide leaves the mount it
        // is named in. Another process renames both mount points first and puts
        // entries of its own under the old names. What each link leads to is
        // looked up in the mount the profile made at the name it leads to, and
        // is hidden there.
        let dir = Scratch::new("anchored-link-rename");
        let base = std::fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        let (root, project, beside) =
            (base.join("root"), base.join("project"), base.join("beside"));
        std::fs::create_dir_all(root.join("in/work")).unwrap();
        std::fs::create_dir_all(root.join("in/beside")).unwrap();
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&beside).unwrap();
        std::fs::write(project.join("real"), b"secret").unwrap();
        std::fs::write(beside.join("real"), b"secret").unwrap();
        std::os::unix::fs::symlink("/in/work/real", project.join(".env")).unwrap();
        std::os::unix::fs::symlink("../beside/real", project.join("up")).unwrap();
        let hide = |target: &CStr| {
            op(MountAction::Hide {
                target: target.into(),
                required: false,
            })
        };
        let ops = [
            op(MountAction::Bind {
                source: c_path(&beside),
                target: c"in/beside".into(),
                read_only: false,
                noexec: false,
            }),
            op(MountAction::Bind {
                source: c_path(&project),
                target: c"in/work".into(),
                read_only: false,
                noexec: false,
            }),
            hide(c"in/work/.env"),
            hide(c"in/work/up"),
        ];
        // The harness stops after the first op. Renamed with its parent before
        // the second bind, the first mount is moved and the second is made in
        // the directory put in its place, so each is out of the other's reach
        // by `..` and is found by the profile's name for it.
        let (moved, made) = (
            c_path(&root.join("moved/beside/real")),
            c_path(&root.join("in/work/real")),
        );
        let decoy = c_path(&root.join("in/beside/real"));
        let code = run_profile(
            &c_path(&root),
            &ops,
            None,
            || {
                std::fs::rename(root.join("in"), root.join("moved")).unwrap();
                std::fs::create_dir_all(root.join("in/work")).unwrap();
                std::fs::create_dir_all(root.join("in/beside")).unwrap();
                std::fs::write(root.join("in/beside/real"), b"decoy").unwrap();
            },
            |_| match (contents(&made), contents(&moved), contents(&decoy)) {
                (Some((_, 0)), Some((_, 0)), Some((_, 5))) => 0,
                (Some((_, 0)), _, _) => 1,
                _ => 2,
            },
        );
        assert_eq!(
            code,
            Some(0),
            "1: what the climbing link leads to was not hidden in the mount, or the decoy \
             was; 2: what the absolute link leads to was not; 100 and up: the child could \
             not set up",
        );
    }

    #[test]
    fn a_rename_cannot_move_the_names_held_out_of_the_mount_above_them() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // The names of a path made read-only are held once the profile is in
        // place. By then the other process has put a tree of its own at the
        // bind's name, and the directories held are those in the bind.
        let dir = Scratch::new("anchored-hold-rename");
        let base = std::fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        let (root, project) = (base.join("root"), base.join("project"));
        std::fs::create_dir_all(root.join("work")).unwrap();
        std::fs::create_dir_all(project.join("sub/.git")).unwrap();
        let ops = [
            op(MountAction::Bind {
                source: c_path(&project),
                target: c"work".into(),
                read_only: false,
                noexec: false,
            }),
            op(MountAction::ReadOnly {
                target: c"work/sub/.git".into(),
            }),
        ];
        let path = |path: &str| c_path(&root.join(path));
        let (held, gone) = (path("moved/sub"), path("moved/gone"));
        let (decoy, free) = (path("work/sub"), path("work/free"));
        let code = run_profile(
            &c_path(&root),
            &ops,
            None,
            || {
                std::fs::rename(root.join("work"), root.join("moved")).unwrap();
                std::fs::create_dir_all(root.join("work/sub/.git")).unwrap();
            },
            |profile| {
                if finish_profile(profile, None).is_err() {
                    return 1;
                }
                if fs::renameat(fs::CWD, &held, fs::CWD, &gone) != Err(Errno::BUSY) {
                    return 2;
                }
                match fs::renameat(fs::CWD, &decoy, fs::CWD, &free) {
                    Ok(()) => 0,
                    Err(_) => 3,
                }
            },
        );
        assert_eq!(
            code,
            Some(0),
            "1: the profile was not finished; 2: the bound directory was left free to \
             rename; 3: the other process's was held; 100 and up: the child could not set \
             up",
        );
    }

    #[test]
    fn a_mount_renamed_out_of_the_root_takes_the_ops_beneath_it_along() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // The mount point goes out of the root altogether, so climbing from the
        // mount never comes to the root. A step beneath it asks whether it has
        // covered that mount, and lands in it all the same.
        let dir = Scratch::new("anchored-rename-out");
        let base = std::fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        let (root, project) = (base.join("root"), base.join("project"));
        std::fs::create_dir_all(root.join("work")).unwrap();
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join(".env"), b"secret").unwrap();
        let ops = [
            op(MountAction::Bind {
                source: c_path(&project),
                target: c"work".into(),
                read_only: false,
                noexec: false,
            }),
            op(MountAction::Hide {
                target: c"work/.env".into(),
                required: false,
            }),
        ];
        let moved = c_path(&base.join("moved/.env"));
        let code = run_profile(
            &c_path(&root),
            &ops,
            None,
            || std::fs::rename(root.join("work"), base.join("moved")).unwrap(),
            |_| match contents(&moved) {
                Some((_, 0)) => 0,
                _ => 1,
            },
        );
        assert_eq!(
            code,
            Some(0),
            "1: the bound .env was not hidden; 100 and up: the child could not set up",
        );
    }

    #[test]
    fn what_a_slot_says_of_its_mount_stays_true_to_the_end_of_the_profile() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // Each mount is asked what it is once, as it is kept. Afterwards the
        // directory it stands in is renamed, others are made over and beneath
        // it, a raw remount changes it and a hidden directory is made read-only,
        // and none of them changes the answer. A hidden file is made read-only
        // from the start and nothing is made beneath it, so it is not kept.
        let dir = Scratch::new("slot-identity");
        let base = std::fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        let (root, project) = (base.join("root"), base.join("project"));
        std::fs::create_dir_all(root.join("work")).unwrap();
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(project.join("cache")).unwrap();
        std::fs::create_dir(project.join("deep")).unwrap();
        std::fs::write(project.join(".env"), b"secret").unwrap();
        let hide = |target: &CStr| {
            op(MountAction::Hide {
                target: target.into(),
                required: true,
            })
        };
        let ops = [
            op(MountAction::Bind {
                source: c_path(&project),
                target: c"work".into(),
                read_only: false,
                noexec: false,
            }),
            hide(c"work/.env"),
            hide(c"work/cache"),
            // Every flag the scratch directory's own mount may have, which a user
            // namespace may not take off: a `/tmp` of its own is often nodev.
            op(MountAction::Raw {
                source: c"".into(),
                target: c"work".into(),
                fstype: c"".into(),
                flags: mount::MountFlags::from_bits_retain(crate::mechanism::MS_REMOUNT)
                    | mount::MountFlags::BIND
                    | mount::MountFlags::NOSUID
                    | mount::MountFlags::NODEV
                    | mount::MountFlags::NOEXEC,
                data: c"".into(),
            }),
            op(MountAction::ReadOnly {
                target: c"work/cache".into(),
            }),
            hide(c"work/deep"),
        ];
        let code = run_profile(
            &c_path(&root),
            &ops,
            None,
            || std::fs::rename(root.join("work"), root.join("moved")).unwrap(),
            |profile| {
                if finish_profile(profile, None).is_err() {
                    return 1;
                }
                let mut held = 0;
                for slot in profile.slots {
                    let (Some(said), Some(Ok(is))) = (slot.root(), slot.lend(Identity::of)) else {
                        continue;
                    };
                    if !is.is(said) || is.directory != said.directory || !said.directory {
                        return 2;
                    }
                    held += 1;
                }
                // The bind, the two hidden directories, and the path made
                // read-only, which stands on the first of them.
                match (held, profile.holds(1)) {
                    (4, false) => 0,
                    (_, true) => 3,
                    _ => 4,
                }
            },
        );
        assert_eq!(
            code,
            Some(0),
            "1: the profile was not finished; 2: a slot's answer went stale; 3: the hidden \
             file was kept; 4: another count of mounts was; 100 and up: the child could not \
             set up",
        );
    }

    #[test]
    fn a_mount_stacked_on_another_through_a_link_takes_the_paths_beneath_it() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // A host root hides `/run` and `/var/run`, a link to it, so the second
        // hide's tmpfs lands on the first's. A link made at a path beneath
        // `/run` is made in the tmpfs on top, where it can be seen.
        let dir = Scratch::new("anchored-stack");
        let base = std::fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        let root = base.join("root");
        std::fs::create_dir_all(root.join("run")).unwrap();
        std::fs::create_dir_all(root.join("var")).unwrap();
        std::os::unix::fs::symlink("../run", root.join("var/run")).unwrap();

        let ops = [
            op(MountAction::Hide {
                target: c"run".into(),
                required: false,
            }),
            op(MountAction::Hide {
                target: c"var/run".into(),
                required: false,
            }),
            op(MountAction::Symlink {
                parent: c"run".into(),
                leaf: c"marker".into(),
                content: c"made".into(),
            }),
        ];
        let marker = c_path(&root.join("run/marker"));
        let code = run_profile(
            &c_path(&root),
            &ops,
            None,
            || {},
            |_| {
                let mut buffer = [0u8; LINK_BUF];
                match containment::read_link(fs::CWD, marker.as_c_str(), &mut buffer) {
                    Ok(Some(b"made")) => 0,
                    _ => 1,
                }
            },
        );
        assert_eq!(
            code,
            Some(0),
            "1: the link was made in the tmpfs underneath; 100 and up: the child could not \
             set up",
        );
    }

    #[test]
    fn a_hold_fails_where_the_directory_was_renamed_between_two_resolutions() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // Each hold resolves the directory again. A process writing the root
        // can put another at its path meanwhile, and a hold made above that one
        // would be one the path made read-only is not beneath.
        let dir = Scratch::new("held-rename");
        let base = std::fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        let root = base.join("root");
        std::fs::create_dir_all(root.join("mounted")).unwrap();
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::create_dir_all(root.join("other/b")).unwrap();
        let ops = [op(MountAction::Bind {
            source: c_path(&root),
            target: c"mounted".into(),
            read_only: false,
            noexec: false,
        })];
        let (held, other) = (
            c_path(&root.join("mounted/a/b")),
            c_path(&root.join("mounted/other/b")),
        );
        let hold = |later: &CStr| {
            run_profile(
                &c_path(&root),
                &ops,
                None,
                || {},
                |_| {
                    let resolved = Cell::new(0u32);
                    let outcome = hold_directories(|| {
                        let path = match resolved.replace(resolved.get() + 1) {
                            0 => held.as_c_str(),
                            _ => later,
                        };
                        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
                        fs::open(path, flags, Mode::empty())
                            .map(Some)
                            .map_err(|errno| (SetupStep::OpenMountTarget, errno))
                    });
                    match outcome {
                        Ok(()) => 0,
                        Err((SetupStep::HoldReadOnlyName, Errno::STALE)) => 1,
                        Err(_) => 2,
                    }
                },
            )
        };
        assert_eq!(hold(&held), Some(0), "1: refused; 2: failed otherwise");
        assert_eq!(hold(&other), Some(1), "0: held; 2: failed otherwise");
    }

    #[test]
    fn the_mount_a_delegate_writes_through_is_kept_from_its_own_step() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // The delegate inside a PID namespace writes the command's map through
        // the procfs the profile made, by the descriptor its step returned,
        // not by its path, which a process sharing the root can put another
        // directory at. A tmpfs stands in for it here, since a procfs needs a
        // PID namespace of its own to mount, and nothing beneath it would keep
        // it otherwise.
        let dir = Scratch::new("kept-procfs");
        let base = std::fs::canonicalize(dir.path()).expect("the scratch directory resolves");
        let root = base.join("root");
        std::fs::create_dir_all(root.join("proc")).unwrap();
        let ops = [op(MountAction::Tmpfs {
            target: c"proc".into(),
            fs: FreshFs {
                fstype: c"tmpfs",
                params: &[],
                limits: None,
                attributes: mount::MountAttrFlags::empty(),
            },
        })];
        let kept = |procfs| {
            run_profile(
                &c_path(&root),
                &ops,
                procfs,
                || {},
                |profile| {
                    let Some(held) = profile.slots.first().and_then(MountSlot::release) else {
                        return 1;
                    };
                    match fs::fstatfs(held.as_fd()) {
                        // `TMPFS_MAGIC`, which rustix does not name.
                        Ok(stat) if stat.f_type == 0x0102_1994 => 0,
                        _ => 2,
                    }
                },
            )
        };
        assert_eq!(kept(Some(0)), Some(0), "1: not kept; 2: not the tmpfs");
        assert_eq!(kept(None), Some(1), "nothing else keeps it");
    }
}
