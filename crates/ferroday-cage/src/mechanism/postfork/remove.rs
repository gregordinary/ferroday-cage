//! The removal child's half: what runs in the child a map-assisted removal
//! forks, from entering the map to the outcome record, and the walk it takes,
//! which the caller's own first attempt takes too.

use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RawDir, SeekFrom};
use rustix::io::Errno;

use super::child::{MapDuty, MapFailure, StackBuf};
use super::frame;
use super::sys;
use crate::mechanism::remove::RemoveStep;
use crate::provision::containment;

/// The child: unshare, map, delete, report. Never returns.
pub(in crate::mechanism) fn removal_child(
    gate: BorrowedFd<'_>,
    parent: &CStr,
    leaf: &CStr,
    duty: MapDuty<'_>,
) -> ! {
    let report = |wire: u32, errno: Errno| {
        let _ = rustix::io::write(gate, &frame::encode_record(wire, errno.raw_os_error()));
    };

    // The gate is kept: the outcome record travels back on it.
    if let Err(failure) = crate::mechanism::postfork::child::enter_mapped_namespace(
        &[gate.as_raw_fd()],
        rustix::thread::UnshareFlags::empty(),
        duty,
        Some(gate),
    ) {
        match failure {
            // The caller left without applying the map; its own error is the
            // diagnostic, and the gate a report would travel on is closed.
            MapFailure::Abandoned => sys::exit_group(127),
            MapFailure::Step(step, errno) => {
                report(RemoveStep::from(step).wire(), errno);
                sys::exit_group(127)
            }
        }
    }

    let deleted = fs::open(
        parent,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .and_then(|parent| delete_tree(parent.as_fd(), leaf));
    match deleted {
        Ok(()) => {
            let _ = rustix::io::write(gate, &frame::encode_record(frame::RECORD_DONE, 0));
            sys::exit_group(0)
        }
        Err(errno) => {
            report(RemoveStep::Delete.wire(), errno);
            sys::exit_group(127)
        }
    }
}

/// Deletes `leaf` under the directory `parent`, whatever kind of entry it is,
/// holding at most five descriptors, `parent` among them, and constant memory.
///
/// Each pass over the start, the directory `leaf` names, unlinks what it can.
/// A non-empty directory in it is emptied in place: its own entries are
/// unlinked, and each non-empty directory among them is renamed up into the
/// start under a name of the walk's own, for a later pass to empty in turn. The
/// next pass removes the emptied one with `AT_REMOVEDIR`. Every directory is
/// renamed at most once, so a tree nested a hundred thousand levels deep costs
/// what a wide one of as many directories does, where a recursive removal holds
/// a descriptor and a stack frame per level and runs out of one or the other.
///
/// A rename up can be refused for want of room where a deletion is not: it can
/// need a block for the start's new entry, which a full filesystem or a spent
/// quota does not give, or one link more than the start may have
/// ([`is_no_room`]). The directory is then left where it is while the walk goes
/// on deleting, below it first, which is what makes room, and a later pass
/// tries it again. The refusal is the walk's failure, the first of the pass,
/// only where a whole pass over the start has deleted and renamed nothing.
/// Every other pass deletes an entry or gives a directory its one rename, so
/// without a writer adding to the tree the passes end.
///
/// The walk never climbs. Every directory it acts on is the start, which it
/// holds open, or one it reached by name from the start, each step from a
/// directory it held open. A concurrent writer that renames a directory the
/// walk is in somewhere outside the tree therefore takes nothing of the walk
/// out with it: the walk empties that directory where it now is, as it is the
/// tree's, and never reaches the directory it was moved into. A walk that
/// climbed back through `..` would follow such a directory out and unlink in
/// its new parent, with whatever privilege the walk holds.
///
/// It is the one walk every removal of a tree takes. The map-assisted child
/// runs it under the post-fork discipline, which it meets: it allocates
/// nothing, takes no lock, and cannot panic on what it reads. The caller's own
/// first attempt runs it in process, as the calling user. A removal that fails
/// partway leaves the tree partly removed, with directories from deeper in it
/// standing in the start under the walk's names.
///
/// A mount is never crossed: a mount point at `leaf`, or one inside the tree, is
/// `EBUSY`, and nothing the mount shows is removed. What is in the tree beside
/// one may be gone by then.
///
/// A btrfs subvolume in the tree is no mount, and is removed as a directory is
/// where nothing in it has to be renamed up: the kernel answers a rename out of
/// a subvolume with `EXDEV`, and that is the walk's failure.
///
/// A symbolic link is never followed: one at `leaf` is removed as a link, and
/// one inside the tree is unlinked like any other entry. An entry that is
/// already gone — `leaf` itself, or a name another process removed while a
/// pass was reading its directory — is the outcome asked for, not a failure.
/// So is the start itself gone: a writer that moves everything out of it and
/// removes it, which it can only do once it is empty, has removed the tree the
/// walk was removing, and nothing can be made in a removed directory, so the
/// walk ends there. What the writer moved out is no longer the tree's.
pub(crate) fn delete_tree(parent: BorrowedFd<'_>, leaf: &CStr) -> Result<(), Errno> {
    delete_tree_by(parent, leaf, containment::rename_noreplace)
}

/// [`delete_tree`], making its renames by `rename`, which takes what
/// [`containment::rename_noreplace`] does and answers as it does. The tests
/// stand a filesystem without room in for it.
fn delete_tree_by(
    parent: BorrowedFd<'_>,
    leaf: &CStr,
    rename: impl FnMut(BorrowedFd<'_>, &CStr, BorrowedFd<'_>, &CStr) -> Result<(), Errno>,
) -> Result<(), Errno> {
    // A plain entry (file or symlink) needs no walk at all. Linux reports the
    // attempt to unlink a directory as EISDIR; POSIX permits EPERM, so accept
    // both as "this is a directory".
    let refused = match fs::unlinkat(parent, leaf, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => return Ok(()),
        Err(errno @ (Errno::ISDIR | Errno::PERM)) => errno,
        Err(errno) => return Err(errno),
    };

    // EPERM is only a guess at "directory": an immutable file is refused the
    // same way. Where the open proves it was not one, the first refusal is the
    // honest diagnostic, not the ENOTDIR that disproved the guess.
    let start = match containment::open_child_dir_on_mount(parent, leaf) {
        Ok(start) => start,
        Err(Errno::NOENT) => return Ok(()),
        Err(Errno::NOTDIR) => return Err(refused),
        Err(errno) => return Err(errno),
    };
    let mut hoist = Hoist {
        start: start.as_fd(),
        named: 0,
        rename,
    };
    loop {
        // A fresh pass from the top each time: unlinking or renaming entries
        // while `getdents` reads the directory is safe, and an entry added
        // meanwhile is found by a later pass if not by this one.
        fs::seek(&start, SeekFrom::Start(0))?;
        let mut changed = false;
        let mut refused = None;
        let mut buf = [MaybeUninit::uninit(); 2048];
        let mut entries = RawDir::new(&start, &mut buf);
        while let Some(entry) = entries.next() {
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            match remove_entry(start.as_fd(), name, entry.file_type())? {
                Removal::Removed => changed = true,
                Removal::Gone => {}
                Removal::NotEmpty => {
                    let child = match containment::open_child_dir_on_mount(start.as_fd(), name) {
                        Ok(child) => child,
                        // Removed, or renamed away, since the pass found it.
                        Err(Errno::NOENT) => continue,
                        Err(errno) => return Err(errno),
                    };
                    match empty_into(child, &mut hoist)? {
                        Emptied::Empty => changed = true,
                        Emptied::StartGone => return Ok(()),
                        // Not empty yet, and still in the start, where the
                        // next pass finds it.
                        Emptied::NoRoom {
                            refusal,
                            changed: within,
                        } => {
                            changed |= within;
                            refused = refused.or(Some(refusal));
                        }
                    }
                }
            }
        }
        if !changed {
            if let Some(refusal) = refused {
                return Err(refusal);
            }
            // Nothing was left to remove: the start is empty.
            return match fs::unlinkat(parent, leaf, AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(errno) => Err(errno),
            };
        }
    }
}

/// What [`empty_into`] found once it stopped.
#[derive(Debug, PartialEq, Eq)]
enum Emptied {
    /// A pass over the directory found nothing left in it.
    Empty,
    /// The start is gone, so nothing more can be renamed up into it, and the
    /// walk is over; see [`delete_tree`].
    StartGone,
    /// The start had no room for a directory in it, and the walk deleted what it
    /// could below without emptying the directory.
    NoRoom {
        /// What the first rename the start had no room for was refused with.
        refusal: Errno,
        /// Whether anything in the directory, or below it, was deleted or
        /// renamed up all the same.
        changed: bool,
    },
}

/// Empties `dir`, a directory in the start: unlinks every entry it can, and
/// renames each non-empty directory in it up into the start, for the walk to
/// empty from there. Returns once a pass over `dir` finds nothing left, or
/// once the start is found gone.
///
/// Where the start has no room for a directory in `dir`, the walk goes down into
/// that one and does the same there, and so on, until it has emptied a
/// directory. So it deletes something even where nothing can be renamed. The
/// emptied one is removed from above, and since the walk does not climb, it
/// keeps hold of one directory it came down through, at most
/// [`RESUME_SPACING`] levels up, and goes down again from there until that one
/// is empty too. What is left above it, the walk reaches again from the start.
/// It returns as well once it has gone down without deleting anything.
///
/// It goes down at the first refusal rather than at the end of a pass, so a wide
/// directory is not gone over again for each one in it, and it holds three
/// directories at most.
fn empty_into(
    dir: OwnedFd,
    hoist: &mut Hoist<
        '_,
        impl FnMut(BorrowedFd<'_>, &CStr, BorrowedFd<'_>, &CStr) -> Result<(), Errno>,
    >,
) -> Result<Emptied, Errno> {
    let mut dir = dir;
    // The directory to go down again from, and how many levels below it `dir`
    // is. Where there is none, `dir` is that one itself.
    let mut resume: Option<OwnedFd> = None;
    let mut below_resume = 0u32;
    // Whether the walk has let go of the directory it was given.
    let mut let_go = false;
    let mut refused = None;
    // Whether anything changed since the walk last went down again, and at all.
    let mut changed_since = false;
    let mut changed_ever = false;
    loop {
        fs::seek(&dir, SeekFrom::Start(0))?;
        let mut changed = false;
        let mut below = None;
        let mut buf = [MaybeUninit::uninit(); 2048];
        let mut entries = RawDir::new(&dir, &mut buf);
        while let Some(entry) = entries.next() {
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            match remove_entry(dir.as_fd(), name, entry.file_type())? {
                Removal::Removed => changed = true,
                Removal::Gone => {}
                Removal::NotEmpty => match hoist.up(dir.as_fd(), name)? {
                    Hoisted::Moved | Hoisted::Gone => changed = true,
                    Hoisted::StartGone => return Ok(Emptied::StartGone),
                    Hoisted::NoRoom(refusal) => {
                        match containment::open_child_dir_on_mount(dir.as_fd(), name) {
                            Ok(child) => {
                                refused = refused.or(Some(refusal));
                                below = Some(child);
                                break;
                            }
                            // Removed, or renamed away, since.
                            Err(Errno::NOENT) => changed = true,
                            Err(errno) => return Err(errno),
                        }
                    }
                },
            }
        }
        changed_since |= changed;
        changed_ever |= changed;
        if let Some(child) = below {
            let above = std::mem::replace(&mut dir, child);
            if resume.is_none() || below_resume >= RESUME_SPACING {
                let_go |= resume.replace(above).is_some();
                below_resume = 0;
            }
            below_resume = below_resume.saturating_add(1);
            continue;
        }
        if changed {
            continue;
        }
        // `dir` is empty.
        if changed_since && let Some(above) = resume.take() {
            dir = above;
            changed_since = false;
            continue;
        }
        return Ok(match refused {
            Some(refusal) if let_go || resume.is_some() => Emptied::NoRoom {
                refusal,
                changed: changed_ever,
            },
            _ => Emptied::Empty,
        });
    }
}

/// How many levels below a directory it still holds [`empty_into`] goes, where
/// the start has no room, before it holds a lower one in its place.
///
/// The nearest one held is what the walk goes down again from for each
/// directory it empties, and the start for each it held in turn. So a nest of
/// `n` levels costs in the order of `n` times this spacing and `n` squared over
/// it, and a directory of an ordinary tree the depth it lies at.
const RESUME_SPACING: u32 = 256;

/// What [`remove_entry`] did with an entry.
enum Removal {
    /// It is removed.
    Removed,
    /// Something else removed it first; nothing is owed here.
    Gone,
    /// It is a directory with entries of its own.
    NotEmpty,
}

/// Removes the entry `name` in `dir` where it is a file, a link, or an empty
/// directory, or reports it as a directory with entries of its own.
///
/// `listed` is the type the directory was read to give the entry, which says
/// only which removal to try first: the entry may have been replaced since, and
/// a filesystem may give no type.
fn remove_entry(dir: BorrowedFd<'_>, name: &CStr, listed: FileType) -> Result<Removal, Errno> {
    if listed == FileType::Directory {
        match fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
            Ok(()) => return Ok(Removal::Removed),
            Err(Errno::NOENT) => return Ok(Removal::Gone),
            Err(Errno::NOTEMPTY | Errno::EXIST) => return Ok(Removal::NotEmpty),
            // Something else is there by now, and is removed as what it is.
            Err(Errno::NOTDIR) => {}
            Err(errno) => return Err(errno),
        }
    }
    match fs::unlinkat(dir, name, AtFlags::empty()) {
        Ok(()) => Ok(Removal::Removed),
        Err(Errno::NOENT) => Ok(Removal::Gone),
        // EISDIR on Linux, EPERM where POSIX allows it: a directory.
        Err(refused @ (Errno::ISDIR | Errno::PERM)) => {
            match fs::unlinkat(dir, name, AtFlags::REMOVEDIR) {
                Ok(()) => Ok(Removal::Removed),
                Err(Errno::NOENT) => Ok(Removal::Gone),
                Err(Errno::NOTEMPTY | Errno::EXIST) => Ok(Removal::NotEmpty),
                // Not a directory after all, so the EPERM that suggested one —
                // an immutable file, say — is the failure worth reporting.
                Err(Errno::NOTDIR) => Err(refused),
                Err(errno) => Err(errno),
            }
        }
        Err(errno) => Err(errno),
    }
}

/// What [`Hoist::up`] did with a directory.
#[derive(Debug, PartialEq, Eq)]
enum Hoisted {
    /// It is in the start now, under a name of the walk's own.
    Moved,
    /// Something else removed it first; nothing is owed here.
    Gone,
    /// The start is gone, and nothing can be renamed into it.
    StartGone,
    /// It is where it was: the start has no room for it, as the errno says.
    NoRoom(Errno),
}

/// Whether a rename's failure says that the directory it was made into has no
/// room for one more: a filesystem with no block left to give the entry
/// (`ENOSPC`), a quota with none (`EDQUOT`), or a directory with as many
/// subdirectories as its link count holds (`EMLINK`). Each is over once enough
/// has been deleted.
fn is_no_room(errno: Errno) -> bool {
    matches!(errno, Errno::NOSPC | Errno::DQUOT | Errno::MLINK)
}

/// The start of a walk, as the place directories deeper in the tree are
/// renamed up into.
struct Hoist<'a, R> {
    /// The start.
    start: BorrowedFd<'a>,
    /// The number in the last name given, which the names count up from across
    /// the walk.
    named: u32,
    /// The rename: [`containment::rename_noreplace`], but for a test's.
    rename: R,
}

impl<R> Hoist<'_, R>
where
    R: FnMut(BorrowedFd<'_>, &CStr, BorrowedFd<'_>, &CStr) -> Result<(), Errno>,
{
    /// Renames the directory `name` in `dir` up into the start, under the first
    /// name of the walk's own that the start does not hold.
    ///
    /// A name already taken, by an entry of the tree or by a concurrent writer,
    /// is passed over: [`containment::rename_noreplace`] refuses it.
    ///
    /// `ENOENT` names either end of the rename: the directory removed
    /// meanwhile, or the start, which the kernel answers the same for, since
    /// nothing can be made in a directory that has been removed. Asking after
    /// the directory tells the two apart, and a walk that took the second for
    /// the first would try the same rename for ever.
    fn up(&mut self, dir: BorrowedFd<'_>, name: &CStr) -> Result<Hoisted, Errno> {
        loop {
            self.named = self.named.wrapping_add(1);
            let mut new = StackBuf::<HOIST_NAME_LEN>::new();
            new.push(HOIST_PREFIX);
            new.push_decimal(self.named);
            let new = new.as_cstr();
            match (self.rename)(dir, name, self.start, new) {
                Ok(()) => return Ok(Hoisted::Moved),
                Err(Errno::NOENT) => {
                    return match fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                        Err(Errno::NOENT) => Ok(Hoisted::Gone),
                        Ok(_) => Ok(Hoisted::StartGone),
                        Err(errno) => Err(errno),
                    };
                }
                Err(Errno::EXIST | Errno::NOTEMPTY | Errno::NOTDIR | Errno::ISDIR) => continue,
                Err(errno) if is_no_room(errno) => return Ok(Hoisted::NoRoom(errno)),
                Err(errno) => return Err(errno),
            }
        }
    }
}

/// The start of every name the walk gives a directory it renames up into the
/// start.
const HOIST_PREFIX: &[u8] = b".removing-";

/// A buffer that holds [`HOIST_PREFIX`] and the decimal digits of any `u32`.
const HOIST_NAME_LEN: usize = 32;

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    /// A tree with directories nested several deep, each holding a file, and
    /// one of them at the top a writer can move.
    fn nested_tree(tree: &std::path::Path, depth: usize) {
        let mut level = tree.join("moved");
        for _ in 0..depth {
            std::fs::create_dir_all(&level).expect("a level is creatable");
            std::fs::write(level.join("file"), b"").expect("a file is writable");
            level = level.join("level");
        }
    }

    #[test]
    fn a_tree_nested_deep_and_wide_is_removed_without_climbing() {
        remove_deep_and_wide(&Scratch::new("remove-hoist"));
    }

    #[test]
    #[cfg(all(feature = "hardening", target_pointer_width = "64"))]
    fn a_tree_nested_deep_and_wide_is_removed_without_rename_noreplace() {
        // A directory renamed up has its name looked up first, and the rename
        // made plainly.
        if !crate::provision::containment::without_noreplace::stood_in(
            &ferroday_cage_testkit::test_name!(
                a_tree_nested_deep_and_wide_is_removed_without_rename_noreplace
            ),
        ) {
            return;
        }
        remove_deep_and_wide(&Scratch::new("remove-hoist-without-noreplace"));
    }

    /// Removes a tree in `dir` nested deep and wide, which the walk empties by
    /// renaming directories up, past a name it would give one that is taken.
    fn remove_deep_and_wide(dir: &std::path::Path) {
        let tree = dir.join("tree");
        nested_tree(&tree, 40);
        for wide in 0..40 {
            std::fs::create_dir_all(tree.join(format!("wide/{wide}/inner"))).unwrap();
            std::fs::write(tree.join(format!("wide/{wide}/inner/file")), b"").unwrap();
        }
        // A name the walk would give a directory it renames up is taken
        // already, and is passed over.
        std::fs::create_dir_all(tree.join(".removing-1/kept")).unwrap();
        delete_tree(open(dir).as_fd(), c"tree").expect("the tree is removed");
        assert!(!tree.exists());
    }

    /// The directory at `path`, held open as a walk's parent is.
    fn open(path: &std::path::Path) -> OwnedFd {
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the directory opens")
    }

    /// A rename the start has no room for is passed over while the walk goes on
    /// deleting, and tried again once it has, whether the room comes back after
    /// a while, as the walk empties what it renamed up already, or never.
    #[test]
    fn a_start_without_room_delays_a_removal_and_does_not_end_it() {
        /// A tree nested deep, and wide under one directory, with a name of the
        /// walk's own taken.
        fn deep_and_wide(name: &str) -> Scratch {
            let dir = Scratch::new(name);
            nested_tree(&dir.join("tree"), 40);
            for wide in 0..40 {
                let inner = dir.join(format!("tree/wide/{wide}/inner"));
                std::fs::create_dir_all(&inner).unwrap();
                std::fs::write(inner.join("file"), b"").unwrap();
            }
            std::fs::create_dir_all(dir.join("tree/.removing-1/kept")).unwrap();
            dir
        }

        // A disk or a quota that has room again after some renames, and one
        // that never has.
        for (refusal, refusals) in [
            (Errno::NOSPC, 1),
            (Errno::NOSPC, 100),
            (Errno::DQUOT, 100),
            (Errno::NOSPC, usize::MAX),
        ] {
            let dir = deep_and_wide("remove-no-space");
            let (mut moved, mut refused) = (0, 0);
            let removed = delete_tree_by(open(&dir).as_fd(), c"tree", |old, name, start, new| {
                if refused < refusals {
                    refused += 1;
                    return Err(refusal);
                }
                containment::rename_noreplace(old, name, start, new).inspect(|()| moved += 1)
            });
            assert_eq!(removed, Ok(()), "{refusal:?}, {refusals} times");
            assert!(!dir.join("tree").exists());
            assert!(refused >= refusals.min(100), "only {refused} refused");
            assert!(refusals > 1 || moved > 0, "the walk never tried again");
        }

        // A start that holds eight directories at most, as one at its link
        // limit does, and so has room again as the walk empties them.
        let dir = deep_and_wide("remove-no-link");
        let (mut moved, mut refused) = (0, 0);
        let removed = delete_tree_by(open(&dir).as_fd(), c"tree", |old, name, start, new| {
            if ferroday_cage_testkit::scratch::entries(&dir.join("tree")).len() >= 8 {
                refused += 1;
                return Err(Errno::MLINK);
            }
            containment::rename_noreplace(old, name, start, new).inspect(|()| moved += 1)
        });
        assert_eq!(removed, Ok(()));
        assert!(!dir.join("tree").exists());
        assert!(moved > 0 && refused > 0, "{moved} moved, {refused} refused");
    }

    /// A pass that deletes and renames nothing fails with the first refusal it
    /// met, rather than going over the same directories without end, and leaves
    /// a tree a later removal finishes.
    ///
    /// A writer brings it about: as each rename is refused, it empties the
    /// directory the walk then goes down into.
    #[test]
    fn a_pass_with_no_room_that_deletes_nothing_says_what_refused_it() {
        let dir = Scratch::new("remove-no-progress");
        let tree = dir.join("tree");
        for path in ["first/inner/deeper", "second/inner/deeper"] {
            std::fs::create_dir_all(tree.join(path)).unwrap();
        }
        let mut refusals = [Errno::DQUOT, Errno::NOSPC].into_iter();
        let removed = delete_tree_by(open(&dir).as_fd(), c"tree", |old, name, _, _| {
            let inner = containment::open_child_dir_on_mount(old, name)?;
            fs::unlinkat(&inner, c"deeper", AtFlags::REMOVEDIR)?;
            Err(refusals.next().expect("one pass meets two refusals"))
        });
        assert_eq!(removed, Err(Errno::DQUOT));
        assert_eq!(refusals.next(), None);
        assert_eq!(delete_tree(open(&dir).as_fd(), c"tree"), Ok(()));
        assert!(!tree.exists());
    }

    /// The walk holds five descriptors at most, its parent among them, however
    /// deep the tree and whether or not it can rename anything: it removes the
    /// tree in a process that may hold no more.
    #[test]
    fn a_removal_holds_five_descriptors_at_most() {
        use crate::mechanism::postfork::child::sweep_fds_keeping;

        for room in [true, false] {
            let dir = Scratch::new("remove-descriptors");
            // Deeper than the walk goes below one directory it holds.
            nested_tree(&dir.join("tree"), RESUME_SPACING as usize * 2 + 40);
            let parent = open(&dir);
            let probe = || {
                // Past the standard streams the process holds the parent
                // alone, on one of the first five numbers there, which are the
                // ones it may use.
                if sweep_fds_keeping(&[parent.as_raw_fd()]).is_err() {
                    return 10;
                }
                let Ok(parent) = rustix::io::fcntl_dupfd_cloexec(&parent, 0) else {
                    return 11;
                };
                if parent.as_raw_fd() > 3 + 4 || sweep_fds_keeping(&[parent.as_raw_fd()]).is_err() {
                    return 12;
                }
                let limit = rustix::process::Rlimit {
                    current: Some(3 + 5),
                    maximum: Some(3 + 5),
                };
                if rustix::process::setrlimit(rustix::process::Resource::Nofile, limit).is_err() {
                    return 13;
                }
                match delete_tree_by(parent.as_fd(), c"tree", |old, name, start, new| {
                    if room {
                        containment::rename_noreplace(old, name, start, new)
                    } else {
                        Err(Errno::NOSPC)
                    }
                }) {
                    Ok(()) => 0,
                    Err(_) => 20,
                }
            };
            // SAFETY: the probe makes raw syscalls over a path fixed before the
            // fork, with no allocation, no lock and no panic.
            let outcome = unsafe { sys::probe(probe) };
            assert_eq!(outcome, Ok(Some(0)), "with room: {room}");
            assert!(!dir.join("tree").exists());
        }
    }

    #[test]
    fn a_directory_renamed_out_of_the_tree_takes_the_walk_nowhere() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        // A writer moves a directory of the tree out of it and back, over and
        // over, while the walk removes the tree. Beside the tree, where the
        // directory goes, nothing is touched: the walk empties the directory
        // wherever it is, and never follows it to its new parent.
        for round in 0..10 {
            let dir = Scratch::new("remove-renamed");
            let (tree, outside) = (dir.join("tree"), dir.join("outside"));
            nested_tree(&tree, 32);
            std::fs::create_dir(&outside).unwrap();
            std::fs::write(outside.join("sentinel"), b"").unwrap();

            let stop = Arc::new(AtomicBool::new(false));
            let writer = {
                let stop = Arc::clone(&stop);
                let (inside, away) = (tree.join("moved"), outside.join("moved"));
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let _ = std::fs::rename(&inside, &away);
                        let _ = std::fs::rename(&away, &inside);
                    }
                })
            };
            let removed = delete_tree(open(&dir).as_fd(), c"tree");
            stop.store(true, Ordering::Relaxed);
            writer.join().unwrap();

            assert!(
                outside.join("sentinel").exists(),
                "round {round}: the walk reached beside the tree ({removed:?})",
            );
        }
    }

    /// A writer that moves a directory of the tree out and then removes the
    /// start, which it can once the start is empty, leaves the walk a directory
    /// to empty and no start to rename its own directories up into. The walk
    /// ends there: the start is gone, the outcome asked for, and what the
    /// writer moved out is no longer the tree's.
    #[test]
    fn a_start_removed_under_the_walk_ends_it() {
        let dir = Scratch::new("remove-start-gone");
        let (tree, outside) = (dir.join("tree"), dir.join("outside"));
        std::fs::create_dir_all(tree.join("moved/inner/deeper")).unwrap();
        std::fs::write(tree.join("moved/inner/deeper/file"), b"").unwrap();
        std::fs::create_dir(&outside).unwrap();
        // The walk holds the start, and a directory it opened from it on
        // finding that directory not empty.
        let (start, moved) = (open(&tree), open(&tree.join("moved")));
        std::fs::rename(tree.join("moved"), outside.join("moved")).unwrap();
        std::fs::remove_dir(&tree).unwrap();

        let (sender, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut hoist = Hoist {
                start: start.as_fd(),
                named: 0,
                rename: containment::rename_noreplace,
            };
            let _ = sender.send(empty_into(moved, &mut hoist));
        });
        let emptied = received
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("the walk renamed into the removed start without end");
        assert_eq!(emptied, Ok(Emptied::StartGone));
        assert!(outside.join("moved/inner/deeper/file").exists());
    }

    /// What a mount shows is not the tree's: a removal given a mount point, or
    /// meeting one deep in the tree, refuses it as busy and removes nothing the
    /// mount shows.
    #[test]
    fn a_mount_at_or_in_the_tree_is_never_crossed() {
        use crate::mechanism::postfork::child::{HOST_PROCFS, MapDuty};
        use rustix::mount::{self, MountPropagationFlags};
        use rustix::thread::UnshareFlags;

        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let dir = Scratch::new("remove-mounts");
        let path = |relative: &str| {
            std::ffi::CString::new(dir.join(relative).into_os_string().into_encoded_bytes())
                .expect("a scratch path holds no NUL")
        };
        for made in ["tree", "whole/a/b/mount", "outside/kept"] {
            std::fs::create_dir_all(dir.join(made)).expect("the tree is laid out");
        }
        let (parent, outside) = (path(""), path("outside"));
        let (tree, deep) = (path("tree"), path("whole/a/b/mount"));
        let (uid_line, gid_line) = crate::idmap::single_identity_lines();
        let probe = || {
            let duty = MapDuty::Write {
                procfs: HOST_PROCFS,
                uid_line: &uid_line,
                gid_line: &gid_line,
            };
            if crate::mechanism::postfork::child::enter_mapped_namespace(
                &[],
                UnshareFlags::NEWNS,
                duty,
                None,
            )
            .is_err()
                || mount::mount_change(
                    c"/",
                    MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
                )
                .is_err()
                || mount::mount_bind(outside.as_c_str(), tree.as_c_str()).is_err()
                || mount::mount_bind(outside.as_c_str(), deep.as_c_str()).is_err()
            {
                return 10;
            }
            let Ok(parent) = fs::open(
                parent.as_c_str(),
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) else {
                return 11;
            };
            match (
                delete_tree(parent.as_fd(), c"tree"),
                delete_tree(parent.as_fd(), c"whole"),
            ) {
                (Err(Errno::BUSY), Err(Errno::BUSY)) => 0,
                (Err(Errno::BUSY), _) => 20,
                _ => 21,
            }
        };
        // SAFETY: the probe makes raw syscalls over paths formatted before the
        // fork, with no allocation, no lock and no panic.
        let outcome = unsafe { sys::probe(probe) }.ok().flatten();
        assert!(
            dir.join("outside/kept").exists(),
            "{outcome:?}: the mount was crossed"
        );
        assert_eq!(outcome, Some(0));
    }
}
