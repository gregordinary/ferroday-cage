//! The removal child's half: what runs in the child a map-assisted removal
//! forks, from entering the map to the outcome record, and the walk it takes,
//! which the caller's own first attempt takes too.

use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

use rustix::fs::{self, AtFlags, Mode, OFlags, RawDir, SeekFrom};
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
/// holding at most three descriptors and constant memory.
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
/// The walk never climbs. Every directory it acts on is the start, which it
/// holds open, or one it opened by name from the start, so a concurrent writer
/// that renames a directory the walk is in somewhere outside the tree takes
/// nothing of the walk out with it: the walk empties that directory where it
/// now is, as it is the tree's, and never reaches the directory it was moved
/// into. A walk that climbed back through `..` would follow such a directory
/// out and unlink in its new parent, with whatever privilege the walk holds.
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
pub(crate) fn delete_tree(parent: BorrowedFd<'_>, leaf: &CStr) -> Result<(), Errno> {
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
    let start = match crate::provision::containment::open_child_dir_on_mount(parent, leaf) {
        Ok(start) => start,
        Err(Errno::NOENT) => return Ok(()),
        Err(Errno::NOTDIR) => return Err(refused),
        Err(errno) => return Err(errno),
    };
    let mut hoisted = 0;
    loop {
        // A fresh pass from the top each time: unlinking or renaming entries
        // while `getdents` reads the directory is safe, and an entry added
        // meanwhile is found by a later pass if not by this one.
        fs::seek(&start, SeekFrom::Start(0))?;
        let mut changed = false;
        let mut buf = [MaybeUninit::uninit(); 2048];
        let mut entries = RawDir::new(&start, &mut buf);
        while let Some(entry) = entries.next() {
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            match remove_entry(start.as_fd(), name)? {
                Removal::Removed => changed = true,
                Removal::Gone => {}
                Removal::NotEmpty => {
                    let child = match crate::provision::containment::open_child_dir_on_mount(
                        start.as_fd(),
                        name,
                    ) {
                        Ok(child) => child,
                        // Removed, or renamed away, since the pass found it.
                        Err(Errno::NOENT) => continue,
                        Err(errno) => return Err(errno),
                    };
                    empty_into(child.as_fd(), start.as_fd(), &mut hoisted)?;
                    changed = true;
                }
            }
        }
        if !changed {
            // Nothing was left to remove: the start is empty.
            return match fs::unlinkat(parent, leaf, AtFlags::REMOVEDIR) {
                Ok(()) | Err(Errno::NOENT) => Ok(()),
                Err(errno) => Err(errno),
            };
        }
    }
}

/// Empties `dir`, a directory in `start`: unlinks every entry it can, and
/// renames each non-empty directory in it up into `start`, for the walk to
/// empty from there. Returns once a pass over `dir` finds nothing left.
fn empty_into(dir: BorrowedFd<'_>, start: BorrowedFd<'_>, hoisted: &mut u32) -> Result<(), Errno> {
    loop {
        fs::seek(dir, SeekFrom::Start(0))?;
        let mut changed = false;
        let mut buf = [MaybeUninit::uninit(); 2048];
        let mut entries = RawDir::new(dir, &mut buf);
        while let Some(entry) = entries.next() {
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            match remove_entry(dir, name)? {
                Removal::Removed => changed = true,
                Removal::Gone => {}
                Removal::NotEmpty => {
                    hoist(dir, name, start, hoisted)?;
                    changed = true;
                }
            }
        }
        if !changed {
            return Ok(());
        }
    }
}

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
fn remove_entry(dir: BorrowedFd<'_>, name: &CStr) -> Result<Removal, Errno> {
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

/// Renames the directory `name` in `dir` up into `start`, under the first name
/// of the walk's own that `start` does not hold.
///
/// The names count up from `hoisted`, which keeps the count across the walk. A
/// name already taken, by an entry of the tree or by a concurrent writer, is
/// passed over: [`containment::rename_noreplace`] refuses it.
fn hoist(
    dir: BorrowedFd<'_>,
    name: &CStr,
    start: BorrowedFd<'_>,
    hoisted: &mut u32,
) -> Result<(), Errno> {
    loop {
        *hoisted = hoisted.wrapping_add(1);
        let mut new = StackBuf::<HOIST_NAME_LEN>::new();
        new.push(HOIST_PREFIX);
        new.push_decimal(*hoisted);
        let new = new.as_cstr();
        match containment::rename_noreplace(dir, name, start, new) {
            Ok(()) => return Ok(()),
            // Removed meanwhile: nothing left to hoist.
            Err(Errno::NOENT) => return Ok(()),
            Err(Errno::EXIST | Errno::NOTEMPTY | Errno::NOTDIR | Errno::ISDIR) => continue,
            Err(errno) => return Err(errno),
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
        let parent = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();

        delete_tree(parent.as_fd(), c"tree").expect("the tree is removed");
        assert!(!tree.exists());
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
            let parent = rustix::fs::open(
                dir.path(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let removed = delete_tree(parent.as_fd(), c"tree");
            stop.store(true, Ordering::Relaxed);
            writer.join().unwrap();

            assert!(
                outside.join("sentinel").exists(),
                "round {round}: the walk reached beside the tree ({removed:?})",
            );
        }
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
