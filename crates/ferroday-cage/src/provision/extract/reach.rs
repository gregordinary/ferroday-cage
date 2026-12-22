//! Reaching a directory whose own mode denies its owner what an entry needs of
//! it: search, or the write that makes an entry in it ([`reaching`]).
//!
//! An archive may leave a directory without its owner's write, or without its
//! search, and a package manager runs as root, whom no mode denies: a later
//! package places an entry beneath the directory all the same. An extraction
//! runs as the calling user, whom the mode denies. Within one extraction no
//! directory has its mode until every entry is written, so this is for one a
//! tree held before: what an earlier package's extraction left, a stage3's or
//! an earlier increment's, and a root a configuration overlay is laid over.
//!
//! The mode is the directory's own statement and no bound on its owner, who may
//! change it. So the directory is opened to its owner where the kernel has
//! refused an entry there, and what it had is recorded among the metadata the
//! deferred pass applies, for that pass to give back once every entry is
//! written: its mode, which its access control lists keep to, and its
//! modification time. An entry that states the directory's own metadata
//! replaces the record, as it replaces any other.

use std::os::fd::{AsFd, BorrowedFd};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use super::super::containment;
use super::super::error::ProvisionError;
use super::super::overlay;
use super::deferred::{DeferredDirs, DirMeta};
use super::place::join;
use super::{CONTAINMENT, Tree};

/// Runs `place`, which places an entry beneath the directories `chains` name,
/// and runs it again for as long as it is refused by a mode and a directory of
/// theirs could be opened to its owner.
///
/// `place` may have made some of what it needs when it is refused, and finds it
/// there the next time. In a layered extraction that can lead further, through
/// a link of the base's it carried up, which is why it is asked again after
/// each opening. A directory opened stays so, so each round opens another, and
/// the last answers with the refusal itself.
pub(super) fn reaching<T>(
    tree: Tree<'_>,
    chains: &[&[Vec<u8>]],
    dir_meta: &mut DeferredDirs,
    mut place: impl FnMut(&mut DeferredDirs) -> Result<T, ProvisionError>,
) -> Result<T, ProvisionError> {
    loop {
        let refused = match place(dir_meta) {
            Err(err) if is_denied(&err) => err,
            outcome => return outcome,
        };
        let mut opened = false;
        for chain in chains {
            opened |= open_chain(tree.root, chain, dir_meta);
        }
        if !opened {
            return Err(refused);
        }
    }
}

/// Makes the directory `chain` names searchable, as far as the tree holds it,
/// for what is asked about an entry before it is placed.
///
/// Nothing is reported: a chain that does not resolve is the entry's placement
/// to rule on.
pub(super) fn reach(tree: Tree<'_>, chain: &[Vec<u8>], dir_meta: &mut DeferredDirs) {
    // Looking `.` up in the directory asks for its own search, which opening it
    // as a path does not.
    let mut within: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    within.push(b".");
    while matches!(
        containment::open_dir(tree.root, &within, OFlags::PATH, CONTAINMENT),
        Err(Errno::ACCESS)
    ) && open_chain(tree.root, chain, dir_meta)
    {}
}

/// Whether `err` is the kernel refusing an operation by a mode.
fn is_denied(err: &ProvisionError) -> bool {
    matches!(
        err,
        ProvisionError::Io { source, .. }
            if source.raw_os_error() == Some(Errno::ACCESS.raw_os_error())
    )
}

/// Opens to their owner the directories on the way along `chain` that deny it
/// search, and the deepest one the tree holds where that denies it write.
/// Answers whether any was opened.
///
/// Each is reached from the root by its own names, through the descriptors the
/// kernel resolved with no link followed, so a link in the chain leads to the
/// directory it names inside the tree and is never itself acted on.
fn open_chain(root: BorrowedFd<'_>, chain: &[Vec<u8>], dir_meta: &mut DeferredDirs) -> bool {
    let mut opened = false;
    let mut deepest = Vec::new();
    let walked = containment::walk_real(root, chain, |dir, own| {
        deepest = own.to_vec();
        opened |= open_to_owner(dir, own, Mode::XUSR, dir_meta)?;
        Ok(())
    });
    let deepest = match walked {
        Ok(own) => own,
        // What is missing is made in the deepest directory there is.
        Err(Errno::NOENT) => deepest,
        // Whatever else ended the walk is the placement's to report.
        Err(_) => return opened,
    };
    if let Ok(dir) = containment::open_unlinked(root, &deepest) {
        let needed = Mode::WUSR | Mode::XUSR;
        opened |= open_to_owner(dir.as_fd(), &deepest, needed, dir_meta).unwrap_or(false);
    }
    opened
}

/// Gives the owner of the directory `dir`, at its `own` path, all of `needed`,
/// where its mode denies that, recording what it had for the deferred pass.
/// Answers whether the mode was changed.
///
/// The directory is given its owner's whole access, since the deferred pass
/// reads it to give the mode back. One that is another id's, or whose mode
/// the kernel would not give back whole, is `EACCES` and left as it is.
fn open_to_owner(
    dir: BorrowedFd<'_>,
    own: &[Vec<u8>],
    needed: Mode,
    dir_meta: &mut DeferredDirs,
) -> Result<bool, Errno> {
    let stat = rustix::fs::fstat(dir)?;
    let mode = Mode::from_raw_mode(stat.st_mode & 0o7777);
    if mode.contains(needed) {
        return Ok(false);
    }
    if !containment::is_restorable(&stat, rustix::process::geteuid()) {
        return Err(Errno::ACCESS);
    }
    containment::chmod_held(dir, mode | Mode::RWXU)?;
    let had = DirMeta::of(mode.as_raw_mode(), Some(overlay::modified(&stat)));
    dir_meta.opened(&stat, join(own), had);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::Path;

    use ferroday_cage_testkit::scratch::{Scratch, mode_of};
    use ferroday_cage_testkit::tar::Tar;
    use ferroday_cage_testkit::{require, xattr};

    use super::*;
    use crate::provision::extract::{Extraction, Placement};
    use crate::provision::tar::TarReader;

    /// The modification time the directories below are given.
    const THEN: i64 = 1_600_000_000;

    /// Extracts `archive` into `root` as an extraction of its own.
    fn extract(root: &Path, archive: &Tar) -> Result<(), ProvisionError> {
        let mut extraction = Extraction::new(root)?;
        extraction.extract(
            &mut TarReader::in_memory(&archive.finish()[..]),
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )?;
        extraction.finalize()
    }

    /// Gives the directory at `path` `mode`, and the time [`THEN`].
    fn close(path: &Path, mode: u32) {
        let dir = fs::File::open(path).expect("the directory opens");
        dir.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(THEN as u64))
            .expect("the time is set");
        dir.set_permissions(fs::Permissions::from_mode(mode))
            .expect("the mode is set");
    }

    /// Holds the directory at `path` to what [`close`] left it as.
    #[track_caller]
    fn assert_closed(path: &Path, mode: u32) {
        let held = fs::symlink_metadata(path).expect("the directory is there");
        assert_eq!(held.mode() & 0o7777, mode, "{}", path.display());
        assert_eq!(held.mtime(), THEN, "{}", path.display());
    }

    /// Whether a mode denies this process anything, as none denies root.
    fn is_bound() -> bool {
        require::not_root("no mode denies root, so nothing here refuses it")
    }

    #[test]
    fn every_kind_of_entry_lands_beneath_directories_that_deny_their_owner() {
        if !is_bound() {
            return;
        }
        // One directory within another, so that each is reached only through
        // those above it: without its owner's write, without its search, and
        // without anything at all.
        for modes in [
            [0o555, 0o555, 0o555],
            [0o600, 0o444, 0o500],
            [0o000, 0o000, 0o000],
            [0o511, 0o311, 0o1555],
        ] {
            let root = Scratch::for_test("extract", "reach-kinds");
            fs::create_dir_all(root.join("a/b/c/held")).unwrap();
            fs::write(root.join("a/b/c/old"), b"old").unwrap();
            let dirs = ["a", "a/b", "a/b/c"];
            for (dir, mode) in dirs.iter().zip(modes).rev() {
                close(&root.join(dir), mode);
            }

            let mut archive = Tar::new();
            archive
                .file("a/b/c/old", 0o644, b"new")
                .hardlink("a/linked", "a/b/c/old")
                .symlink("a/b/c/link", "old")
                .fifo("a/b/c/pipe", 0o640)
                .dir("a/b/c/dir", 0o750)
                .dir("a/b/c/held", 0o710)
                .file("a/b/c/implied/file", 0o600, b"implied");
            extract(&root, &archive).unwrap_or_else(|err| panic!("{modes:?}: {err}"));

            for (dir, mode) in dirs.iter().zip(modes) {
                assert_closed(&root.join(dir), mode);
                fs::set_permissions(root.join(dir), fs::Permissions::from_mode(0o755)).unwrap();
            }
            assert_eq!(fs::read(root.join("a/linked")).unwrap(), b"new");
            let c = root.join("a/b/c");
            assert_eq!(fs::read_link(c.join("link")).unwrap(), Path::new("old"));
            assert_eq!(mode_of(c.join("pipe")), 0o640);
            assert_eq!(mode_of(c.join("dir")), 0o750);
            assert_eq!(mode_of(c.join("held")), 0o710);
            assert_eq!(fs::read(c.join("implied/file")).unwrap(), b"implied");
        }
    }

    #[test]
    fn a_directory_a_later_archive_states_is_the_later_archives() {
        if !is_bound() {
            return;
        }
        // Whether the entry stating it comes before what is written beneath it
        // or after, and where nothing is written beneath it at all.
        let states = |archive: &mut Tar| {
            archive.entry("locked", b'5', 0o2510, 0, 0, "", b"");
        };
        for order in ["before", "after", "alone"] {
            let root = Scratch::for_test("extract", "reach-stated");
            fs::create_dir(root.join("locked")).unwrap();
            close(&root.join("locked"), 0o111);
            let mut archive = Tar::new().stamped(1_700_000_000);
            if order != "after" {
                states(&mut archive);
            }
            if order != "alone" {
                archive.file("locked/file", 0o644, b"laid");
            }
            if order == "after" {
                states(&mut archive);
            }
            extract(&root, &archive).unwrap_or_else(|err| panic!("{order}: {err}"));
            let held = fs::symlink_metadata(root.join("locked")).unwrap();
            assert_eq!(held.mode() & 0o7777, 0o2510, "{order}");
            assert_eq!(held.mtime(), 1_700_000_000, "{order}");
        }
    }

    #[test]
    fn a_link_to_a_directory_behind_a_closed_one_stays_the_link() {
        if !is_bound() {
            return;
        }
        let root = Scratch::for_test("extract", "reach-alias");
        fs::create_dir_all(root.join("usr/lib")).unwrap();
        symlink("usr/lib", root.join("lib")).unwrap();
        close(&root.join("usr"), 0o600);
        let mut archive = Tar::new();
        archive.dir("lib", 0o700).file("lib/file", 0o644, b"laid");
        extract(&root, &archive).expect("the archive lands");
        assert_eq!(
            fs::read_link(root.join("lib")).unwrap(),
            Path::new("usr/lib")
        );
        assert_closed(&root.join("usr"), 0o600);
        fs::set_permissions(root.join("usr"), fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(fs::read(root.join("usr/lib/file")).unwrap(), b"laid");
    }

    #[test]
    fn the_root_itself_is_opened_and_given_back() {
        if !is_bound() {
            return;
        }
        let scratch = Scratch::for_test("extract", "reach-root");
        let root = scratch.join("root");
        fs::create_dir(&root).unwrap();
        close(&root, 0o555);
        extract(&root, Tar::new().file("file", 0o644, b"laid")).expect("the archive lands");
        assert_eq!(fs::read(root.join("file")).unwrap(), b"laid");
        assert_closed(&root, 0o555);
    }

    #[test]
    fn an_opened_directory_keeps_its_access_control_lists() {
        let root = Scratch::for_test("extract", "reach-lists");
        if !xattr::holds_acls(&root) {
            require::FILESYSTEM.skip("the scratch filesystem holds no access control lists");
            return;
        }
        if !is_bound() {
            return;
        }
        let locked = root.join("locked");
        fs::create_dir(&locked).unwrap();
        // The owner reads and searches, one user has more than the owning group
        // does, and the mask bounds both.
        let list = xattr::acl(&[
            (0x01, 5, xattr::NO_ID),
            (0x02, 7, 65_534),
            (0x04, 1, xattr::NO_ID),
            (0x10, 5, xattr::NO_ID),
            (0x20, 0, xattr::NO_ID),
        ]);
        for name in ["system.posix_acl_access", "system.posix_acl_default"] {
            assert!(xattr::set(&locked, name, &list), "{name}");
        }
        close(&locked, 0o550);
        extract(&root, Tar::new().dir("locked/sub", 0o755)).expect("the archive lands");
        assert_closed(&locked, 0o550);
        for name in ["system.posix_acl_access", "system.posix_acl_default"] {
            assert_eq!(
                xattr::get(&locked, name).as_deref(),
                Some(&list[..]),
                "{name}"
            );
        }
    }

    #[test]
    fn a_directory_is_given_back_where_the_extraction_ends_early() {
        if !is_bound() {
            return;
        }
        for cancels in [false, true] {
            let root = Scratch::for_test("extract", "reach-early");
            fs::create_dir_all(root.join("a/b")).unwrap();
            close(&root.join("a/b"), 0o555);
            close(&root.join("a"), 0o444);
            let mut archive = Tar::new();
            archive
                .file("a/b/one", 0o644, b"one")
                .file("two", 0o644, b"two");
            let mut extraction = Extraction::new(&root).expect("the root opens");
            let laid = std::cell::Cell::new(0);
            let err = extraction
                .extract(
                    &mut TarReader::in_memory(&archive.finish()[..]),
                    &mut |_, _| {
                        laid.set(laid.get() + 1);
                        match laid.get() == 2 && !cancels {
                            true => Err(ProvisionError::io(
                                "deciding",
                                "two",
                                std::io::ErrorKind::Other.into(),
                            )),
                            false => Ok(Placement::Write),
                        }
                    },
                    &mut || cancels && laid.get() == 1,
                )
                .expect_err("the extraction ends early");
            assert_eq!(matches!(err, ProvisionError::Cancelled), cancels, "{err}");
            assert_eq!(mode_of(root.join("a")), 0o744, "opened while it runs");
            drop(extraction);
            assert_closed(&root.join("a"), 0o444);
            fs::set_permissions(root.join("a"), fs::Permissions::from_mode(0o755)).unwrap();
            assert_closed(&root.join("a/b"), 0o555);
            assert_eq!(fs::read(root.join("a/b/one")).unwrap(), b"one");
        }
    }

    #[test]
    fn a_directory_the_caller_cannot_give_back_whole_is_left_as_it_is() {
        if !is_bound() {
            return;
        }
        let root = Scratch::for_test("extract", "reach-restorable");
        let mut stat = rustix::fs::stat(root.path()).expect("the root is there");
        let caller = rustix::process::geteuid();
        stat.st_gid = rustix::process::getegid().as_raw();
        stat.st_mode = 0o042_555;
        assert!(containment::is_restorable(&stat, caller));
        // The kernel takes the set-group-ID bit from an owner outside the group.
        stat.st_gid += 1;
        assert!(!containment::is_restorable(&stat, caller));
        stat.st_mode = 0o040_555;
        assert!(containment::is_restorable(&stat, caller));
        stat.st_uid += 1;
        assert!(!containment::is_restorable(&stat, caller));

        // The mount point of a procfs is root's, and denies its owner write.
        let proc = rustix::fs::open("/proc", OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
            .expect("a procfs is mounted");
        let mut dir_meta = DeferredDirs::default();
        assert_eq!(
            open_to_owner(proc.as_fd(), &[], Mode::WUSR, &mut dir_meta),
            Err(Errno::ACCESS)
        );
        assert!(!dir_meta.restores());
    }
}
