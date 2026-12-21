//! What publishing beside a destination takes: the directories above it, made
//! for their owner alone ([`create_private_dirs`]); the top directory of the
//! tree it builds ([`create_tree_top`]); the lock beside it
//! ([`lock_exclusive`]); and, for a destination that is a file, the file staged
//! beside it and published by a rename ([`Staged`], and [`write_atomically`]
//! for bytes in hand).

use std::ffi::{CStr, OsStr, OsString};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::path::{Path, PathBuf};
use std::{fs, io};

use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags};
use rustix::io::Errno;

use crate::mechanism::frame;

/// `name` as the final component of a path beside `dest`, in the directory
/// `dest` is named in, or `None` where `dest` has no final component or `name`
/// is longer than a filesystem takes a name to be.
///
/// Nothing can be at a name that long, so a removal takes such a sibling for
/// absent, and a publication, which needs every name it keeps beside its
/// destination, refuses the destination before it begins
/// ([`MAX_PUBLISHED_NAME`]).
fn beside(dest: &Path, name: impl FnOnce(&OsStr) -> OsString) -> Option<PathBuf> {
    let sibling = name(dest.file_name()?);
    (sibling.len() <= crate::mechanism::bounds::NAME_MAX)
        .then(|| crate::path::parent_of(dest).join(sibling))
}

/// The name of the publication lock [`ensure`] keeps beside a destination of
/// this name: `<name>.lock`.
///
/// [`ensure`]: crate::provision::ensure
fn lock_name(name: &OsStr) -> OsString {
    let mut lock = name.to_os_string();
    lock.push(".lock");
    lock
}

/// The path of the publication lock beside `dest`, or `None` for a path with no
/// final component, which [`ensure`] refuses to publish at, or one whose lock's
/// name is too long to be ([`beside`]).
///
/// [`ensure`]: crate::provision::ensure
pub(super) fn lock_path(dest: &Path) -> Option<PathBuf> {
    beside(dest, lock_name)
}

/// The role of the tree [`ensure`] stages beside its destination, in the hidden
/// sibling's name.
///
/// [`ensure`]: crate::provision::ensure
const STAGING_ROLE: &str = "staging";

/// Where [`ensure`] stages the tree it publishes at `dest`, the hidden sibling
/// `.<name>.staging`, or `None` for a path with no final component or a name too
/// long to have it ([`beside`]).
///
/// [`ensure`]: crate::provision::ensure
pub(super) fn staging_path(dest: &Path) -> Option<PathBuf> {
    beside(dest, |name| {
        crate::path::hidden_sibling_name(name, STAGING_ROLE)
    })
}

/// Where a removal that holds the publication lock sets the tree at `dest`
/// aside before it deletes it, the hidden sibling `.<name>.removing`, or `None`
/// for a path with no final component or a name too long to have it
/// ([`beside`]).
///
/// What a removal that failed part-way left there, [`ensure`] and the next
/// removal of `dest` delete.
///
/// [`ensure`]: crate::provision::ensure
pub(super) fn removing_path(dest: &Path) -> Option<PathBuf> {
    beside(dest, |name| {
        crate::path::hidden_sibling_name(name, "removing")
    })
}

/// What each provisioner that names no package cache appends to the name of the
/// tree it builds for the cache it makes beside it: Debian's, Alpine's, and
/// Gentoo's for its stage3 and for its binary packages.
///
/// A roster of names rather than whatever a build's features provide, because
/// the run that left one may have been another program's. `PackageCache::beside`
/// holds every name a layer gives it to this roster.
pub(super) const DERIVED_CACHES: [&str; 4] = [
    ".fcage-debs",
    ".fcage-apks",
    ".fcage-stage3",
    ".fcage-binpkgs",
];

/// The package caches a run building `tree` can have left beside it: nothing
/// for a path with no final component, and none whose name is too long to be
/// ([`beside`]).
pub(super) fn derived_caches(tree: &Path) -> Vec<PathBuf> {
    DERIVED_CACHES
        .iter()
        .filter_map(|suffix| {
            beside(tree, |name| {
                let mut cache = name.to_os_string();
                cache.push(suffix);
                cache
            })
        })
        .collect()
}

/// The longest name a destination [`ensure`] publishes at can have, for every
/// name it keeps beside it to fit in a directory: the longest of them is a
/// package cache of the staging tree, `.<name>.staging` followed by the longest
/// of [`DERIVED_CACHES`]. The lock and the tree a removal sets aside are
/// shorter.
///
/// [`ensure`]: crate::provision::ensure
pub(super) const MAX_PUBLISHED_NAME: usize = {
    let mut longest = 0;
    let mut at = 0;
    while at < DERIVED_CACHES.len() {
        if DERIVED_CACHES[at].len() > longest {
            longest = DERIVED_CACHES[at].len();
        }
        at += 1;
    }
    // `.`, then `.` and the role.
    crate::mechanism::bounds::NAME_MAX - 2 - STAGING_ROLE.len() - longest
};

/// Everything a publication of `dest` can have left beside it, where the run
/// was killed or could not clean up after itself: the staging tree, and the
/// package caches of that tree's own. Empty for a path with no final component.
///
/// The publication's lock tells one that is finished from one that is not.
/// Whoever holds it removes these, the next publication and a removal alike.
/// A tree a removal set aside is not among them: [`removing_path`] names that.
pub(super) fn publication_leftovers(dest: &Path) -> Vec<PathBuf> {
    let Some(staging) = staging_path(dest) else {
        return Vec::new();
    };
    let mut left = derived_caches(&staging);
    left.insert(0, staging);
    left
}

/// The mode of a directory the library creates on the host above a tree a
/// sandbox writes: a provisioned root, or an overlay upper.
///
/// Owner-only, because what a sandbox writes is live on the host. A file it
/// makes setuid is setuid to the host id that owns it, the calling user's for
/// what the sandbox's root made, and a directory it makes world-writable, as
/// a root's `/tmp` is, any local user can write into. A directory only its
/// owner can search closes the tree beneath it to every other user. The
/// tree's own top cannot be that directory: it is the sandbox's `/`, or the
/// merged directory an upper stands for, and keeps the mode the sandbox's
/// other ids need there.
pub(crate) const PRIVATE_DIR_MODE: u32 = 0o700;

/// Creates the directory `dir` and every missing directory above it at
/// [`PRIVATE_DIR_MODE`]: the directories a tree a sandbox writes lies in, as
/// far as the library makes them. A directory already there keeps the mode its
/// owner gave it.
///
/// The process umask narrows the mode as it narrows any `mkdir`'s, and can
/// only remove the owner's own bits from it.
pub(crate) fn create_private_dirs(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;

    fs::DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIR_MODE)
        .create(dir)
}

/// The mode the top directory of a tree being built is created at, and so the
/// root's own where nothing the tree is built from sets one.
///
/// Stated rather than left to the umask: a sandbox's other ids search the whole
/// root through this directory, and no id but its owner writes it. The tree
/// outlives the call on the host, so one made under `umask 077` would otherwise
/// be `0700` for whatever reads it next.
pub(crate) const TREE_TOP_MODE: u32 = 0o755;

/// What [`create_tree_top`] came to at its name.
pub(crate) enum TreeTop {
    /// The call made the directory, empty, at [`TREE_TOP_MODE`] and holding no
    /// access control list.
    Created,
    /// Something held the name already, which the call left as it was.
    Found(Occupant),
}

/// What holds the name a tree's top directory was to be created at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Occupant {
    /// A directory the calling user owns, itself rather than a link to one: the
    /// one thing already at the name a build may take for its own.
    OwnDirectory,
    /// Something other than a directory, a symbolic link included, wherever it
    /// leads.
    NotADirectory,
    /// A directory the calling user does not own, whose owner could change
    /// what the tree holds while it is built and after.
    Unowned,
}

/// Creates `name` in the directory `parent` holds as the top directory of a
/// tree the library builds on the host: a provisioned root, an increment about
/// to be staged into an overlay upper, or an overlay layer a launch mounts.
///
/// - The directory is made by `mkdirat`, which refuses a name that exists
///   rather than following it. What holds the name already is said of as an
///   [`Occupant`], judged without following a link at it, and left alone.
/// - It holds no access control list. A directory made where its parent has a
///   default list inherits it as both lists of its own, and every entry made
///   beneath it inherits the default in turn: a principal of the host's that
///   the default names would reach every file the tree holds, and an export
///   would carry lists no archive stated. Both are taken off
///   ([`xattr::remove_list`](super::xattr::remove_list)) before anything is
///   made beneath it, the access list ahead of the mode, so that the mode is
///   set as the directory's own rather than as a list's mask.
/// - It is given [`TREE_TOP_MODE`] through a descriptor opened without
///   following a link, so a link put at the name since the `mkdirat` is
///   refused rather than followed to the directory it names.
///
/// Where a step after the `mkdirat` fails, the directory, still empty, is
/// removed again, so a failure leaves nothing at the name.
pub(crate) fn create_tree_top(parent: BorrowedFd<'_>, name: &CStr) -> Result<TreeTop, Errno> {
    match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(TREE_TOP_MODE)) {
        Ok(()) => {}
        Err(Errno::EXIST) => return occupant(parent, name).map(TreeTop::Found),
        Err(errno) => return Err(errno),
    }
    let settled =
        super::containment::open_child_dir(parent, name, OFlags::RDONLY).and_then(|top| {
            super::xattr::remove_list(top.as_fd(), super::xattr::ACCESS_ACL)?;
            super::xattr::remove_list(top.as_fd(), super::xattr::DEFAULT_ACL)?;
            rustix::fs::fchmod(&top, Mode::from_raw_mode(TREE_TOP_MODE))
        });
    match settled {
        Ok(()) => Ok(TreeTop::Created),
        Err(errno) => {
            let _ = rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR);
            Err(errno)
        }
    }
}

/// What holds `name` in the directory `parent` holds, as [`Occupant`] tells
/// one apart, without following a link at it.
fn occupant(parent: BorrowedFd<'_>, name: &CStr) -> Result<Occupant, Errno> {
    let found = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(
        if FileType::from_raw_mode(found.st_mode) != FileType::Directory {
            Occupant::NotADirectory
        } else if found.st_uid != rustix::process::geteuid().as_raw() {
            Occupant::Unowned
        } else {
            Occupant::OwnDirectory
        },
    )
}

/// [`create_tree_top`] at the path `dir`, in the directory its final
/// component is named in, which is opened as it is spelled.
///
/// A path with no final component, such as `/` or `..`, names no directory to
/// create, and is refused as `EINVAL`.
pub(super) fn create_tree_top_at(dir: &Path) -> io::Result<TreeTop> {
    use std::os::unix::ffi::OsStrExt as _;

    let name = dir.file_name().ok_or(Errno::INVAL)?;
    let name = std::ffi::CString::new(name.as_bytes())?;
    let parent = rustix::fs::open(
        crate::path::parent_of(dir),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(create_tree_top(parent.as_fd(), &name)?)
}

/// How many times [`lock_exclusive`] takes its lock again after the file it
/// locked was removed from the path while it waited.
///
/// One retry answers an ordinary removal; each further one needs another
/// removal to complete in the moment between an open and its lock. The bound
/// exists for the reason the resolution retries have one: the lock file sits
/// in a directory this crate does not control, and something deleting it in a
/// loop must not be able to hold a caller in this one forever.
const LOCK_ATTEMPTS: u32 = 16;

/// Takes an exclusive `flock` on the lock file at `path`, creating it if
/// absent, and returns the descriptor that holds it. Dropping the descriptor
/// releases the lock.
///
/// The one answer to taking a lock file, which [`ensure`] serializes
/// publications on and the Debian pool serializes its publishes on:
///
/// - `O_NOFOLLOW`, so a symbolic link pre-planted at the path cannot redirect
///   the lock, and with it the work the lock serializes, elsewhere.
/// - `O_CLOEXEC`, so a process the holder spawns does not inherit the
///   descriptor. A `flock` belongs to the open file description, so an
///   inherited copy keeps the lock held until that process exits as well,
///   whenever the holder itself lets go.
/// - `O_NONBLOCK`, and only a regular file kept, so a named pipe planted at
///   the path cannot hold the open waiting for a reader that never comes, as
///   the crate's other opens of names it does not control refuse to wait. The
///   descriptor does nothing but hold the lock, which the flag leaves alone,
///   so it is kept.
/// - Once the lock is granted, the path is checked to still name the file that
///   was locked. A removal deletes a lock file while it holds it, and a caller
///   that had opened the file before the deletion is granted a lock no later
///   caller can see. It takes the lock again on the file now at the path.
///
/// The wait for the lock is unbounded, which is what a caller that meets
/// contention wants: the work behind the lock rather than an error. A caller
/// that can be asked to stop meanwhile waits through
/// [`lock_exclusive_unless`].
///
/// [`ensure`]: crate::provision::ensure
pub(crate) fn lock_exclusive(path: &Path) -> io::Result<std::os::fd::OwnedFd> {
    take_lock(path, |lock| {
        // The call `clippy.toml` sends every other site here for: this is
        // that answer.
        #[expect(clippy::disallowed_methods)]
        let locked = frame::retry_on_intr!(rustix::fs::flock(lock, FlockOperation::LockExclusive));
        locked.map(|()| true)
    })?
    .ok_or_else(|| Errno::AGAIN.into())
}

/// How often a wait that can be called off asks whether it was, and tries for
/// the lock again.
///
/// Short beside a person's patience, and long beside the two calls a round
/// costs. A `flock` cannot be waited for beside anything else, and a signal
/// ends a blocked one only where the process has not blocked the signal, as an
/// [`Interrupt`](crate::provision::Interrupt) blocks `SIGINT`.
const LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// [`lock_exclusive`], waiting only until `cancelled` answers `true`: `None`
/// where it did before the lock was granted.
///
/// `cancelled` is asked only while another process holds the lock.
pub(crate) fn lock_exclusive_unless(
    path: &Path,
    mut cancelled: impl FnMut() -> bool,
) -> io::Result<Option<std::os::fd::OwnedFd>> {
    take_lock(path, |lock| {
        loop {
            // As in `lock_exclusive`, which this is the cancellable form of.
            #[expect(clippy::disallowed_methods)]
            let tried = frame::retry_on_intr!(rustix::fs::flock(
                lock,
                FlockOperation::NonBlockingLockExclusive
            ));
            match tried {
                Ok(()) => return Ok(true),
                Err(Errno::WOULDBLOCK) if cancelled() => return Ok(false),
                Err(Errno::WOULDBLOCK) => std::thread::sleep(LOCK_POLL),
                Err(errno) => return Err(errno),
            }
        }
    })
}

/// Opens the lock file at `path` and takes its lock through `lock`, which
/// answers whether it was granted; `None` where it was not. The body of
/// [`lock_exclusive`], whose documentation says what each step is for.
fn take_lock(
    path: &Path,
    mut lock_file: impl FnMut(&std::os::fd::OwnedFd) -> Result<bool, Errno>,
) -> io::Result<Option<std::os::fd::OwnedFd>> {
    for _ in 0..LOCK_ATTEMPTS {
        let lock = rustix::fs::open(
            path,
            OFlags::CREATE
                | OFlags::WRONLY
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::NOCTTY
                | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH,
        )?;
        let held = rustix::fs::fstat(&lock)?;
        if rustix::fs::FileType::from_raw_mode(held.st_mode) != rustix::fs::FileType::RegularFile {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the lock file is not a regular file",
            ));
        }
        if !lock_file(&lock)? {
            return Ok(None);
        }
        match rustix::fs::lstat(path) {
            Ok(named) if named.st_dev == held.st_dev && named.st_ino == held.st_ino => {
                return Ok(Some(lock));
            }
            // Removed, or removed and created again, while this waited.
            Ok(_) | Err(Errno::NOENT) => continue,
            Err(errno) => return Err(errno.into()),
        }
    }
    Err(Errno::AGAIN.into())
}

/// A file written beside the entry it is to become, and published by renaming
/// it onto that entry.
///
/// This is how everything the crate publishes into a directory others read is
/// written: a downloaded package or tarball, a copy of a cached package, a pool
/// file, an exported archive. The bytes go to the staging file, the caller
/// checks or syncs what it needs to, and only then does
/// [`publish`](Self::publish) rename it over the destination. Nothing at the
/// destination is ever a file still being written, and a destination that
/// already held a complete file keeps it until the new one is complete too.
///
/// The staging name is a hidden sibling of the destination, unique to the call
/// that made it, so the rename stays within one directory and one filesystem,
/// and concurrent writers of one destination each stage their own file. It
/// begins with as much of the destination's name as a name has room for. That is
/// provisions sharing a package cache, publishers sharing a pool, or two
/// threads exporting to one archive. A staging name shared between them would
/// let one writer's rename consume the other's file, publishing a file still
/// being written and failing the second writer with `ENOENT`. A name keyed to
/// the process alone is shared that way by every thread in it.
///
/// The file is created exclusively, which establishes that the name is this
/// call's alone and refuses a symbolic link planted at it rather than writing
/// through it. Nothing already at the name is ever removed to make room. What
/// is removed is this call's own file, when the value is dropped unpublished,
/// so a failure at any step leaves nothing behind in a directory that outlives
/// the call and never reuses the name.
///
/// A process killed outright runs no drop, and leaves its staging file. So the
/// file is held under an `flock` for as long as the value lives, which is what
/// tells one being written from one whose writer is gone: [`sweep`] removes
/// those, and a package cache is swept that way each time a run creates it.
/// A filesystem that keeps no locks stages its files unlocked, and a sweep,
/// which cannot lock them either, leaves them.
///
/// [`sweep`]: Self::sweep
#[cfg(feature = "tarball")]
pub(crate) struct Staged {
    /// The directory the staging file and its destination are in, resolved
    /// once: the staging file is made, published and removed relative to it,
    /// so a link put on the directory's path meanwhile redirects none of them.
    dir: std::os::fd::OwnedFd,
    /// The staging file's name in `dir`.
    staging: OsString,
    /// The destination's name in `dir`, which the rename publishes it at.
    dest: OsString,
    /// The staging file's path, which names it in a failure.
    path: PathBuf,
    /// Whether the rename happened, after which the name is no longer this
    /// value's to remove.
    published: bool,
    /// A descriptor of the staging file, sharing the open file description the
    /// lock is held on, so the lock lasts as long as this value does whether
    /// or not the caller keeps the file it was handed.
    _held: std::os::fd::OwnedFd,
}

/// What every staging file's name ends with.
#[cfg(feature = "tarball")]
const PARTIAL: &str = ".partial";

/// The most of a destination's name its staging name repeats: what a name of
/// the longest kind has room for beside the two dots, the unique digits and
/// [`PARTIAL`]. A destination may have the longest name there is, and what is
/// repeated only tells whoever lists the directory what the file was for.
#[cfg(feature = "tarball")]
const STAGED_NAME: usize =
    crate::mechanism::bounds::NAME_MAX - 2 - crate::host::UNIQUE_HEX_DIGITS - PARTIAL.len();

/// The mode a staging file is created at, which the umask can only narrow: no
/// user but its owner can write it, so bytes read back from it after a check
/// are the bytes the check read, whatever the umask or a shared cache's
/// directory would otherwise allow. A published file keeps it.
#[cfg(feature = "tarball")]
const STAGED_MODE: u32 = 0o644;

/// How many staging names [`Staged::beside`] tries before giving up, each one
/// lost to a [`Staged::sweep`] that took the file in the moment between its
/// creation and its lock.
///
/// One retry answers that; the bound is there for the reason
/// [`LOCK_ATTEMPTS`] is.
#[cfg(feature = "tarball")]
const STAGE_ATTEMPTS: u32 = 16;

#[cfg(feature = "tarball")]
impl Staged {
    /// Creates the staging file for `dest`, returning it with a descriptor open
    /// for reading and writing.
    ///
    /// Readable as well as writable so that what was written can be read back
    /// and checked through the descriptor that wrote it, before it is
    /// published, rather than through a second open of a name.
    ///
    /// The file is locked before it is handed back, and checked to still be at
    /// its name once it is: a [`sweep`](Self::sweep) that found it in the
    /// moment before the lock may have taken it, and a name it removed is
    /// given up for a fresh one.
    ///
    /// A `dest` that names no file, such as `/` or a path ending in `..`, is
    /// refused with [`io::ErrorKind::InvalidInput`]: a staging name is the
    /// destination's own name with a suffix, and it has none.
    pub(crate) fn beside(dest: &Path) -> io::Result<(Staged, fs::File)> {
        let dir = rustix::fs::open(
            crate::path::parent_of(dest),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Staged::beside_in(dir, dest)
    }

    /// [`beside`](Self::beside), in `dir`, a directory the caller holds,
    /// which `dest`'s path names: for a destination whose directory the caller
    /// resolved without following a link, which a resolution of the path here
    /// would follow.
    pub(crate) fn beside_in(
        dir: std::os::fd::OwnedFd,
        dest: &Path,
    ) -> io::Result<(Staged, fs::File)> {
        use std::os::unix::ffi::OsStrExt as _;

        use rustix::fs::AtFlags;

        let name = dest.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{} names no file to stage beside", dest.display()),
            )
        })?;
        let repeated = &name.as_bytes()[..name.len().min(STAGED_NAME)];
        for _ in 0..STAGE_ATTEMPTS {
            let mut staging = OsString::from(".");
            staging.push(std::ffi::OsStr::from_bytes(repeated));
            staging.push(format!(".{}{PARTIAL}", crate::host::unique_hex()));
            let file = fs::File::from(rustix::fs::openat(
                &dir,
                &staging,
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                Mode::from_raw_mode(STAGED_MODE),
            )?);
            let held = match try_lock(&file) {
                Ok(Locked::Held | Locked::Unsupported) => {
                    rustix::io::fcntl_dupfd_cloexec(&file, 0).map_err(io::Error::from)
                }
                // A sweep holds it, and is removing it.
                Ok(Locked::Elsewhere) => continue,
                Err(err) => Err(err),
            };
            let named =
                held.and_then(|held| still_named(&dir, &staging, &held).map(|named| (held, named)));
            let held = match named {
                Ok((held, true)) => held,
                Ok((_, false)) => continue,
                Err(err) => {
                    let _ = rustix::fs::unlinkat(&dir, &staging, AtFlags::empty());
                    return Err(err);
                }
            };
            let staged = Staged {
                path: crate::path::parent_of(dest).join(&staging),
                dir,
                staging,
                dest: name.to_os_string(),
                published: false,
                _held: held,
            };
            return Ok((staged, file));
        }
        Err(Errno::AGAIN.into())
    }

    /// Removes the staging files in `dir` that nothing is writing: what a run
    /// killed outright, rather than unwound, left behind there.
    ///
    /// A staging file is locked for as long as the value that made it lives,
    /// in this process or another, so one whose lock is free has no writer.
    /// It is removed only while this holds that lock and its name still holds
    /// the file that was locked, and only a name of the shape
    /// [`beside`](Self::beside) gives is looked at, so a file of anyone else's
    /// that happens to end in `.partial` is left alone. Anything at such a name
    /// that is not a regular file is left too.
    ///
    /// Best effort, as the removal a drop makes is: a directory that cannot be
    /// read, or a file that cannot be opened, locked, or removed, is left as it
    /// is, and what the sweep was for, the run, goes on.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    pub(crate) fn sweep(dir: &Path) {
        let Ok(handle) = rustix::fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        Staged::sweep_handle(&handle);
    }

    /// [`sweep`](Self::sweep), of the directory `dir` holds.
    #[cfg(feature = "gentoo")]
    pub(crate) fn sweep_in(dir: std::os::fd::BorrowedFd<'_>) {
        let Ok(handle) = rustix::fs::openat(
            dir,
            c".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        Staged::sweep_handle(&handle);
    }

    /// [`sweep`](Self::sweep), of the directory `handle` holds open for
    /// reading.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    fn sweep_handle(handle: &std::os::fd::OwnedFd) {
        use std::os::fd::AsFd as _;

        use rustix::fs::{AtFlags, FileType};

        let Ok(entries) = crate::provision::containment::dir_entries(handle.as_fd()) else {
            return;
        };
        let names: Vec<std::ffi::CString> = entries
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_owned())
            .filter(|name| is_staging_name(name.to_bytes()))
            .collect();
        for name in names {
            let Ok(typed) = rustix::fs::statat(handle, &name, AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            if FileType::from_raw_mode(typed.st_mode) != FileType::RegularFile {
                continue;
            }
            let Ok(file) = crate::provision::containment::open_typed_file(
                handle.as_fd(),
                &name,
                &typed,
                OFlags::RDONLY,
            ) else {
                continue;
            };
            if !matches!(try_lock(&file), Ok(Locked::Held)) {
                continue;
            }
            let still = rustix::fs::statat(handle, &name, AtFlags::SYMLINK_NOFOLLOW);
            if still.is_ok_and(|now| now.st_dev == typed.st_dev && now.st_ino == typed.st_ino) {
                let _ = rustix::fs::unlinkat(handle, &name, AtFlags::empty());
            }
        }
    }

    /// The staging file's own name, for a failure that is the staging file's.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Renames the staging file onto its destination.
    ///
    /// A descriptor the caller still holds keeps reading the file it opened,
    /// which after the rename is the published entry. A failed rename leaves
    /// the destination as it was, and the staging file goes when the value is
    /// dropped.
    pub(crate) fn publish(mut self) -> io::Result<()> {
        rustix::fs::renameat(&self.dir, &self.staging, &self.dir, &self.dest)?;
        self.published = true;
        Ok(())
    }
}

#[cfg(feature = "tarball")]
impl Drop for Staged {
    fn drop(&mut self) {
        if !self.published {
            // Best effort, as a drop must be. The name is unique to this call,
            // so what is removed is this call's own file and nothing else.
            let _ = rustix::fs::unlinkat(&self.dir, &self.staging, rustix::fs::AtFlags::empty());
        }
    }
}

/// What [`try_lock`] made of a staging file's lock.
#[cfg(feature = "tarball")]
enum Locked {
    /// This descriptor holds it now.
    Held,
    /// Another holds it, and the file is being written or being swept.
    Elsewhere,
    /// The filesystem keeps no locks.
    Unsupported,
}

/// Takes an exclusive `flock` on a staging file without waiting.
#[cfg(feature = "tarball")]
fn try_lock(file: &impl std::os::fd::AsFd) -> io::Result<Locked> {
    // `lock_exclusive` takes a lock file and waits its turn for it. A staging
    // file is locked by the call that created it, or tried by a sweep that
    // passes over one in use, and neither waits.
    #[expect(clippy::disallowed_methods)]
    let locked = frame::retry_on_intr!(rustix::fs::flock(
        file,
        FlockOperation::NonBlockingLockExclusive
    ));
    match locked {
        Ok(()) => Ok(Locked::Held),
        Err(Errno::WOULDBLOCK) => Ok(Locked::Elsewhere),
        Err(Errno::NOLCK | Errno::NOTSUP) => Ok(Locked::Unsupported),
        Err(errno) => Err(errno.into()),
    }
}

/// Whether `name` in `dir` still names the file `held` is a descriptor of.
#[cfg(feature = "tarball")]
fn still_named(
    dir: &std::os::fd::OwnedFd,
    name: &OsString,
    held: &std::os::fd::OwnedFd,
) -> io::Result<bool> {
    let held = rustix::fs::fstat(held)?;
    match rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(named) => Ok(named.st_dev == held.st_dev && named.st_ino == held.st_ino),
        Err(Errno::NOENT) => Ok(false),
        Err(errno) => Err(errno.into()),
    }
}

/// Whether `name` has the shape [`Staged::beside`] gives a staging file: a
/// dot, the destination's name or its beginning, a dot and the lowercase hex digits
/// [`host::unique_hex`](crate::host::unique_hex) writes, and [`PARTIAL`].
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
fn is_staging_name(name: &[u8]) -> bool {
    let Some(rest) = name
        .strip_prefix(b".")
        .and_then(|rest| rest.strip_suffix(PARTIAL.as_bytes()))
    else {
        return false;
    };
    let Some(dot) = rest.iter().rposition(|byte| *byte == b'.') else {
        return false;
    };
    let (dest, hex) = (&rest[..dot], &rest[dot + 1..]);
    !dest.is_empty()
        && hex.len() == crate::host::UNIQUE_HEX_DIGITS
        && hex
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Writes bytes to `dest` atomically and durably, through a [`Staged`] file
/// renamed onto it.
///
/// For bytes already in hand, such as a pool's index files or a digest document
/// a cache keeps. What arrives as a stream is staged the same way at the point
/// it is written to disk.
///
/// The staging file is synced before the rename, and the directory after it, so
/// once this returns the name holds the new bytes across a crash, and never a
/// file a crash left short. Not every file written here is checked when it is
/// read back. A pool's `Release` is the document digests are read from, and no
/// digest covers it. A publish merges into the `Packages` the pool already
/// holds without verifying it, so a short one would drop every package
/// published before. A by-hash index copy is never rewritten once its name
/// exists, so a short one would never be repaired.
///
/// Its errors are bare `io::Error`s, naming no path, for the caller to wrap
/// against the destination it asked for.
#[cfg(any(feature = "debian", feature = "gentoo"))]
pub(crate) fn write_atomically(dest: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write as _;

    let (staged, mut file) = Staged::beside(dest)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    staged.publish()?;
    fs::File::open(crate::path::parent_of(dest))?.sync_all()
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    #[test]
    fn a_lock_is_not_inherited_by_a_process_its_holder_spawns() {
        // A `flock` belongs to the open file description, so a child that
        // inherited the descriptor would keep the lock held after the holder
        // let go -- a publish that returned, with its destination still locked
        // for as long as something it spawned lives on.
        //
        // The evidence is the child's own descriptor table, not a probe of the
        // lock: a probe also fails while another test's child, forked and not
        // yet executed, holds its copy of the descriptor.
        use std::os::unix::fs::MetadataExt;

        let dir = Scratch::for_test("provision", "lock-cloexec");
        let path = dir.join("held.lock");
        let held = lock_exclusive(&path).expect("the lock is taken");
        let lock = std::fs::metadata(&path).expect("the lock file is there");
        // `spawn` returns once the command has executed, so what the child
        // holds is what survived the exec.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("a process is spawned while the lock is held");
        let held_by_child = std::fs::read_dir(format!("/proc/{}/fd", child.id()))
            .expect("the child's descriptors are listed")
            .filter_map(|entry| std::fs::metadata(entry.ok()?.path()).ok())
            .any(|file| (file.dev(), file.ino()) == (lock.dev(), lock.ino()));
        let _ = child.kill();
        let _ = child.wait();
        drop(held);
        assert!(
            !held_by_child,
            "the spawned process holds the lock file open"
        );
    }

    #[test]
    fn a_lock_path_holding_a_named_pipe_is_refused_without_waiting() {
        // Something that can write the directory a lock sits in can leave a
        // named pipe at its name. A blocking open of a pipe for writing waits
        // for a reader, so the lock would never be taken nor refused.
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = Scratch::for_test("provision", "lock-fifo");
        let path = dir.join("rootfs.lock");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            rustix::fs::FileType::Fifo,
            Mode::RUSR | Mode::WUSR,
            0,
        )
        .expect("a named pipe can be made");
        let attempt = |path: PathBuf| {
            let (sent, received) = mpsc::channel();
            std::thread::spawn(move || sent.send(lock_exclusive(&path).map(drop)));
            received
                .recv_timeout(Duration::from_secs(10))
                .expect("the lock returned rather than waiting on the pipe")
        };
        assert!(
            attempt(path.clone()).is_err(),
            "a pipe was taken for a lock"
        );

        // With a reader at its other end the open succeeds, and the pipe is
        // refused as what it is.
        let _reader = rustix::fs::open(
            &path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the pipe opens for reading");
        let err = attempt(path).expect_err("a pipe was taken for a lock");
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[test]
    fn a_waiter_whose_lock_file_was_removed_takes_the_lock_again() {
        // A removal deletes the lock file while it holds it. A caller already
        // queued on that file is then granted a lock on a file no later caller
        // can open, and must take the lock again on the one at the path, or two
        // publications proceed at once.
        use std::time::Duration;

        let dir = Scratch::for_test("provision", "lock-replaced");
        let path = dir.join("rootfs.lock");
        let held = lock_exclusive(&path).expect("the lock is taken");
        let waiter = std::thread::spawn({
            let path = path.clone();
            move || {
                let lock = lock_exclusive(&path).expect("the waiter takes the lock");
                let locked = rustix::fs::fstat(&lock).expect("the lock stats");
                let named = rustix::fs::lstat(&path).expect("the path names a lock file");
                (locked.st_ino, named.st_ino)
            }
        });
        // Long enough for the waiter to have opened the file and queued on it.
        std::thread::sleep(Duration::from_millis(200));
        fs::remove_file(&path).expect("the lock file is removable");
        drop(held);

        let (locked, named) = waiter.join().expect("the waiter finishes");
        assert_eq!(
            locked, named,
            "the waiter holds a lock on a file the path no longer names",
        );
    }

    #[cfg(feature = "debian")]
    #[test]
    fn concurrent_writes_of_one_cache_entry_all_succeed() {
        // The shared-cache race: several provisions download the same package
        // at once and publish it under the same content-addressed name. Every
        // writer must succeed, and the published bytes must be the package.
        let dir = Scratch::for_test("provision", "cache-race");
        let bytes = vec![0xab; 64 * 1024];
        let writers: Vec<_> = (0..8)
            .map(|_| {
                let dir = dir.to_path_buf();
                let bytes = bytes.clone();
                std::thread::spawn(move || write_atomically(&dir.join("entry"), &bytes))
            })
            .collect();
        for writer in writers {
            writer.join().unwrap().expect("a concurrent write succeeds");
        }
        assert_eq!(fs::read(dir.join("entry")).unwrap(), bytes);

        // Nothing is left staged: the cache holds the published entry alone.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != "entry")
            .collect();
        assert!(leftovers.is_empty(), "staging files remain: {leftovers:?}");
    }

    #[cfg(feature = "debian")]
    #[test]
    fn a_failed_publish_leaves_nothing_staged() {
        // Staging names are unique per call, so a failure that left one behind
        // would accumulate in a cache directory rather than being reused. The
        // publishing rename is made to fail by occupying the destination with
        // a non-empty directory.
        let dir = Scratch::for_test("provision", "cache-publish-failure");
        fs::create_dir(dir.join("entry")).unwrap();
        fs::write(dir.join("entry").join("occupant"), b"").unwrap();
        assert!(write_atomically(&dir.join("entry"), b"payload").is_err());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != "entry")
            .collect();
        assert!(leftovers.is_empty(), "staging files remain: {leftovers:?}");
    }

    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    #[test]
    fn a_sweep_removes_the_staging_files_nothing_holds() {
        // A run killed outright leaves its staging file, unlocked once the
        // process is gone. A live one holds its own, which no sweep may take,
        // and a file merely ending in `.partial` is not a staging file at all.
        let dir = Scratch::for_test("provision", "staging-sweep");
        let (held, file) = Staged::beside(&dir.join("entry")).expect("a staging file");
        let orphan = dir.join(".entry.0123456789abcdef.partial");
        fs::write(&orphan, b"part of a download").unwrap();
        let foreign = dir.join(".notes.partial");
        fs::write(&foreign, b"the caller's own").unwrap();
        let shaped_link = dir.join(".link.fedcba9876543210.partial");
        std::os::unix::fs::symlink(&foreign, &shaped_link).unwrap();

        Staged::sweep(&dir);
        assert!(!orphan.exists(), "a staging file nothing holds was kept");
        assert!(
            held.path().exists(),
            "a staging file being written was swept"
        );
        assert!(foreign.exists(), "a file of another shape was swept");
        assert!(
            shaped_link.symlink_metadata().is_ok(),
            "a link at a staging name was removed"
        );

        // The lock is the value's: the caller letting go of the file it was
        // handed, as an export does before it publishes, leaves it held.
        drop(file);
        Staged::sweep(&dir);
        assert!(held.path().exists(), "the lock went with the caller's file");
    }

    /// A destination may have the longest name a directory holds, and its
    /// staging name is no longer, so it is staged and published as any other.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    #[test]
    fn a_destination_with_the_longest_name_is_staged_and_published() {
        use std::io::Write as _;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = Scratch::for_test("provision", "staged-long-name");
        for length in [STAGED_NAME, STAGED_NAME + 1, 255] {
            let dest = dir.join("n".repeat(length));
            let (staged, mut file) =
                Staged::beside(&dest).unwrap_or_else(|err| panic!("{length}: {err}"));
            let name = staged.path().file_name().unwrap().as_bytes();
            assert!(is_staging_name(name), "{length}");
            assert!(name.starts_with(b".nnnn"), "{length}");
            file.write_all(b"payload").unwrap();
            staged
                .publish()
                .unwrap_or_else(|err| panic!("{length}: {err}"));
            assert_eq!(fs::read(&dest).unwrap(), b"payload", "{length}");
        }
        assert_eq!(fs::read_dir(&*dir).unwrap().count(), 3);
    }

    /// A destination that names no file has no name to stage beside, and is
    /// refused rather than staged under a name holding a slash.
    #[cfg(feature = "tarball")]
    #[test]
    fn a_destination_that_names_no_file_is_not_staged() {
        let dir = Scratch::new("staged-no-name");
        for dest in [Path::new("/"), &dir.join("x/..")] {
            let held = rustix::fs::open(
                &*dir,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("the scratch directory opens");
            let Err(err) = Staged::beside_in(held, dest) else {
                panic!("{} was staged", dest.display());
            };
            assert_eq!(
                err.kind(),
                io::ErrorKind::InvalidInput,
                "{}: {err}",
                dest.display()
            );
        }
        assert_eq!(
            fs::read_dir(&*dir).unwrap().count(),
            0,
            "a staging file was made"
        );
    }

    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    #[test]
    fn a_staging_name_has_one_shape() {
        for (name, staging) in [
            (&b".entry.0123456789abcdef.partial"[..], true),
            (b".a.b.0123456789abcdef.partial", true),
            (b"..0123456789abcdef.partial", false),
            (b".entry.0123456789ABCDEF.partial", false),
            (b".entry.0123456789abcde.partial", false),
            (b"entry.0123456789abcdef.partial", false),
            (b".entry.0123456789abcdef", false),
            (b".notes.partial", false),
        ] {
            assert_eq!(
                is_staging_name(name),
                staging,
                "{}",
                String::from_utf8_lossy(name)
            );
        }
    }

    /// A default access control list naming the user 65534, as a host's
    /// administrator might give a directory that trees are built beneath.
    fn host_default() -> Vec<u8> {
        use ferroday_cage_testkit::xattr::{NO_ID, acl};

        acl(&[
            (0x01, 7, NO_ID),
            (0x02, 7, 65534),
            (0x04, 5, NO_ID),
            (0x10, 7, NO_ID),
            (0x20, 5, NO_ID),
        ])
    }

    #[test]
    fn a_tree_top_holds_no_list_the_directory_above_it_would_give_it() {
        // A directory made where its parent has a default list inherits it as
        // both lists of its own, and everything made beneath it inherits the
        // default: the tree would hold lists no archive stated.
        use std::os::unix::fs::PermissionsExt as _;

        use ferroday_cage_testkit::xattr::{self, ACCESS_ACL, DEFAULT_ACL};

        let dir = Scratch::for_test("staging", "tree-top-lists");
        if !xattr::holds_acls(&dir) {
            eprintln!("skipped: the scratch filesystem holds no access control lists");
            return;
        }
        assert!(xattr::set(&dir, DEFAULT_ACL, &host_default()));
        let parent = rustix::fs::open(&*dir, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
            .expect("the scratch directory opens");

        assert!(matches!(
            create_tree_top(parent.as_fd(), c"top"),
            Ok(TreeTop::Created)
        ));
        let top = dir.join("top");
        assert_eq!(xattr::get(&top, ACCESS_ACL), None);
        assert_eq!(xattr::get(&top, DEFAULT_ACL), None);
        let mode = fs::metadata(&top).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, TREE_TOP_MODE, "the mode is the directory's own");
        fs::create_dir(top.join("beneath")).unwrap();
        fs::write(top.join("beneath/file"), b"").unwrap();
        for made in ["beneath", "beneath/file"] {
            assert_eq!(xattr::get(&top.join(made), ACCESS_ACL), None, "{made}");
        }
    }

    #[test]
    fn a_tree_top_found_at_its_name_is_left_and_told_apart() {
        let dir = Scratch::for_test("staging", "tree-top-found");
        let parent = rustix::fs::open(&*dir, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
            .expect("the scratch directory opens");
        fs::create_dir(dir.join("own")).unwrap();
        fs::create_dir(dir.join("target")).unwrap();
        std::os::unix::fs::symlink("target", dir.join("link")).unwrap();
        fs::write(dir.join("file"), b"in the way").unwrap();
        let found = |name: &CStr| match create_tree_top(parent.as_fd(), name) {
            Ok(TreeTop::Found(occupant)) => occupant,
            Ok(TreeTop::Created) => panic!("{name:?} was created over what held it"),
            Err(errno) => panic!("{name:?}: {errno}"),
        };
        assert_eq!(found(c"own"), Occupant::OwnDirectory);
        assert_eq!(found(c"link"), Occupant::NotADirectory);
        assert_eq!(found(c"file"), Occupant::NotADirectory);
        assert!(dir.join("link").is_symlink(), "the link is left");
        assert_eq!(fs::read(dir.join("file")).unwrap(), b"in the way");

        // A directory another user owns, which only a caller other than root
        // sees as another's.
        if ferroday_cage_testkit::require::not_root("root owns the directory it is shown") {
            let root = rustix::fs::open("/", OFlags::PATH | OFlags::DIRECTORY, Mode::empty())
                .expect("the root opens");
            assert!(matches!(
                create_tree_top(root.as_fd(), c"usr"),
                Ok(TreeTop::Found(Occupant::Unowned))
            ));
        }
    }

    #[test]
    fn the_names_kept_beside_a_destination_fit_where_a_publication_takes_it() {
        // Every name a publication keeps beside a destination of the longest
        // name it takes fits, and one more byte is a staging tree's cache too
        // long to be.
        use crate::mechanism::bounds::NAME_MAX;

        assert_eq!(MAX_PUBLISHED_NAME, 232);
        let longest = Path::new("/x").join("n".repeat(MAX_PUBLISHED_NAME));
        let longer = Path::new("/x").join("n".repeat(MAX_PUBLISHED_NAME + 1));
        assert_eq!(
            publication_leftovers(&longest).len(),
            1 + DERIVED_CACHES.len()
        );
        for name in publication_leftovers(&longest)
            .iter()
            .chain([
                &lock_path(&longest).unwrap(),
                &removing_path(&longest).unwrap(),
            ])
            .map(|path| path.file_name().unwrap().len())
        {
            assert!(name <= NAME_MAX, "{name}");
        }
        assert_eq!(publication_leftovers(&longer).len(), DERIVED_CACHES.len());

        // A name too long for a sibling has none, which nothing can hold.
        let at_most = Path::new("/x").join("n".repeat(NAME_MAX));
        assert_eq!(lock_path(&at_most), None);
        assert_eq!(staging_path(&at_most), None);
        assert_eq!(removing_path(&at_most), None);
        assert!(derived_caches(&at_most).is_empty());
    }
}
