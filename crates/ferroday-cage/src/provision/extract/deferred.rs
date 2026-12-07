//! The metadata of directories, kept until every entry is written
//! ([`DeferredDirs`]) and applied then ([`apply_dir_meta`]), so a read-only
//! directory does not keep its own contents out. Every entry given a mode is
//! given it, with its lists and its time, through [`settle`]: a file and a
//! named pipe as each is written, a directory in that pass.

use std::collections::HashMap;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use ferrotape::Entry;
use rustix::fs::{Mode, OFlags, ResolveFlags, Timespec, Timestamps, UTIME_OMIT};
use rustix::io::Errno;

use super::super::containment;
use super::super::error::ProvisionError;
use super::CONTAINMENT;
use super::lists::{ListIds, ListRecords, apply_lists};
use super::place::bytes_to_path;

/// The metadata the deferred pass gives directories, keyed by what each
/// directory is rather than by how a path spelled it.
///
/// One directory has as many spellings as the tree has links to it on the
/// way, and a merged-`/usr` root is laid down through both `lib` and
/// `usr/lib`. Keyed by spelling, two records for one directory both applied,
/// in an order the map chose, and one implied by a child's path could undo
/// one an entry stated. Keyed by device and inode, a later entry for the
/// directory replaces an earlier one, under whichever spelling, as every other
/// extractor reads the archive. The directory is reopened by its own path, the
/// one with no link on it ([`containment::real_path`]), and its identity is
/// checked there before anything is applied, so metadata never lands on what
/// took the directory's place.
#[derive(Default)]
pub(super) struct DeferredDirs {
    dirs: HashMap<(u64, u64), Deferred>,
    /// The next record's place in the order records were made.
    next: u64,
}

/// One directory's deferred metadata.
struct Deferred {
    /// The directory's own path, with no link on it, slash-joined.
    path: Vec<u8>,
    meta: DirMeta,
    /// When the record was last made, which orders directories of one depth
    /// the same way on every run.
    order: u64,
}

impl DeferredDirs {
    /// Records `meta` as what an entry states of the directory `stat`
    /// describes, at its own `path`, in place of anything recorded of it before.
    pub(super) fn state(&mut self, stat: &rustix::fs::Stat, path: Vec<u8>, meta: DirMeta) {
        let order = self.next;
        self.next += 1;
        self.dirs
            .insert(identity(stat), Deferred { path, meta, order });
    }

    /// Records `meta` of the directory `stat` describes, at its own `path`, where
    /// nothing has stated it: a directory carried up from a layered
    /// extraction's base keeps the base's metadata until an entry states its
    /// own.
    pub(super) fn carry(&mut self, stat: &rustix::fs::Stat, path: Vec<u8>, meta: DirMeta) {
        let order = self.next;
        if let std::collections::hash_map::Entry::Vacant(vacant) = self.dirs.entry(identity(stat)) {
            vacant.insert(Deferred { path, meta, order });
            self.next += 1;
        }
    }
}

/// A directory's identity: its device and inode.
fn identity(stat: &rustix::fs::Stat) -> (u64, u64) {
    (stat.st_dev, stat.st_ino)
}

/// Metadata of a directory entry, applied after all entries have been
/// extracted so that a read-only directory cannot block the extraction of
/// its own contents.
pub(super) struct DirMeta {
    mode: u32,
    mtime: Option<i64>,
    /// The access control list the entry records, in the archive's forms.
    acl_access: ListRecords,
    /// The default list the entry records, in the archive's forms. Applied
    /// once every entry is written, as the mode is, so no entry the extraction
    /// creates beneath the directory inherits it.
    acl_default: ListRecords,
}

impl DirMeta {
    /// A mode and a modification time, with no access control list.
    pub(super) fn of(mode: u32, mtime: Option<i64>) -> DirMeta {
        DirMeta {
            mode,
            mtime,
            acl_access: ListRecords::default(),
            acl_default: ListRecords::default(),
        }
    }

    /// What a directory entry records about the directory.
    pub(super) fn of_entry(entry: &Entry) -> DirMeta {
        DirMeta {
            mode: entry.mode(),
            mtime: Some(entry.mtime().secs()),
            acl_access: ListRecords::of(entry.pax_records().access_acl()),
            acl_default: ListRecords::of(entry.pax_records().default_acl()),
        }
    }
}

/// Applies the deferred directory metadata, deepest first, so a parent's
/// mtime is not disturbed by touching its children, and a mode that denies its
/// owner lands only after everything beneath the directory has its own.
///
/// How deep a directory is, is how many names its own path has, and opening it
/// by that path searches the directories above it and no other. So none that
/// is searched has been given its mode yet, whatever links the archive named
/// either directory through.
pub(super) fn apply_dir_meta(
    root: BorrowedFd<'_>,
    dir_meta: DeferredDirs,
    lists: &ListIds<'_>,
) -> Result<(), ProvisionError> {
    let mut entries: Vec<((u64, u64), Deferred)> = dir_meta.dirs.into_iter().collect();
    entries.sort_by_key(|(_, deferred)| (std::cmp::Reverse(depth(&deferred.path)), deferred.order));
    for (id, Deferred { path, meta, .. }) in entries {
        let components: Vec<&[u8]> = path.split(|b| *b == b'/').collect();
        let opened = open_dir_meta_fd(root, &components).and_then(|fd| {
            // Reached by its own path, and only where that is still the
            // directory: one a later entry put in its place has metadata of its
            // own, or none.
            match identity(&rustix::fs::fstat(&fd)?) == id {
                true => Ok(fd),
                false => Err(Errno::NOENT),
            }
        });
        let fd = match opened {
            Ok(fd) => fd,
            // The directory was removed by a later entry (NOENT), or it or one
            // above it was replaced by a non-directory (NOTDIR) or by a symlink
            // (LOOP, from an open that follows none). In every case the
            // directory this metadata described is gone, so there is nothing to
            // describe; applying it to whatever took its place would let the
            // archive retarget an unrelated in-tree entry.
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => continue,
            Err(errno) => {
                return Err(ProvisionError::io(
                    "opening",
                    bytes_to_path(&path),
                    errno.into(),
                ));
            }
        };
        apply_meta_fd(fd.as_fd(), &meta, lists, &bytes_to_path(&path))?;
    }
    Ok(())
}

/// Opens a directory for metadata application, by its own path. `O_PATH` fds do
/// not accept `fchmod`, so this open is `O_RDONLY` — which works because
/// directories still hold their writable creation mode at this point.
///
/// `RESOLVE_NO_SYMLINKS` refuses a name that a later archive entry turned into
/// a symlink, the directory's own or one above it: the containment would keep
/// the follow in-tree, but following it would apply this directory's archive
/// mode and mtime to whatever the symlink names, so the path must lead to the
/// directory itself or the metadata is dropped. This matches the `O_NOFOLLOW`
/// discipline the extraction leaves use.
fn open_dir_meta_fd(root: BorrowedFd<'_>, components: &[&[u8]]) -> Result<OwnedFd, Errno> {
    containment::open_dir(
        root,
        components,
        OFlags::RDONLY,
        CONTAINMENT | ResolveFlags::NO_SYMLINKS,
    )
}

/// Applies a directory's deferred mode, access control lists, and mtime
/// through its fd ([`settle`]). `path` names the directory in an error.
pub(super) fn apply_meta_fd(
    fd: BorrowedFd<'_>,
    meta: &DirMeta,
    lists: &ListIds<'_>,
    path: &Path,
) -> Result<(), ProvisionError> {
    settle(
        fd,
        meta.mode,
        &meta.acl_access,
        Some(&meta.acl_default),
        meta.mtime,
        lists,
        path,
    )
}

/// Gives the entry `fd` holds the attributes its archive entry states, once
/// it is written: its `mode`, then its access control lists ([`apply_lists`]),
/// `access` and a directory's `default`, then its modification time where it
/// states one. `path` names it in an error.
///
/// A file and a named pipe are given theirs as each is written, and a
/// directory in the pass after every entry ([`apply_dir_meta`]). The mode goes
/// first: a list given after it sets the mode's group bits to the list's mask,
/// and one the filesystem cannot hold narrows the mode instead, either of
/// which a mode given later would replace.
pub(super) fn settle(
    fd: BorrowedFd<'_>,
    mode: u32,
    access: &ListRecords,
    default: Option<&ListRecords>,
    mtime: Option<i64>,
    lists: &ListIds<'_>,
    path: &Path,
) -> Result<(), ProvisionError> {
    rustix::fs::fchmod(fd, Mode::from_raw_mode(mode))
        .map_err(ProvisionError::at("setting the mode of", path))?;
    apply_lists(fd, mode, access, default, lists, path)?;
    if let Some(mtime) = mtime {
        rustix::fs::futimens(fd, &timestamps(mtime))
            .map_err(ProvisionError::at("setting the times of", path))?;
    }
    Ok(())
}

/// Timestamps that set the modification time and leave the access time
/// untouched.
pub(super) fn timestamps(mtime: i64) -> Timestamps {
    Timestamps {
        last_access: Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT,
        },
        last_modification: Timespec {
            tv_sec: mtime,
            tv_nsec: 0,
        },
    }
}

/// The number of components in a joined path.
fn depth(path: &[u8]) -> usize {
    path.iter().filter(|b| **b == b'/').count() + 1
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;

    use ferroday_cage_testkit::scratch::Scratch;
    use rustix::fs::{Mode, OFlags};

    use super::super::super::error::ProvisionError;
    use super::super::super::identity::Ownership;
    use super::super::lists::{Held, ListDisagreement, ListIds};
    use super::{DeferredDirs, DirMeta, apply_dir_meta, apply_meta_fd};

    #[test]
    fn a_mode_the_deferred_pass_cannot_set_names_that_step() {
        // A descriptor opened for its path alone takes no mode, so the first
        // step of the directory's metadata fails, and the failure names it.
        let root = Scratch::for_test("extract", "deferred-mode-step");
        let held = rustix::fs::open(
            &*root,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the root opens");
        let ownership = Ownership::default();
        let lists = ListIds::new(
            &ownership,
            Held {
                dir: held.as_fd(),
                path: &root,
            },
            None,
            ListDisagreement::Refuse,
        );
        let err = apply_meta_fd(held.as_fd(), &DirMeta::of(0o755, Some(0)), &lists, &root)
            .expect_err("a path-only descriptor takes no mode");
        assert!(
            matches!(
                &err,
                ProvisionError::Io {
                    op: "setting the mode of",
                    ..
                }
            ),
            "{err}"
        );
    }

    #[test]
    fn a_directory_the_deferred_pass_cannot_open_names_that_step() {
        // A directory above it that its mode closes keeps the pass from
        // reaching it: not a directory gone, which the pass passes over, but a
        // failure, and the failure names the step.
        if !ferroday_cage_testkit::require::not_root("root searches a directory its mode closes") {
            return;
        }
        let root = Scratch::for_test("extract", "deferred-open-step");
        std::fs::create_dir_all(root.join("shut/inner")).expect("the tree is made");
        let inner = rustix::fs::stat(root.join("shut/inner")).expect("the directory is there");
        let mut dirs = DeferredDirs::default();
        dirs.state(&inner, b"shut/inner".to_vec(), DirMeta::of(0o755, None));
        let held = rustix::fs::open(
            &*root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the root opens");
        let ownership = Ownership::default();
        let lists = ListIds::new(
            &ownership,
            Held {
                dir: held.as_fd(),
                path: &root,
            },
            None,
            ListDisagreement::Refuse,
        );

        let shut = std::fs::Permissions::from_mode(0o000);
        std::fs::set_permissions(root.join("shut"), shut).expect("the directory is shut");
        let applied = apply_dir_meta(held.as_fd(), dirs, &lists);
        let open = std::fs::Permissions::from_mode(0o755);
        std::fs::set_permissions(root.join("shut"), open).expect("the directory is opened");

        let err = applied.expect_err("the directory cannot be reached");
        assert!(
            matches!(&err, ProvisionError::Io { op: "opening", .. }),
            "{err}"
        );
    }
}
