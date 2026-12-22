//! The metadata of directories, kept until every entry is written
//! ([`DeferredDirs`]) and applied then ([`apply_dir_meta`]), so a read-only
//! directory does not keep its own contents out. Every entry given a mode is
//! given it, with its lists and its time, through [`settle`]: a file and a
//! named pipe as each is written, a directory in that pass.

use std::collections::{HashMap, HashSet};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::rc::Rc;

use ferrotape::Entry;
use rustix::fs::{Mode, OFlags, ResolveFlags, Stat, Timespec};
use rustix::io::Errno;

use super::super::containment;
use super::super::error::ProvisionError;
use super::super::overlay;
use super::super::reach::Restores;
use super::CONTAINMENT;
use super::lists::{ListIds, ListRecords, apply_lists};
use super::place::{bytes_to_path, entry_refused, join};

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
    /// Every access control list a record holds, once however many directories
    /// are given it.
    lists: HashSet<Rc<ListRecords>>,
    /// What `lists` takes, in bytes, as [`ListRecords::held`] counts it.
    held: usize,
    /// What the records in `dirs` take, in bytes, as [`charge`] counts each.
    recorded: usize,
    /// Whether a directory the tree held was opened to its owner, and so waits
    /// for its record to give back what it had. See [`Restores`].
    restores: bool,
}

/// The most the lists recorded for an extraction's directories may take.
///
/// A list is held once, and a tree gives its directories few different ones, so
/// this is room for some hundreds of thousands of them. What it stops is an
/// archive naming a long list of its own for each directory: tens of kilobytes
/// of memory to a directory, and a few dozen bytes of a compressed archive.
const MAX_HELD_LISTS: usize = 32 * 1024 * 1024;

/// The most the records of an extraction's directories may take beside their
/// lists: each record's own path, and the record the map holds it by.
///
/// A record keeps its directory's path, which can be as long as a path can be,
/// until every entry is written. A root of a hundred thousand directories at
/// the paths a distribution's tree holds takes some megabytes. What this stops
/// is an archive naming hundreds of thousands of directories at paths of
/// kilobytes each, which a few hundred kilobytes of compressed archive can:
/// memory about as large as the disk the directories themselves take.
const MAX_HELD_RECORDS: usize = 64 * 1024 * 1024;

/// What one record of the directory at `path` takes, in bytes: the path, and
/// the record the map holds it in.
fn charge(path: &[u8]) -> usize {
    path.len() + std::mem::size_of::<((u64, u64), Deferred)>()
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
    ///
    /// # Errors
    ///
    /// [`ProvisionError::EntryRefused`] where the lists recorded would take more
    /// than [`MAX_HELD_LISTS`], or the records more than [`MAX_HELD_RECORDS`].
    pub(super) fn record(
        &mut self,
        stat: &rustix::fs::Stat,
        path: Vec<u8>,
        mut meta: DirMeta,
    ) -> Result<(), ProvisionError> {
        let replaced = self
            .dirs
            .get(&identity(stat))
            .map_or(0, |deferred| charge(&deferred.path));
        if (self.recorded - replaced).saturating_add(charge(&path)) > MAX_HELD_RECORDS {
            return Err(entry_refused(
                &path,
                format!(
                    "the directories the archive states take more than {} MiB to hold until \
                     they are written",
                    MAX_HELD_RECORDS >> 20,
                ),
            ));
        }
        for list in [&mut meta.acl_access, &mut meta.acl_default] {
            *list = self.share(Rc::clone(list), &path)?;
        }
        self.carry(stat, path, meta);
        Ok(())
    }

    /// Records `meta`, which holds no list, of the directory `stat` describes,
    /// at its own `path`: one just carried up from a layered extraction's base,
    /// which has the base's metadata until an entry states its own.
    ///
    /// It was just made, so a record already there is of a directory since
    /// removed, whose inode this one was given, and this takes its place.
    ///
    /// Its record counts toward [`MAX_HELD_RECORDS`] and is never refused for
    /// it: a directory is carried up only where the base holds it, so what
    /// carried records take is bounded by the base, and the next directory an
    /// entry states is refused where they leave it no room.
    pub(super) fn carry(&mut self, stat: &rustix::fs::Stat, path: Vec<u8>, meta: DirMeta) {
        let order = self.next;
        self.next += 1;
        self.recorded = self.recorded.saturating_add(charge(&path));
        if let Some(replaced) = self
            .dirs
            .insert(identity(stat), Deferred { path, meta, order })
        {
            self.recorded -= charge(&replaced.path);
        }
    }

    /// Whether a directory waits for its record to give back what it had before
    /// it was opened to its owner.
    pub(super) fn restores(&self) -> bool {
        self.restores
    }

    /// Drops what is recorded of the directory `stat` describes, one just made
    /// that nothing describes. Such a record is of a directory since removed, as
    /// [`carry`](Self::carry) finds one.
    pub(super) fn forget(&mut self, stat: &rustix::fs::Stat) {
        if let Some(forgotten) = self.dirs.remove(&identity(stat)) {
            self.recorded -= charge(&forgotten.path);
        }
    }

    /// `list` as this holds it, held from here on where it was not, for the
    /// directory at `path`.
    fn share(
        &mut self,
        list: Rc<ListRecords>,
        path: &[u8],
    ) -> Result<Rc<ListRecords>, ProvisionError> {
        if let Some(held) = self.lists.get(&list) {
            return Ok(Rc::clone(held));
        }
        let held = self.held.saturating_add(list.held());
        if held > MAX_HELD_LISTS {
            return Err(entry_refused(
                path,
                format!(
                    "the access control lists the archive gives its directories take more than \
                     {} MiB to hold until the directories are written",
                    MAX_HELD_LISTS >> 20,
                ),
            ));
        }
        self.held = held;
        self.lists.insert(Rc::clone(&list));
        Ok(list)
    }
}

impl Restores for DeferredDirs {
    /// Records what the directory had, for the deferred pass to give back.
    ///
    /// A record already there is what an entry states of the directory, or what
    /// the base has for one carried up, and stands. Like
    /// [`carry`](DeferredDirs::carry)'s, a record made here is never refused for
    /// what it takes: the tree held the directory, so the tree bounds how many
    /// there are.
    fn opened(&mut self, _: BorrowedFd<'_>, own: &[Vec<u8>], had: &Stat) -> Result<(), Errno> {
        self.restores = true;
        if !self.dirs.contains_key(&identity(had)) {
            let meta = DirMeta::of(had.st_mode & 0o7777, Some(overlay::modified(had)));
            self.carry(had, join(own), meta);
        }
        Ok(())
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
    mtime: Option<Timespec>,
    /// The access control list the entry records.
    acl_access: Rc<ListRecords>,
    /// The default list the entry records. Applied once every entry is written,
    /// as the mode is, so no entry the extraction creates beneath the directory
    /// inherits it.
    acl_default: Rc<ListRecords>,
}

impl DirMeta {
    /// A mode and a modification time, with no access control list.
    pub(super) fn of(mode: u32, mtime: Option<Timespec>) -> DirMeta {
        DirMeta {
            mode,
            mtime,
            acl_access: Rc::default(),
            acl_default: Rc::default(),
        }
    }

    /// What a directory entry records about the directory.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::EntryRefused`] for an access control list the kernel
    /// would not store, as [`ListRecords::of`] refuses one.
    pub(super) fn of_entry(entry: &Entry) -> Result<DirMeta, ProvisionError> {
        let path = bytes_to_path(entry.path());
        Ok(DirMeta {
            mode: entry.mode(),
            mtime: Some(stated_time(entry)),
            acl_access: Rc::new(ListRecords::of(entry.pax_records().access_acl(), &path)?),
            acl_default: Rc::new(ListRecords::of(entry.pax_records().default_acl(), &path)?),
        })
    }
}

/// Applies the deferred directory metadata, deepest first, so a parent's
/// mtime is not disturbed by touching its children, and a mode that denies its
/// owner lands only after everything beneath the directory has its own.
///
/// A directory that cannot be given its own does not keep the rest from theirs,
/// and the first such failure is the answer: in a layered build the tree can be
/// one its caller keeps, where a directory left at the mode it was made with
/// hides the base's.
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
    let mut outcome = Ok(());
    for (id, deferred) in &entries {
        outcome = outcome.and(apply_deferred(root, *id, deferred, lists));
    }
    outcome
}

/// Applies one directory's deferred metadata, where the directory `id`
/// identifies is still the one at its path.
fn apply_deferred(
    root: BorrowedFd<'_>,
    id: (u64, u64),
    Deferred { path, meta, .. }: &Deferred,
    lists: &ListIds<'_>,
) -> Result<(), ProvisionError> {
    // The root's own path has no name in it.
    let components: Vec<&[u8]> = path
        .split(|b| *b == b'/')
        .filter(|name| !name.is_empty())
        .collect();
    let opened = open_dir_meta_fd(root, id, &components);
    match opened {
        Ok(fd) => apply_meta_fd(fd.as_fd(), meta, lists, &bytes_to_path(path)),
        // The directory was removed by a later entry (NOENT), or it or one
        // above it was replaced by a non-directory (NOTDIR) or by a symlink
        // (LOOP, from an open that follows none). In every case the
        // directory this metadata described is gone, so there is nothing to
        // describe; applying it to whatever took its place would let the
        // archive retarget an unrelated in-tree entry.
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(()),
        Err(errno) => Err(ProvisionError::io(
            "opening",
            bytes_to_path(path),
            errno.into(),
        )),
    }
}

/// Opens the directory `id` identifies for metadata application, by its own
/// path, `ENOENT` where another directory is there by now: one a later entry put
/// in its place has metadata of its own, or none. `O_PATH` fds do not accept
/// `fchmod`, so this open is `O_RDONLY`.
///
/// A directory the extraction made still holds its creation mode at this
/// point, which its owner may read. One the tree held may deny its owner that,
/// and is given it here, for the mode about to be set to replace.
///
/// `RESOLVE_NO_SYMLINKS` refuses a name that a later archive entry turned into
/// a symlink, the directory's own or one above it: the containment would keep
/// the follow in-tree, but following it would apply this directory's archive
/// mode and mtime to whatever the symlink names, so the path must lead to the
/// directory itself or the metadata is dropped. This matches the `O_NOFOLLOW`
/// discipline the extraction leaves use.
fn open_dir_meta_fd(
    root: BorrowedFd<'_>,
    id: (u64, u64),
    components: &[&[u8]],
) -> Result<OwnedFd, Errno> {
    let open = |access| {
        let containment = CONTAINMENT | ResolveFlags::NO_SYMLINKS;
        let dir = containment::open_dir(root, components, access, containment)?;
        match identity(&rustix::fs::fstat(&dir)?) == id {
            true => Ok(dir),
            false => Err(Errno::NOENT),
        }
    };
    match open(OFlags::RDONLY) {
        Err(Errno::ACCESS) => {
            let held = open(OFlags::PATH)?;
            // Another id's directory takes no mode from the caller.
            containment::chmod_held(held.as_fd(), Mode::RWXU).map_err(|_| Errno::ACCESS)?;
            open(OFlags::RDONLY)
        }
        opened => opened,
    }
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
    mtime: Option<Timespec>,
    lists: &ListIds<'_>,
    path: &Path,
) -> Result<(), ProvisionError> {
    rustix::fs::fchmod(fd, Mode::from_raw_mode(mode))
        .map_err(ProvisionError::at("setting the mode of", path))?;
    apply_lists(fd, mode, access, default, lists, path)?;
    if let Some(mtime) = mtime {
        rustix::fs::futimens(fd, &containment::modified_at(mtime))
            .map_err(ProvisionError::at("setting the times of", path))?;
    }
    Ok(())
}

/// The modification time an archive entry states: whole seconds where only its
/// header states one, and to the nanosecond where a pax `mtime` record states a
/// fraction, as GNU `tar` writes and keeps one.
pub(super) fn stated_time(entry: &Entry) -> Timespec {
    let stated = entry.mtime();
    Timespec {
        tv_sec: stated.secs(),
        tv_nsec: stated.nanos().into(),
    }
}

/// The number of components in a joined path, none for the root's own.
fn depth(path: &[u8]) -> usize {
    match path.is_empty() {
        true => 0,
        false => path.iter().filter(|b| **b == b'/').count() + 1,
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;
    use std::os::unix::fs::PermissionsExt;

    use ferroday_cage_testkit::scratch::Scratch;
    use rustix::fs::{Mode, OFlags};

    use super::super::super::error::ProvisionError;
    use super::super::super::identity::Ownership;
    use super::super::lists::ListRecords;
    use super::super::lists::{Held, ListDisagreement, ListIds};
    use super::{
        DeferredDirs, DirMeta, MAX_HELD_LISTS, MAX_HELD_RECORDS, Rc, apply_dir_meta, apply_meta_fd,
        charge,
    };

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
        let err = apply_meta_fd(held.as_fd(), &DirMeta::of(0o755, None), &lists, &root)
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

    /// What a directory entry stating the mode 0755 and the access list in
    /// `list` records.
    fn listed(list: ListRecords) -> DirMeta {
        DirMeta {
            acl_access: Rc::new(list),
            ..DirMeta::of(0o755, None)
        }
    }

    /// The access list of `named` users beside its required entries, the first
    /// of them `first`.
    fn long_list(named: u32, first: u32) -> ListRecords {
        use file_acl::{Acl, Entry, Perm, Qualifier};

        let mut entries = vec![
            Entry::new(Qualifier::UserObj, Perm::READ),
            Entry::new(Qualifier::GroupObj, Perm::READ),
            Entry::new(Qualifier::Mask, Perm::READ),
            Entry::new(Qualifier::Other, Perm::NONE),
        ];
        entries
            .extend((first..first + named).map(|id| Entry::new(Qualifier::User(id), Perm::READ)));
        ListRecords::List(Acl::new(entries).expect("the entries make a list"))
    }

    #[test]
    fn the_lists_held_for_an_archives_directories_are_bounded() {
        // A compressed archive can give each of many directories a list as long
        // as the kernel stores for a few bytes apiece. One list is held once,
        // however many directories have it, and different ones up to the bound.
        let root = Scratch::for_test("extract", "deferred-held-lists");
        let mut stat = rustix::fs::stat(&*root).expect("the root is there");
        let mut directory = || {
            stat.st_ino += 1;
            stat
        };
        let mut dirs = DeferredDirs::default();
        for _ in 0..50 {
            dirs.record(&directory(), b"same".to_vec(), listed(long_list(8_000, 1)))
                .expect("one list is held once");
        }
        let one = dirs.held;
        assert!(one >= 8_000 * 8, "{one}");
        let mut distinct = 0;
        let err = loop {
            let list = long_list(8_000, 2 + distinct);
            match dirs.record(&directory(), b"own".to_vec(), listed(list)) {
                Ok(()) => distinct += 1,
                Err(err) => break err,
            }
        };
        assert!(dirs.held <= MAX_HELD_LISTS, "{}", dirs.held);
        assert!(MAX_HELD_LISTS - dirs.held < one, "{}", dirs.held);
        assert!(
            matches!(&err, ProvisionError::EntryRefused { path, reason }
                if path.as_os_str() == "own" && reason.contains("32 MiB")),
            "{err:?}",
        );
    }

    #[test]
    fn the_records_held_for_an_archives_directories_are_bounded() {
        // A record keeps its directory's path until every entry is written, and
        // a compressed archive can name many directories at paths of kilobytes
        // each for a few bytes apiece.
        let root = Scratch::for_test("extract", "deferred-held-records");
        let mut stat = rustix::fs::stat(&*root).expect("the root is there");
        let first = stat;
        let mut directory = || {
            stat.st_ino += 1;
            stat
        };
        let path = |n: usize| {
            let mut path = b"p/".repeat(2_000);
            path.extend(format!("{n}").bytes());
            path
        };
        let mut dirs = DeferredDirs::default();

        // A record stated again, and one carried and then forgotten, are
        // counted once and then not at all.
        dirs.record(&first, path(0), DirMeta::of(0o755, None))
            .unwrap();
        dirs.record(&first, path(0), DirMeta::of(0o700, None))
            .unwrap();
        assert_eq!(dirs.recorded, charge(&path(0)));
        let carried = directory();
        dirs.carry(&carried, path(1), DirMeta::of(0o755, None));
        dirs.forget(&carried);
        assert_eq!(dirs.recorded, charge(&path(0)));

        let mut count = 0;
        let err = loop {
            match dirs.record(&directory(), path(count), DirMeta::of(0o755, None)) {
                Ok(()) => count += 1,
                Err(err) => break err,
            }
        };
        assert!(dirs.recorded <= MAX_HELD_RECORDS, "{}", dirs.recorded);
        assert!(
            MAX_HELD_RECORDS - dirs.recorded < charge(&path(count)),
            "{}",
            dirs.recorded
        );
        assert!(
            matches!(&err, ProvisionError::EntryRefused { reason, .. } if reason.contains("64 MiB")),
            "{err:?}",
        );
    }

    #[test]
    fn a_texts_reading_takes_no_more_than_it_is_counted_at() {
        // The shortest entries there are, each naming someone, so each costs
        // the most beside its text.
        let names = 10_000;
        let mut text = b"u::r,g::r,m::r,o::r".to_vec();
        text.extend(b",u:a:r".repeat(names));
        let parsed = file_acl::text::parse(&text).unwrap().unwrap();
        // What an entry takes is its type's to know. An entry with a name of
        // one byte is at most a tag, two optional ids, a vector and the least
        // an allocation is, and the text's six bytes are counted for more.
        let entry = 8 + 8 + 2 * size_of::<usize>() + 3 * size_of::<usize>();
        let read = ListRecords::Named {
            text: parsed,
            length: text.len(),
            value: None,
        };
        assert!(read.held() >= names * entry, "{}", read.held());
    }

    #[test]
    fn a_directory_just_made_takes_the_place_of_a_record_of_its_inode() {
        // A directory an entry stated can be superseded by a file, and the
        // next directory made given its inode. What was recorded of the first
        // is not the second's.
        let root = Scratch::for_test("extract", "deferred-reused-inode");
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
        let mode_of = ferroday_cage_testkit::scratch::mode_of;
        let modified = rustix::fs::Timespec {
            tv_sec: 1_000_000_000,
            tv_nsec: 123_456_789,
        };

        let carried = root.join("carried");
        std::fs::create_dir(&carried).unwrap();
        let stat = rustix::fs::stat(&carried).unwrap();
        let mut dirs = DeferredDirs::default();
        let stale = || DirMeta::of(0o711, None);
        dirs.record(&stat, b"removed".to_vec(), stale()).unwrap();
        dirs.carry(
            &stat,
            b"carried".to_vec(),
            DirMeta::of(0o751, Some(modified)),
        );

        let implied = root.join("implied");
        std::fs::create_dir(&implied).unwrap();
        std::fs::set_permissions(&implied, std::fs::Permissions::from_mode(0o755)).unwrap();
        let stat = rustix::fs::stat(&implied).unwrap();
        dirs.record(&stat, b"implied".to_vec(), stale()).unwrap();
        dirs.forget(&stat);

        apply_dir_meta(held.as_fd(), dirs, &lists).expect("the metadata applies");
        assert_eq!(mode_of(&carried), 0o751);
        let given = rustix::fs::stat(&carried).unwrap();
        assert_eq!(
            (given.st_mtime, given.st_mtime_nsec as i64),
            (modified.tv_sec, modified.tv_nsec),
            "the base's time, whole",
        );
        assert_eq!(mode_of(&implied), 0o755);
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
        dirs.record(&inner, b"shut/inner".to_vec(), DirMeta::of(0o755, None))
            .expect("a record without lists is kept");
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
