//! Hardened extraction of a tar stream into a directory.
//!
//! Containment is enforced by the kernel, not by inspecting path text: every
//! parent directory is resolved with `openat2` and `RESOLVE_IN_ROOT`, anchored
//! at the extraction root, so no entry is written outside it however its path
//! or a link chain is spelled. An entry's own path is held to more than that:
//! one that is absolute, or climbs with `..`, is refused outright as an escape
//! attempt, since a name an archive gives has no business being either.
//!
//! A symbolic link in the tree is a link of the root filesystem the tree is,
//! and resolves as that root resolves it once it is in use. A relative link
//! resolves normally, so a merged-usr archive whose `bin` is a link to
//! `usr/bin` extracts correctly. An absolute one re-anchors at the extraction
//! root: `var/run -> /run`, which Debian's `base-files` ships, carries an entry
//! under `var/run/` to the tree's own `run/`, which is where `dpkg` or `apk`
//! inside the finished sandbox would put it. A `..` in a link's target stops at
//! the root, as it does there. Nothing resolves outside the tree, and a magic
//! link is refused.
//!
//! Extraction is unprivileged by design: entries become owned by the
//! calling user (whom the sandbox's identity map presents as root),
//! permission bits apply verbatim, and entry types that cannot be created
//! without privilege — character and block devices — are skipped, as the
//! sandbox assembles its own `/dev`. (A tar archive has no socket entry
//! type.) Of the extended attributes an archive records, the POSIX access
//! control lists are applied ([`apply_lists`]), since a mode laid down without
//! its list can give the owning group more than the list did; no other
//! attribute is.
//!
//! A layered build extracts into an overlay upper over a base it never
//! writes, and [`Extraction::over`] names that base: every entry is then
//! placed as it would be in the mounted overlay, so a directory of the
//! increment's never hides a link of the base's, and a directory of the base's
//! it writes beneath keeps the ownership and attributes the base gives it.
//! [`overlay_tree`] takes the base the same way.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::ffi::CString;
#[cfg(any(feature = "debian", feature = "alpine"))]
use std::ffi::{CStr, OsStr};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use file_acl::Acl;
use file_acl::text::{self, Prefer};
use file_acl::xattr::MAX_ENTRIES;
use rustix::fs::Timespec;
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, Timestamps, UTIME_OMIT, XattrFlags,
};
use rustix::io::Errno;

use crate::path::{self, LeadingSlash, Refused};

use super::ProvisionError;
use super::accounts;
#[cfg(any(feature = "debian", feature = "alpine"))]
use super::compress::read_fully;
use super::containment::{self, Made, Reached};
#[cfg(any(feature = "debian", feature = "alpine"))]
use super::copyin::SourceLevel;
use super::copyin::{Owed, Translation, reown};
use super::identity::Ownership;
use super::rooted::Rooted;
use super::tar::TarReader;
use super::xattr;
use ferrotape::{AclRecords, Entry, EntryKind, Sparse};

/// How every path an extraction writes through is resolved: inside the root,
/// with an absolute link re-anchored there, as the root filesystem resolves it
/// once it is in use. `RESOLVE_NO_MAGICLINKS` comes with every resolve
/// [`containment::open_dir`] makes.
const CONTAINMENT: ResolveFlags = ResolveFlags::IN_ROOT;

/// The mode of a directory the extraction implies but no entry names.
///
/// An archive that carries `usr/lib/x` without an entry for `usr/lib` leaves
/// the mode of that directory unstated; the conventional `0755` is the only
/// answer available, and it is the one every other extractor gives.
const IMPLIED_DIR_MODE: u32 = 0o755;

/// The mode a named pipe is created with, before the one its entry states.
///
/// Owner-only, so the pipe never sits at a permissive mode in the window before
/// its own, and readable by its owner, since its mode is applied through a
/// descriptor that opening it for reading gives.
const FIFO_CREATION_MODE: u32 = 0o600;

/// The per-entry hook the extractor calls before writing each entry.
///
/// Receives the entry's header and its validated path components, and answers
/// whether the entry is written. Its error abandons the extraction at an entry
/// boundary.
pub(crate) type OnEntry<'f> =
    dyn FnMut(&Entry, &[Vec<u8>]) -> Result<Placement, ProvisionError> + 'f;

/// The run's cancellation check, which the extractor asks before each header
/// it reads and every [`CANCEL_EVERY`] bytes of an entry's data, whether it
/// writes the entry or skips it. `true` abandons the extraction with
/// [`ProvisionError::Cancelled`].
pub(crate) type Cancelled<'f> = dyn FnMut() -> bool + 'f;

/// How many bytes of one entry's data are written or skipped between two asks
/// of the cancellation check: a few milliseconds of a disk's writing, so one
/// entry of many gigabytes, or a run of skipped ones, still stops promptly.
const CANCEL_EVERY: u64 = 4 * 1024 * 1024;

/// How much of a file's data is held between reading it and writing it.
///
/// One buffer of this serves every entry of an archive, and one every file of
/// an overlay, where a buffer of each file's own would be cleared whole for
/// each, however little the file holds. The shared one keeps what earlier
/// reads left in it, so only the part a read reports filled is the file's.
const DATA_BUFFER: usize = 64 * 1024;

/// Whether an entry is written, as the per-entry hook decides.
///
/// The channel exists because a hook that keeps a record of the tree may know
/// that an entry must *not* be laid down — an apk package whose file an earlier
/// package keeps — and an error is the wrong way to say so: it would abandon the
/// whole archive rather than one entry. Without it a hook could record the
/// decision and the extractor would write the file anyway, leaving the tree
/// disagreeing with the record of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Placement {
    /// Write the entry, which is what a hook that only observes always answers.
    Write,
    /// Leave the entry unwritten and the tree as it is. The archive is read past
    /// it either way, so the entries after it are unaffected.
    #[cfg_attr(not(feature = "alpine"), allow(dead_code))]
    Skip,
}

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
struct DeferredDirs {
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
    fn state(&mut self, stat: &rustix::fs::Stat, path: Vec<u8>, meta: DirMeta) {
        let order = self.next;
        self.next += 1;
        self.dirs
            .insert(identity(stat), Deferred { path, meta, order });
    }

    /// Records `meta` of the directory `stat` describes, at its own `path`, where
    /// nothing has stated it: a directory carried up from a layered
    /// extraction's base keeps the base's metadata until an entry states its
    /// own.
    fn carry(&mut self, stat: &rustix::fs::Stat, path: Vec<u8>, meta: DirMeta) {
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
struct DirMeta {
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
    fn of(mode: u32, mtime: Option<i64>) -> DirMeta {
        DirMeta {
            mode,
            mtime,
            acl_access: ListRecords::default(),
            acl_default: ListRecords::default(),
        }
    }

    /// What a directory entry records about the directory.
    fn of_entry(entry: &Entry) -> DirMeta {
        DirMeta {
            mode: entry.mode(),
            mtime: Some(entry.mtime().secs()),
            acl_access: ListRecords::of(entry.pax_records().access_acl()),
            acl_default: ListRecords::of(entry.pax_records().default_acl()),
        }
    }
}

/// One access control list's records in an archive's two forms, the
/// attribute's value and the list's text, held apart from the entry that
/// carried them.
///
/// ferrotape's [`AclRecords`] borrows the two from the entry. A directory's
/// lists are applied once every entry beneath it is written, long after the
/// entry is gone, and keeping only these, rather than every record the entry
/// carried, holds what a deferred directory costs to the lists it states.
#[derive(Clone, Default)]
struct ListRecords {
    /// `SCHILY.xattr.system.posix_acl_access` or `_default`: the attribute's
    /// value.
    value: Option<Vec<u8>>,
    /// `SCHILY.acl.access` or `SCHILY.acl.default`: the list's text.
    text: Option<Vec<u8>>,
}

impl ListRecords {
    /// The records `records` borrows from an entry, held.
    fn of(records: AclRecords<'_>) -> ListRecords {
        ListRecords {
            value: records.binary().map(<[u8]>::to_vec),
            text: records.text().map(<[u8]>::to_vec),
        }
    }
}

/// The ids the access control lists an archive records name, read across the
/// map the root is owned through, resolved the first time a list names one.
///
/// A list's named entries hold ids as its writer read them. An
/// [`Export`](super::Export) reads inside the map, so they are the ids the root
/// means, and the extraction writes as the calling user outside it, where the
/// kernel reads them as the host's. Each is read through the map first. The
/// map is the one [`Extraction::owned_through`] names, the single-identity map
/// unless one is named, under which only root inside has a host id.
///
/// A list's text may name its users and groups by name. A name means what the
/// root's own `/etc/passwd` and `/etc/group` say it means, not what the host's
/// do, so it is looked up there ([`accounts::ids`]), as the root stands when
/// the list is applied: the merged view over the base, in a layered build. An
/// archive that carries the accounts files after an entry whose list names an
/// account they define leaves that name nothing to answer it, and its entry is
/// left out.
struct ListIds<'a> {
    ownership: &'a Ownership,
    resolved: OnceCell<Option<Translation>>,
    /// The extraction root, which a list's names are looked up in.
    root: Held<'a>,
    /// The base the root is an overlay upper over, where it is one.
    lower: Option<Held<'a>>,
    /// The two opened as trees, the first time a list names an account.
    trees: OnceCell<(Rooted, Option<Rooted>)>,
    /// The accounts last read, and the versions of the two files they were
    /// read from: an archive can carry many entries whose lists name
    /// accounts, and each file can be sixteen mebibytes.
    accounts: RefCell<Option<(Versions, Rc<Accounts>)>>,
}

/// A directory the extraction holds open, and the path that names it in a
/// failure. Everything asked of the directory is asked through the descriptor,
/// so it is asked of the tree being written, whatever its path names by then.
#[derive(Clone, Copy)]
struct Held<'a> {
    dir: BorrowedFd<'a>,
    path: &'a Path,
}

impl Held<'_> {
    /// The directory as a contained tree.
    fn tree(&self) -> Result<Rooted, ProvisionError> {
        let dir = rustix::io::fcntl_dupfd_cloexec(self.dir, 0)
            .map_err(|errno| ProvisionError::io("opening", self.path, errno.into()))?;
        Ok(Rooted::held(dir, self.path))
    }
}

/// The id each user name, and each group name, is given in a root.
type Accounts = (AccountIds, AccountIds);

/// The versions of a root's `/etc/passwd` and `/etc/group` that a reading of
/// [`Accounts`] stands for.
type Versions = [Option<accounts::Version>; 2];

/// What an entry's records give one of its lists, read and resolved.
enum Stated {
    /// Neither form states a list.
    Nothing,
    /// A list, its named entries in the root's ids, without any naming someone
    /// the root has no account for (`Parsed::resolve_partial`).
    List(Acl),
}

impl ListIds<'_> {
    fn new<'a>(ownership: &'a Ownership, root: Held<'a>, lower: Option<Held<'a>>) -> ListIds<'a> {
        ListIds {
            ownership,
            resolved: OnceCell::new(),
            root,
            lower,
            trees: OnceCell::new(),
            accounts: RefCell::new(None),
        }
    }

    /// The list `acl` with its named ids read across the map, without the
    /// entries naming an id the map has no host id for
    /// (`Acl::map_ids_partial`), or `None` where the map cannot be resolved at
    /// all.
    fn on_host(&self, acl: &Acl) -> Option<Acl> {
        let ids = self
            .resolved
            .get_or_init(|| Translation::of_ownership(self.ownership).ok())
            .as_ref()?;
        acl.map_ids_partial(|id| ids.host_uid(id), |id| ids.host_gid(id))
            .ok()
            .map(|partial| partial.list)
    }

    /// The list `records` state for the entry at `path`.
    ///
    /// The text is the form GNU tar and bsdtar apply, its names the root's own
    /// accounts. An entry that carries both forms is given the list only where
    /// they state the same one: where they differ, or where the text does not
    /// read or names someone the root has no account for, one reader of the
    /// archive gives the entry one list and another a different one, or none,
    /// so the entry is refused. The attribute's value alone, which neither tar
    /// applies, is given as it stands, so an archive written with only the
    /// attributes keeps its lists. A text alone is given without the entries
    /// naming someone the root has no account for, where GNU tar gives no list
    /// at all.
    ///
    /// A list the kernel would not store, in either form, refuses the entry,
    /// since nothing about the entry's access could then be relied on. A list
    /// a text gives with more entries than an attribute's value holds is one
    /// ([`file_acl::xattr::MAX_ENTRIES`]); a value cannot be longer.
    fn stated(&self, records: &ListRecords, path: &Path) -> Result<Stated, ProvisionError> {
        let refused = |reason: String| ProvisionError::EntryRefused {
            path: path.to_path_buf(),
            reason,
        };
        let value = records
            .value
            .as_deref()
            .map(file_acl::xattr::decode)
            .transpose()
            .map_err(|flaw| {
                refused(format!(
                    "the access control list it records is not one the kernel stores: {flaw}"
                ))
            })?;
        let Some(text) = &records.text else {
            return Ok(value.flatten().map_or(Stated::Nothing, Stated::List));
        };
        let unreadable = |reason: &dyn std::fmt::Display| {
            refused(format!(
                "the text of the access control list it records states no list the kernel \
                 stores: {reason}"
            ))
        };
        let parsed = text::parse(text).map_err(|flaw| unreadable(&flaw))?;
        let accounts = match &parsed {
            Some(parsed) if parsed.holds_names() => self.accounts()?,
            _ => Rc::new((AccountIds::new(), AccountIds::new())),
        };
        let (users, groups) = &*accounts;
        let user = |name: &[u8]| users.get(name).copied();
        let group = |name: &[u8]| groups.get(name).copied();
        let Some(value) = value else {
            let Some(parsed) = parsed else {
                return Ok(Stated::Nothing);
            };
            let list = parsed
                .resolve_partial(user, group, Prefer::Name)
                .map_err(|flaw| unreadable(&flaw))?
                .list;
            if list.entries().len() > MAX_ENTRIES {
                return Err(refused(format!(
                    "the access control list its text gives has {} entries, more than the \
                     {MAX_ENTRIES} an attribute's value holds",
                    list.entries().len()
                )));
            }
            return Ok(Stated::List(list));
        };
        let from_text = parsed
            .map(|parsed| parsed.resolve(user, group, Prefer::Name))
            .transpose()
            .map_err(|flaw| match flaw {
                text::ResolveError::Unresolved { .. } => refused(format!(
                    "the text of the access control list it records beside the list's \
                     attribute value names someone the root has no account for: {flaw}"
                )),
                _ => unreadable(&flaw),
            })?;
        if from_text != value {
            return Err(refused(
                "the access control list it records states one list as an attribute value and \
                 another as text"
                    .to_owned(),
            ));
        }
        Ok(value.map_or(Stated::Nothing, Stated::List))
    }

    /// The id each name in the root's `/etc/passwd`, and each in its
    /// `/etc/group`, is given there, as the root stands now.
    ///
    /// Read again only where either file is not the version last read, which
    /// an archive that carries the files changes when it writes them.
    fn accounts(&self) -> Result<Rc<Accounts>, ProvisionError> {
        if self.trees.get().is_none() {
            let beneath = self.lower.map(|lower| lower.tree()).transpose()?;
            let _ = self.trees.set((self.root.tree()?, beneath));
        }
        let (tree, beneath) = self.trees.get().expect("the trees were just set");
        let failed = |failure: accounts::Failure| {
            ProvisionError::io(failure.op, &failure.path, failure.source)
        };
        let [passwd, group] = accounts::ACCOUNTS;
        let version = |file: &str| accounts::version(tree, beneath.as_ref(), file).map_err(failed);
        let versions = [version(passwd)?, version(group)?];
        if let Some((read, accounts)) = &*self.accounts.borrow()
            && *read == versions
        {
            return Ok(Rc::clone(accounts));
        }
        let ids = |file: &str| accounts::ids(tree, beneath.as_ref(), file).map_err(failed);
        let accounts = Rc::new((ids(passwd)?, ids(group)?));
        *self.accounts.borrow_mut() = Some((versions, Rc::clone(&accounts)));
        Ok(accounts)
    }
}

/// The id each name an accounts file names is given there.
type AccountIds = HashMap<Vec<u8>, u32>;

/// The tree entries are written into: the extraction root, and the base it is
/// an overlay upper over, where it is one.
#[derive(Clone, Copy)]
struct Tree<'a> {
    /// The extraction root; every write resolves beneath it.
    root: BorrowedFd<'a>,
    /// The base, read and never written. See [`Extraction::over`].
    lower: Option<BorrowedFd<'a>>,
    /// The ownership the entries carried up from the base are owed, which the
    /// calling user cannot give them, recorded for the walk's caller to give
    /// through the map once its writes are done.
    owed: &'a RefCell<Vec<Owed>>,
    /// The ids an entry's access control list names, read across the map.
    lists: &'a ListIds<'a>,
}

/// An extraction into one root directory, across one or more archives.
///
/// A single [`Extraction`] holds the extraction root and the deferred
/// directory metadata, so several archives can extract into the same root
/// with one shared metadata pass. The directory modes and times are applied
/// once, by [`finalize`](Self::finalize), after the last archive: a
/// read-only directory shipped by an early archive is not locked before a
/// later archive writes into it. The single-archive case
/// ([`extract_archive`]) is this used once.
pub(crate) struct Extraction {
    /// The extraction root, opened once; every operation resolves beneath it.
    root_fd: OwnedFd,
    /// The base the root is an overlay upper over, where it is one, opened once
    /// as the root is, and its path.
    lower: Option<(OwnedFd, PathBuf)>,
    /// Deferred directory metadata, keyed by the directory itself. A later
    /// directory entry for a directory replaces an earlier one, so the last
    /// archive to describe a directory wins. Implied directories (created for
    /// a child before their own entry appears, or never described at all) are
    /// given 0755 when they are made, and have no record.
    dir_meta: DeferredDirs,
    /// The root directory's own metadata, applied by [`finalize`](Self::finalize)
    /// once every entry is written. `None` until something states it.
    root_meta: Option<DirMeta>,
    /// Whether [`root_mode`](Self::root_mode) stated it, in which case a `./`
    /// entry does not replace it.
    root_mode_fixed: bool,
    /// The directory inside the archive that stands for the extraction root,
    /// where the archive wraps its tree in one.
    under: Option<Vec<u8>>,
    /// The ownership the entries carried up from the base are owed, given by
    /// [`finalize`](Self::finalize).
    owed: RefCell<Vec<Owed>>,
    /// The identity map the root is owned through, which that ownership is
    /// given through. See [`owned_through`](Self::owned_through).
    ownership: Ownership,
    /// The extraction root's path, which names it in a failure.
    root: PathBuf,
}

impl Extraction {
    /// Opens `root` for extraction.
    pub(crate) fn new(root: &Path) -> Result<Extraction, ProvisionError> {
        Ok(Extraction {
            root_fd: open_root(root)?,
            lower: None,
            dir_meta: DeferredDirs::default(),
            root_meta: None,
            root_mode_fixed: false,
            under: None,
            owed: RefCell::new(Vec::new()),
            ownership: Ownership::default(),
            root: root.to_path_buf(),
        })
    }

    /// Treats the extraction root as an overlay upper over `lower`, where one
    /// is named.
    ///
    /// A layered build writes its increment into an upper the kernel shows
    /// over the base, and the kernel merges a directory only with a directory.
    /// An entry under `lib64/`, extracted into a bare upper, would make
    /// `lib64` a real directory there, and over a base whose `lib64` is a link
    /// to `usr/lib64` that directory hides the link: the merged `/lib64` holds
    /// the increment's files and nothing else, the dynamic linker among what
    /// it lost. So each entry's chain is first walked through the merged view,
    /// with the upper made to hold what the view holds along it
    /// ([`containment::copy_up`]), and the entry lands where it would in the
    /// mounted overlay: at `usr/lib64` in the upper, beside the upper's copy
    /// of the base's link.
    ///
    /// The rules are the ones a whole root is extracted by, applied to the
    /// merged view. A link to a directory satisfies a directory entry, an
    /// absolute link of the base's resolves inside the root as the root
    /// resolves it, and a later entry supersedes what holds its name. The base
    /// is never written, so a directory of its own is
    /// one an entry that is not a directory cannot supersede, and such an entry
    /// is refused.
    ///
    /// A directory the base holds and the archive only implies keeps what the
    /// overlay's own copy-up keeps: the base's extended attributes, POSIX access
    /// control lists among them, its mode and modification time, and its owner
    /// and group. So does a link of the base's that an entry is placed through,
    /// its target and time beside them. The calling user cannot give a directory another id's
    /// ownership, so [`finalize`](Self::finalize) gives it from inside the map
    /// [`owned_through`](Self::owned_through) names. Under the single-identity
    /// map an id other than the caller's cannot be represented at all, and a
    /// directory the base holds at one is carried owned by root of the map. A
    /// directory the caller cannot list, one another id owns and only that id
    /// may read, carries no extended attributes up, since none can be read.
    ///
    /// What the per-entry hook sees is unchanged: the entry's path as the
    /// archive spells it, which is the path a package database records —
    /// portage's `CONTENTS` and apk's `installed` alike name `/lib64/x`, and
    /// the root resolves it.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    pub(crate) fn over(mut self, lower: Option<&Path>) -> Result<Extraction, ProvisionError> {
        if let Some(lower) = lower {
            self.lower = Some((open_root(lower)?, lower.to_path_buf()));
        }
        Ok(self)
    }

    /// Names the identity map the root is owned through, which the ownership an
    /// entry carried up from the base is owed is given through.
    ///
    /// Unset, the single-identity map, which is what a layer that runs nothing
    /// in a sandbox writes under. Only an extraction [`over`](Self::over) a base
    /// carries anything up, so it is only there that this matters.
    #[cfg(any(feature = "debian", feature = "alpine"))]
    pub(crate) fn owned_through(mut self, ownership: Ownership) -> Extraction {
        self.ownership = ownership;
        self
    }

    /// Fixes the extraction root's own mode, in place of taking it from a `./`
    /// entry.
    ///
    /// An archive that describes the whole tree it is unpacked into describes
    /// the root as well, and its `./` entry is that description; by default it
    /// is applied, which is what `tar -C dir -x` does. Several archives unpacked
    /// into one root each carry their own, so the root would take the mode and
    /// modification time of whichever was extracted last — a choice among
    /// archives that say nothing about the tree being assembled from them, and
    /// one nothing in the result records.
    ///
    /// A caller assembling such a root states the mode instead. `./` entries are
    /// then ignored, and the root's modification time is left as the filesystem
    /// set it.
    #[cfg(any(feature = "debian", feature = "alpine"))]
    pub(crate) fn root_mode(mut self, mode: u32) -> Extraction {
        self.root_meta = Some(DirMeta::of(mode, None));
        self.root_mode_fixed = true;
        self
    }

    /// Treats `prefix` inside the archive as the extraction root.
    ///
    /// An archive that wraps the tree it describes in a directory needs this: a
    /// Gentoo binary package's image archive holds `image/usr/bin/git`, and
    /// what belongs at the root is `usr/bin/git`. Entries outside the prefix
    /// are not extracted, so the wrapper's own entry — and anything a container
    /// put beside it — lands nowhere.
    ///
    /// The prefix is stripped before the path is validated, so what the
    /// containment rules see is the path as it will be written, and an entry
    /// that escapes the prefix is refused by the same check that refuses one
    /// escaping the root.
    #[cfg(feature = "gentoo")]
    pub(crate) fn under(mut self, prefix: &[u8]) -> Extraction {
        self.under = Some(prefix.to_vec());
        self
    }

    /// Extracts every entry of `archive` into the root.
    ///
    /// `on_entry` is called for each entry that is extracted, with its
    /// metadata and validated path components, before the entry is written;
    /// skipped entries (character and block devices) and the `./` root entry do
    /// not call it. It lets a caller act on entry metadata the
    /// extractor itself ignores — recording non-root ownership, reporting
    /// progress — without a second pass over the archive. It also decides
    /// whether the entry is written at all ([`Placement`]), so a caller that
    /// keeps a record of the tree can hold the tree to it; and its error
    /// abandons the extraction at an entry boundary.
    ///
    /// `cancelled` is asked before each header and through each entry's data,
    /// skipped entries included ([`Cancelled`]).
    pub(crate) fn extract<R: Read>(
        &mut self,
        archive: &mut TarReader<R>,
        on_entry: &mut OnEntry<'_>,
        cancelled: &mut Cancelled<'_>,
    ) -> Result<(), ProvisionError> {
        let root = Held {
            dir: self.root_fd.as_fd(),
            path: &self.root,
        };
        let lower = self.lower.as_ref().map(|(dir, path)| Held {
            dir: dir.as_fd(),
            path,
        });
        let lists = ListIds::new(&self.ownership, root, lower);
        let tree = Tree {
            root: root.dir,
            lower: lower.map(|lower| lower.dir),
            owed: &self.owed,
            lists: &lists,
        };
        let mut buffer = vec![0; DATA_BUFFER];
        loop {
            // Whatever the last entry left unread, a skipped entry's data, is
            // read past here rather than by the next header's read, so it is
            // read past in steps the cancellation check is asked between.
            skip_data(archive, &mut buffer, cancelled)?;
            if cancelled() {
                return Err(ProvisionError::Cancelled);
            }
            let Some(entry) = archive.next_entry_with_sparse()? else {
                break;
            };
            // Unextractable without privilege; the sandbox provides its own
            // /dev. The members a tar archive holds that describe no file, a
            // volume label or a continuation from another volume, are the
            // reader's to refuse.
            if matches!(entry.kind(), EntryKind::CharDevice | EntryKind::BlockDevice) {
                continue;
            }

            // A prefixed archive names the extraction root by a directory of
            // its own, so what is validated and written is the path below it.
            let path = match &self.under {
                None => entry.path(),
                Some(prefix) => match strip_prefix(entry.path(), prefix) {
                    Some(rest) => rest,
                    // Anything outside the wrapper. The archive is read past
                    // it, so what follows is unaffected.
                    None => continue,
                },
            };
            let components = validate_path(path, entry.path(), "path")?;
            // The wrapper's own entry, however it is spelled: `image`,
            // `image/`, `image/.` and `image/./` all name the directory below
            // which the path is empty, which the `./` arm below reads as the
            // extraction root. The root is the caller's, not something the
            // wrapper describes, so applying its mode and modification time
            // there would rewrite the root every archive is unpacked into.
            // `under` says the wrapper lands nowhere, and the validated
            // components are what say an entry is it.
            if self.under.is_some() && components.is_empty() {
                continue;
            }
            // A hardlink names another entry of the same archive, so its target
            // carries the wrapper too and has to lose it the same way. One that
            // does not is naming something the archive is not laying down, and
            // resolving it against the root would point it at whatever happens
            // to be there.
            let link_target = match &self.under {
                Some(prefix) if entry.kind() == EntryKind::HardLink => {
                    match strip_prefix(entry.link_target(), prefix) {
                        Some(rest) => rest,
                        None => {
                            return Err(entry_unsafe(
                                entry.path(),
                                "the hardlink target is outside the archive's own root directory",
                            ));
                        }
                    }
                }
                _ => entry.link_target(),
            };
            if components.is_empty() {
                // The `./` entry: metadata for the extraction root itself,
                // unless the caller fixed the root's mode instead.
                if entry.kind() == EntryKind::Directory {
                    if !self.root_mode_fixed {
                        self.root_meta = Some(DirMeta::of_entry(&entry));
                    }
                    continue;
                }
                return Err(entry_refused(entry.path(), "the entry path is empty"));
            }

            if on_entry(&entry, &components)? == Placement::Skip {
                // Nothing is created and nothing is resolved: the entry's data
                // is drained by the next `next_entry`, so a skip costs the read
                // and no more.
                continue;
            }

            match entry.kind() {
                EntryKind::Directory => extract_dir(tree, &entry, &components, &mut self.dir_meta)?,
                EntryKind::Symlink => {
                    extract_symlink(tree, &entry, &components, &mut self.dir_meta)?;
                }
                EntryKind::HardLink => {
                    extract_hardlink(tree, &entry, link_target, &components, &mut self.dir_meta)?
                }
                EntryKind::Fifo => extract_fifo(tree, &entry, &components, &mut self.dir_meta)?,
                // Regular files, and what the reader reads as one: a contiguous
                // file, and an unknown typeflag, which POSIX says to treat as
                // a regular file.
                _ => extract_file(
                    tree,
                    archive,
                    &entry,
                    &components,
                    &mut self.dir_meta,
                    &mut buffer,
                    cancelled,
                )?,
            }
        }
        Ok(())
    }

    /// Applies the deferred directory metadata and consumes the extraction.
    ///
    /// Last of all, an entry carried up from the base is given the owner and
    /// group the base holds it at, from a child re-entered into the map the root
    /// is owned through ([`reown`]). That waits for every entry, as a mode does:
    /// a directory given to another id could refuse the calling user the
    /// entries still to be written beneath it.
    ///
    /// `root` names the extraction root in an error, and is where that child
    /// opens it.
    pub(crate) fn finalize(self, root: &Path) -> Result<(), ProvisionError> {
        let held = Held {
            dir: self.root_fd.as_fd(),
            path: &self.root,
        };
        let lower = self.lower.as_ref().map(|(dir, path)| Held {
            dir: dir.as_fd(),
            path,
        });
        let lists = ListIds::new(&self.ownership, held, lower);
        apply_dir_meta(self.root_fd.as_fd(), self.dir_meta, &lists)?;
        if let Some(meta) = self.root_meta {
            apply_meta_fd(self.root_fd.as_fd(), &meta, &lists, root)?;
        }
        reown(root, &self.owed.into_inner(), &self.ownership)
    }
}

/// Extracts every entry of `archive` into the directory at `root`, reporting
/// each entry through `on_entry` and asking `cancelled` as
/// [`Extraction::extract`] does.
pub(crate) fn extract_archive<R: Read>(
    archive: &mut TarReader<R>,
    root: &Path,
    on_entry: &mut OnEntry<'_>,
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    let mut extraction = Extraction::new(root)?;
    extraction.extract(archive, on_entry, cancelled)?;
    extraction.finalize(root)
}

/// Reads past what remains of the current entry's data, through `buf`, asking
/// `cancelled` every [`CANCEL_EVERY`] bytes.
///
/// What is read past is what the archive stores: a sparse member's holes are
/// no bytes of it, and its file can be up to 2^60 bytes long.
fn skip_data<R: Read>(
    archive: &mut TarReader<R>,
    buf: &mut [u8],
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    let mut unasked = 0;
    loop {
        let got = archive.read_stored(buf)?;
        if got == 0 {
            return Ok(());
        }
        paced(&mut unasked, got, cancelled)?;
    }
}

/// Writes a sparse member's file into `file`, a file just created and empty,
/// with its holes as holes: each region's bytes where the region begins, and
/// the length set to the real size at the end, which is what makes a hole at
/// the end of the file. Only the regions take blocks on disk, so the file's
/// length, which the archive states and can be up to 2^60 bytes, costs what
/// the archive holds.
///
/// The data is copied through `buf`, and `cancelled` is asked every
/// [`CANCEL_EVERY`] bytes written.
///
/// `mechanism::frame::receive_runs` writes runs into a file the same way. Its
/// runs arrive framed on a descriptor; these come from the archive's map and
/// its stored data, which the reader frames.
fn write_sparse<R: Read>(
    file: &mut File,
    archive: &mut TarReader<R>,
    entry: &Entry,
    sparse: &Sparse,
    buf: &mut [u8],
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    let writing = |err| ProvisionError::io("writing", bytes_to_path(entry.path()), err);
    let mut unasked = 0;
    for region in sparse.regions() {
        if region.length() == 0 {
            continue;
        }
        file.seek(SeekFrom::Start(region.offset()))
            .map_err(writing)?;
        let mut left = region.length();
        while left > 0 {
            let want = usize::try_from(left).map_or(buf.len(), |left| left.min(buf.len()));
            let got = archive.read_stored(&mut buf[..want])?;
            if got == 0 {
                // The reader refuses an archive that ends inside a member, so
                // its stored data ending before the map's regions do is a map
                // it did not hold the member to.
                return Err(entry_refused(
                    entry.path(),
                    "its stored data ends before its map's regions do",
                ));
            }
            file.write_all(&buf[..got]).map_err(writing)?;
            left -= got as u64;
            paced(&mut unasked, got, cancelled)?;
        }
    }
    file.set_len(sparse.real_size()).map_err(writing)
}

/// Counts `got` more bytes of an entry's data into `unasked`, the bytes since
/// `cancelled` was last asked, and asks it once every [`CANCEL_EVERY`] of
/// them.
fn paced(
    unasked: &mut u64,
    got: usize,
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    *unasked += got as u64;
    if *unasked >= CANCEL_EVERY {
        *unasked = 0;
        if cancelled() {
            return Err(ProvisionError::Cancelled);
        }
    }
    Ok(())
}

/// Opens the directory at `path`, a tree an extraction writes into or reads
/// as a base, as the anchor every resolve beneath it starts from.
fn open_root(path: &Path) -> Result<OwnedFd, ProvisionError> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| ProvisionError::io("opening", path, errno.into()))
}

/// The part of `path` below `prefix`, or `None` where it is not under it.
///
/// The prefix names a directory, so a path that merely begins with those bytes
/// is not under it: `image2/x` is not inside `image/`. A path is under it
/// however many slashes separate the two, as it is to everything that resolves
/// one. The prefix's own entry — `image/`, or `image` — yields the empty path,
/// which the caller tells from a path below the prefix and skips: the wrapper
/// describes the extraction root it was unpacked into, and that root is the
/// caller's.
fn strip_prefix<'p>(path: &'p [u8], prefix: &[u8]) -> Option<&'p [u8]> {
    let prefix = prefix.strip_suffix(b"/").unwrap_or(prefix);
    let rest = path.strip_prefix(prefix)?;
    match rest.first() {
        None => Some(rest),
        Some(b'/') => {
            let below = rest.iter().position(|byte| *byte != b'/');
            Some(&rest[below.unwrap_or(rest.len())..])
        }
        Some(_) => None,
    }
}

/// Splits and validates an entry path: relative, no `..`, no NUL.
///
/// [`path::tree_components`] is the split, with an absolute path refused rather
/// than read as naming the destination's own root. A link in the tree is the
/// root's to resolve as the root resolves it, but an archive names its own
/// entries relative to the root it describes, and one that names a path from
/// `/` is aiming at the host whatever the resolution would make of it. `.`
/// components and empty segments are dropped, so `./` normalizes to an empty
/// list, which is the entry describing the extraction root.
///
/// `context` names the entry in errors (for a hardlink target, the entry it
/// belongs to) and `noun` names which of the two the refusal is about, so the
/// message says whether the entry or its link target was the problem.
fn validate_path(raw: &[u8], context: &[u8], noun: &str) -> Result<Vec<Vec<u8>>, ProvisionError> {
    match path::tree_components(raw, LeadingSlash::Refused) {
        Ok(components) => Ok(components.into_iter().map(<[u8]>::to_vec).collect()),
        Err(Refused::Nul) => Err(entry_unsafe(
            context,
            format!("the {noun} contains a NUL byte"),
        )),
        Err(Refused::Absolute) => Err(entry_unsafe(context, format!("the {noun} is absolute"))),
        Err(Refused::Traversal) => Err(entry_unsafe(
            context,
            format!("the {noun} contains a `..` component"),
        )),
    }
}

/// An entry's parent directory, opened beneath the extraction root.
struct Parent {
    /// The directory itself, in the extraction root.
    dir: OwnedFd,
    /// The base's own directory at the same path, where the extraction is
    /// layered and the overlay shows the base there. What an entry that is not
    /// a directory consults before superseding the name; see
    /// [`refuse_superseding_a_base_directory`].
    lower: Option<OwnedFd>,
}

/// Opens an entry's parent directory beneath the root, creating missing
/// intermediate directories.
///
/// Resolution is kernel-scoped to the root ([`CONTAINMENT`]): a link in the
/// chain, absolute or climbing with `..`, resolves inside the root as the root
/// itself resolves it, and nothing resolves outside. Where the tree is layered, the
/// chain is first walked through the merged view with the root made to hold
/// what that view holds along it ([`containment::copy_up`]), so the kernel's
/// resolution then goes where the mounted overlay would.
///
/// A directory created here is a parent the archive implied but never named,
/// and gets the conventional `0755` at once, or, where it stands in for one of
/// the base's, the base's own mode and modification time. Those are recorded in
/// `dir_meta`, the deferred metadata the caller applies once every entry is
/// written, rather than applied: the parent's contents are still to be
/// created, and a mode denying its owner write or search would refuse them. It
/// is created `0700` until they are.
fn open_parent(
    tree: Tree<'_>,
    components: &[Vec<u8>],
    entry_path: &[u8],
    dir_meta: &mut DeferredDirs,
) -> Result<Parent, ProvisionError> {
    let parent = &components[..components.len() - 1];
    let lower = match walk_merged(tree, parent, dir_meta) {
        Ok(Some(Reached::Directory(found))) => found,
        Ok(Some(Reached::Short) | None) => None,
        Err(errno) => return Err(parent_error(errno, entry_path)),
    };
    let dir = containment::create_dirs(tree.root, parent, CONTAINMENT, &mut |made| {
        place_made(made, dir_meta)
    })
    .map_err(|errno| parent_error(errno, entry_path))?;
    Ok(Parent { dir, lower })
}

/// Makes the root hold, along `components`, what the merged view of a layered
/// extraction shows there ([`containment::copy_up`]), recording what it carries
/// up; `None` where the extraction is not layered and the root is all there is.
fn walk_merged(
    tree: Tree<'_>,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<Option<Reached>, Errno> {
    let Some(base) = tree.lower else {
        return Ok(None);
    };
    containment::copy_up(
        tree.root,
        base,
        components,
        CONTAINMENT,
        &mut |made| place_made(made, dir_meta),
        &mut tree.owed.borrow_mut(),
    )
    .map(Some)
}

/// Gives a directory a chain walk made its mode, or records it for the
/// deferred pass.
///
/// An implied directory gets [`IMPLIED_DIR_MODE`] at once, through the
/// descriptor the walk made it with: it leaves the owner writing and searching
/// the directory, so there is nothing to defer, and an entry that names the
/// directory later records its own. One carried up from a layered extraction's
/// base keeps the base's mode and modification time, which is what the merged
/// view showed before the root held it, and those wait for the deferred pass:
/// the base's mode may refuse the writes still to come, and a directory's time
/// moves as its contents are written.
fn place_made(made: Made<'_>, dir_meta: &mut DeferredDirs) -> Result<(), Errno> {
    match made.copied {
        Some(stat) => dir_meta.carry(
            &rustix::fs::fstat(made.dir)?,
            made.path.to_vec(),
            DirMeta::of(
                stat.st_mode & 0o7777,
                Some(containment::modified(stat).tv_sec),
            ),
        ),
        None => rustix::fs::fchmod(made.dir, Mode::from_raw_mode(IMPLIED_DIR_MODE))?,
    }
    Ok(())
}

/// The own path of the directory `components` names, which an entry of
/// `entry_path` has just been written at: the path with no link on it, by which
/// the deferred pass opens the directory again.
///
/// What the entry's name resolves through is its parent, since the directory
/// itself is no link.
fn own_path(
    tree: Tree<'_>,
    components: &[Vec<u8>],
    entry_path: &[u8],
) -> Result<Vec<u8>, ProvisionError> {
    let (leaf, parent) = components.split_last().expect("non-empty");
    let mut own = containment::real_path(tree.root, parent)
        .map_err(|errno| resolve_error(errno, entry_path))?;
    own.push(leaf.clone());
    Ok(join(&own))
}

/// Maps a failure to open or create an entry's parent chain onto the typed
/// error surface.
///
/// [`resolve_error`]'s mapping, with every other errno reported as the
/// creation it interrupted: the chain is resolved, created, and given its
/// modes in one walk, and what the caller can act on is the entry whose
/// parents could not be made.
fn parent_error(errno: Errno, entry_path: &[u8]) -> ProvisionError {
    match errno {
        Errno::XDEV | Errno::LOOP | Errno::NOTDIR => resolve_error(errno, entry_path),
        errno => ProvisionError::io(
            "creating the parent directories of",
            bytes_to_path(entry_path),
            errno.into(),
        ),
    }
}

/// Resolves `components` beneath the root as a directory, without following
/// magic links and without leaving the root.
///
/// `O_PATH`: the descriptor is only ever the anchor of a later `*at` call.
fn open_dir_at(root: BorrowedFd<'_>, components: &[Vec<u8>]) -> Result<OwnedFd, Errno> {
    containment::open_dir(root, components, OFlags::PATH, CONTAINMENT)
}

/// Prepares a layered extraction to write the directory `components` names.
///
/// Where the tree is layered, the whole chain, the directory's own name
/// included, is walked through the merged view first, so the root holds what
/// the view holds there and the classification that follows sees it: a link
/// of the base's to a directory is an alias exactly as one of the root's own
/// is. A name the view holds as something else is the classification's to
/// replace, so a walk that ends there is not a failure here; one that ends
/// above it already failed the parent's own walk.
fn prepare_dir(
    tree: Tree<'_>,
    components: &[Vec<u8>],
    entry_path: &[u8],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    match walk_merged(tree, components, dir_meta) {
        Ok(_) | Err(Errno::NOTDIR) => Ok(()),
        Err(errno) => Err(parent_error(errno, entry_path)),
    }
}

/// Creates the directory `leaf` in `parent` where something else held the
/// name, which the caller has just removed.
///
/// In a layered extraction the new directory is marked opaque. The name held
/// something other than a directory in the merged view, so the directory
/// starts empty there; without the marker the overlay would merge it with a
/// directory of the base's that the removed entry had been hiding.
fn make_replacement_dir(
    tree: Tree<'_>,
    parent: &OwnedFd,
    leaf: &CString,
    entry_path: &[u8],
) -> Result<(), ProvisionError> {
    let creating =
        |errno: Errno| ProvisionError::io("creating", bytes_to_path(entry_path), errno.into());
    rustix::fs::mkdirat(parent, leaf, Mode::from_raw_mode(0o700)).map_err(creating)?;
    if tree.lower.is_some() {
        let dir = crate::provision::containment::open_child_dir(parent, leaf, OFlags::RDONLY)
            .map_err(creating)?;
        containment::mark_opaque(dir.as_fd()).map_err(creating)?;
    }
    Ok(())
}

/// Refuses an entry that is not a directory where a layered extraction's base
/// holds a directory at its name that the overlay would show.
///
/// A later entry supersedes what holds its name, and in a whole root that
/// stops at a directory with something in it, which cannot be removed to make
/// room. A base's directory cannot be removed at all, since the base is never
/// written; an entry laid over it would hide the base's whole directory
/// instead, and the files the base's own database records there with it. A
/// name the root already holds as something other than a directory, or as an
/// opaque directory, hides the base's entry already, and is the root's to
/// replace as it stands.
fn refuse_superseding_a_base_directory(
    parent: &Parent,
    leaf: &CString,
    entry_path: &[u8],
) -> Result<(), ProvisionError> {
    let Some(below) = &parent.lower else {
        return Ok(());
    };
    let inspecting =
        |errno: Errno| ProvisionError::io("inspecting", bytes_to_path(entry_path), errno.into());
    match rustix::fs::statat(&parent.dir, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::Directory => return Ok(()),
        Ok(_) => {
            if containment::child_is_opaque(parent.dir.as_fd(), leaf).map_err(inspecting)? {
                return Ok(());
            }
        }
        Err(Errno::NOENT) => {}
        Err(errno) => return Err(inspecting(errno)),
    }
    match rustix::fs::statat(below, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Directory => {
            Err(entry_refused(
                entry_path,
                "the base layer holds a directory at this path, which an entry that is not a \
                 directory cannot replace",
            ))
        }
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(errno) => Err(inspecting(errno)),
    }
}

/// What already occupies a name where a directory is about to be created.
enum DirClash {
    /// A real directory: kept, and its metadata recorded or merged into.
    Directory,
    /// A symlink that resolves within the tree to a directory — a merged-usr
    /// alias such as `/lib -> usr/lib`. Kept untouched: the directory is
    /// present through the alias, and the entry's children resolve through it
    /// exactly as a file entry's parent does. No metadata is applied, which
    /// would otherwise fall on the symlink or its target.
    AliasedDirectory,
    /// A file, a symlink to a non-directory, or a dangling symlink: replaced,
    /// per the tar convention that a later entry supersedes an earlier one.
    Replace,
}

/// Classifies the existing `leaf` under `parent` when a directory entry lands
/// on a name that is already taken (`mkdirat` returned `EEXIST`).
///
/// The merged-usr case is the reason this is not a plain is-a-directory test.
/// A usrmerged rootfs ships `/lib`, `/bin`, `/sbin` (and their multilib
/// siblings) as symlinks into `/usr`; the dynamic linker is reachable only
/// through them. A package's own bare directory entry for such a path — a
/// kernel image's `./lib/` for `/lib/modules`, say — must not replace the
/// symlink with a real directory, or the linker at `/usr/lib/.../ld-linux-*`
/// stops resolving as `/lib/ld-linux-*` and nothing dynamically linked can run.
/// `dpkg` applies the same aliasing. The rule is general — a symlink resolving
/// to a directory is satisfied — so it covers every aliased path without naming
/// any. `root` anchors the contained follow that recognizes the alias, and an
/// absolute alias (`bin -> /usr/bin`) is one as much as a relative one.
fn classify_existing_dir(
    root: BorrowedFd<'_>,
    parent: &OwnedFd,
    leaf: &CString,
    components: &[Vec<u8>],
    entry_path: &[u8],
) -> Result<DirClash, ProvisionError> {
    let stat = rustix::fs::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| {
        ProvisionError::io("inspecting", bytes_to_path(entry_path), errno.into())
    })?;
    let file_type = FileType::from_raw_mode(stat.st_mode);
    if file_type.is_dir() {
        Ok(DirClash::Directory)
    } else if file_type.is_symlink() && open_dir_at(root, components).is_ok() {
        // The symlink resolves, following in-tree, to a directory: an alias.
        Ok(DirClash::AliasedDirectory)
    } else {
        Ok(DirClash::Replace)
    }
}

/// Maps a parent-resolution failure onto the typed error surface.
///
/// `EXDEV` is the kernel refusing a resolution that a rename racing the walk
/// carried out of the root, a containment failure. A link naming a place
/// outside the tree is not one, since it resolves inside the root, and a link
/// to nothing there is `ENOTDIR` from the creation that found its name taken.
/// `ELOOP` is not one either. `RESOLVE_NO_MAGICLINKS` answers it for a magic
/// link, which only a mounted procfs holds and no tree being extracted into
/// does, so what it reports here is a loop of symbolic links, or a chain longer
/// than the kernel follows, that the archive laid down. That, and `ENOTDIR`,
/// an archive that ships `foo` as a file and `foo/bar` after it, are ordinary
/// malformed archives, and calling either an escape attempt would tell a
/// caller something untrue about their input.
fn resolve_error(errno: Errno, entry_path: &[u8]) -> ProvisionError {
    match errno {
        Errno::XDEV => entry_unsafe(entry_path, "the path resolves outside the extraction root"),
        Errno::LOOP => entry_refused(
            entry_path,
            "the path resolves through a loop of symbolic links, or through more of them than \
             the kernel follows",
        ),
        Errno::NOTDIR => entry_refused(entry_path, "a parent component is not a directory"),
        errno => ProvisionError::io("resolving", bytes_to_path(entry_path), errno.into()),
    }
}

/// Extracts a regular file, streaming its data from the archive and asking
/// `cancelled` every [`CANCEL_EVERY`] bytes of it.
fn extract_file<R: Read>(
    tree: Tree<'_>,
    archive: &mut TarReader<R>,
    entry: &Entry,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
    buf: &mut [u8],
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    refuse_superseding_a_base_directory(&parent, &leaf, entry.path())?;

    let fd = create_replacing(
        entry.path(),
        || {
            rustix::fs::openat(
                &parent.dir,
                &leaf,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
        },
        &parent.dir,
        &leaf,
    )?;

    let mut file = File::from(fd);
    match entry.sparse() {
        Some(sparse) => write_sparse(&mut file, archive, entry, sparse, buf, cancelled)?,
        None => {
            let mut unasked = 0;
            loop {
                let got = archive.read_data(buf)?;
                if got == 0 {
                    break;
                }
                file.write_all(&buf[..got]).map_err(|err| {
                    ProvisionError::io("writing", bytes_to_path(entry.path()), err)
                })?;
                paced(&mut unasked, got, cancelled)?;
            }
        }
    }

    rustix::fs::fchmod(&file, Mode::from_raw_mode(entry.mode())).map_err(|errno| {
        ProvisionError::io(
            "setting the mode of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    apply_lists(
        file.as_fd(),
        entry.mode(),
        &ListRecords::of(entry.pax_records().access_acl()),
        None,
        tree.lists,
        &bytes_to_path(entry.path()),
    )?;
    rustix::fs::futimens(&file, &timestamps(entry.mtime().secs())).map_err(|errno| {
        ProvisionError::io(
            "setting the times of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    Ok(())
}

/// Extracts a directory entry; its mode, mtime, and access control lists are
/// recorded for the deferred pass.
fn extract_dir(
    tree: Tree<'_>,
    entry: &Entry,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    prepare_dir(tree, components, entry.path(), dir_meta)?;

    match rustix::fs::mkdirat(&parent.dir, &leaf, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(Errno::EXIST) => {
            // A directory already in place (created implied, or a duplicate
            // entry) is kept; a merged-usr alias is left untouched, its
            // directory already present through the symlink; anything else is
            // replaced.
            match classify_existing_dir(tree.root, &parent.dir, &leaf, components, entry.path())? {
                DirClash::Directory => {}
                // No metadata is recorded for an alias: the deferred pass opens
                // no-follow and would drop it, and the target owns its own.
                DirClash::AliasedDirectory => return Ok(()),
                DirClash::Replace => {
                    remove_at(&parent.dir, &leaf, entry.path())?;
                    make_replacement_dir(tree, &parent.dir, &leaf, entry.path())?;
                }
            }
        }
        Err(errno) => {
            return Err(ProvisionError::io(
                "creating",
                bytes_to_path(entry.path()),
                errno.into(),
            ));
        }
    }

    let made =
        rustix::fs::statat(&parent.dir, &leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| {
            ProvisionError::io("inspecting", bytes_to_path(entry.path()), errno.into())
        })?;
    let own = own_path(tree, components, entry.path())?;
    dir_meta.state(&made, own, DirMeta::of_entry(entry));
    Ok(())
}

/// Extracts a symlink; the target is stored verbatim and never resolved.
fn extract_symlink(
    tree: Tree<'_>,
    entry: &Entry,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    if entry.link_target().is_empty() {
        return Err(entry_refused(entry.path(), "the symlink target is empty"));
    }
    // A link's target is stored and never resolved here, so a NUL in it is a
    // malformed entry rather than a reach for anything outside the root.
    let target = CString::new(entry.link_target().to_vec())
        .map_err(|_| entry_refused(entry.path(), "the symlink target contains a NUL byte"))?;
    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    refuse_superseding_a_base_directory(&parent, &leaf, entry.path())?;

    create_replacing(
        entry.path(),
        || rustix::fs::symlinkat(&target, &parent.dir, &leaf),
        &parent.dir,
        &leaf,
    )?;

    rustix::fs::utimensat(
        &parent.dir,
        &leaf,
        &timestamps(entry.mtime().secs()),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|errno| {
        ProvisionError::io(
            "setting the times of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    Ok(())
}

/// Extracts a hardlink to an already-extracted entry, `target`, the entry's
/// link target less any wrapper directory the extraction strips. The target is
/// validated and resolved under the same containment as entry paths.
///
/// The target is an entry this extraction wrote, so it is in the root. In a
/// layered one the name the link gives it may not be: an entry written at
/// `usr/lib64/x` is `lib64/x` too, where the base links `lib64` there, and the
/// root holds that link once something has been placed through it. So the
/// target's chain is walked through the merged view as the entry's own is.
///
/// A name that already holds the target is already done, through
/// [`containment::link_replacing`]: a link naming itself as its target, as GNU
/// tar writes one for a path it lists twice, and a link reaching its target's
/// own name through an alias, `usr/bin/x` onto `bin/x` where `bin` is a link
/// to `usr/bin`.
fn extract_hardlink(
    tree: Tree<'_>,
    entry: &Entry,
    target: &[u8],
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    // The context is the entry's own path — the archive member at fault — while
    // the noun names which of its two paths was rejected.
    let target_components = validate_path(target, entry.path(), "hardlink target")?;
    if target_components.is_empty() {
        return Err(entry_refused(entry.path(), "the hardlink target is empty"));
    }
    let target_chain = &target_components[..target_components.len() - 1];
    walk_merged(tree, target_chain, dir_meta)
        .map_err(|errno| resolve_error(errno, entry.path()))?;
    let target_parent =
        open_dir_at(tree.root, target_chain).map_err(|errno| resolve_error(errno, entry.path()))?;
    let target_leaf = component_cstr(target_components.last().expect("non-empty"), entry.path())?;

    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    refuse_superseding_a_base_directory(&parent, &leaf, entry.path())?;

    containment::link_replacing(
        target_parent.as_fd(),
        &target_leaf,
        parent.dir.as_fd(),
        &leaf,
    )
    .map_err(|errno| creating_error(errno, entry.path()))
}

/// Extracts a FIFO.
///
/// Created at [`FIFO_CREATION_MODE`], since `mknodat` narrows a mode by the
/// umask, and then given its entry's mode and time through a descriptor for
/// the pipe itself. Opening a pipe for reading with `O_NONBLOCK` returns at
/// once, with no writer needed; `O_NOFOLLOW` refuses a leaf a racer replaced
/// with a link since the `mknodat`, and the kind is checked again on what
/// opened, so the mode an archive states lands on the pipe this created and on
/// nothing else.
fn extract_fifo(
    tree: Tree<'_>,
    entry: &Entry,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    refuse_superseding_a_base_directory(&parent, &leaf, entry.path())?;

    create_replacing(
        entry.path(),
        || {
            rustix::fs::mknodat(
                &parent.dir,
                &leaf,
                FileType::Fifo,
                Mode::from_raw_mode(FIFO_CREATION_MODE),
                0,
            )
        },
        &parent.dir,
        &leaf,
    )?;

    let pipe = containment::open_created_fifo(parent.dir.as_fd(), &leaf).map_err(|errno| {
        ProvisionError::io("opening", bytes_to_path(entry.path()), errno.into())
    })?;
    rustix::fs::fchmod(&pipe, Mode::from_raw_mode(entry.mode())).map_err(|errno| {
        ProvisionError::io(
            "setting the mode of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    apply_lists(
        pipe.as_fd(),
        entry.mode(),
        &ListRecords::of(entry.pax_records().access_acl()),
        None,
        tree.lists,
        &bytes_to_path(entry.path()),
    )?;
    rustix::fs::futimens(&pipe, &timestamps(entry.mtime().secs())).map_err(|errno| {
        ProvisionError::io(
            "setting the times of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    Ok(())
}

/// Runs `create`, replacing whatever occupies the name on `EEXIST`: the
/// tar convention that a later entry supersedes an earlier one.
///
/// [`containment::replacing`] is the algorithm; what is here is this side's
/// vocabulary for its failures, which names the archive entry a caller can act
/// on rather than the errno the kernel gave. An `EEXIST` that survives the
/// retries is reported as its own thing: it is not a name that could not be
/// created but a name that could not be *replaced*, which is what a non-empty
/// directory standing where a file belongs looks like.
fn create_replacing<T>(
    entry_path: &[u8],
    create: impl FnMut() -> Result<T, Errno>,
    parent: &OwnedFd,
    leaf: &CString,
) -> Result<T, ProvisionError> {
    containment::replacing(parent, leaf, create).map_err(|errno| creating_error(errno, entry_path))
}

/// A replacing creation's failure, as [`create_replacing`] reports it.
fn creating_error(errno: Errno, entry_path: &[u8]) -> ProvisionError {
    if errno == Errno::EXIST {
        ProvisionError::io(
            "creating",
            bytes_to_path(entry_path),
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the name could not be replaced",
            ),
        )
    } else {
        ProvisionError::io("creating", bytes_to_path(entry_path), errno.into())
    }
}

/// [`containment::remove_at`], reported as this side's failure: naming the
/// archive entry a caller can act on rather than the errno the kernel gave.
fn remove_at(parent: &OwnedFd, leaf: &CString, entry_path: &[u8]) -> Result<(), ProvisionError> {
    containment::remove_at(parent, leaf)
        .map_err(|errno| ProvisionError::io("replacing", bytes_to_path(entry_path), errno.into()))
}

/// Applies the deferred directory metadata, deepest first, so a parent's
/// mtime is not disturbed by touching its children, and a mode that denies its
/// owner lands only after everything beneath the directory has its own.
///
/// How deep a directory is, is how many names its own path has, and opening it
/// by that path searches the directories above it and no other. So none that
/// is searched has been given its mode yet, whatever links the archive named
/// either directory through.
fn apply_dir_meta(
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
                    "finalizing",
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
/// through its fd. `path` names the directory in an error.
fn apply_meta_fd(
    fd: BorrowedFd<'_>,
    meta: &DirMeta,
    lists: &ListIds<'_>,
    path: &Path,
) -> Result<(), ProvisionError> {
    let finalizing = |errno: Errno| ProvisionError::io("finalizing", path, errno.into());
    rustix::fs::fchmod(fd, Mode::from_raw_mode(meta.mode)).map_err(finalizing)?;
    apply_lists(
        fd,
        meta.mode,
        &meta.acl_access,
        Some(&meta.acl_default),
        lists,
        path,
    )?;
    if let Some(mtime) = meta.mtime {
        rustix::fs::futimens(fd, &timestamps(mtime)).map_err(finalizing)?;
    }
    Ok(())
}

/// Gives the entry `fd` holds the access control lists its archive entry
/// records, its `mode` already applied: `access`, the entry's own list, and
/// `default`, a directory's default list.
///
/// Each list is read from the form [`ListIds::stated`] chooses, and its named
/// ids are read across the map ([`ListIds`]). An entry naming a user or group
/// the root has no account for, or an id the map has no host id for, is left
/// out, and everyone else keeps what the list gave them.
///
/// A list the filesystem holds no lists for cannot be given at all, nor can
/// one whose map cannot be resolved. The access list is then given as its
/// narrowing ([`xattr::narrowed`]), which is a mode: where a list has a mask,
/// the mode's group bits are the mask, and the mode alone would give the
/// owning group what the mask allows rather than what the list gave it. A
/// default list is given as its narrowing where the map cannot be resolved, so
/// what the directory's new entries inherit is no more open than the archive
/// recorded; a filesystem without lists holds no default at all.
fn apply_lists(
    fd: BorrowedFd<'_>,
    mode: u32,
    access: &ListRecords,
    default: Option<&ListRecords>,
    lists: &ListIds<'_>,
    path: &Path,
) -> Result<(), ProvisionError> {
    let setting =
        |errno: Errno| ProvisionError::io("setting the access control list of", path, errno.into());
    let narrow = |acl: &Acl| {
        rustix::fs::fchmod(fd, Mode::from_raw_mode(xattr::narrowed(acl, mode))).map_err(setting)
    };
    match lists.stated(access, path)? {
        Stated::Nothing => {}
        Stated::List(acl) => {
            let given = match lists.on_host(&acl) {
                Some(on_host) => {
                    match rustix::fs::fsetxattr(
                        fd,
                        xattr::ACCESS_ACL,
                        &file_acl::xattr::encode(&on_host),
                        XattrFlags::empty(),
                    ) {
                        Ok(()) => true,
                        Err(Errno::NOTSUP) => false,
                        Err(errno) => return Err(setting(errno)),
                    }
                }
                None => false,
            };
            if !given {
                narrow(&acl)?;
            }
        }
    }
    let Some(default) = default else {
        return Ok(());
    };
    let list = match lists.stated(default, path)? {
        Stated::Nothing => return Ok(()),
        Stated::List(acl) => lists.on_host(&acl).unwrap_or_else(|| acl.narrowed()),
    };
    let list = file_acl::xattr::encode(&list);
    match rustix::fs::fsetxattr(fd, xattr::DEFAULT_ACL, &list, XattrFlags::empty()) {
        Ok(()) | Err(Errno::NOTSUP) => Ok(()),
        Err(errno) => Err(setting(errno)),
    }
}

/// Timestamps that set the modification time and leave the access time
/// untouched.
fn timestamps(mtime: i64) -> Timestamps {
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

/// Joins path components with `/`.
fn join(components: &[Vec<u8>]) -> Vec<u8> {
    components.join(&b'/')
}

/// The number of components in a joined path.
fn depth(path: &[u8]) -> usize {
    path.iter().filter(|b| **b == b'/').count() + 1
}

/// A single path component as a `CString` (components are pre-validated,
/// so a NUL cannot occur; the error path is defensive).
fn component_cstr(component: &[u8], entry_path: &[u8]) -> Result<CString, ProvisionError> {
    CString::new(component.to_vec())
        .map_err(|_| entry_unsafe(entry_path, "the path contains a NUL byte"))
}

/// Builds [`ProvisionError::EntryUnsafe`], for an entry that tried to reach
/// outside the extraction root.
fn entry_unsafe(path: &[u8], reason: impl Into<String>) -> ProvisionError {
    ProvisionError::EntryUnsafe {
        path: bytes_to_path(path),
        reason: reason.into(),
    }
}

/// Builds [`ProvisionError::EntryRefused`], for an entry the extractor cannot
/// write for a reason that is not a containment failure — a malformed archive,
/// rather than one reaching for the host.
fn entry_refused(path: &[u8], reason: impl Into<String>) -> ProvisionError {
    ProvisionError::EntryRefused {
        path: bytes_to_path(path),
        reason: reason.into(),
    }
}

/// An archive path, as bytes, for error display.
fn bytes_to_path(bytes: &[u8]) -> PathBuf {
    PathBuf::from(std::ffi::OsStr::from_bytes(bytes))
}

/// Copies the directory tree at `source` into the directory at `root`, with the
/// same kernel-enforced containment as archive extraction.
///
/// Every parent is resolved inside `root` with `openat2` and [`CONTAINMENT`],
/// and every leaf is created `O_NOFOLLOW`, so nothing in `source` — nor a
/// symlink already in `root` — can cause a write outside `root`. The contents
/// of `source` are laid at the root: `source/etc/hosts` becomes
/// `<root>/etc/hosts`. A regular file or symlink replaces whatever occupies its
/// name, the way a later archive entry supersedes an earlier one, so the
/// overlay overrides a file a package already unpacked; directories merge.
/// File modes are preserved and symlink targets are stored verbatim; entries
/// are written by the calling user, whom the sandbox's identity map presents as
/// root inside. A link the root already holds is followed as the root follows
/// it, an absolute one included: an overlay's `var/run/` lands in `run/` where
/// the root links `var/run` to `/run`, and the link stays a link.
///
/// A directory's mode is applied once the walk has written everything beneath
/// it, as an extraction applies one, so a source directory its owner cannot
/// write, `0555` or `0500`, is laid with its contents and then given its mode.
///
/// `over` is the base `root` is an overlay upper over, in a layered build, with
/// the identity map `root` is owned through. The base is consulted as
/// [`Extraction::over`] consults it: an overlay directory where the base links
/// to a directory merges through the link rather than hiding it. A directory
/// the walk carries up from the base keeps what an extraction's keeps, the
/// ownership given through that map once the walk is done.
///
/// This backs the Debian and Alpine provisioners' pre-configure overlay, which
/// lays a caller's configuration into the root after the packages are unpacked
/// and before their scripts run. Entry kinds that have no place in a
/// configuration overlay — device nodes, FIFOs, sockets — are skipped.
///
/// It is the second answer to laying a host tree into a root, beside
/// [`CopyIn`](super::CopyIn), and the two share one policy for what the root
/// already holds. An existing directory is merged into, and neither sets its
/// owner, mode, or modification time. A symbolic link resolving inside the root
/// to a directory, an absolute one included, is merged through and never
/// replaced. Anything else at a directory's name is replaced, as a file
/// replaces what occupies its own name. They walk the source the same way too:
/// by descriptor, each name resolved against the directory that holds it and
/// never through a link, and each file opened with
/// [`containment::open_typed_file`], so the entry the walk inspected is the one
/// it reads.
///
/// Where they differ, the job differs. This runs in the provisioner's own
/// process between two dpkg or apk waves, writing as the calling user, whom the
/// bootstrap's identity map already presents as root, so what it lays in needs
/// no child re-entered into the map. It can lay into an upper over a base, which
/// a `CopyIn` never writes into, and only an entry it carries up from that
/// base is re-owned through the map. It stamps what it writes with the time of
/// writing, as the rest of a bootstrap does; an export's `clamp_mtime` is what
/// makes the root reproducible, where a `CopyIn` carries the source's times
/// because it mirrors an export. And it lays only what configuration for the
/// scripts that run next consists of, its extended attributes left behind, with
/// no report of the rest, where a `CopyIn` copies any tree and names what it
/// leaves out. An access control list left behind is not dropped as though it
/// were never there: the entry is given the list's narrowing as its mode, so
/// the owning group keeps what the list gave it rather than the mask the
/// mode's group bits show.
#[cfg(any(feature = "debian", feature = "alpine"))]
pub(crate) fn overlay_tree(
    root: &Path,
    source: &Path,
    over: Option<(&Path, &Ownership)>,
) -> Result<(), ProvisionError> {
    let root_fd = open_root(root)?;
    let lower_fd = over.map(|(lower, _)| open_root(lower)).transpose()?;
    let source_fd = open_root(source)?;
    let owed = RefCell::new(Vec::new());
    let ownership = over.map_or_else(Ownership::default, |(_, ownership)| ownership.clone());
    let lists = ListIds::new(
        &ownership,
        Held {
            dir: root_fd.as_fd(),
            path: root,
        },
        over.zip(lower_fd.as_ref()).map(|((path, _), dir)| Held {
            dir: dir.as_fd(),
            path,
        }),
    );
    let tree = Tree {
        root: root_fd.as_fd(),
        lower: lower_fd.as_ref().map(AsFd::as_fd),
        owed: &owed,
        lists: &lists,
    };
    let mut dir_meta = DeferredDirs::default();
    overlay_dir(tree, source_fd, source, &mut dir_meta)?;
    apply_dir_meta(root_fd.as_fd(), dir_meta, &lists)?;
    match over {
        Some((_, ownership)) => reown(root, &owed.into_inner(), ownership),
        None => Ok(()),
    }
}

/// Copies the entries of the source directory `source` into the tree.
///
/// The walk is [`CopyIn`](super::CopyIn)'s: each source directory is held open,
/// each name is typed with `fstatat` against it without following a link, and
/// what was typed is then read through the same descriptor, a directory opened
/// `O_NOFOLLOW`, a file through [`containment::open_typed_file`], which neither
/// waits on a named pipe that took the name nor reads anything but the file
/// typed. A source entry swapped for a link mid-walk is refused rather than
/// followed. `source_path` names the source in a failure.
///
/// A directory is created before it is descended into, so a parent is always
/// in place when a child beneath it is written. Its mode is recorded in
/// `dir_meta` rather than applied, for the caller's pass once the walk is
/// done: a mode denying its owner write or search would refuse the children.
///
/// The walk carries its own stack rather than recursing, so an arbitrarily
/// deep source tree costs heap rather than call frames. `components` names the
/// destination entry relative to the root; each directory's name stays on it
/// while its children are visited. Names are visited in sorted order, since
/// a directory's own order is the filesystem's and the walk must be
/// deterministic.
#[cfg(any(feature = "debian", feature = "alpine"))]
fn overlay_dir(
    tree: Tree<'_>,
    source: OwnedFd,
    source_path: &Path,
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let mut components: Vec<Vec<u8>> = Vec::new();
    let mut stack = vec![SourceLevel::open(source, source_path.to_path_buf())?];
    let mut buffer = vec![0; DATA_BUFFER];

    while let Some(level) = stack.last_mut() {
        let Some(name) = level.names.next() else {
            stack.pop();
            // The source's own level has no component of its own.
            components.pop();
            continue;
        };
        let entry = level.path.join(OsStr::from_bytes(&name));
        let leaf = CString::new(name.clone())
            .map_err(|_| entry_refused(&name, "the entry name carries a NUL"))?;
        let stat =
            rustix::fs::statat(&level.dir, &leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| {
                ProvisionError::io("inspecting the overlay entry", &entry, errno.into())
            })?;
        // The source's access control list is left behind, so the mode the
        // entry is given is the list's narrowing: where the list has a mask,
        // the mode alone would give the owning group what the mask allows.
        let narrowed = |fd: BorrowedFd<'_>| {
            xattr::narrowed_mode(fd, stat.st_mode & 0o7777).map_err(|errno| {
                ProvisionError::io(
                    "reading the overlay entry's access control list",
                    &entry,
                    errno.into(),
                )
            })
        };

        // A name a directory listing returns is a single component other than
        // `.` or `..`, so the pushed component is always a safe leaf.
        components.push(name);
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink => {
                let target =
                    rustix::fs::readlinkat(&level.dir, &leaf, Vec::new()).map_err(|errno| {
                        ProvisionError::io("reading the overlay symlink", &entry, errno.into())
                    })?;
                overlay_symlink(tree, &target, &components, dir_meta)?;
            }
            FileType::Directory => {
                let dir = crate::provision::containment::open_child_dir(
                    &level.dir,
                    &leaf,
                    OFlags::RDONLY,
                )
                .map_err(|errno| {
                    ProvisionError::io("reading the overlay directory", &entry, errno.into())
                })?;
                overlay_mkdir(tree, narrowed(dir.as_fd())?, &components, dir_meta)?;
                stack.push(SourceLevel::open(dir, entry)?);
                continue;
            }
            FileType::RegularFile => {
                let file =
                    containment::open_typed_file(level.dir.as_fd(), &leaf, &stat, OFlags::RDONLY)
                        .map_err(|errno| match errno {
                        Errno::STALE => ProvisionError::SourceChanged {
                            path: entry.clone(),
                            recorded: stat.st_size as u64,
                        },
                        errno => {
                            ProvisionError::io("reading the overlay file", &entry, errno.into())
                        }
                    })?;
                let mode = narrowed(file.as_fd())?;
                overlay_file(
                    tree,
                    File::from(file),
                    &entry,
                    mode,
                    &components,
                    dir_meta,
                    &mut buffer,
                )?;
            }
            _ => {}
        }
        components.pop();
    }
    Ok(())
}

/// Creates the overlay directory named by `components`, or merges into one
/// already present, replacing a non-directory in the way.
///
/// A directory this creates has `mode` recorded in `dir_meta` for the pass
/// after the walk.
#[cfg(any(feature = "debian", feature = "alpine"))]
fn overlay_mkdir(
    tree: Tree<'_>,
    mode: u32,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let path = join(components);
    let parent = open_parent(tree, components, &path, dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), &path)?;
    prepare_dir(tree, components, &path, dir_meta)?;

    // A newly created directory is given its mode in the pass after the walk,
    // since mkdirat honors the umask and the mode may deny its owner the
    // writes beneath it; an existing directory is merged into and keeps its
    // own mode, since the overlay describes the files it carries, not the
    // modes of directories a package already created. A merged-usr alias
    // (`/lib -> usr/lib`) is treated as an existing directory too — merged
    // through, never replaced — so an overlay directory cannot orphan the
    // linker any more than a package entry can.
    let created = match rustix::fs::mkdirat(&parent.dir, &leaf, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(Errno::EXIST) => {
            match classify_existing_dir(tree.root, &parent.dir, &leaf, components, &path)? {
                DirClash::Directory | DirClash::AliasedDirectory => false,
                DirClash::Replace => {
                    remove_at(&parent.dir, &leaf, &path)?;
                    make_replacement_dir(tree, &parent.dir, &leaf, &path)?;
                    true
                }
            }
        }
        Err(errno) => {
            return Err(ProvisionError::io(
                "creating",
                bytes_to_path(&path),
                errno.into(),
            ));
        }
    };
    if created {
        let made =
            rustix::fs::statat(&parent.dir, &leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| {
                ProvisionError::io("inspecting", bytes_to_path(&path), errno.into())
            })?;
        let own = own_path(tree, components, &path)?;
        dir_meta.state(&made, own, DirMeta::of(mode, None));
    }
    Ok(())
}

/// Copies the overlay file `source` to the name `components` gives, replacing
/// whatever occupies the name; the leaf is created `O_NOFOLLOW`, so a symlink
/// in the way is replaced rather than written through. `entry` is the source's
/// host path, for a failure, and the data is copied through `buf`.
#[cfg(any(feature = "debian", feature = "alpine"))]
fn overlay_file(
    tree: Tree<'_>,
    mut source: File,
    entry: &Path,
    mode: u32,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
    buf: &mut [u8],
) -> Result<(), ProvisionError> {
    let path = join(components);
    let parent = open_parent(tree, components, &path, dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), &path)?;
    refuse_superseding_a_base_directory(&parent, &leaf, &path)?;

    let fd = create_replacing(
        &path,
        || {
            rustix::fs::openat(
                &parent.dir,
                &leaf,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
        },
        &parent.dir,
        &leaf,
    )?;

    let mut dest = File::from(fd);
    loop {
        let got = read_fully(&mut source, buf)
            .map_err(|err| ProvisionError::io("reading the overlay file", entry, err))?;
        if got == 0 {
            break;
        }
        dest.write_all(&buf[..got])
            .map_err(|err| ProvisionError::io("writing", bytes_to_path(&path), err))?;
    }
    rustix::fs::fchmod(&dest, Mode::from_raw_mode(mode)).map_err(|errno| {
        ProvisionError::io("setting the mode of", bytes_to_path(&path), errno.into())
    })?;
    Ok(())
}

/// Recreates the overlay symlink named by `components`, its `target` stored
/// verbatim and never resolved, replacing whatever occupies the name.
#[cfg(any(feature = "debian", feature = "alpine"))]
fn overlay_symlink(
    tree: Tree<'_>,
    target: &CStr,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let path = join(components);
    let parent = open_parent(tree, components, &path, dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), &path)?;
    refuse_superseding_a_base_directory(&parent, &leaf, &path)?;

    create_replacing(
        &path,
        || rustix::fs::symlinkat(target, &parent.dir, &leaf),
        &parent.dir,
        &leaf,
    )?;
    Ok(())
}

// The overlay tests exercise the Debian pre-configure overlay, which only
// exists with that feature.
#[cfg(all(test, feature = "debian"))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::scratch::Scratch;
    #[test]
    fn overlay_lays_files_and_dirs_and_preserves_modes() {
        // A nested directory and file are created, an existing directory is
        // merged into, and file modes are preserved.
        let base = Scratch::for_test("overlay", "basic");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(source.join("etc/depthcharge-tools")).unwrap();
        fs::write(source.join("etc/locale.gen"), b"en_US.UTF-8 UTF-8\n").unwrap();
        let guard = source.join("etc/depthcharge-tools/config");
        fs::write(&guard, b"board=x\n").unwrap();
        fs::set_permissions(&guard, fs::Permissions::from_mode(0o640)).unwrap();

        overlay_tree(&root, &source, None).expect("the overlay applies");

        assert_eq!(
            fs::read(root.join("etc/locale.gen")).unwrap(),
            b"en_US.UTF-8 UTF-8\n"
        );
        assert!(root.join("etc/depthcharge-tools").is_dir());
        assert_eq!(
            fs::read(root.join("etc/depthcharge-tools/config")).unwrap(),
            b"board=x\n"
        );
        let mode = fs::symlink_metadata(root.join("etc/depthcharge-tools/config"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o640, "the file mode is preserved");
    }

    /// The permission bits of `path`, without following a link at it.
    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// Gives every directory under `dir` its owner's write permission back, so
    /// the scratch tree can be removed.
    fn writable(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
                writable(&path);
            }
        }
    }

    #[test]
    fn a_source_directory_its_owner_cannot_write_is_laid_with_its_contents() {
        // A tree copied from a read-only store, a Nix store path among them,
        // holds directories at 0555 and 0500. Given that mode as it is created,
        // such a directory refuses its owner the children still to be written;
        // given it once they are, it is laid whole.
        if !ferroday_cage_testkit::require::not_root(
            "the test needs a caller other than root, whom a directory's mode does not bind",
        ) {
            return;
        }
        let base = Scratch::for_test("overlay", "read-only-source");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(source.join("store/locked")).unwrap();
        fs::write(source.join("store/locked/secret"), b"kept\n").unwrap();
        fs::write(source.join("store/readme"), b"read only\n").unwrap();
        fs::set_permissions(
            source.join("store/locked"),
            fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        fs::set_permissions(source.join("store"), fs::Permissions::from_mode(0o555)).unwrap();

        let laid = overlay_tree(&root, &source, None);
        writable(&source);
        laid.expect("the overlay applies");
        assert_eq!(mode_of(&root.join("store")), 0o555);
        assert_eq!(mode_of(&root.join("store/locked")), 0o500);
        fs::set_permissions(root.join("store/locked"), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            fs::read(root.join("store/locked/secret")).unwrap(),
            b"kept\n"
        );
        assert_eq!(fs::read(root.join("store/readme")).unwrap(), b"read only\n");
        writable(&root);
    }

    #[test]
    fn a_base_directory_its_owner_cannot_write_is_carried_up_and_written_beneath() {
        // A layered overlay carries a base directory up before it writes beneath
        // it, and the base's mode, 0555 here, is what the carried directory
        // keeps. Applied as the directory is carried, it refuses the write the
        // carry was for.
        if !ferroday_cage_testkit::require::not_root(
            "the test needs a caller other than root, whom a directory's mode does not bind",
        ) {
            return;
        }
        let scratch = Scratch::for_test("overlay", "read-only-base");
        let lower = scratch.join("base");
        let upper = scratch.join("upper");
        let source = scratch.join("source");
        fs::create_dir_all(lower.join("srv")).unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::create_dir_all(source.join("srv")).unwrap();
        fs::write(source.join("srv/conf"), b"setting\n").unwrap();
        fs::set_permissions(lower.join("srv"), fs::Permissions::from_mode(0o555)).unwrap();

        let laid = overlay_tree(&upper, &source, Some((&lower, &Ownership::default())));
        writable(&lower);
        laid.expect("the overlay applies");
        assert_eq!(mode_of(&upper.join("srv")), 0o555);
        assert_eq!(fs::read(upper.join("srv/conf")).unwrap(), b"setting\n");
        writable(&upper);
    }

    #[test]
    fn an_overlay_entry_whose_list_is_left_behind_is_given_its_narrowing() {
        // `group::---,mask::rw-` shows as group `rw-` in the mode. The overlay
        // lays no list, so the mode alone would give the owning group the mask.
        let base = Scratch::for_test("overlay", "access-list");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&source).unwrap();
        let secret = source.join("secret");
        fs::write(&secret, b"for one user\n").unwrap();
        let none = ferroday_cage_testkit::xattr::NO_ID;
        let list = ferroday_cage_testkit::xattr::acl(&[
            (0x01, 6, none),
            (
                0x02,
                6,
                rustix::process::geteuid().as_raw().wrapping_add(4242),
            ),
            (0x04, 0, none),
            (0x10, 6, none),
            (0x20, 0, none),
        ]);
        if !ferroday_cage_testkit::xattr::set(
            &secret,
            ferroday_cage_testkit::xattr::ACCESS_ACL,
            &list,
        ) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        assert_eq!(mode_of(&secret), 0o660, "the source's mode shows the mask");

        overlay_tree(&root, &source, None).expect("the overlay applies");
        assert_eq!(mode_of(&root.join("secret")), 0o600);
    }

    #[test]
    fn an_overlay_directory_merges_through_an_absolute_link_the_root_holds() {
        // The root links `var/run` to `/run`, as Debian's base-files does. An
        // overlay that carries `var/run/` merges into the root's `run`, and the
        // link stays a link rather than being replaced by a directory.
        let base = Scratch::for_test("overlay", "absolute-link");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(root.join("run")).unwrap();
        fs::create_dir_all(root.join("var")).unwrap();
        std::os::unix::fs::symlink("/run", root.join("var/run")).unwrap();
        fs::create_dir_all(source.join("var/run/app")).unwrap();
        fs::write(source.join("var/run/app/state"), b"ready\n").unwrap();

        overlay_tree(&root, &source, None).expect("the overlay applies");

        assert_eq!(
            fs::read_link(root.join("var/run")).unwrap(),
            Path::new("/run")
        );
        assert_eq!(fs::read(root.join("run/app/state")).unwrap(), b"ready\n");
    }

    #[test]
    fn overlay_replaces_a_package_conffile() {
        // A file a package already unpacked is overwritten by the overlay's,
        // which is how a shipped conffile is overridden.
        let base = Scratch::for_test("overlay", "conffile");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(root.join("etc/default")).unwrap();
        fs::write(root.join("etc/default/keyboard"), b"XKBLAYOUT=us\n").unwrap();
        fs::create_dir_all(source.join("etc/default")).unwrap();
        fs::write(source.join("etc/default/keyboard"), b"XKBLAYOUT=de\n").unwrap();

        overlay_tree(&root, &source, None).expect("the overlay applies");

        assert_eq!(
            fs::read(root.join("etc/default/keyboard")).unwrap(),
            b"XKBLAYOUT=de\n",
        );
    }

    #[test]
    fn an_overlays_file_holds_its_own_bytes_and_none_of_those_read_before_it() {
        // Laid in the order of their names, each through the buffer the one
        // before it left filled.
        let base = Scratch::for_test("overlay", "own-bytes");
        let (root, source) = (base.join("root"), base.join("source"));
        fs::create_dir(&root).unwrap();
        fs::create_dir(&source).unwrap();
        let large = vec![b'l'; 2 * DATA_BUFFER + 7];
        let files = [("1", &large[..]), ("2", b"a"), ("3", b""), ("4", b"bc")];
        for (name, holds) in files {
            fs::write(source.join(name), holds).unwrap();
        }

        overlay_tree(&root, &source, None).expect("the overlay applies");

        for (name, holds) in files {
            let found = fs::read(root.join(name)).expect("the file is laid");
            assert!(found == holds, "{name}: {} bytes", found.len());
        }
    }

    #[test]
    fn overlay_stores_symlinks_verbatim_without_following_them() {
        // A relative in-tree link is stored as itself; an absolute link out of
        // the tree is stored as a link, never followed to write at its target.
        let base = Scratch::for_test("overlay", "symlink");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(source.join("etc")).unwrap();
        std::os::unix::fs::symlink("../usr/share/zoneinfo/UTC", source.join("etc/localtime"))
            .unwrap();
        let escape = base.join("escape-target");
        std::os::unix::fs::symlink(&escape, source.join("etc/escape")).unwrap();

        overlay_tree(&root, &source, None).expect("the overlay applies");

        assert!(
            fs::symlink_metadata(root.join("etc/localtime"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_link(root.join("etc/localtime")).unwrap(),
            Path::new("../usr/share/zoneinfo/UTC"),
        );
        assert!(
            fs::symlink_metadata(root.join("etc/escape"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            !escape.exists(),
            "the escaping symlink was not followed to write outside the root",
        );
    }

    #[test]
    fn overlay_contains_a_write_through_a_planted_root_symlink() {
        // A symlink already in the root pointing outside must not become a path
        // a file is written through: the leaf is created O_NOFOLLOW, so the
        // symlink is replaced by the file rather than followed.
        let base = Scratch::for_test("overlay", "contain");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(&root).unwrap();
        let outside = base.join("outside");
        fs::write(&outside, b"original\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("passwd")).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("passwd"), b"overlaid\n").unwrap();

        overlay_tree(&root, &source, None).expect("the overlay applies");

        assert_eq!(fs::read(root.join("passwd")).unwrap(), b"overlaid\n");
        assert!(
            !fs::symlink_metadata(root.join("passwd"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the planted symlink was replaced, not followed",
        );
        assert_eq!(
            fs::read(&outside).unwrap(),
            b"original\n",
            "the outside target was not written through",
        );
    }
}

// The prefix strip serves the Gentoo layer's image archives, which wrap the
// tree they describe in a directory. It sits apart from the overlay tests above
// because those need the Debian feature and this needs none.
#[cfg(test)]
mod prefix_tests {
    #[cfg(feature = "gentoo")]
    use std::fs;
    #[cfg(feature = "gentoo")]
    use std::os::unix::fs::PermissionsExt;

    use super::strip_prefix;
    #[cfg(feature = "gentoo")]
    use super::{Extraction, Placement, TarReader};
    #[cfg(feature = "gentoo")]
    use crate::scratch::Scratch;

    #[cfg(feature = "gentoo")]
    #[test]
    fn a_wrapper_separated_by_more_than_one_slash_is_stripped_whole() {
        // `image//usr/bin/git` is `image/usr/bin/git` to whatever opens it. Less
        // one slash it read as an absolute path, which an entry is refused for.
        let root = Scratch::for_test("extract", "wrapper-slashes");
        let mut tar = ferroday_cage_testkit::tar::Tar::new();
        tar.file("image//usr/bin/git", 0o755, b"binary\n")
            .hardlink("image///usr/bin/git-upload-pack", "image//usr/bin/git")
            .file("image2//usr/bin/other", 0o755, b"outside\n");
        let mut extraction = Extraction::new(&root)
            .expect("the root opens")
            .under(b"image/");
        extraction
            .extract(
                &mut TarReader::in_memory(&tar.finish()[..]),
                &mut |_, _| Ok(Placement::Write),
                &mut || false,
            )
            .expect("the image extracts");
        extraction
            .finalize(&root)
            .expect("the extraction finalizes");
        for name in ["git", "git-upload-pack"] {
            assert_eq!(
                fs::read(root.join("usr/bin").join(name)).unwrap(),
                b"binary\n",
            );
        }
        assert!(!root.join("usr/bin/other").exists());

        assert_eq!(strip_prefix(b"image", b"image/"), Some(&b""[..]));
        assert_eq!(strip_prefix(b"image//", b"image/"), Some(&b""[..]));
        assert_eq!(strip_prefix(b"image///a//b", b"image"), Some(&b"a//b"[..]));
        assert_eq!(strip_prefix(b"image2/a", b"image/"), None);
        assert_eq!(strip_prefix(b"/image/a", b"image/"), None);
    }

    #[cfg(feature = "gentoo")]
    #[test]
    fn a_wrapper_directory_does_not_become_the_extraction_roots_metadata() {
        // The wrapper describes the directory the archive was built in, not the
        // root it is unpacked into -- and the root belongs to the caller, who
        // may be merging a hundred containers into it. Reading the wrapper as
        // the `./` entry rewrote that root's mode and modification time once
        // per container.
        let root = Scratch::for_test("extract", "wrapper-root-mode");
        fs::set_permissions(&*root, fs::Permissions::from_mode(0o755)).unwrap();

        // Every spelling of the wrapper, the dot-component ones included,
        // which strip to a path that is not empty until it is validated.
        for wrapper in ["image/", "image", "image/.", "image/./", "image//"] {
            let mut tar = ferroday_cage_testkit::tar::Tar::new();
            tar.entry(wrapper, b'5', 0o700, 0, 0, "", b"").file(
                "image/usr/bin/git",
                0o755,
                b"binary\n",
            );
            let archive = tar.finish();

            let mut extraction = Extraction::new(&root)
                .expect("the root opens")
                .under(b"image");
            extraction
                .extract(
                    &mut TarReader::in_memory(&archive[..]),
                    &mut |_, _| Ok(Placement::Write),
                    &mut || false,
                )
                .expect("the image extracts");
            extraction
                .finalize(&root)
                .expect("the extraction finalizes");

            assert_eq!(
                fs::symlink_metadata(&*root).unwrap().permissions().mode() & 0o7777,
                0o755,
                "{wrapper}: the wrapper's own mode must not reach the extraction root",
            );
            assert!(
                root.join("usr/bin/git").exists(),
                "{wrapper}: the image lands"
            );
        }
    }

    #[test]
    fn a_wrapper_prefix_is_stripped_only_from_paths_actually_under_it() {
        // The prefix names a directory, so a path that merely begins with those
        // bytes is not inside it. Reading `image2/x` as under `image/` would
        // write one package's files into another's tree.
        for prefix in [&b"image/"[..], b"image"] {
            assert_eq!(
                strip_prefix(b"image/usr/bin/git", prefix),
                Some(&b"usr/bin/git"[..]),
            );
            // The wrapper's own entry, either way it is spelled, names the
            // extraction root.
            assert_eq!(strip_prefix(b"image/", prefix), Some(&b""[..]));
            assert_eq!(strip_prefix(b"image", prefix), Some(&b""[..]));
            for outside in [&b"image2/x"[..], b"images", b"other/x", b"", b"/image/x"] {
                assert_eq!(strip_prefix(outside, prefix), None, "{outside:?}");
            }
        }
    }
}

// The entry kinds whose mode is set after they are created, which every build
// with an extractor writes.
#[cfg(test)]
mod mode_tests {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    use ferroday_cage_testkit::tar::Tar;

    use super::{Placement, TarReader, extract_archive};
    use crate::scratch::Scratch;

    #[test]
    fn a_path_through_a_loop_of_links_is_refused_rather_than_called_an_escape() {
        // Two links naming each other are a malformed archive, laid down
        // inside the root; nothing in them reaches outside it.
        let root = Scratch::for_test("extract", "link-loop");
        let mut tar = Tar::new();
        tar.symlink("a", "b")
            .symlink("b", "a")
            .file("a/x", 0o644, b"x");
        let err = extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect_err("the path does not resolve");
        assert!(
            matches!(&err, crate::provision::ProvisionError::EntryRefused { reason, .. }
                if reason.contains("loop")),
            "{err}"
        );
    }

    #[test]
    fn a_named_pipe_takes_its_entrys_mode_even_one_its_owner_cannot_read() {
        // The pipe is created owner-only and given its own mode through a
        // descriptor opened for reading, without waiting for a writer, so a
        // mode that denies its owner reading still lands on it, and a mode
        // wider than the creation mode does too.
        let root = Scratch::for_test("extract", "fifo-modes");
        let mut tar = Tar::new();
        tar.entry("write-only", b'6', 0o220, 0, 0, "", b"")
            .entry("shared", b'6', 0o666, 0, 0, "", b"");
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the pipes extract");

        for (name, mode) in [("write-only", 0o220), ("shared", 0o666)] {
            let found = std::fs::symlink_metadata(root.join(name)).expect("the pipe is laid");
            assert!(found.file_type().is_fifo(), "{name}");
            assert_eq!(found.permissions().mode() & 0o7777, mode, "{name}");
        }
    }
}

// Where a cancellation is heard.
#[cfg(test)]
mod cancel_tests {
    use ferroday_cage_testkit::tar::Tar;

    use super::{CANCEL_EVERY, Placement, TarReader, extract_archive};
    use crate::provision::ProvisionError;
    use crate::scratch::Scratch;

    /// What one extraction of a `tar` came to, the check cancelling at its
    /// `cancel_at`th ask.
    struct Run {
        root: Scratch,
        outcome: Result<(), ProvisionError>,
        /// How many entries the hook was shown.
        shown: usize,
        /// How many times the check was asked.
        asked: usize,
    }

    /// Extracts `tar` into a fresh root, writing every entry or skipping every
    /// one.
    fn extract(tar: Tar, placement: Placement, cancel_at: usize) -> Run {
        let root = Scratch::for_test("extract", "cancelled");
        let (mut asked, mut shown) = (0, 0);
        let outcome = extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| {
                shown += 1;
                Ok(placement)
            },
            &mut || {
                asked += 1;
                asked >= cancel_at
            },
        );
        Run {
            root,
            outcome,
            shown,
            asked,
        }
    }

    #[test]
    fn a_cancellation_is_heard_within_an_entry_written_or_skipped_and_between_entries() {
        let large = vec![0u8; 3 * CANCEL_EVERY as usize];
        let one_large = || {
            let mut tar = Tar::new();
            tar.file("large", 0o644, &large);
            tar
        };

        // Asked before each header, at the end, and a step at a time through
        // the data, whether it is written or read past.
        for placement in [Placement::Write, Placement::Skip] {
            let run = extract(one_large(), placement, usize::MAX);
            assert!(run.outcome.is_ok(), "{:?}", run.outcome);
            assert_eq!(run.asked, 1 + 3 + 1, "{placement:?}");
        }

        // A cancellation a step into the data stops it there.
        let run = extract(one_large(), Placement::Write, 2);
        assert!(
            matches!(run.outcome, Err(ProvisionError::Cancelled)),
            "{:?}",
            run.outcome
        );
        assert_eq!(
            std::fs::metadata(run.root.join("large")).unwrap().len(),
            CANCEL_EVERY,
        );

        // And one between entries stops before the next.
        let mut tar = Tar::new();
        for name in ["a", "b", "c", "d"] {
            tar.dir(name, 0o755);
        }
        let run = extract(tar, Placement::Write, 3);
        assert!(
            matches!(run.outcome, Err(ProvisionError::Cancelled)),
            "{:?}",
            run.outcome
        );
        assert_eq!(run.shown, 2);
        assert!(run.root.join("b").is_dir() && !run.root.join("c").exists());
    }
}

// What a file is given of the buffer every file's data passes through.
#[cfg(test)]
mod data_tests {
    use ferroday_cage_testkit::tar::Tar;

    use super::{DATA_BUFFER, Placement, TarReader, extract_archive};
    use crate::scratch::Scratch;

    #[test]
    fn a_file_holds_its_own_bytes_and_none_of_those_read_before_it() {
        // Each large entry leaves the buffer holding more than the entry after
        // it has, whether it was written, read past, or written with holes.
        let root = Scratch::for_test("extract", "own-bytes");
        let large = vec![b'l'; 2 * DATA_BUFFER + 7];
        let full = vec![b'f'; DATA_BUFFER];
        let skipped = vec![b's'; DATA_BUFFER + 1];
        let stored = vec![b'r'; DATA_BUFFER + 3];
        let length = 1 << 20;
        let mut tar = Tar::new();
        tar.file("large", 0o644, &large)
            .file("after-large", 0o644, b"a")
            .file("empty", 0o644, b"")
            .file("full", 0o644, &full)
            .file("skipped", 0o644, &skipped)
            .file("after-skipped", 0o644, b"bc")
            .gnu_sparse_file(
                "sparse",
                0o644,
                &[(512, &stored[..]), (length / 2, &b"d"[..])],
                length,
            )
            .file("after-sparse", 0o644, b"efg");
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |entry, _| {
                Ok(if entry.path() == b"skipped" {
                    Placement::Skip
                } else {
                    Placement::Write
                })
            },
            &mut || false,
        )
        .expect("the archive extracts");

        let mut sparse = vec![0; length as usize];
        sparse[512..][..stored.len()].copy_from_slice(&stored);
        sparse[length as usize / 2] = b'd';
        for (name, holds) in [
            ("large", &large[..]),
            ("after-large", b"a"),
            ("empty", b""),
            ("full", &full),
            ("after-skipped", b"bc"),
            ("sparse", &sparse),
            ("after-sparse", b"efg"),
        ] {
            let found = std::fs::read(root.join(name)).expect("the file is laid");
            assert!(found == holds, "{name}: {} bytes", found.len());
        }
        assert!(!root.join("skipped").exists());
    }
}

// Which metadata a directory reached by more than one spelling ends with.
#[cfg(test)]
mod alias_tests {
    use std::os::unix::fs::PermissionsExt;

    use ferroday_cage_testkit::tar::Tar;

    use super::{Placement, TarReader, extract_archive};
    use crate::scratch::Scratch;

    fn extracted(tar: &Tar, name: &str) -> Scratch {
        let root = Scratch::for_test("extract", name);
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");
        root
    }

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::symlink_metadata(path)
            .expect("the directory is there")
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn a_directory_implied_through_an_alias_keeps_the_mode_an_entry_states() {
        // `lib/private` is made for the file beneath it, through the link, and
        // `usr/lib/private` then states the directory private. GNU tar ends
        // with 0700, and so does this: the implied directory's own mode was
        // given when it was made, and the entry is the last word.
        let mut tar = Tar::new();
        tar.dir("usr/", 0o755)
            .dir("usr/lib/", 0o755)
            .symlink("lib", "usr/lib")
            .file("lib/private/key", 0o600, b"secret")
            .dir("usr/lib/private/", 0o700);
        let root = extracted(&tar, "alias-implied");
        assert_eq!(mode_of(&root.join("usr/lib/private")), 0o700);
    }

    #[test]
    fn the_last_entry_for_a_directory_wins_under_either_spelling() {
        // Two entries for one directory, through a link, each with its own
        // mode: the later is what GNU tar leaves, on every run.
        for run in 0..8 {
            let mut tar = Tar::new();
            tar.dir("x/", 0o755)
                .symlink("y", "x")
                .dir("x/d/", 0o700)
                .dir("y/d/", 0o750);
            let root = extracted(&tar, &format!("alias-last-{run}"));
            assert_eq!(mode_of(&root.join("x/d")), 0o750, "run {run}");
        }
    }
}

// What a refusal says about an entry whose name is the archive's own text.
#[cfg(test)]
mod naming_tests {
    use ferroday_cage_testkit::tar::Tar;

    use super::{Placement, TarReader, extract_archive};
    use crate::ErrorChain;
    use crate::failure::hostile;
    use crate::scratch::Scratch;

    #[test]
    fn a_refused_entry_is_named_with_its_control_characters_escaped() {
        // An entry's name is whatever the archive spells, and a `Tarball` is
        // documented for archives nothing vouches for. Each refusal that names
        // the entry is printed through the same chain a caller prints, so a
        // name carrying a terminal escape reaches it as the escape's spelling.
        let escaping = format!("{}/../escape", hostile::TEXT);
        let mut traversal = Tar::new();
        traversal.file(&escaping, 0o644, b"x");
        let below = format!("{}/beneath", hostile::TEXT);
        let mut under_a_file = Tar::new();
        under_a_file
            .file(hostile::TEXT, 0o644, b"a file")
            .file(&below, 0o644, b"x");
        for (case, archive) in [
            ("a traversal", traversal),
            ("a component that is a file", under_a_file),
        ] {
            let root = Scratch::for_test("extract", "hostile-name");
            let err = extract_archive(
                &mut TarReader::in_memory(&archive.finish()[..]),
                &root,
                &mut |_, _| Ok(Placement::Write),
                &mut || false,
            )
            .expect_err(case);
            hostile::assert_escaped(&ErrorChain::new(&err).to_string());
        }
    }
}

// The access control lists an archive records, which the extractor applies
// rather than leaving the mode to stand for them.
#[cfg(test)]
mod list_tests {
    use super::{Placement, ProvisionError, TarReader, extract_archive};
    use crate::scratch::Scratch;
    use ferroday_cage_testkit::tar::Tar;
    use ferroday_cage_testkit::tar::pax_record;
    use ferrotape::Level;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use ferroday_cage_testkit::xattr::{self, NO_ID as NONE, acl};

    /// `user::rw-,group::---,mask::rw-,other::---`: [`masked`] with its named
    /// user left out, the mask still bounding the owning group.
    fn unnamed() -> Vec<u8> {
        acl(&[
            (0x01, 6, NONE),
            (0x04, 0, NONE),
            (0x10, 6, NONE),
            (0x20, 0, NONE),
        ])
    }

    /// `user::rw-,user:<named>:rw-,group::---,mask::rw-,other::---`, whose
    /// mode shows the mask as the group's bits.
    fn masked(named: u32) -> Vec<u8> {
        acl(&[
            (0x01, 6, NONE),
            (0x02, 6, named),
            (0x04, 0, NONE),
            (0x10, 6, NONE),
            (0x20, 0, NONE),
        ])
    }

    /// `user::rwx,user:<named>:rwx,group::---,mask::rwx,other::---`, a
    /// directory's list of the same shape.
    fn masked_dir(named: u32) -> Vec<u8> {
        acl(&[
            (0x01, 7, NONE),
            (0x02, 7, named),
            (0x04, 0, NONE),
            (0x10, 7, NONE),
            (0x20, 0, NONE),
        ])
    }

    /// Appends a pax header carrying `records` for the entry after it.
    fn pax(tar: &mut Tar, records: &[u8]) {
        tar.header(b"pax", b'x', 0o644, records.len() as u64, 0, b"")
            .body(records);
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn an_access_control_list_the_archive_records_is_applied_without_ids_the_map_lacks() {
        // Under the single-identity map root inside is the calling user, so a
        // list naming root inside lands naming the caller, and an entry naming
        // anyone else cannot land at all. That entry is left out, and the rest
        // of its list lands as recorded: the mask still bounds the owning
        // group's `---`, which the mode's group bits do not show.
        let root = Scratch::for_test("extract", "access-lists");
        if !xattr::holds_acls(&root) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        let caller = rustix::process::geteuid().as_raw();
        let mut tar = Tar::new();
        pax(
            &mut tar,
            &pax_record(b"SCHILY.xattr.system.posix_acl_access", masked(0)),
        );
        tar.file("shared", 0o660, b"for root\n");
        pax(
            &mut tar,
            &pax_record(b"SCHILY.xattr.system.posix_acl_access", masked(4242)),
        );
        tar.file("unmapped", 0o4660, b"for someone else\n");
        // A directory's default list waits for the deferred pass, so the file
        // extracted beneath it inherits none.
        pax(
            &mut tar,
            &[
                pax_record(b"SCHILY.xattr.system.posix_acl_access", masked_dir(0)),
                pax_record(b"SCHILY.xattr.system.posix_acl_default", masked_dir(0)),
            ]
            .concat(),
        );
        tar.dir("dir", 0o770).file("dir/inside", 0o644, b"plain\n");
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");

        assert_eq!(
            xattr::get(&root.join("shared"), "system.posix_acl_access"),
            Some(masked(caller)),
        );
        assert_eq!(mode_of(&root.join("shared")), 0o660);

        assert_eq!(
            xattr::get(&root.join("unmapped"), "system.posix_acl_access"),
            Some(unnamed()),
        );
        assert_eq!(mode_of(&root.join("unmapped")), 0o4660);

        for name in ["system.posix_acl_access", "system.posix_acl_default"] {
            assert_eq!(
                xattr::get(&root.join("dir"), name),
                Some(masked_dir(caller)),
                "{name}"
            );
        }
        assert_eq!(
            xattr::get(&root.join("dir/inside"), "system.posix_acl_access"),
            None
        );
        assert_eq!(mode_of(&root.join("dir/inside")), 0o644);
    }

    #[test]
    fn a_list_the_kernel_would_not_store_refuses_its_entry() {
        let root = Scratch::for_test("extract", "malformed-list");
        let mut tar = Tar::new();
        pax(
            &mut tar,
            &pax_record(b"SCHILY.xattr.system.posix_acl_access", b"not a list"),
        );
        tar.file("file", 0o640, b"x");
        let err = extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect_err("a malformed list is refused");
        assert!(err.to_string().contains("access control list"), "{err}",);
    }

    #[test]
    fn a_list_in_an_order_the_kernel_refuses_is_refused_before_it_is_set() {
        // Everyone else's entry before the owning group's: the kernel answers
        // `EINVAL`, which would be reported as a failure to set the list
        // rather than as the archive's.
        let root = Scratch::for_test("extract", "shuffled-list");
        let mut tar = Tar::new();
        let shuffled = acl(&[(0x01, 6, NONE), (0x20, 0, NONE), (0x04, 4, NONE)]);
        pax(
            &mut tar,
            &pax_record(b"SCHILY.xattr.system.posix_acl_access", &shuffled),
        );
        tar.file("file", 0o640, b"x");
        match extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        ) {
            Err(ProvisionError::EntryRefused { path, reason }) => {
                assert_eq!(path, Path::new("file"));
                assert!(reason.contains("out of order"), "{reason}");
            }
            other => panic!("expected the entry refused, got {other:?}"),
        }
    }

    #[test]
    fn a_list_recorded_only_as_text_is_applied_with_the_roots_own_names() {
        // GNU tar's `--acls` records a list as text alone, naming each user
        // the writing host could name. A name is the root's to answer, from
        // the accounts the archive has already laid down; an entry naming one
        // it cannot answer is left out, and the rest of the list lands.
        let root = Scratch::for_test("extract", "text-lists");
        if !xattr::holds_acls(&root) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        let caller = rustix::process::geteuid().as_raw();
        let text = |named: &str| {
            format!("user::rw-\nuser:{named}:rw-\ngroup::---\nmask::rw-\nother::---\n").into_bytes()
        };
        let mut tar = Tar::new();
        tar.dir("etc", 0o755)
            .file("etc/passwd", 0o644, b"admin:x:0:0::/root:/bin/sh\n")
            .file("etc/group", 0o644, b"admin:x:0:\ndomain users:x:0:\n");
        pax(&mut tar, &pax_record(b"SCHILY.acl.access", text("0")));
        tar.file("by-id", 0o660, b"x");
        pax(&mut tar, &pax_record(b"SCHILY.acl.access", text("admin")));
        tar.file("by-name", 0o660, b"x");
        pax(
            &mut tar,
            &pax_record(b"SCHILY.acl.access", text("stranger")),
        );
        tar.file("unanswered", 0o4660, b"x");
        // A name GNU tar writes escaped, as libacl writes it.
        pax(
            &mut tar,
            &pax_record(
                b"SCHILY.acl.access",
                b"user::rw-\ngroup::---\ngroup:domain\\040users:rw-\nmask::rw-\nother::---\n",
            ),
        );
        tar.file("escaped", 0o660, b"x");
        // Read as a `Tarball` reads a caller's archive, which keeps setuid
        // beside a list, as GNU tar extracts it.
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]).with_level(Level::Compatible),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");

        for name in ["by-id", "by-name"] {
            assert_eq!(
                xattr::get(&root.join(name), "system.posix_acl_access"),
                Some(masked(caller)),
                "{name}",
            );
        }
        assert_eq!(
            xattr::get(&root.join("unanswered"), "system.posix_acl_access"),
            Some(unnamed()),
        );
        assert_eq!(mode_of(&root.join("unanswered")), 0o4660);
        let caller_group = rustix::process::getegid().as_raw();
        assert_eq!(
            xattr::get(&root.join("escaped"), "system.posix_acl_access"),
            Some(acl(&[
                (0x01, 6, NONE),
                (0x04, 0, NONE),
                (0x08, 6, caller_group),
                (0x10, 6, NONE),
                (0x20, 0, NONE),
            ])),
        );
    }

    #[test]
    fn accounts_an_archive_rewrites_answer_the_entries_after_them() {
        // The accounts are read once and kept while the files stand as they
        // were read. An archive that lays down a new `/etc/passwd` part way
        // through has the entries after it answered from the new one.
        let root = Scratch::for_test("extract", "text-lists-rewritten");
        if !xattr::holds_acls(&root) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        let caller = rustix::process::geteuid().as_raw();
        let text = |named: &str| {
            format!("user::rw-\nuser:{named}:rw-\ngroup::---\nmask::rw-\nother::---\n").into_bytes()
        };
        let mut tar = Tar::new();
        tar.dir("etc", 0o755)
            .file("etc/passwd", 0o644, b"admin:x:0:0::/root:/bin/sh\n")
            .file("etc/group", 0o644, b"admin:x:0:\n");
        pax(&mut tar, &pax_record(b"SCHILY.acl.access", text("late")));
        tar.file("before", 0o660, b"x");
        tar.file(
            "etc/passwd",
            0o644,
            b"admin:x:0:0::/root:/bin/sh\nlate:x:0:0::/:/bin/sh\n",
        );
        pax(&mut tar, &pax_record(b"SCHILY.acl.access", text("late")));
        tar.file("after", 0o660, b"x");
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");

        assert_eq!(
            xattr::get(&root.join("before"), "system.posix_acl_access"),
            Some(unnamed()),
        );
        assert_eq!(
            xattr::get(&root.join("after"), "system.posix_acl_access"),
            Some(masked(caller)),
        );
    }

    #[test]
    fn a_special_bit_beside_a_list_refuses_the_archive_at_the_strict_level() {
        // GNU tar extracts setuid, setgid and sticky beside an access list,
        // and bsdtar drops all three, so the two extract such an archive with
        // different modes. The strict level, which a distribution artifact is
        // read at, refuses it before anything is written.
        let root = Scratch::for_test("extract", "special-bits-beside-a-list");
        for mode in [0o4755, 0o2775, 0o1777] {
            let mut tar = Tar::new();
            pax(
                &mut tar,
                &pax_record(b"SCHILY.acl.access", b"user::rwx,group::r-x,other::r-x"),
            );
            tar.file("special", mode, b"x");
            let err = extract_archive(
                &mut TarReader::in_memory(&tar.finish()[..]),
                &root,
                &mut |_, _| Ok(Placement::Write),
                &mut || false,
            )
            .expect_err("the archive is refused");
            assert!(
                matches!(&err, ProvisionError::Archive { reason, .. } if *reason == ferrotape::ErrorKind::SpecialBitsWithAcl.to_string()),
                "{mode:o}: {err:?}"
            );
            assert!(!root.join("special").exists(), "{mode:o}");
        }
    }

    #[test]
    fn a_sparse_member_is_written_with_holes_and_skipped_at_what_it_stores() {
        // A file of 2^50 bytes holding four, in an archive of a few blocks.
        // Written, it takes its data's blocks; skipped, the extractor passes
        // over the four bytes the archive stores, never the file its map states.
        const HUGE: u64 = 1 << 50;
        let root = Scratch::for_test("extract", "sparse");
        let mut tar = Tar::new();
        tar.gnu_sparse_file("skipped", 0o644, &[(HUGE - 4, &b"tail"[..])], HUGE)
            .gnu_sparse_file("written", 0o644, &[(1 << 20, &b"data"[..])], 2 << 20)
            .file("after", 0o644, b"x");
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |entry, _| {
                Ok(if entry.path() == b"skipped" {
                    Placement::Skip
                } else {
                    Placement::Write
                })
            },
            &mut || false,
        )
        .expect("the archive extracts");
        assert!(!root.join("skipped").exists());
        let written = std::fs::read(root.join("written")).unwrap();
        assert_eq!(written.len(), 2 << 20);
        assert_eq!(&written[1 << 20..(1 << 20) + 4], b"data");
        assert_eq!(written.iter().filter(|byte| **byte != 0).count(), 4);
        assert_eq!(std::fs::read(root.join("after")).unwrap(), b"x");
    }

    #[test]
    fn a_directorys_empty_default_list_text_states_no_list() {
        // GNU tar 1.35 writes an empty `SCHILY.acl.default` for a directory
        // with an access list and no default list, with `--acls` alone and
        // beside the attribute's value with `--acls --xattrs`.
        let root = Scratch::for_test("extract", "empty-default-text");
        if !xattr::holds_acls(&root) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        let caller = rustix::process::geteuid().as_raw();
        let text: &[u8] = b"user::rwx\nuser:0:rwx\ngroup::---\nmask::rwx\nother::---\n";
        let mut tar = Tar::new();
        pax(
            &mut tar,
            &[
                pax_record(b"SCHILY.acl.access", text),
                pax_record(b"SCHILY.acl.default", b""),
            ]
            .concat(),
        );
        tar.dir("text-only", 0o770);
        pax(
            &mut tar,
            &[
                pax_record(b"SCHILY.acl.access", text),
                pax_record(b"SCHILY.acl.default", b""),
                pax_record(b"SCHILY.xattr.system.posix_acl_access", masked_dir(0)),
            ]
            .concat(),
        );
        tar.dir("text-and-value", 0o770);
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");
        for name in ["text-only", "text-and-value"] {
            let dir = root.join(name);
            assert_eq!(
                xattr::get(&dir, "system.posix_acl_access"),
                Some(masked_dir(caller)),
                "{name}",
            );
            assert_eq!(xattr::get(&dir, "system.posix_acl_default"), None, "{name}");
        }
    }

    /// Why extracting a file carrying `records` refuses it, into a root
    /// whose accounts name `admin` user and group 0.
    fn refusal(test: &str, records: &[u8]) -> String {
        let mut tar = Tar::new();
        tar.dir("etc", 0o755)
            .file("etc/passwd", 0o644, b"admin:x:0:0::/root:/bin/sh\n")
            .file("etc/group", 0o644, b"admin:x:0:\n");
        pax(&mut tar, records);
        tar.file("file", 0o640, b"x");
        match extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &Scratch::for_test("extract", test),
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        ) {
            Err(ProvisionError::EntryRefused { path, reason }) => {
                assert_eq!(path, Path::new("file"), "{test}");
                reason
            }
            other => panic!("{test}: expected the entry refused, got {other:?}"),
        }
    }

    #[test]
    fn a_lists_two_forms_are_applied_where_they_state_one_list() {
        // GNU tar's `--acls --xattrs` writes both forms, the text naming each
        // user the writing host could name. The root's own accounts give the
        // name the id the value holds, so the two agree.
        let root = Scratch::for_test("extract", "agreeing-forms");
        if !xattr::holds_acls(&root) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        let caller = rustix::process::geteuid().as_raw();
        let mut tar = Tar::new();
        tar.dir("etc", 0o755)
            .file("etc/passwd", 0o644, b"admin:x:0:0::/root:/bin/sh\n");
        for (name, named) in [("by-name", "admin"), ("by-id", "0")] {
            let text = format!("user::rw-\nuser:{named}:rw-\ngroup::---\nmask::rw-\nother::---\n");
            pax(
                &mut tar,
                &[
                    pax_record(b"SCHILY.xattr.system.posix_acl_access", masked(0)),
                    pax_record(b"SCHILY.acl.access", text.as_bytes()),
                ]
                .concat(),
            );
            tar.file(name, 0o660, b"x");
        }
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");
        for name in ["by-name", "by-id"] {
            assert_eq!(
                xattr::get(&root.join(name), "system.posix_acl_access"),
                Some(masked(caller)),
                "{name}",
            );
        }
    }

    #[test]
    fn a_lists_two_forms_that_do_not_state_one_list_refuse_their_entry() {
        let value = pax_record(b"SCHILY.xattr.system.posix_acl_access", masked(0));
        let both = |text: &[u8]| [value.clone(), pax_record(b"SCHILY.acl.access", text)].concat();
        // GNU tar and bsdtar would give user 4242 the access the value gives
        // root.
        let reason = refusal(
            "differing-forms",
            &both(b"user::rw-\nuser:4242:rw-\ngroup::---\nmask::rw-\nother::---\n"),
        );
        assert!(reason.contains("another as text"), "{reason}");
        // An empty text states no list, where the value states one.
        let reason = refusal("empty-text-beside-a-value", &both(b""));
        assert!(reason.contains("another as text"), "{reason}");
        // Text that does not read, where GNU tar applies no list.
        let reason = refusal("unreadable-text-beside-a-value", &both(b"not a list"));
        assert!(
            reason.contains("text of the access control list"),
            "{reason}"
        );
        // Text naming someone the root has no account for, where GNU tar
        // applies no list.
        let reason = refusal(
            "unanswered-text-beside-a-value",
            &both(b"user::rw-\nuser:stranger:rw-\ngroup::---\nmask::rw-\nother::---\n"),
        );
        assert!(reason.contains("no account"), "{reason}");
        assert!(reason.contains("stranger"), "{reason}");
    }

    #[test]
    fn a_lists_text_longer_than_an_attribute_holds_refuses_its_entry() {
        // The four entries naming no one, and `named` users by id, which need
        // no account.
        let text = |named: u32| {
            let mut text = b"user::rw-\ngroup::r--\nmask::r--\nother::---\n".to_vec();
            for id in 1..=named {
                text.extend_from_slice(format!("user:{id}:r--\n").as_bytes());
            }
            pax_record(b"SCHILY.acl.access", &text)
        };
        let reason = refusal("text-too-long", &text(8188));
        assert!(
            reason.contains("its text gives has 8192 entries, more than the 8191"),
            "{reason}"
        );
        // One fewer is the longest list a value holds, and is not refused for
        // its length: the filesystem has the last word on it.
        let mut tar = Tar::new();
        pax(&mut tar, &text(8187));
        tar.file("file", 0o640, b"x");
        let outcome = extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &Scratch::for_test("extract", "text-longest"),
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        );
        if let Err(ProvisionError::EntryRefused { reason, .. }) = &outcome {
            panic!("the longest list is refused: {reason}");
        }
    }

    #[test]
    fn a_lists_text_libacl_reads_otherwise_refuses_its_entry() {
        let access = |text: &[u8]| pax_record(b"SCHILY.acl.access", text);
        // Alone, text that is not a list refuses its entry as a value does.
        let reason = refusal("incomplete-text", &access(b"user::rw-,group::r--"));
        assert!(reason.contains("everyone else"), "{reason}");
        // libacl reads `010` as group 8, and a comment followed by nothing
        // but a line end refuses the text.
        for (test, text) in [
            (
                "leading-zero",
                &b"user::rw-\ngroup::r--\ngroup:010:r--\nmask::r--\nother::---\n"[..],
            ),
            (
                "trailing-comment",
                b"user::rw-\ngroup::r--\nother::--- #c\n",
            ),
            ("blank-text", b"\n"),
        ] {
            let reason = refusal(test, &access(text));
            assert!(
                reason.contains("text of the access control list"),
                "{test}: {reason}"
            );
        }
    }
}

// A layered extraction is what the Debian, Alpine and Gentoo layers stage an
// increment with, and `Extraction::over` exists only where one of them does.
#[cfg(all(test, any(feature = "debian", feature = "alpine", feature = "gentoo")))]
mod layered_tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::Path;

    use ferroday_cage_testkit::tar::Tar;
    use ferroday_cage_testkit::xattr::{self, NO_ID};

    use super::{Extraction, Placement, TarReader};
    use crate::scratch::Scratch;

    /// Extracts `archive` into `upper` as an overlay upper over `base`,
    /// returning every path the hook was shown.
    fn extract_over(
        upper: &Path,
        base: &Path,
        archive: &[u8],
    ) -> Result<Vec<String>, crate::provision::ProvisionError> {
        let mut seen = Vec::new();
        let mut extraction = Extraction::new(upper)?.over(Some(base))?;
        extraction.extract(
            &mut TarReader::in_memory(archive),
            &mut |_, components| {
                seen.push(String::from_utf8(components.join(&b'/')).unwrap());
                Ok(Placement::Write)
            },
            &mut || false,
        )?;
        extraction.finalize(upper)?;
        Ok(seen)
    }

    /// A merged-usr base, as a Gentoo stage3 lays it out: `lib64` and `sbin`
    /// are links into `usr`, and `usr/sbin` is a link beside `usr/bin`.
    fn merged_usr_base(scratch: &Scratch) -> std::path::PathBuf {
        let base = scratch.join("base");
        fs::create_dir_all(base.join("usr/lib64")).unwrap();
        fs::create_dir_all(base.join("usr/bin")).unwrap();
        fs::write(base.join("usr/lib64/ld-linux-x86-64.so.2"), b"loader").unwrap();
        fs::write(base.join("usr/bin/sh"), b"shell").unwrap();
        symlink("usr/lib64", base.join("lib64")).unwrap();
        symlink("usr/bin", base.join("sbin")).unwrap();
        symlink("bin", base.join("usr/sbin")).unwrap();
        fs::set_permissions(base.join("usr/lib64"), fs::Permissions::from_mode(0o750)).unwrap();
        base
    }

    /// The paths under `dir`, recursively, without following a link.
    fn listing(dir: &Path) -> Vec<String> {
        let mut found = Vec::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(at) = pending.pop() {
            for entry in fs::read_dir(&at).unwrap() {
                let path = entry.unwrap().path();
                found.push(path.strip_prefix(dir).unwrap().display().to_string());
                if fs::symlink_metadata(&path).unwrap().is_dir() {
                    pending.push(path);
                }
            }
        }
        found.sort();
        found
    }

    #[test]
    fn a_lists_names_are_the_accounts_of_the_trees_the_extraction_holds() {
        // The trees are opened once and everything is written and read through
        // what was opened. A path that names another directory by the time an
        // entry's list names an account answers nothing about the root.
        use ferroday_cage_testkit::tar::pax_record;

        for swapped in ["upper", "base"] {
            let scratch = Scratch::for_test("layered", "held-accounts");
            if !xattr::holds_acls(&scratch) {
                ferroday_cage_testkit::require::FILESYSTEM
                    .skip("this filesystem holds no POSIX access control lists");
                return;
            }
            let (upper, base) = (scratch.join("upper"), scratch.join("base"));
            for tree in [&upper, &base] {
                fs::create_dir_all(tree.join("etc")).unwrap();
            }
            fs::write(
                scratch.join(swapped).join("etc/passwd"),
                b"admin:x:0:0::/root:/bin/sh\n",
            )
            .unwrap();
            let text: &[u8] = b"user::rw-\nuser:admin:rw-\ngroup::---\nmask::rw-\nother::---\n";
            let value = xattr::acl(&[
                (0x01, 6, NO_ID),
                (0x02, 6, 0),
                (0x04, 0, NO_ID),
                (0x10, 6, NO_ID),
                (0x20, 0, NO_ID),
            ]);
            let records = [
                pax_record(b"SCHILY.xattr.system.posix_acl_access", value),
                pax_record(b"SCHILY.acl.access", text),
            ]
            .concat();
            let mut tar = Tar::new();
            tar.header(b"pax", b'x', 0o644, records.len() as u64, 0, b"")
                .body(&records);
            tar.file("named", 0o660, b"x");

            let mut extraction = Extraction::new(&upper).unwrap().over(Some(&base)).unwrap();
            let aside = scratch.join("aside");
            fs::rename(scratch.join(swapped), &aside).unwrap();
            fs::create_dir(scratch.join(swapped)).unwrap();
            extraction
                .extract(
                    &mut TarReader::in_memory(&tar.finish()[..]),
                    &mut |_, _| Ok(Placement::Write),
                    &mut || false,
                )
                .unwrap_or_else(|err| panic!("{swapped}: {err}"));
            extraction
                .finalize(&upper)
                .unwrap_or_else(|err| panic!("{swapped}: {err}"));
        }
    }

    #[test]
    fn an_increment_lands_through_the_bases_merged_usr_links() {
        // The binhost's lvm2 ships `lib64/libdevmapper.so.1.02` and
        // `sbin/dmsetup`. In a bare upper those become real directories, and
        // the overlay shows a real directory over the base's link, so the
        // merged `/lib64` would hold libdevmapper and lose the loader.
        let scratch = Scratch::for_test("extract-layered", "merged-usr");
        let base = merged_usr_base(&scratch);
        let before = listing(&base);
        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();

        let mut tar = Tar::new();
        tar.dir("lib64/", 0o755)
            .file("lib64/libdevmapper.so.1.02", 0o755, b"library")
            .symlink("lib64/libdevmapper.so", "libdevmapper.so.1.02")
            .dir("sbin/", 0o755)
            .file("sbin/dmsetup", 0o755, b"tool")
            .file("usr/sbin/lvm", 0o755, b"lvm");
        let seen = extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

        // Each entry landed where the base's links point, inside the upper.
        assert_eq!(
            fs::read(upper.join("usr/lib64/libdevmapper.so.1.02")).unwrap(),
            b"library"
        );
        assert_eq!(
            fs::read_link(upper.join("usr/lib64/libdevmapper.so")).unwrap(),
            Path::new("libdevmapper.so.1.02"),
        );
        assert_eq!(fs::read(upper.join("usr/bin/dmsetup")).unwrap(), b"tool");
        assert_eq!(fs::read(upper.join("usr/bin/lvm")).unwrap(), b"lvm");
        // The links the walk passed through are the upper's now too, as the
        // base spells them, so the merged view keeps them links.
        for (link, target) in [
            ("lib64", "usr/lib64"),
            ("sbin", "usr/bin"),
            ("usr/sbin", "bin"),
        ] {
            assert_eq!(
                fs::read_link(upper.join(link)).unwrap(),
                Path::new(target),
                "{link}",
            );
        }
        // A directory carried up from the base keeps the base's mode.
        assert_eq!(
            fs::metadata(upper.join("usr/lib64")).unwrap().mode() & 0o7777,
            0o750,
        );
        // What a package database records is the archive's own path.
        assert_eq!(
            seen,
            [
                "lib64",
                "lib64/libdevmapper.so.1.02",
                "lib64/libdevmapper.so",
                "sbin",
                "sbin/dmsetup",
                "usr/sbin/lvm",
            ],
        );
        // And the base was only read.
        assert_eq!(listing(&base), before);
    }

    #[test]
    fn a_link_the_increment_ships_over_the_bases_own_is_the_increments() {
        // The increment's own entry supersedes the base's at the name, and
        // what it ships beneath resolves through the increment's link.
        let scratch = Scratch::for_test("extract-layered", "own-link");
        let base = merged_usr_base(&scratch);
        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();

        let mut tar = Tar::new();
        tar.symlink("lib64", "usr/lib64")
            .file("lib64/libz.so.1", 0o755, b"zlib");
        extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

        assert_eq!(
            fs::read_link(upper.join("lib64")).unwrap(),
            Path::new("usr/lib64")
        );
        assert_eq!(
            fs::read(upper.join("usr/lib64/libz.so.1")).unwrap(),
            b"zlib"
        );
    }

    #[test]
    fn an_absolute_link_of_the_bases_resolves_inside_the_root() {
        // Debian's base-files ships `var/run -> /run`, and an Alpine root
        // carries `etc/ssl1.1/certs -> /etc/ssl/certs`. Inside the finished
        // sandbox each names the root's own directory, and that is where an
        // entry beneath one lands: in the upper's `run`, with the base's link
        // copied up beside it.
        let scratch = Scratch::for_test("extract-layered", "absolute");
        let base = scratch.join("base");
        fs::create_dir_all(base.join("run")).unwrap();
        fs::create_dir_all(base.join("var")).unwrap();
        symlink("/run", base.join("var/run")).unwrap();
        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();

        let mut tar = Tar::new();
        tar.dir("var/run/", 0o755)
            .file("var/run/daemon/pid", 0o644, b"1\n");
        let seen = extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

        assert_eq!(fs::read(upper.join("run/daemon/pid")).unwrap(), b"1\n");
        assert_eq!(
            fs::read_link(upper.join("var/run")).unwrap(),
            Path::new("/run"),
            "the base's link stays a link in the merged view",
        );
        assert_eq!(seen, ["var/run", "var/run/daemon/pid"]);
        assert!(!base.join("run/daemon").exists(), "the base is only read");
    }

    #[test]
    fn a_base_link_naming_a_host_path_is_never_followed_out() {
        // A link naming a path outside the tree, absolutely or by climbing,
        // names the root's own path of that name. Where the root holds nothing
        // there the link dangles, and an entry beneath it is refused as one
        // beneath any dangling link is; nothing is written outside.
        let scratch = Scratch::for_test("extract-layered", "host-path");
        let base = scratch.join("base");
        let outside = scratch.join("outside");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, base.join("absolute")).unwrap();
        symlink("../outside", base.join("climbing")).unwrap();

        for name in ["absolute", "climbing"] {
            let upper = scratch.join(format!("upper-{name}"));
            fs::create_dir(&upper).unwrap();
            let mut tar = Tar::new();
            tar.file(&format!("{name}/payload"), 0o644, b"x");
            let err = extract_over(&upper, &base, &tar.finish())
                .expect_err("an entry beneath a dangling link is refused");
            assert!(
                matches!(err, crate::provision::ProvisionError::EntryRefused { .. }),
                "{name}: {err:?}",
            );
        }
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    #[test]
    fn an_entry_that_is_not_a_directory_cannot_replace_one_of_the_bases() {
        // The base is never written, so its directory cannot be removed to make
        // room; a file over it would hide the base's whole directory instead.
        let scratch = Scratch::for_test("extract-layered", "file-over-dir");
        let base = scratch.join("base");
        fs::create_dir_all(base.join("etc/conf.d")).unwrap();
        fs::write(base.join("etc/conf.d/net"), b"base").unwrap();
        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();

        let mut tar = Tar::new();
        tar.file("etc/conf.d", 0o644, b"a file");
        let err = extract_over(&upper, &base, &tar.finish())
            .expect_err("the base's directory is not superseded");
        assert!(
            matches!(err, crate::provision::ProvisionError::EntryRefused { .. }),
            "{err:?}",
        );
    }

    /// Whether this filesystem holds the `user.` attributes an overlay upper
    /// needs, so the opaque cases can run; a skip says so.
    fn holds_user_xattrs(dir: &Path) -> bool {
        ferroday_cage_testkit::require::OVERLAY.holds(
            xattr::holds_user_attributes(dir),
            "this filesystem holds no user. attributes",
        )
    }

    /// The opaque marker on `dir`, if any.
    fn opaque(dir: &Path) -> bool {
        let opened = fs::File::open(dir).unwrap();
        let mut value = [0u8; 2];
        matches!(
            rustix::fs::fgetxattr(&opened, "user.overlay.opaque", &mut value),
            Ok(1) if value[0] == b'y'
        )
    }

    #[test]
    fn a_hard_link_names_its_target_through_the_bases_links() {
        // The target was written at the directory's own path, and the link to
        // it names it through a link only the base holds.
        let scratch = Scratch::for_test("extract-layered", "hard-link-alias");
        let base = merged_usr_base(&scratch);
        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();
        let mut tar = Tar::new();
        tar.file("usr/lib64/libz.so.1", 0o755, b"library")
            .hardlink("usr/lib64/libz.so", "lib64/libz.so.1")
            .file("usr/bin/unzip", 0o755, b"binary")
            .hardlink("usr/bin/zipinfo", "usr/sbin/unzip");
        extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");
        for (one, other) in [
            ("usr/lib64/libz.so.1", "usr/lib64/libz.so"),
            ("usr/bin/unzip", "usr/bin/zipinfo"),
        ] {
            let inode = |path: &str| fs::symlink_metadata(upper.join(path)).unwrap().ino();
            assert_eq!(inode(one), inode(other), "{one}");
        }
        assert_eq!(
            fs::read_link(upper.join("lib64")).unwrap(),
            Path::new("usr/lib64"),
        );
    }

    #[test]
    fn a_marker_on_a_directory_its_owner_cannot_read_decides_too() {
        // The overlay reads the marker as the sandbox's root, whom the mode
        // does not deny, so a directory a script made over one of the base's
        // starts empty whatever mode the script gave it.
        if !ferroday_cage_testkit::require::not_root(
            "the test needs a caller other than root, whom a directory's mode does not bind",
        ) {
            return;
        }
        let scratch = Scratch::for_test("extract-layered", "unreadable-marker");
        if !holds_user_xattrs(&scratch) {
            return;
        }
        for (name, marked) in [("marked", true), ("unmarked", false)] {
            let base = scratch.join(name).join("base");
            let upper = scratch.join(name).join("upper");
            for dir in ["srv/data", "opt", "etc"] {
                fs::create_dir_all(base.join(dir)).unwrap();
            }
            symlink("/etc", base.join("srv/conf")).unwrap();
            for dir in ["srv", "opt"] {
                let dir = upper.join(dir);
                fs::create_dir_all(&dir).unwrap();
                if marked {
                    rustix::fs::fsetxattr(
                        fs::File::open(&dir).unwrap(),
                        "user.overlay.opaque",
                        b"y",
                        rustix::fs::XattrFlags::empty(),
                    )
                    .unwrap();
                }
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o311)).unwrap();
            }

            let mut tar = Tar::new();
            tar.file("srv/data/new", 0o644, b"new")
                .file("srv/conf/new", 0o644, b"new");
            let extracted = extract_over(&upper, &base, &tar.finish());
            let mode = |dir: &str| {
                let stat = fs::symlink_metadata(upper.join(dir)).unwrap();
                stat.permissions().mode() & 0o7777
            };
            extracted.unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(
                mode("srv"),
                0o311,
                "{name}: the mode is the directory's own"
            );
            let conf = fs::symlink_metadata(upper.join("srv/conf")).unwrap();
            assert_eq!(
                conf.is_symlink(),
                !marked,
                "{name}: the base's link is carried only where it shows",
            );
            assert_eq!(
                upper.join("etc/new").exists(),
                !marked,
                "{name}: and followed only there",
            );

            // An entry that is not a directory replaces the marked one, which
            // hides the base's, and is refused over the base's own.
            let mut tar = Tar::new();
            tar.file("opt", 0o644, b"a file");
            let replaced = extract_over(&upper, &base, &tar.finish());
            match replaced {
                Ok(_) => assert!(marked, "{name}"),
                Err(crate::provision::ProvisionError::EntryRefused { .. }) => {
                    assert!(!marked, "{name}");
                    assert_eq!(mode("opt"), 0o311);
                }
                Err(err) => panic!("{name}: {err:?}"),
            }
        }
    }

    #[test]
    fn the_overlays_own_markers_decide_what_the_base_shows() {
        let scratch = Scratch::for_test("extract-layered", "markers");
        if !holds_user_xattrs(&scratch) {
            return;
        }
        let base = scratch.join("base");
        let upper = scratch.join("upper");
        fs::create_dir_all(base.join("usr/share/doc/base-files")).unwrap();
        fs::create_dir_all(base.join("opt/vendor")).unwrap();
        symlink("vendor", base.join("opt/current")).unwrap();
        fs::create_dir_all(upper.join("usr/share")).unwrap();
        fs::create_dir_all(upper.join("opt")).unwrap();

        // A whiteout in the upper is a deletion the merged view shows: the
        // directory a later entry needs there starts empty, so it is marked
        // opaque rather than merged with the base's again.
        if !ferroday_cage_testkit::overlay::whiteout(&upper.join("usr/share/doc")) {
            return;
        }
        // An opaque directory hides the base beneath it, links included.
        rustix::fs::fsetxattr(
            fs::File::open(upper.join("opt")).unwrap(),
            "user.overlay.opaque",
            b"y",
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        // A whiteout in the base is nothing at all.
        if !ferroday_cage_testkit::overlay::whiteout(&base.join("srv")) {
            return;
        }

        let mut tar = Tar::new();
        tar.file("usr/share/doc/fresh/README", 0o644, b"new")
            .file("opt/current/tool", 0o755, b"tool")
            .file("srv/www/index", 0o644, b"index");
        extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

        let doc = upper.join("usr/share/doc");
        assert!(fs::symlink_metadata(&doc).unwrap().is_dir());
        assert!(opaque(&doc), "the replaced whiteout starts empty");
        assert_eq!(fs::read(doc.join("fresh/README")).unwrap(), b"new");

        let current = upper.join("opt/current");
        assert!(
            fs::symlink_metadata(&current).unwrap().is_dir(),
            "the base's link beneath an opaque directory is not shown, so not copied",
        );
        assert!(!upper.join("opt/vendor").exists());

        assert!(fs::symlink_metadata(upper.join("srv")).unwrap().is_dir());
        assert_eq!(fs::read(upper.join("srv/www/index")).unwrap(), b"index");
    }

    #[test]
    fn the_merged_view_keeps_the_bases_links_and_shows_the_increment_through_them() {
        // The proof the kernel gives: the base and the upper mounted as the
        // overlay a build sandbox is rooted on.
        let Some(fixture) = ferroday_cage_testkit::fixture::fixture_rootfs(|tarball, root| {
            crate::provision::ensure(root, &mut crate::provision::Tarball::new(tarball))
        }) else {
            return;
        };
        let scratch = Scratch::for_test("extract-layered", "merged-view");
        if !ferroday_cage_testkit::require::overlay(&scratch) {
            return;
        }
        // The pinned minirootfs, made merged-usr where a stage3 is: `lib64`
        // into `usr/lib64`, and `sbin`'s contents moved into `usr/bin` with
        // `sbin` a link to it.
        let base = scratch.join("base");
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .arg(fixture)
            .arg(&base)
            .status()
            .expect("cp runs");
        assert!(copied.success());
        fs::create_dir(base.join("usr/lib64")).unwrap();
        fs::write(base.join("usr/lib64/marker"), b"the base's own\n").unwrap();
        symlink("usr/lib64", base.join("lib64")).unwrap();
        for entry in fs::read_dir(base.join("sbin")).unwrap() {
            let entry = entry.unwrap();
            let moved = base.join("usr/bin").join(entry.file_name());
            if fs::symlink_metadata(&moved).is_err() {
                fs::rename(entry.path(), moved).unwrap();
            }
        }
        crate::provision::remove_tree(&base.join("sbin"), &crate::IdentityMap::Single, None)
            .expect("the copied sbin is removable");
        symlink("usr/bin", base.join("sbin")).unwrap();

        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();
        let mut tar = Tar::new();
        tar.dir("lib64/", 0o755)
            .file("lib64/libdevmapper.so.1.02", 0o644, b"library\n")
            .dir("sbin/", 0o755)
            .file("sbin/dmsetup", 0o755, b"#!/bin/sh\necho dmsetup\n");
        extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

        let output = crate::Cage::builder()
            .overlay_rootfs(&base, &upper)
            .command("/bin/sh")
            .args([
                "-c",
                "test -L /lib64 && test \"$(readlink /lib64)\" = usr/lib64 \
                 && test -L /sbin && test \"$(readlink /sbin)\" = usr/bin \
                 && cat /lib64/marker /usr/lib64/libdevmapper.so.1.02 \
                 && test -x /sbin/apk && /sbin/dmsetup",
            ])
            .build()
            .expect("the sandbox configuration is valid")
            .output()
            .expect("the sandbox runs");
        assert!(
            output.status.success(),
            "the merged view: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "the base's own\nlibrary\ndmsetup\n",
        );
    }

    /// A POSIX access control list granting the named user `named` and the
    /// directory's own owner, group, and others, in the kernel's extended
    /// attribute encoding: a version, then each entry's tag, permissions, and
    /// id, sorted by tag.
    fn acl(named: u32) -> Vec<u8> {
        xattr::acl(&[
            (0x01, 7, NO_ID),
            (0x02, 5, named),
            (0x04, 5, NO_ID),
            (0x10, 7, NO_ID),
            (0x20, 5, NO_ID),
        ])
    }

    #[test]
    fn a_carried_directory_keeps_the_bases_extended_attributes() {
        // The overlay's own copy-up keeps a directory's attributes, its access
        // control lists among them, and an increment written beneath a base
        // directory must leave the merged view showing what the overlay would.
        // What the host assigns rather than the tree carries stays behind.
        let scratch = Scratch::for_test("extract-layered", "xattrs");
        if !holds_user_xattrs(&scratch) {
            return;
        }
        let base = scratch.join("base");
        let mail = base.join("var/mail");
        fs::create_dir_all(&mail).unwrap();
        // A directory beneath a default list, created before the default was
        // set, so it carries none of its own.
        fs::create_dir_all(base.join("var/log/journal")).unwrap();
        if !xattr::set(&mail, xattr::ACCESS_ACL, &acl(4242)) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        assert!(xattr::set(&mail, xattr::DEFAULT_ACL, &acl(4243)));
        assert!(xattr::set(&mail, "user.mime_type", b"text/plain"));
        assert!(xattr::set(&mail, "user.overlay.redirect", b"elsewhere"));
        assert!(xattr::set(
            &base.join("var/log"),
            xattr::DEFAULT_ACL,
            &acl(4244)
        ));

        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();
        let mut tar = Tar::new();
        tar.file("var/mail/note", 0o644, b"a note\n").file(
            "var/log/journal/entry",
            0o644,
            b"an entry\n",
        );
        extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");

        let carried = upper.join("var/mail");
        for name in [
            "system.posix_acl_access",
            "system.posix_acl_default",
            "user.mime_type",
        ] {
            assert_eq!(
                xattr::get(&carried, name),
                xattr::get(&mail, name),
                "{name} is carried up as the base holds it",
            );
        }
        assert_eq!(
            xattr::get(&carried, "user.overlay.redirect"),
            None,
            "the overlay's own bookkeeping stays with the base",
        );
        // The upper's `var/log` holds the base's default, so a directory made
        // beneath it inherits one. The base's own `journal` carries none, and
        // neither does its copy.
        let journal = upper.join("var/log/journal");
        assert_eq!(
            xattr::get(&upper.join("var/log"), "system.posix_acl_default"),
            Some(acl(4244))
        );
        for name in ["system.posix_acl_access", "system.posix_acl_default"] {
            assert_eq!(
                xattr::get(&journal, name),
                None,
                "{name} was not the base's"
            );
        }
    }

    #[test]
    fn a_carried_access_control_list_that_denies_its_owner_writing_still_takes_the_increment() {
        // An access control list's owner entry is the owner's mode. Carried up
        // as the base holds it, a list whose owner entry is `r-x` refuses the
        // calling user the entry the carry was made for; it is the base's again
        // once the increment is written.
        if !ferroday_cage_testkit::require::not_root(
            "the test needs a caller other than root, whom a directory's mode does not bind",
        ) {
            return;
        }
        let scratch = Scratch::for_test("extract-layered", "acl-owner-read-only");
        let base = scratch.join("base");
        let shared = base.join("srv/shared");
        fs::create_dir_all(&shared).unwrap();
        // user::r-x, user:4242:rwx, group::r-x, mask::rwx, other::r-x.
        let list = xattr::acl(&[
            (0x01, 5, NO_ID),
            (0x02, 7, 4242),
            (0x04, 5, NO_ID),
            (0x10, 7, NO_ID),
            (0x20, 5, NO_ID),
        ]);
        if !xattr::set(&shared, xattr::ACCESS_ACL, &list) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();
        let mut tar = Tar::new();
        tar.file("srv/shared/note", 0o644, b"a note\n");
        let extracted = extract_over(&upper, &base, &tar.finish());
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        extracted.expect("the increment extracts beneath the carried directory");

        let carried = upper.join("srv/shared");
        assert_eq!(fs::read(carried.join("note")).unwrap(), b"a note\n");
        assert_eq!(
            xattr::get(&carried, "system.posix_acl_access"),
            Some(list),
            "the carried directory's list is the base's",
        );
        fs::set_permissions(&carried, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn a_base_directorys_file_capability_is_left_behind_by_the_carry() {
        // A sandbox, root in its namespace, can give a directory it owns a file
        // capability, which lands rooted at the namespace's root. The calling
        // user carrying that directory up is outside the namespace and cannot
        // set it, and on a directory it grants nothing.
        use crate::IdentityMap;
        use crate::mechanism::{COPY_DIR, COPY_END, COPY_LEAVE, start_copy_in};
        use crate::provision::identity::compose_child_map;
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let scratch = Scratch::for_test("extract-layered", "capability");
        let base = scratch.join("base");
        fs::create_dir(&base).unwrap();

        // `d`, owned by the namespace's root, with a revision 2 capability
        // granting `CAP_NET_RAW`, which the kernel restates rooted at the
        // caller.
        let capability = [
            1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let name = b"security.capability";
        let mut frames = vec![COPY_DIR];
        frames.extend_from_slice(&1u16.to_le_bytes());
        frames.push(b'd');
        frames.extend_from_slice(&0o755u32.to_le_bytes());
        frames.extend_from_slice(&0u32.to_le_bytes());
        frames.extend_from_slice(&0u32.to_le_bytes());
        frames.extend_from_slice(&0i64.to_le_bytes());
        frames.push(COPY_LEAVE);
        frames.extend_from_slice(&1u16.to_le_bytes());
        frames.extend_from_slice(&(name.len() as u16).to_le_bytes());
        frames.extend_from_slice(name);
        frames.extend_from_slice(&(capability.len() as u32).to_le_bytes());
        frames.extend_from_slice(&capability);
        frames.push(COPY_END);
        let map = compose_child_map(&IdentityMap::Single, None).expect("the single map");
        let base_c = CString::new(base.as_os_str().as_bytes()).unwrap();
        let child = start_copy_in(&base_c, map.child_map()).expect("the child starts");
        crate::mechanism::frame::write_full(child.stream(), &frames).expect("the frames are sent");
        child
            .finish()
            .expect("the child gives the directory a capability");
        assert!(
            xattr::get(&base.join("d"), "security.capability").is_some(),
            "the base's directory holds a capability",
        );

        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();
        let mut tar = Tar::new();
        tar.file("d/note", 0o644, b"a note\n");
        extract_over(&upper, &base, &tar.finish()).expect("the increment extracts");
        assert_eq!(fs::read(upper.join("d/note")).unwrap(), b"a note\n");
        assert_eq!(xattr::get(&upper.join("d"), "security.capability"), None);
    }

    /// The proof that matters for ownership: a base whose directory a range map
    /// chowned to a group of its own and whose link to it to a user, an
    /// increment extracted beneath both, and the merged view a build sandbox is
    /// rooted on.
    #[cfg(all(feature = "subid", any(feature = "debian", feature = "alpine")))]
    #[test]
    fn a_carried_entry_keeps_the_bases_owner_and_group_under_a_range_map() {
        use super::overlay_tree;
        use crate::IdentityMap;
        use crate::provision::identity::Ownership;
        use crate::provision::rooted::Rooted;

        let Some(fixture) = ferroday_cage_testkit::fixture::fixture_rootfs(|tarball, root| {
            crate::provision::ensure(root, &mut crate::provision::Tarball::new(tarball))
        }) else {
            return;
        };
        if !ferroday_cage_testkit::require::range_map() {
            return;
        }
        let scratch = Scratch::for_test("extract-layered", "owner");
        if !ferroday_cage_testkit::require::overlay(&scratch) {
            return;
        }
        let base = scratch.join("base");
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .arg(fixture)
            .arg(&base)
            .status()
            .expect("cp runs");
        assert!(copied.success());
        fs::create_dir_all(base.join("var/mail")).unwrap();
        symlink("mail", base.join("var/post")).unwrap();
        // `root:mail 2775`, as Debian ships `/var/mail`. Only the map can name
        // the group, and only root of it can keep the set-group-ID bit on it.
        // The link to it is another owner's altogether.
        let chowned = crate::Cage::builder()
            .rootfs(fixture)
            .bind(&base, "/work")
            .command("/bin/sh")
            .args([
                "-c",
                "chown 0:8 /work/var/mail && chmod 2775 /work/var/mail \
                 && chown -h 8:8 /work/var/post",
            ])
            .identity_map(IdentityMap::Subordinate)
            .build()
            .expect("the sandbox configuration is valid")
            .run()
            .expect("the sandbox runs");
        assert!(chowned.success(), "the base's directory is chowned");
        let held = fs::metadata(base.join("var/mail")).unwrap();
        assert_ne!(
            held.gid(),
            rustix::process::getegid().as_raw(),
            "the base holds the directory at a group the caller is not",
        );
        let ownership = Ownership::new(&IdentityMap::Subordinate, None);
        let owner_of = |path: &Path| {
            let meta = fs::metadata(path).unwrap();
            (meta.uid(), meta.gid(), meta.mode() & 0o7777)
        };
        let expected = (held.uid(), held.gid(), 0o2775);
        let link_owner = |tree: &Path| {
            let meta = fs::symlink_metadata(tree.join("var/post")).unwrap();
            assert!(meta.is_symlink());
            (meta.uid(), meta.gid())
        };
        let held_link = link_owner(&base);
        assert_ne!(
            held_link.0,
            rustix::process::geteuid().as_raw(),
            "the base holds the link at a user the caller is not",
        );

        // Each way the host side carries a directory up: an extraction, a
        // contained write, and a caller's overlay laid into the upper.
        let upper = scratch.join("upper");
        fs::create_dir(&upper).unwrap();
        let mut tar = Tar::new();
        tar.file("var/mail/note", 0o644, b"a note\n").file(
            "var/post/linked",
            0o644,
            b"through the link\n",
        );
        let mut extraction = Extraction::new(&upper)
            .unwrap()
            .over(Some(&base))
            .unwrap()
            .owned_through(ownership.clone());
        extraction
            .extract(
                &mut TarReader::in_memory(&tar.finish()[..]),
                &mut |_, _| Ok(Placement::Write),
                &mut || false,
            )
            .unwrap();
        extraction
            .finalize(&upper)
            .expect("the extraction finishes");
        assert_eq!(owner_of(&upper.join("var/mail")), expected, "extracted");
        assert_eq!(link_owner(&upper), held_link, "extracted");

        let written = scratch.join("written");
        fs::create_dir(&written).unwrap();
        let below = Rooted::open(&base).unwrap();
        Rooted::open(&written)
            .unwrap()
            .over(Some(&below))
            .unwrap()
            .owned_through(ownership.clone())
            .write("var/post/note", b"a note\n")
            .expect("the write lands");
        assert_eq!(owner_of(&written.join("var/mail")), expected, "written");
        assert_eq!(link_owner(&written), held_link, "written");

        let laid = scratch.join("laid");
        fs::create_dir(&laid).unwrap();
        let source = scratch.join("source");
        fs::create_dir_all(source.join("var/post")).unwrap();
        fs::write(source.join("var/post/note"), b"a note\n").unwrap();
        overlay_tree(&laid, &source, Some((&base, &ownership))).expect("the overlay lays in");
        assert_eq!(owner_of(&laid.join("var/mail")), expected, "laid in");
        assert_eq!(link_owner(&laid), held_link, "laid in");

        // The merged view, as the kernel shows it to a sandbox rooted on it.
        let output = crate::Cage::builder()
            .overlay_rootfs(&base, &upper)
            .command("/bin/sh")
            .args([
                "-c",
                "stat -c '%u:%g %a' /var/mail && stat -c '%u:%g' /var/post",
            ])
            .identity_map(IdentityMap::Subordinate)
            .build()
            .expect("the sandbox configuration is valid")
            .output()
            .expect("the sandbox runs");
        assert_eq!(String::from_utf8_lossy(&output.stdout), "0:8 2775\n8:8\n");

        // The single-identity map has no group but the caller's, so there the
        // directory is carried at the caller's own.
        let single = scratch.join("single");
        fs::create_dir(&single).unwrap();
        extract_over(&single, &base, &tar.finish()).expect("the increment extracts");
        assert_eq!(
            fs::metadata(single.join("var/mail")).unwrap().gid(),
            rustix::process::getegid().as_raw(),
        );
    }
}
