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
//! control lists are applied ([`lists`]), since a mode laid down without
//! its list can give the owning group more than the list did; no other
//! attribute is.
//!
//! A layered build extracts into an overlay upper over a base it never
//! writes, and [`Extraction::over`] names that base: every entry is then
//! placed as it would be in the mounted overlay, so a directory of the
//! increment's never hides a link of the base's, and a directory of the base's
//! it writes beneath keeps the ownership and attributes the base gives it.
//! [`overlay_tree`] takes the base the same way.

mod deferred;
mod entries;
mod lists;
#[cfg(any(feature = "debian", feature = "alpine"))]
mod overlay;
mod place;

#[cfg(any(feature = "debian", feature = "alpine"))]
pub(crate) use overlay::overlay_tree;

use std::cell::RefCell;
use std::io::Read;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use ferrotape::{Entry, EntryKind};
use rustix::fs::ResolveFlags;

use super::error::ProvisionError;
use super::identity::Ownership;
use super::reown::{Owed, reown};
use super::tar::TarReader;
use deferred::{DeferredDirs, DirMeta, apply_dir_meta, apply_meta_fd};
use entries::{extract_dir, extract_fifo, extract_file, extract_hardlink, extract_symlink};
use lists::{Held, ListIds};
use place::{entry_refused, entry_unsafe, open_root, validate_path};

/// How every path an extraction writes through is resolved: inside the root,
/// with an absolute link re-anchored there, as the root filesystem resolves it
/// once it is in use. `RESOLVE_NO_MAGICLINKS` comes with every resolve
/// [`containment::open_dir`] makes.
///
/// [`containment::open_dir`]: crate::provision::containment::open_dir
const CONTAINMENT: ResolveFlags = ResolveFlags::IN_ROOT;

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
    /// ([`overlay::copy_up`]), and the entry lands where it would in the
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
    ///
    /// [`overlay::copy_up`]: crate::provision::overlay::copy_up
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

// The prefix strip serves the Gentoo layer's image archives, which wrap the
// tree they describe in a directory.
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
    use ferroday_cage_testkit::tar::{Tar, pax_record};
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
