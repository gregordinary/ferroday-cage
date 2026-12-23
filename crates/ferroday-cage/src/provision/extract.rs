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
use super::reach::reach;
use super::reown::{Owed, reown};
use super::tar::TarReader;
use deferred::{DeferredDirs, DirMeta, apply_dir_meta, apply_meta_fd};
use entries::{extract_dir, extract_fifo, extract_file, extract_hardlink, extract_symlink};
pub use lists::ListDisagreement;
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
    /// Write the entry beside the name it states, under that name with this
    /// suffix, for a hook that found something at the name the entry is not to
    /// replace.
    #[cfg_attr(not(feature = "alpine"), allow(dead_code))]
    Beside(&'static [u8]),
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
    /// The directory last made searchable for the hook to look in ([`reach`]),
    /// which an archive's entries mostly share with the one before.
    reached: Option<Vec<Vec<u8>>>,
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
    /// What a member whose mode and access list disagree is given.
    list_disagreement: ListDisagreement,
}

impl Extraction {
    /// Opens `root` for extraction.
    pub(crate) fn new(root: &Path) -> Result<Extraction, ProvisionError> {
        Ok(Extraction {
            root_fd: open_root(root)?,
            lower: None,
            dir_meta: DeferredDirs::default(),
            reached: None,
            root_meta: None,
            root_mode_fixed: false,
            under: None,
            owed: RefCell::new(Vec::new()),
            ownership: Ownership::default(),
            root: root.to_path_buf(),
            list_disagreement: ListDisagreement::default(),
        })
    }

    /// Answers a member whose mode and access list disagree as `answer` says,
    /// where it is refused otherwise.
    pub(crate) fn list_disagreement(mut self, answer: ListDisagreement) -> Extraction {
        self.list_disagreement = answer;
        self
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
    /// Unset, the single-identity map, which is what a provisioner that runs
    /// nothing in a sandbox writes under. Only an extraction [`over`](Self::over) a base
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
        let lists = ListIds::new(&self.ownership, root, lower, self.list_disagreement);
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
            let mut components = validate_path(path, entry.path(), "path")?;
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
                        self.root_meta = Some(DirMeta::of_entry(&entry)?);
                    }
                    continue;
                }
                return Err(entry_refused(entry.path(), "the entry path is empty"));
            }

            // The hook may look at what the tree holds at the entry's name, in a
            // directory an earlier extraction left unsearchable to its owner.
            let within = &components[..components.len() - 1];
            if self.reached.as_deref() != Some(within) {
                reach(tree.root, within, &mut self.dir_meta);
                self.reached = Some(within.to_vec());
            }

            match on_entry(&entry, &components)? {
                Placement::Write => {}
                // Nothing is created and nothing is resolved: the entry's data
                // is read past by `skip_data` at the top of the loop, before the
                // next header, so a skip costs the read and no more.
                Placement::Skip => continue,
                Placement::Beside(suffix) => {
                    let leaf = components.last_mut().expect("the path names an entry");
                    leaf.extend_from_slice(suffix);
                }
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
    /// An extraction over a base that is dropped without this has it applied all
    /// the same, as far as it can be. An error or a cancellation ends one there,
    /// and the upper it wrote may be one its caller keeps, where a directory
    /// carried up from the base and left `0700` would hide the base's own mode,
    /// and a later run would find it there and carry nothing. So has one that
    /// opened a directory the tree held to its owner ([`reach`]), which goes
    /// back to what it was. A whole root an extraction failed in is removed, so
    /// one that did neither is left as it is.
    ///
    /// Last of all, an entry carried up from the base is given the owner and
    /// group the base holds it at, from a child re-entered into the map the root
    /// is owned through ([`reown`]). That waits for every entry, as a mode does:
    /// a directory given to another id could refuse the calling user the
    /// entries still to be written beneath it.
    pub(crate) fn finalize(mut self) -> Result<(), ProvisionError> {
        self.settle()
    }

    /// Gives the tree everything that waited for its entries, once: what
    /// [`finalize`](Self::finalize) and a drop do. Each part is tried whether or
    /// not one before it failed, and the first failure is the answer.
    fn settle(&mut self) -> Result<(), ProvisionError> {
        let held = Held {
            dir: self.root_fd.as_fd(),
            path: &self.root,
        };
        let lower = self.lower.as_ref().map(|(dir, path)| Held {
            dir: dir.as_fd(),
            path,
        });
        let lists = ListIds::new(&self.ownership, held, lower, self.list_disagreement);
        let dirs = apply_dir_meta(
            self.root_fd.as_fd(),
            std::mem::take(&mut self.dir_meta),
            &lists,
        );
        let root = self.root_meta.take().map_or(Ok(()), |meta| {
            apply_meta_fd(self.root_fd.as_fd(), &meta, &lists, &self.root)
        });
        let owned = reown(&self.root, &self.owed.take(), &self.ownership);
        dirs.and(root).and(owned)
    }
}

impl Drop for Extraction {
    /// Settles an extraction over a base, or one that opened a directory the tree
    /// held, that ended before its [`finalize`](Self::finalize).
    fn drop(&mut self) {
        if self.lower.is_some() || self.dir_meta.restores() {
            // Best effort, since whatever ended the extraction is already the
            // answer.
            let _ = self.settle();
        }
    }
}

/// Extracts every entry of `archive` into the directory at `root`, a member
/// whose mode and access list disagree answered as `disagreement` says,
/// reporting each entry through `on_entry` and asking `cancelled` as
/// [`Extraction::extract`] does.
pub(crate) fn extract_archive<R: Read>(
    archive: &mut TarReader<R>,
    root: &Path,
    disagreement: ListDisagreement,
    on_entry: &mut OnEntry<'_>,
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    let mut extraction = Extraction::new(root)?.list_disagreement(disagreement);
    extraction.extract(archive, on_entry, cancelled)?;
    extraction.finalize()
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

// The prefix strip serves an archive that wraps the tree it describes in a
// directory, as a Gentoo binary package's image archive does.
#[cfg(test)]
mod prefix_tests {
    #[cfg(feature = "gentoo")]
    use std::fs;
    #[cfg(feature = "gentoo")]
    use std::os::unix::fs::PermissionsExt;

    #[cfg(feature = "gentoo")]
    use ferroday_cage_testkit::scratch::Scratch;

    use super::strip_prefix;
    #[cfg(feature = "gentoo")]
    use super::{Extraction, Placement, TarReader};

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
        extraction.finalize().expect("the extraction finalizes");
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
            extraction.finalize().expect("the extraction finalizes");

            assert_eq!(
                ferroday_cage_testkit::scratch::mode_of(&*root),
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
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    use ferroday_cage_testkit::scratch::Scratch;
    use ferroday_cage_testkit::tar::Tar;

    use super::{ListDisagreement, Placement, TarReader, extract_archive};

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
            ListDisagreement::Refuse,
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
            ListDisagreement::Refuse,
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

    #[test]
    fn a_named_pipe_takes_its_entrys_time() {
        // The time is set through the descriptor the mode is given through,
        // after the mode, so the pipe ends with the time the entry states.
        let root = Scratch::for_test("extract", "fifo-time");
        let mut tar = Tar::new().stamped(1_234_567_890);
        tar.fifo("pipe", 0o640);
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            ListDisagreement::Refuse,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the pipe extracts");

        let found = std::fs::symlink_metadata(root.join("pipe")).expect("the pipe is laid");
        assert!(found.file_type().is_fifo());
        assert_eq!(found.mtime(), 1_234_567_890);
    }

    #[test]
    fn an_entry_takes_the_fraction_of_a_second_its_time_states() {
        // A pax `mtime` record states a time to the nanosecond, as GNU `tar`
        // writes one, and a file, a directory and a named pipe each keep it.
        use ferroday_cage_testkit::tar::pax_record;

        let root = Scratch::for_test("extract", "fractional-time");
        let mut tar = Tar::new();
        tar.pax(&pax_record("mtime", "1234567890.5"))
            .file("file", 0o644, b"x")
            .pax(&pax_record("mtime", "1234567890.000000007"))
            .dir("dir", 0o755)
            .pax(&pax_record("mtime", "1234567890.25"))
            .fifo("pipe", 0o644);
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            ListDisagreement::Refuse,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");

        for (name, nanos) in [("file", 500_000_000), ("dir", 7), ("pipe", 250_000_000)] {
            let found = std::fs::symlink_metadata(root.join(name)).expect("the entry is laid");
            assert_eq!(
                (found.mtime(), found.mtime_nsec()),
                (1_234_567_890, nanos),
                "{name}",
            );
        }
    }
}

// Where a cancellation is heard.
#[cfg(test)]
mod cancel_tests {
    use ferroday_cage_testkit::scratch::Scratch;
    use ferroday_cage_testkit::tar::Tar;

    use super::{CANCEL_EVERY, ListDisagreement, Placement, TarReader, extract_archive};
    use crate::provision::ProvisionError;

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
            ListDisagreement::Refuse,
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
    use ferroday_cage_testkit::scratch::Scratch;
    use ferroday_cage_testkit::tar::Tar;

    use super::{DATA_BUFFER, ListDisagreement, Placement, TarReader, extract_archive};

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
            ListDisagreement::Refuse,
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
    use ferroday_cage_testkit::scratch::Scratch;
    use ferroday_cage_testkit::scratch::mode_of;
    use ferroday_cage_testkit::tar::Tar;

    use super::{ListDisagreement, Placement, TarReader, extract_archive};

    fn extracted(tar: &Tar, name: &str) -> Scratch {
        let root = Scratch::for_test("extract", name);
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            ListDisagreement::Refuse,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");
        root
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
        assert_eq!(mode_of(root.join("usr/lib/private")), 0o700);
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
            assert_eq!(mode_of(root.join("x/d")), 0o750, "run {run}");
        }
    }

    #[test]
    fn a_directory_entry_takes_the_place_of_a_file_with_its_own_mode() {
        // A file at the name is not a directory, nor a link to one, so the
        // directory entry replaces it, and the directory it makes is given the
        // entry's mode as one made at a free name is.
        let mut tar = Tar::new();
        tar.file("d", 0o644, b"a file in the way")
            .dir("d/", 0o751)
            .file("d/f", 0o644, b"beneath");
        let root = extracted(&tar, "dir-replaces-file");
        assert!(std::fs::symlink_metadata(root.join("d")).unwrap().is_dir());
        assert_eq!(mode_of(root.join("d")), 0o751);
        assert_eq!(std::fs::read(root.join("d/f")).unwrap(), b"beneath");
    }
}

// What a refusal says about an entry whose name is the archive's own text.
#[cfg(test)]
mod naming_tests {
    use ferroday_cage_testkit::hostile;
    use ferroday_cage_testkit::scratch::Scratch;
    use ferroday_cage_testkit::tar::Tar;

    use super::{ListDisagreement, Placement, TarReader, extract_archive};
    use crate::ErrorChain;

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
                ListDisagreement::Refuse,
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
    use super::{ListDisagreement, Placement, ProvisionError, TarReader, extract_archive};
    use ferroday_cage_testkit::scratch::mode_of;
    use ferroday_cage_testkit::tar::{Tar, pax_record};
    use ferrotape::Level;
    use std::path::Path;

    use ferroday_cage_testkit::scratch::Scratch;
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

    #[test]
    fn a_list_whose_mask_the_mode_does_not_show_gives_the_group_its_mask() {
        // A file, a named pipe and a directory are each given their mode
        // first and their list after it, and a list sets the mode's group
        // bits to its mask. So an entry whose mode shows its owning group
        // less than its list's mask ends with the mask as the group's bits.
        // Such an entry's mode and list disagree, which the default refuses;
        // the list wins here, as GNU tar gives it.
        let root = Scratch::for_test("extract", "mask-over-mode");
        if !xattr::holds_acls(&root) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        let mut tar = Tar::new();
        let list = pax_record(b"SCHILY.xattr.system.posix_acl_access", masked(0));
        tar.pax(&list);
        tar.file("file", 0o640, b"listed\n");
        tar.pax(&list);
        tar.fifo("pipe", 0o640);
        tar.pax(&pax_record(
            b"SCHILY.xattr.system.posix_acl_access",
            masked_dir(0),
        ));
        tar.dir("dir", 0o750);
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            ListDisagreement::ListWins,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");

        assert_eq!(mode_of(root.join("file")), 0o660);
        assert_eq!(mode_of(root.join("pipe")), 0o660);
        assert_eq!(mode_of(root.join("dir")), 0o770);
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
        tar.pax(&pax_record(
            b"SCHILY.xattr.system.posix_acl_access",
            masked(0),
        ));
        tar.file("shared", 0o660, b"for root\n");
        tar.pax(&pax_record(
            b"SCHILY.xattr.system.posix_acl_access",
            masked(4242),
        ));
        tar.file("unmapped", 0o4660, b"for someone else\n");
        // A directory's default list waits for the deferred pass, so the file
        // extracted beneath it inherits none.
        tar.pax(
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
            ListDisagreement::Refuse,
            &mut |_, _| Ok(Placement::Write),
            &mut || false,
        )
        .expect("the archive extracts");

        assert_eq!(
            xattr::get(&root.join("shared"), "system.posix_acl_access"),
            Some(masked(caller)),
        );
        assert_eq!(mode_of(root.join("shared")), 0o660);

        assert_eq!(
            xattr::get(&root.join("unmapped"), "system.posix_acl_access"),
            Some(unnamed()),
        );
        assert_eq!(mode_of(root.join("unmapped")), 0o4660);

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
        assert_eq!(mode_of(root.join("dir/inside")), 0o644);
    }

    #[test]
    fn a_list_the_kernel_would_not_store_refuses_its_entry() {
        let root = Scratch::for_test("extract", "malformed-list");
        let mut tar = Tar::new();
        tar.pax(&pax_record(
            b"SCHILY.xattr.system.posix_acl_access",
            b"not a list",
        ));
        tar.file("file", 0o640, b"x");
        let err = extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            ListDisagreement::Refuse,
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
        tar.pax(&pax_record(
            b"SCHILY.xattr.system.posix_acl_access",
            &shuffled,
        ));
        tar.file("file", 0o640, b"x");
        match extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            ListDisagreement::Refuse,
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
        tar.pax(&pax_record(b"SCHILY.acl.access", text("0")));
        tar.file("by-id", 0o660, b"x");
        tar.pax(&pax_record(b"SCHILY.acl.access", text("admin")));
        tar.file("by-name", 0o660, b"x");
        tar.pax(&pax_record(b"SCHILY.acl.access", text("stranger")));
        tar.file("unanswered", 0o4660, b"x");
        // A name GNU tar writes escaped, as libacl writes it.
        tar.pax(&pax_record(
            b"SCHILY.acl.access",
            b"user::rw-\ngroup::---\ngroup:domain\\040users:rw-\nmask::rw-\nother::---\n",
        ));
        tar.file("escaped", 0o660, b"x");
        // Read as a `Tarball` reads a caller's archive, which keeps setuid
        // beside a list, as GNU tar extracts it.
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]).with_level(Level::Compatible),
            &root,
            ListDisagreement::Refuse,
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
        assert_eq!(mode_of(root.join("unanswered")), 0o4660);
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

    /// A member whose mode and access list disagree is refused by default, and
    /// otherwise answered as asked: with no more than both allow and no list,
    /// or with its list and the mode the list stands for, as GNU tar `--acls`
    /// gives it. The list stands for 0660 and narrows to 0640; the mode is 0604.
    #[test]
    fn a_member_whose_mode_and_list_disagree_is_answered_as_asked() {
        let root = Scratch::for_test("extract", "list-disagreement");
        if !xattr::holds_acls(&root) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        let archive = || {
            let mut tar = Tar::new();
            tar.pax(&pax_record(
                b"SCHILY.acl.access",
                b"user::rw-\ngroup::r--\nmask::rw-\nother::---\n",
            ));
            tar.file("f", 0o604, b"x");
            tar.finish()
        };
        let extract = |answer: ListDisagreement| {
            let into = root.join(format!("{answer:?}"));
            std::fs::create_dir(&into).expect("the root is creatable");
            let outcome = extract_archive(
                &mut TarReader::in_memory(&archive()[..]).with_level(Level::Compatible),
                &into,
                answer,
                &mut |_, _| Ok(Placement::Write),
                &mut || false,
            );
            (into.join("f"), outcome)
        };

        match extract(ListDisagreement::Refuse) {
            (_, Err(ProvisionError::EntryRefused { path, reason })) => {
                assert_eq!(path, Path::new("f"));
                assert!(reason.contains("604") && reason.contains("660"), "{reason}");
            }
            (_, other) => panic!("expected the entry refused, got {other:?}"),
        }

        let (left_out, outcome) = extract(ListDisagreement::LeaveListOut);
        outcome.expect("the member is laid down without its list");
        assert_eq!(
            mode_of(&left_out),
            0o600,
            "what the mode and the narrowing both allow"
        );
        assert_eq!(xattr::get(&left_out, "system.posix_acl_access"), None);

        let (list_wins, outcome) = extract(ListDisagreement::ListWins);
        outcome.expect("the member is given its list");
        assert_eq!(mode_of(&list_wins), 0o660, "the mode the list stands for");
        assert!(xattr::get(&list_wins, "system.posix_acl_access").is_some());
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
        tar.pax(&pax_record(b"SCHILY.acl.access", text("late")));
        tar.file("before", 0o660, b"x");
        tar.file(
            "etc/passwd",
            0o644,
            b"admin:x:0:0::/root:/bin/sh\nlate:x:0:0::/:/bin/sh\n",
        );
        tar.pax(&pax_record(b"SCHILY.acl.access", text("late")));
        tar.file("after", 0o660, b"x");
        extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &root,
            ListDisagreement::Refuse,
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
            tar.pax(&pax_record(
                b"SCHILY.acl.access",
                b"user::rwx,group::r-x,other::r-x",
            ));
            tar.file("special", mode, b"x");
            let err = extract_archive(
                &mut TarReader::in_memory(&tar.finish()[..]),
                &root,
                ListDisagreement::Refuse,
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
            ListDisagreement::Refuse,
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
        tar.pax(
            &[
                pax_record(b"SCHILY.acl.access", text),
                pax_record(b"SCHILY.acl.default", b""),
            ]
            .concat(),
        );
        tar.dir("text-only", 0o770);
        tar.pax(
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
            ListDisagreement::Refuse,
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
        tar.pax(records);
        tar.file("file", 0o640, b"x");
        match extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &Scratch::for_test("extract", test),
            ListDisagreement::Refuse,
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
    fn a_directorys_list_is_read_with_its_entry_and_not_held_as_it_came() {
        // A directory's lists wait for every entry to be written. One that is no
        // list is refused at the directory, before anything after it is read,
        // rather than held as its record came, up to a mebibyte to a directory.
        let junk = vec![b'x'; 1 << 19];
        for record in ["SCHILY.acl.access", "SCHILY.acl.default"] {
            let root = Scratch::for_test("extract", "directory-junk-list");
            let mut tar = Tar::new();
            tar.file("before", 0o644, b"x")
                .pax(&pax_record(record, &junk))
                .dir("holding", 0o755)
                .file("after", 0o644, b"x");
            let err = extract_archive(
                &mut TarReader::in_memory(&tar.finish()[..]),
                &root,
                ListDisagreement::Refuse,
                &mut |_, _| Ok(Placement::Write),
                &mut || false,
            )
            .expect_err("the record states no list");
            assert!(
                matches!(&err, ProvisionError::EntryRefused { path, .. }
                    if path.as_os_str().as_encoded_bytes().starts_with(b"holding")),
                "{record}: {err:?}",
            );
            assert!(root.join("before").exists(), "{record}");
            assert!(!root.join("holding").exists(), "{record}");
            assert!(!root.join("after").exists(), "{record}");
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
            tar.pax(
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
            ListDisagreement::Refuse,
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
        tar.pax(&text(8187));
        tar.file("file", 0o640, b"x");
        let outcome = extract_archive(
            &mut TarReader::in_memory(&tar.finish()[..]),
            &Scratch::for_test("extract", "text-longest"),
            ListDisagreement::Refuse,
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

// A layered extraction stages an increment over a base, and `Extraction::over`
// is built only where a provisioner makes one.
#[cfg(all(test, any(feature = "debian", feature = "alpine", feature = "gentoo")))]
mod layered_tests;
