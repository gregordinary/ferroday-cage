//! Copying a host tree into a rootfs at the ownership the rootfs intends.
//!
//! The caller-facing half of [`mechanism::copyin`](crate::mechanism): this side
//! walks the host source with an allocator and a heap, and streams frames to
//! the in-map child that creates each entry. See that module for the frame
//! protocol and the post-fork discipline the child works under.
//!
//! Three things live here rather than in the child because they need a heap.
//! The hardlink table recognizes that two names are one file and emits the
//! second as a link onto the first, so a tree keeps the sharing it was written
//! with — the same table, and the same reason, as the export's. Each entry's
//! extended attributes are read and judged here, and the ones the sandbox's
//! root can set are restated for the map. And the skip report names every
//! entry the copy could not create and every attribute it could not give, so a
//! rootfs that ends up missing something says so.
//!
//! The same child also gives an owner to entries a tree already holds
//! ([`Reown`](super::reown::Reown)).

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{fmt, io};

use rustix::fs::{self, AtFlags, OFlags};

use super::error::ProvisionError;
use super::identity::{Translation, compose_child_map};
use super::status::EntryId;
use super::walk::{self, Below, Lay, SourceLevel, by_path, open_dir_below};
use super::xattr::{self, Holder, Named, Restated};
use super::{Delegate, containment};
use crate::failure::ErrorChain;
use crate::idmap::IdMapper;
use crate::mechanism::bounds::{DATA_BUF, LINK_BUF, NAME_MAX, XATTR_NAME_MAX, XATTR_SIZE_MAX};
use crate::mechanism::frame::{self, Gathered, Holes, META_LEN, Meta, Sink, StreamFailure};
use crate::mechanism::{
    COPY_DIR, COPY_END, COPY_FIFO, COPY_FILE, COPY_LEAVE, COPY_LINK, COPY_SYMLINK, CopyChild,
    CopyFailure, start_copy_in,
};
use crate::{IdentityMap, file_capability, path};

/// Copies a host directory tree into a rootfs, with each entry created under
/// the identity map the rootfs is owned through.
///
// The paragraph links a feature-gated item, so its doc text is gated on the
// feature: present in the canonical all-features build, absent — link and all —
// from a no-feature `cargo doc`.
#[cfg_attr(
    feature = "tarball",
    doc = "
The mirror image of [`Export`](super::Export). An export forks a child into
the map to *read* a tree at the ownership it intends; this forks one to
*write* one.

The mirroring is of the mechanism, not of the entry types. An export
describes a rootfs the cage built, for a runtime that will supply its own
device nodes and pipes; a copy lays down a tree the caller wrote by hand,
where every entry is there because someone put it there. So the copy creates
everything it can create — a named pipe included — and names the rest.

"
)]
/// A source entry's host ownership is read back through the map to the id it
/// means inside the rootfs. So a tree an earlier mapped sandbox produced copies
/// in owned as it was written, and a tree the caller staged as themselves lands
/// as whatever id the map gives the calling user — root, under a
/// [`Single`](IdentityMap::Single) map.
///
/// That is the thing a plain `cp` structurally cannot do. `cp` runs as the
/// calling user, which can create a file owned by nobody else, so a tree laid
/// into a rootfs by hand arrives owned by the caller's own host id, whatever the
/// source intended — an id a range-mapped rootfs has no name for at all.
///
/// The destination must already exist, and entries are added to it. A directory
/// the rootfs already carries is kept as it stands, and the copy descends into
/// it without setting its owner, mode, or modification time. So is a symbolic
/// link that resolves inside the rootfs to a directory, such as merged-usr's
/// `bin -> usr/bin`: the copy lands through it, resolving it from the rootfs's
/// root as the sandbox would. Anything else at a directory's name is replaced,
/// and a file, symlink, or named pipe replaces whatever is at its own, an empty
/// directory included. A directory with something in it is not replaced, and
/// fails the copy.
///
/// Directories, regular files, symbolic links, and named pipes are copied.
/// Several names for one file are copied as hard links, so a tree keeps the
/// sharing it was written with. Character and block devices and sockets cannot
/// be copied and are named in the [`CopyReport`] the run returns; see
/// [`SkippedKind`] for why each is left out.
///
/// A sparse file is copied sparse. Its data is found with `SEEK_DATA` and
/// `SEEK_HOLE`, and each hole is left a hole in the copy, so a file that cost
/// whoever wrote it nothing to make long costs the copy its data rather than
/// its length: `truncate -s 16T` writes no data, and a copy that wrote what such
/// a file reads as would fill the destination's disk with zeros. A source
/// filesystem that cannot report where a file's holes are has the file copied
/// as the zeros it reads as.
///
/// Extended attributes are copied where the sandbox's root can set them:
/// `user.` attributes, POSIX access control lists, and a file's capabilities.
/// An access control list's named users and groups, and the user a capability
/// is rooted at, are read through the map as the entry's owner is, so the list
/// names in the rootfs whom it named in the source. A capability the source
/// holds in its plain form lands in the namespaced form, rooted at the
/// rootfs's root, which is the most a user namespace's root can grant. Each
/// attribute the copy cannot give is named in the report; see
/// [`AttributeSkip`]. The attributes a host assigns rather than a tree carries,
/// a security module's label among them, are left for the destination's host
/// to assign, as an export leaves them out.
///
/// An access control list naming an id the map has no id inside the rootfs for
/// is copied without the entries that name one, and named in the report.
/// Everyone else it names keeps what it gave them, the mask's bound included,
/// and nobody it does not name gains anything.
///
/// # Example
///
/// ```no_run
/// use ferroday_cage::IdentityMap;
/// use ferroday_cage::provision::CopyIn;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let report = CopyIn::new("./overlay", "/srv/images/trixie")
///     .identity_map(IdentityMap::Subordinate)
///     .run()?;
///
/// for entry in &report.skipped {
///     eprintln!("not copied: {} ({})", entry.path.display(), entry.kind);
/// }
/// for attribute in &report.attributes {
///     eprintln!(
///         "not given: {} on {} ({})",
///         attribute.name.display(),
///         attribute.path.display(),
///         attribute.reason,
///     );
/// }
/// # Ok(())
/// # }
/// ```
pub struct CopyIn {
    source: PathBuf,
    rootfs: PathBuf,
    identity_map: IdentityMap,
    id_mapper: Option<Arc<dyn IdMapper>>,
}

impl fmt::Debug for CopyIn {
    /// Renders every setting, and the mapper by its presence rather than its
    /// contents: it is a caller's trait object, with nothing useful to show.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let CopyIn {
            source,
            rootfs,
            identity_map,
            id_mapper,
        } = self;
        f.debug_struct("CopyIn")
            .field("source", source)
            .field("rootfs", rootfs)
            .field("identity_map", identity_map)
            .field(
                "id_mapper",
                &id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .finish()
    }
}

impl CopyIn {
    /// Returns a copy of the tree at `source` into the rootfs at `rootfs`.
    ///
    /// A symbolic link at `source` itself is followed, as one at any other
    /// component of a caller's path is. No link inside the tree is
    /// followed: each is copied as the link it is.
    ///
    /// `rootfs` is the root the copy resolves every destination path from, as
    /// the sandbox would. It is opened by its host path, so a link at any of
    /// its components is followed on the host, as one in `source` is. Name a
    /// root the caller controls, such as the root itself, and not a directory
    /// beneath a root that sandboxed code has written, where a link it left
    /// would lead the copy out of the root.
    ///
    /// The identity map defaults to [`IdentityMap::Single`], under which the
    /// in-map child writes its own one-id map and every entry lands as root —
    /// what a single-mapped sandbox sees, and what such a sandbox could have
    /// written itself.
    ///
    /// That is a sandbox's own default, because a copy writes every owner
    /// through the map: it has to be the map the root was built under, and a
    /// root built with every default was built under this one. A [`Remove`]
    /// defaults to the subordinate map instead, because a removal writes no
    /// ownership.
    ///
    /// [`Remove`]: super::Remove
    pub fn new(source: impl AsRef<Path>, rootfs: impl AsRef<Path>) -> CopyIn {
        CopyIn {
            source: source.as_ref().to_path_buf(),
            rootfs: rootfs.as_ref().to_path_buf(),
            identity_map: IdentityMap::Single,
            id_mapper: None,
        }
    }

    /// Sets the identity map the rootfs is owned through.
    ///
    /// It must be the map the rootfs was built under, for the reason an export
    /// must name the same one: the ids on the host are the rootfs's ids offset
    /// by the map, so a copy made through a different map writes ownership the
    /// rootfs will not read back as intended.
    pub fn identity_map(mut self, map: IdentityMap) -> CopyIn {
        self.identity_map = map;
        self
    }

    /// Copies through a caller-supplied identity-map delegate, for a rootfs
    /// built under [`CageBuilder::id_mapper`].
    ///
    /// Without one, the copy resolves the bundled delegate chain, which covers
    /// a [`Subordinate`](IdentityMap::Subordinate) rootfs and a
    /// bundled-delegate [`Ranges`](IdentityMap::Ranges) one. A
    /// [`Single`](IdentityMap::Single) map self-establishes and ignores the
    /// mapper, as the launch does.
    ///
    /// The delegate is taken by value and kept, as every builder that takes one
    /// keeps it; [`CageBuilder::id_mapper`] says why.
    ///
    /// [`CageBuilder::id_mapper`]: crate::CageBuilder::id_mapper
    pub fn id_mapper(mut self, mapper: impl IdMapper + 'static) -> CopyIn {
        self.id_mapper = Some(Arc::new(mapper));
        self
    }

    /// Performs the copy, reporting what it could not copy.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::CopyDestInside`] where the rootfs is the source tree,
    /// or lies inside it, before anything is copied;
    /// [`ProvisionError::CopyUnprivileged`] when the rootfs needs a range map
    /// and no delegate can establish one; [`ProvisionError::EntryRefused`] for a
    /// source entry the copy cannot carry — a tree deeper than the walk
    /// descends, a name or a link target longer than a frame holds, or an
    /// ownership the rootfs's identity map has no id for;
    /// [`ProvisionError::SourceChanged`] for a file that changed size while it
    /// was being read, or whose name stopped holding it between the walk
    /// inspecting it and opening it; and [`ProvisionError::Io`] for a failure of
    /// the copy machinery, of the walk, or of the in-map writer. A destination
    /// whose filesystem refuses an extended attribute the copy gives, one
    /// without `user.` attributes or access control lists, is such a failure,
    /// naming the step, rather than an attribute passed over in silence.
    pub fn run(self) -> Result<CopyReport, ProvisionError> {
        copy_in_inner(
            &self.source,
            &self.rootfs,
            &self.identity_map,
            self.id_mapper.as_ref(),
        )
    }
}

/// What a [`CopyIn`] run left out.
///
/// A copy that silently dropped an entry, or an attribute of one, would produce
/// a rootfs that differs from the tree the caller wrote, with nothing to say
/// so. Every source entry the copy did not create, and every extended
/// attribute it did not give an entry it copied, is named here instead, so a
/// caller can treat the omission as a warning, as an error, or as expected.
///
/// When [`skipped`](Self::skipped) and [`attributes`](Self::attributes) are
/// both empty, the destination holds everything the source did, but for the
/// attributes a host assigns to whatever it holds, which the destination's host
/// assigns afresh; see [`CopyIn`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CopyReport {
    /// Every source entry the copy did not create, in the order the walk
    /// reached them.
    pub skipped: Vec<SkippedEntry>,
    /// Every extended attribute the copy did not give an entry it created, in
    /// the order the walk reached them.
    pub attributes: Vec<SkippedAttribute>,
}

/// One source entry a [`CopyIn`] run did not create.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SkippedEntry {
    /// The entry's path in the source tree, as the walk reached it.
    pub path: PathBuf,
    /// What the entry is, which is why it was left out.
    pub kind: SkippedKind,
}

/// The kind of source entry a copy cannot create.
///
/// Every other kind — a directory, a regular file, a symbolic link, a named
/// pipe, and a second name for a file already copied — is copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SkippedKind {
    /// A character device.
    ///
    /// Creating a device node needs `CAP_MKNOD` in the *initial* user
    /// namespace, which the copy child does not hold however it is mapped, so
    /// this is a limit of the mechanism rather than a choice. A rootfs's
    /// runtime supplies its own device nodes.
    CharacterDevice,
    /// A block device, for the reason a character device is skipped.
    BlockDevice,
    /// A unix-domain socket.
    ///
    /// A socket's inode is created by the process that binds it and is
    /// meaningless without that process; copying the inode would produce a
    /// path that looks connectable and is not.
    Socket,
}

/// An extended attribute a [`CopyIn`] run did not give the entry it copied.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SkippedAttribute {
    /// The entry's path in the source tree, as the walk reached it.
    pub path: PathBuf,
    /// The attribute's name, as the source lists it.
    pub name: OsString,
    /// Why the attribute was left off.
    pub reason: AttributeSkip,
}

/// Why a copy left an extended attribute off the entry it copied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AttributeSkip {
    /// The sandbox's root cannot set it.
    ///
    /// The copy writes from inside the rootfs's user namespace, whose root is
    /// root only of what the map gives it. A `trusted.` attribute needs the
    /// host's own administrator, and so does a `security.` attribute other than
    /// a capability and a `system.` attribute other than an access control
    /// list. A symbolic link holds no attribute anything unprivileged can set,
    /// and a value the kernel would not store, such as a capability of the
    /// obsolete first revision, is not set either.
    Unsettable,
    /// It names an id the identity map has no id inside the rootfs for: a user
    /// or a group an access control list names, or the user a capability is
    /// rooted at.
    ///
    /// An access control list reported for this reason is given without the
    /// entries naming such an id; see [`CopyIn`].
    UnmappedId,
}

impl fmt::Display for AttributeSkip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let described = match self {
            AttributeSkip::Unsettable => {
                "an attribute the rootfs's root cannot set, which needs the host's own \
                 administrator or an entry that can hold it"
            }
            AttributeSkip::UnmappedId => {
                "an attribute naming an id the identity map has no id inside the rootfs for"
            }
        };
        f.write_str(described)
    }
}

impl fmt::Display for SkippedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let described = match self {
            SkippedKind::CharacterDevice => {
                "a character device, which needs a privilege the copy does not hold"
            }
            SkippedKind::BlockDevice => {
                "a block device, which needs a privilege the copy does not hold"
            }
            SkippedKind::Socket => "a socket, which only the process that binds it can create",
        };
        f.write_str(described)
    }
}

/// Copies `source` into `rootfs`, resolving a range map through `mapper` when
/// given and the bundled delegate chain otherwise.
fn copy_in_inner(
    source: &Path,
    rootfs: &Path,
    map: &IdentityMap,
    mapper: Option<&Arc<dyn IdMapper>>,
) -> Result<CopyReport, ProvisionError> {
    let rootfs_c = CString::new(rootfs.as_os_str().as_bytes())
        .map_err(ProvisionError::at("copying into", rootfs))?;
    let source_root = open_source(source)?;
    refuse_dest_inside(source_root.as_fd(), source, rootfs)?;

    let map_source =
        compose_child_map(map, mapper).map_err(|reason| ProvisionError::CopyUnprivileged {
            path: rootfs.to_path_buf(),
            reason,
        })?;
    map_source.ensure_writable(rootfs)?;
    let child_map = map_source.child_map();

    // The extents the source's ids are read through, as host-to-inside pairs.
    // See `Translation`.
    let translation = Translation::of(&child_map);

    let child = start_copy_in(&rootfs_c, child_map).map_err(|err| failure(err, rootfs))?;

    // The walk writes to the child's stream, gathered, so that a small file is
    // not a call for each of its fields. A failure part-way leaves the
    // child mid-tree, so it is killed rather than left to read an input that
    // will never end.
    //
    // The child's own account comes first where it left one. The walk's most
    // common failure is a frame write, and a frame write fails only because the
    // child has already died — of a step this side cannot see, an id the map
    // refuses or an entry the destination will not take — so this side's broken
    // pipe would name the symptom and drop the cause.
    let mut buffer = vec![0; DATA_BUF];
    let stream = Gathered::new(child.stream(), &mut buffer);
    let sent = walk(&stream, source_root, source, &translation).and_then(|report| {
        stream
            .flush()
            .map_err(ProvisionError::at("copying", source))?;
        Ok(report)
    });
    let report = match sent {
        Ok(report) => report,
        Err(err) => return Err(cut_short(child, err, rootfs)),
    };
    child.finish().map_err(|err| failure(err, rootfs))?;
    Ok(report)
}

/// Refuses a copy whose destination `rootfs` is the source tree `source_root`
/// holds, or lies inside it, which the walk would descend into as it wrote it.
///
/// Asked of the directories the two are, by [`containment::lies_within`]. A
/// destination that does not open as a directory is left for the copy process
/// to report, which opens it to write into and names the step that failed.
pub(super) fn refuse_dest_inside(
    source_root: BorrowedFd<'_>,
    source: &Path,
    rootfs: &Path,
) -> Result<(), ProvisionError> {
    let Ok(dest) = containment::hold_top(rootfs) else {
        return Ok(());
    };
    let inside =
        containment::lies_within(dest.as_fd(), source_root).map_err(ProvisionError::at(
            "telling whether the destination lies inside the tree being copied",
            rootfs,
        ))?;
    if inside {
        return Err(ProvisionError::CopyDestInside {
            path: rootfs.to_path_buf(),
            tree: source.to_path_buf(),
        });
    }
    Ok(())
}

/// The caller's error where writing `child`'s frames failed with `err`: what
/// the child had reported by then, where it reported anything, or that it was
/// lost, where the write broke and it reported nothing.
///
/// Anything else that stopped the writer is the writer's own, and the whole
/// story: the child was alive, with nothing to report.
pub(super) fn cut_short(child: CopyChild, err: ProvisionError, rootfs: &Path) -> ProvisionError {
    unfinished(child.abandon(), err, rootfs)
}

/// [`cut_short`], once the child has been asked what it `reported`.
fn unfinished(reported: Option<CopyFailure>, err: ProvisionError, rootfs: &Path) -> ProvisionError {
    let broke = matches!(
        &err,
        ProvisionError::Io { source, .. } if source.kind() == io::ErrorKind::BrokenPipe
    );
    match reported {
        Some(reported) => failure(reported, rootfs),
        None if broke => failure(CopyChild::lost(), rootfs),
        None => err,
    }
}

/// Turns a child-side failure into the caller's error.
pub(super) fn failure(err: CopyFailure, rootfs: &Path) -> ProvisionError {
    match err.into_io("reading the copy process's outcome") {
        Ok(failed) => ProvisionError::Io {
            op: failed.op,
            path: match failed.entry.is_empty() {
                true => rootfs.to_path_buf(),
                false => rootfs.join(OsStr::from_bytes(&failed.entry)),
            },
            source: failed.source,
        },
        Err(err) => ProvisionError::CopyUnprivileged {
            path: rootfs.to_path_buf(),
            reason: ErrorChain::new(&err).to_string(),
        },
    }
}

/// Walks the source tree opened as `root` and streams its contents as frames.
///
/// The source root itself is not emitted: its contents land directly in the
/// destination, so a copy of `./overlay` into a rootfs puts `./overlay/etc` at
/// `/etc`. That matches what a caller means by laying a tree in, and it means
/// the destination's own mode and ownership are never rewritten by a copy.
///
/// The whole walk is relative to that descriptor: every step resolves a name
/// against a directory the walk holds open rather than against a path, so what
/// was typed is what is read. See `Walk::tree`. `source` names the tree in
/// diagnostics and in the report.
fn walk(
    stream: impl Sink,
    root: OwnedFd,
    source: &Path,
    ids: &Translation,
) -> Result<CopyReport, ProvisionError> {
    let mut walk = Walk {
        ids,
        links: HashMap::new(),
        prefix: Vec::new(),
        report: CopyReport::default(),
    };
    walk.tree(stream, root, source)?;
    put(stream, &[COPY_END], source)?;
    Ok(walk.report)
}

/// The state one walk carries: the id translation, the hardlink table, the
/// path of the directory currently being emitted, and what has been skipped.
struct Walk<'a> {
    /// The map, read backwards, applied to every entry's ownership.
    ids: &'a Translation,
    /// The first name emitted for each multiply-linked inode, keyed by device
    /// and inode number and held as a path relative to the destination root.
    ///
    /// The parent keeps this for the same reason the export does: the child
    /// has no heap and no path assembly, so recognizing that two names are one
    /// file is work only this side can do.
    links: HashMap<EntryId, Vec<u8>>,
    /// The current directory's path relative to the destination root, with a
    /// trailing separator, so appending a name gives that entry's own path.
    /// Empty at the top of the tree.
    prefix: Vec<u8>,
    /// What the walk could not copy.
    report: CopyReport,
}

/// A copy's walk, and the stream it emits what it comes to into.
struct Laid<'w, 'a, S> {
    /// The walk.
    walk: &'w mut Walk<'a>,
    /// Where its frames go.
    stream: S,
}

impl<S: Sink> Lay for Laid<'_, '_, S> {
    type Owed = Leaving;

    fn entry(
        &mut self,
        level: &SourceLevel,
        name: CString,
    ) -> Result<Option<Below<Leaving>>, ProvisionError> {
        self.walk.entry(self.stream, level, name)
    }

    fn leave(&mut self, level: &SourceLevel, owed: Leaving) -> Result<(), ProvisionError> {
        self.walk.prefix.truncate(owed.prefix);
        put(self.stream, &[COPY_LEAVE], &level.path)?;
        put_attributes(self.stream, &owed.attributes, &level.path)
    }
}

/// What a copy's walk does as it leaves a directory it emitted.
struct Leaving {
    /// The attributes the directory is given, its contents in place.
    attributes: Named,
    /// The length of the walk's prefix without the directory.
    prefix: usize,
}

impl Walk<'_> {
    /// Emits every entry of the tree beneath `root`, a directory of which is
    /// emitted before its contents and left after them.
    ///
    /// Each directory is held by a descriptor, and every step resolves its name
    /// against that descriptor rather than against a path: the entry that is
    /// typed is the entry that is then read, opened, or descended into. A
    /// path-based walk resolves each name afresh at every step, so an entry
    /// swapped for a symbolic link between being typed and being acted on is
    /// followed — a directory descended out of the source, or worse, a file
    /// streamed from wherever the link points. `source` names the tree in
    /// diagnostics and in the report, and names nothing this resolves.
    ///
    /// A symbolic link is therefore copied as a symbolic link and never
    /// traversed, whatever it points at. The child holds its own side to the
    /// same rule: the one link it follows is a destination alias of a
    /// directory, resolved from the destination's root.
    fn tree(
        &mut self,
        stream: impl Sink,
        root: OwnedFd,
        source: &Path,
    ) -> Result<(), ProvisionError> {
        walk::descend(root, source, &mut Laid { walk: self, stream })
    }

    /// Emits the entry `leaf` of `level`, and answers it where it is a directory,
    /// with what is owed as the walk leaves it.
    fn entry(
        &mut self,
        stream: impl Sink,
        level: &SourceLevel,
        leaf: CString,
    ) -> Result<Option<Below<Leaving>>, ProvisionError> {
        let dir = level.dir.as_fd();
        let name = leaf.to_bytes();
        let entry = level.path.join(OsStr::from_bytes(name));
        // The child refuses anything that is not a single ordinary
        // component, and refusing here names the host path that carries it
        // rather than leaving the child to report a name with no context.
        if !path::is_ordinary_component(name) {
            return Err(ProvisionError::entry_refused(
                entry,
                "the entry name is not a single path component",
            ));
        }
        if name.len() > NAME_MAX {
            return Err(ProvisionError::entry_refused(
                entry,
                "the entry name is longer than NAME_MAX",
            ));
        }

        // `AT_SYMLINK_NOFOLLOW`, so a symlink is typed as a symlink rather
        // than as whatever it points at.
        let meta = fs::statat(dir, &leaf, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(ProvisionError::at("reading", &entry))?;
        let kind = fs::FileType::from_raw_mode(meta.st_mode);
        if kind == fs::FileType::Directory {
            // `O_NOFOLLOW` as well as `O_DIRECTORY`: an entry that became a
            // symlink between the stat above and this open is refused here
            // rather than descended through. Opened before the frame, so
            // the attributes it announces are the directory's own.
            let child = open_dir_below(dir, &leaf, &entry)?;
            let attributes = self.attributes(Holder::Fd(child.as_fd()), kind, &meta, &entry)?;
            self.emit_named(stream, COPY_DIR, name, &meta, attributes.mode, &entry)?;
            let owed = Leaving {
                attributes: attributes.carried,
                prefix: self.prefix.len(),
            };
            self.prefix.extend_from_slice(name);
            self.prefix.push(b'/');
            return Ok(Some(Below {
                dir: child,
                path: entry,
                owed,
            }));
        }
        if kind == fs::FileType::RegularFile {
            if self.emit_link(stream, name, &meta, &entry)? {
                return Ok(None);
            }
            // Opened before the length is announced, so the descriptor the
            // bytes and the attributes come from is the file that was typed.
            let file = open_typed_file(dir, &leaf, &meta, &entry)?;
            let attributes = self.attributes(Holder::Fd(file.as_fd()), kind, &meta, &entry)?;
            let size = meta.st_size as u64;
            self.emit_named(stream, COPY_FILE, name, &meta, attributes.mode, &entry)?;
            stream_file(stream, file, &entry, size)?;
            put_attributes(stream, &attributes.carried, &entry)?;
        } else if kind == fs::FileType::Symlink {
            let mut buffer = [0u8; LINK_BUF];
            let Some(target) = containment::read_link(dir, &leaf, &mut buffer)
                .map_err(ProvisionError::at("reading", &entry))?
            else {
                return Err(ProvisionError::entry_refused(
                    entry,
                    "the symlink target is longer than a frame can carry",
                ));
            };
            // Nothing a link holds can be carried; this names what it held.
            let path = by_path(dir, &leaf);
            self.attributes(Holder::Path(&path), kind, &meta, &entry)?;
            self.emit_named(stream, COPY_SYMLINK, name, &meta, None, &entry)?;
            put_bytes_u16(stream, target, &entry)?;
        } else if kind == fs::FileType::Fifo {
            // A named pipe is an ordinary unprivileged creation, so the
            // copy makes one rather than dropping it: a tree that ships a
            // FIFO meant to ship it. Its attributes are read by name, since
            // opening it would wake a writer waiting on its other end.
            let path = by_path(dir, &leaf);
            let attributes = self.attributes(Holder::Path(&path), kind, &meta, &entry)?;
            self.emit_named(stream, COPY_FIFO, name, &meta, attributes.mode, &entry)?;
            put_attributes(stream, &attributes.carried, &entry)?;
        } else {
            let skipped = match kind {
                fs::FileType::CharacterDevice => SkippedKind::CharacterDevice,
                fs::FileType::BlockDevice => SkippedKind::BlockDevice,
                _ => SkippedKind::Socket,
            };
            self.report.skipped.push(SkippedEntry {
                path: entry,
                kind: skipped,
            });
        }
        Ok(None)
    }

    /// Emits a [`COPY_LINK`] frame when this file has already been copied
    /// under another name, and reports whether it did.
    ///
    /// A file with one link is never recorded: the table would then hold every
    /// regular file in the tree to answer a question that can only be no.
    fn emit_link(
        &mut self,
        stream: impl Sink,
        name: &[u8],
        meta: &fs::Stat,
        path: &Path,
    ) -> Result<bool, ProvisionError> {
        if meta.st_nlink <= 1 {
            return Ok(false);
        }
        let key = EntryId::of(meta);
        if let Some(anchor) = self.links.get(&key) {
            put(stream, &[COPY_LINK], path)?;
            put_bytes_u16(stream, name, path)?;
            put_bytes_u16(stream, anchor, path)?;
            return Ok(true);
        }

        let mut anchor = self.prefix.clone();
        anchor.extend_from_slice(name);
        // The child resolves the anchor into a fixed buffer, so a path it
        // could not hold is refused here, with the path that carries it.
        if anchor.len() > LINK_BUF {
            return Err(ProvisionError::entry_refused(
                path,
                "the path of a multiply-linked file is longer than a frame can carry",
            ));
        }
        self.links.insert(key, anchor);
        Ok(false)
    }

    /// Reads the attributes of the entry `holder` reaches, a `kind` typed as
    /// `meta`, and judges them ([`judge`]), adding what is left off to the
    /// report.
    fn attributes(
        &mut self,
        holder: Holder<'_>,
        kind: fs::FileType,
        meta: &fs::Stat,
        path: &Path,
    ) -> Result<Attributes, ProvisionError> {
        let read =
            xattr::read_all(holder, &|name| !containment::host_assigned_xattr(name)).map_err(
                ProvisionError::at("reading the extended attributes of", path),
            )?;
        let (attributes, skipped) = judge(read, kind, meta.st_mode & 0o7777, self.ids);
        self.report
            .attributes
            .extend(skipped.into_iter().map(|(name, reason)| SkippedAttribute {
                path: path.to_path_buf(),
                name: OsString::from_vec(name),
                reason,
            }));
        Ok(attributes)
    }

    /// Emits a frame's header, in one write: its tag, name, and metadata
    /// block, with `mode` in place of the entry's own where one is given, and
    /// for a [`COPY_FILE`] frame the size its data is announced at, which is
    /// the size `meta` gives.
    ///
    /// The ids are restated for the map before anything of the frame is
    /// written, so one the map has no inside id for is refused with the stream
    /// still at a frame's boundary.
    ///
    /// A `stat`'s field widths are the architecture's own — `st_nlink` is 32
    /// bits on some and 64 on others, and the time fields likewise — so the
    /// conversions to the frame's fixed widths are the identity on one target
    /// and a widening on another. `allow` rather than `expect`, for the reason
    /// the export's link count carries: an expectation of either lint is
    /// fulfilled on some targets and not others, and an unfulfilled one fails
    /// the clippy job there.
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    fn emit_named(
        &self,
        stream: impl Sink,
        tag: u8,
        name: &[u8],
        meta: &fs::Stat,
        mode: Option<u32>,
        path: &Path,
    ) -> Result<(), ProvisionError> {
        let block = Meta {
            mode: mode.unwrap_or(meta.st_mode as u32),
            uid: self.ids.uid(meta.st_uid, path)?,
            gid: self.ids.gid(meta.st_gid, path)?,
            mtime: meta.st_mtime as i64,
        }
        .encode();
        let size = (meta.st_size as u64).to_le_bytes();
        let size: &[u8] = match tag {
            COPY_FILE => &size,
            _ => &[],
        };
        let mut header = [0u8; frame::header_len(NAME_MAX, META_LEN + size_of::<u64>())];
        put_header(stream, &mut header, tag, name, &[&block, size], path)
    }
}

/// What an entry's extended attributes come to in the copy.
struct Attributes {
    /// The attributes the child gives the entry, by name and in name order,
    /// each restated for the map.
    carried: Named,
    /// The permission bits to give the entry in place of its own, where its
    /// access control list could not be carried and its narrowing stands in.
    mode: Option<u32>,
}

/// Judges each attribute `read` off an entry of `kind` at `mode`: given to the
/// copy, restated for the map `ids` where it names an id, or left off, with
/// the reason, in the second list.
///
/// What is given is the attributes the sandbox's root can set: `user.` ones,
/// access control lists, and a capability, which only the kinds that can hold
/// them carry. One the host assigned is left out unreported, as an export
/// leaves it out ([`containment::host_assigned_xattr`]). Everything else is
/// [`AttributeSkip::Unsettable`]. A list or a capability naming an id the map
/// has no inside id for is [`AttributeSkip::UnmappedId`]. Such a list is given
/// without the entries naming one (`Acl::map_ids_partial`), so nothing lands
/// more open than the source. A capability is left off.
fn judge(
    read: Named,
    kind: fs::FileType,
    mode: u32,
    ids: &Translation,
) -> (Attributes, Vec<(Vec<u8>, AttributeSkip)>) {
    let mut attributes = Attributes {
        carried: Vec::new(),
        mode: None,
    };
    let mut skipped = Vec::new();
    for (name, value) in read {
        if containment::host_assigned_xattr(&name) {
            continue;
        }
        let is = |known: &CStr| name == known.to_bytes();
        let fate = if kind == fs::FileType::Symlink
            || name.len() > XATTR_NAME_MAX
            || value.len() > XATTR_SIZE_MAX
        {
            Err(AttributeSkip::Unsettable)
        } else if name.starts_with(b"user.") {
            Ok(value)
        } else if xattr::is_list(&name) {
            match file_acl::xattr::decode(&value) {
                Err(_) => Err(AttributeSkip::Unsettable),
                // No entries, which the kernel never reports and takes as no
                // list: carried as it was read, it sets none.
                Ok(None) => Ok(value),
                Ok(Some(acl)) => {
                    match acl.map_ids_partial(|id| ids.maps_uid(id), |id| ids.maps_gid(id)) {
                        Ok(partial) if partial.left_out == 0 => {
                            Ok(file_acl::xattr::encode(&partial.list))
                        }
                        Ok(partial) => {
                            attributes
                                .carried
                                .push((name.clone(), file_acl::xattr::encode(&partial.list)));
                            Err(AttributeSkip::UnmappedId)
                        }
                        // Answers that read two ids as one, which a map's never
                        // do: no list the kernel would store, so its narrowing.
                        Err(_) => {
                            if is(xattr::ACCESS_ACL) {
                                attributes.mode = Some(xattr::narrowed(&acl, mode));
                            } else {
                                attributes
                                    .carried
                                    .push((name.clone(), file_acl::xattr::encode(&acl.narrowed())));
                            }
                            Err(AttributeSkip::UnmappedId)
                        }
                    }
                }
            }
        } else if is(file_capability::NAME) {
            match xattr::capability_mapped(&value, |id| ids.maps_uid(id)) {
                Restated::Value(value) => Ok(value),
                Restated::Unmapped => Err(AttributeSkip::UnmappedId),
                Restated::Malformed => Err(AttributeSkip::Unsettable),
            }
        } else {
            Err(AttributeSkip::Unsettable)
        };
        match fate {
            Ok(value) => attributes.carried.push((name, value)),
            Err(reason) => skipped.push((name, reason)),
        }
    }
    attributes.carried.sort();
    (attributes, skipped)
}

/// Writes an attribute block: the count, then each name and value, each led by
/// its length. See the copy-in child's frame protocol.
fn put_attributes(
    stream: impl Sink,
    attributes: &[(Vec<u8>, Vec<u8>)],
    path: &Path,
) -> Result<(), ProvisionError> {
    let count = u16::try_from(attributes.len()).map_err(|_| {
        ProvisionError::entry_refused(
            path,
            "the entry carries more extended attributes than a frame can",
        )
    })?;
    put(stream, &count.to_le_bytes(), path)?;
    for (name, value) in attributes {
        put_bytes_u16(stream, name, path)?;
        put(stream, &(value.len() as u32).to_le_bytes(), path)?;
        put(stream, value, path)?;
    }
    Ok(())
}

/// Opens the source tree's root as the directory the walk reads from.
///
/// The path is the caller's own, so a symbolic link at its final component is
/// followed, as one at any earlier component is: a source named through a link
/// copies the directory the link names. No link *inside* the tree is followed;
/// every entry below is resolved against a directory the walk holds open.
///
/// The open is also the check that the source is a directory, made before
/// anything is forked. It is one resolution, so the directory checked is the
/// directory read.
fn open_source(source: &Path) -> Result<OwnedFd, ProvisionError> {
    containment::open_top(source, OFlags::RDONLY).map_err(ProvisionError::at("copying", source))
}

/// Opens the regular file `name` under `dir` that the walk typed as `typed`,
/// through [`containment::open_typed_file`]: without waiting, and refusing a
/// name that no longer holds that file as a source that changed underneath the
/// copy.
fn open_typed_file(
    dir: BorrowedFd<'_>,
    name: &CStr,
    typed: &fs::Stat,
    subject: &Path,
) -> Result<OwnedFd, ProvisionError> {
    containment::open_typed_file(dir, name, typed, OFlags::RDONLY).map_err(|errno| match errno {
        rustix::io::Errno::STALE => ProvisionError::SourceChanged {
            path: subject.to_path_buf(),
            recorded: typed.st_size as u64,
        },
        errno => ProvisionError::io("reading", subject, errno.into()),
    })
}

/// Streams exactly `size` bytes of `path` to the child, and refuses to call a
/// file that changed underneath it copied.
///
/// The frame's declared length is committed before any data is read, so a file
/// that grew or shrank in between cannot be sent faithfully. The frame is
/// finished either way, by [`frame::stream_exact`], and only then is the
/// mismatch reported.
///
/// The frame is honored and the copy still fails, because those are answers to
/// different questions. Keeping the stream in step is what lets the failure be
/// reported at all rather than as a desynchronized child; it is not a reason to
/// hand back a rootfs holding a zero-padded binary and call it a copy.
fn stream_file(
    stream: impl Sink,
    file: OwnedFd,
    path: &Path,
    size: u64,
) -> Result<(), ProvisionError> {
    let changed =
        frame::stream_exact(file.as_fd(), stream, size, Holes::Runs).map_err(|failure| {
            match failure {
                StreamFailure::File(errno) => ProvisionError::io("reading", path, errno.into()),
                StreamFailure::Stream(errno) => ProvisionError::io("copying", path, errno.into()),
            }
        })?;
    if changed {
        return Err(ProvisionError::SourceChanged {
            path: path.to_path_buf(),
            recorded: size,
        });
    }
    Ok(())
}

/// Writes `data` in full to the child's stream, blaming `path` for a failure.
///
/// The child is the only thing that can end the write early, and its outcome
/// record says why; this reports the broken pipe and lets `finish` supply the
/// reason.
pub(super) fn put(stream: impl Sink, data: &[u8], path: &Path) -> Result<(), ProvisionError> {
    stream
        .write_full(data)
        .map_err(ProvisionError::at("copying", path))
}

/// Writes an entry's header to the child's stream in one write, through
/// [`frame::write_header`], assembled in `buf`, blaming `path` for a failure.
///
/// `buf` is sized by the caller, for the longest name its frames carry: a
/// single component for an entry, a path from the root for an owner frame.
pub(super) fn put_header(
    stream: impl Sink,
    buf: &mut [u8],
    tag: u8,
    name: &[u8],
    blocks: &[&[u8]],
    path: &Path,
) -> Result<(), ProvisionError> {
    frame::write_header(stream, buf, tag, name, blocks).map_err(ProvisionError::at("copying", path))
}

/// Writes a `u16`-length-prefixed byte string to the child's stream, through
/// [`frame::write_bytes_u16`], blaming `path` for a failure.
///
/// Every caller has refused already what a frame cannot carry, so a string too
/// long for its prefix does not reach here. Were one to, it would be refused
/// with `ERANGE` rather than sent under a length cut to fit, which would
/// declare a different string and leave every later frame out of step.
pub(super) fn put_bytes_u16(
    stream: impl Sink,
    data: &[u8],
    path: &Path,
) -> Result<(), ProvisionError> {
    frame::write_bytes_u16(stream, data).map_err(ProvisionError::at("copying", path))
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::idmap::IdRange;
    use crate::mechanism::bounds::MAX_DEPTH;
    use crate::provision::walk::read_names;

    /// Streams `path` at a declared `size` into a throwaway pipe and reports
    /// what the copy made of it.
    ///
    /// The declared size is what the frame committed, so passing one that does
    /// not match the file reproduces exactly the race the walk loses — a source
    /// that changed between the stat and the read — without having to win it.
    /// The sizes stay well under a pipe's capacity, so nothing has to drain the
    /// read end.
    fn stream_at(path: &Path, size: u64) -> Result<(), ProvisionError> {
        let (read, write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("a pipe is creatable");
        // Opened as the walk opens one: the descriptor is what the data comes
        // from, so the file streamed is the file that was typed.
        let file = std::fs::File::open(path).expect("the fixture opens");
        let outcome = stream_file(write.as_fd(), OwnedFd::from(file), path, size);
        drop((read, write));
        outcome
    }

    #[test]
    fn an_entry_is_resolved_against_its_directory_and_never_through_a_symlink() {
        // The walk types an entry and then reads, opens, or descends into it.
        // Resolving the name afresh at each step follows whatever is at the
        // path by then, so an entry swapped for a symlink between the two is
        // traversed -- a directory descended out of the source, or a file
        // streamed from wherever the link points. Every step resolves against
        // the descriptor of the directory holding the name instead, and refuses
        // a symlink at it.
        let dir = Scratch::new("copyin-nofollow");
        std::fs::create_dir_all(dir.join("outside")).unwrap();
        std::fs::write(dir.join("outside/secret"), b"not the source's").unwrap();
        std::fs::create_dir_all(dir.join("source")).unwrap();
        std::fs::write(dir.join("source/own"), b"the source's own").unwrap();
        std::os::unix::fs::symlink(dir.join("outside"), dir.join("source/as-dir")).unwrap();
        std::os::unix::fs::symlink(dir.join("outside/secret"), dir.join("source/as-file")).unwrap();

        let source = open_source(&dir.join("source")).expect("the source opens");
        assert!(
            open_dir_below(source.as_fd(), c"as-dir", &dir).is_err(),
            "a directory was opened through a symlink",
        );
        // What is not a symlink still opens, so the refusal is the link's doing.
        let scratch = open_source(dir.path()).expect("the scratch directory opens");
        open_dir_below(scratch.as_fd(), c"outside", &dir).expect("an ordinary directory opens");

        // And the listing comes from the descriptor: a source directory
        // replaced by a symlink after it was opened is not what gets listed.
        let mut names = read_names(source.as_fd(), &dir).expect("the source lists");
        names.sort();
        assert_eq!(names, [c"as-dir", c"as-file", c"own"]);
        std::fs::remove_file(dir.join("source/own")).unwrap();
        std::fs::remove_file(dir.join("source/as-dir")).unwrap();
        std::fs::remove_file(dir.join("source/as-file")).unwrap();
        std::fs::remove_dir(dir.join("source")).unwrap();
        std::os::unix::fs::symlink(dir.join("outside"), dir.join("source")).unwrap();
        assert_eq!(
            read_names(source.as_fd(), &dir).expect("the held directory still lists"),
            Vec::<CString>::new(),
            "the descriptor lists the directory it opened, not the path's new target",
        );
    }

    #[test]
    fn the_source_root_is_followed_and_the_tree_below_it_is_not() {
        // The source path is the caller's own, so a link naming it is followed
        // to the directory it names; a file is refused at the same open, before
        // anything is forked.
        let dir = Scratch::new("copyin-source-root");
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/entry"), b"x").unwrap();
        std::os::unix::fs::symlink("real", dir.join("named-through")).unwrap();
        std::fs::write(dir.join("a-file"), b"not a tree").unwrap();

        let root = open_source(&dir.join("named-through")).expect("the link is followed");
        assert_eq!(
            read_names(root.as_fd(), &dir).expect("the source lists"),
            [c"entry"],
        );
        let err = open_source(&dir.join("a-file")).expect_err("a file is not a source tree");
        assert!(
            matches!(&err, ProvisionError::Io { source, .. }
                if source.raw_os_error() == Some(rustix::io::Errno::NOTDIR.raw_os_error())),
            "{err}",
        );
    }

    /// A file's, a directory's and a link's frame open with the tag, the name
    /// after its length, and the entry's mode, its owner and group as the map
    /// reads them backwards, and its modification time, each little-endian at
    /// the width the child reads it at; a file's size and a link's target
    /// follow.
    ///
    /// Every field holds a value whose bytes read as no other field's: the map
    /// gives the caller's uid and gid different inside ids, the times are set
    /// apart, and the file is not a power of two long.
    #[test]
    fn a_header_is_written_field_by_field() {
        let dir = Scratch::new("copyin-header");
        let source = dir.join("source");
        std::fs::create_dir_all(source.join("sub")).unwrap();
        std::fs::write(source.join("file"), vec![b'x'; 0x0102]).unwrap();
        std::os::unix::fs::symlink("file", source.join("link")).unwrap();
        let tree = open_source(&source).unwrap();
        for (name, seconds) in [
            (c"file", 0x0A0B_0C0D),
            (c"sub", 0x1A1B_1C1D),
            (c"link", 0x2A2B_2C2D),
        ] {
            let stamp = fs::Timespec {
                tv_sec: seconds,
                tv_nsec: 0,
            };
            let stamps = fs::Timestamps {
                last_access: stamp,
                last_modification: stamp,
            };
            fs::utimensat(&tree, name, &stamps, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        }
        let extent = |inside, outside| {
            vec![IdRange {
                inside,
                outside,
                count: 1,
            }]
        };
        let map = crate::ResolvedMap::new(
            extent(7, rustix::process::geteuid().as_raw()),
            extent(9, rustix::process::getegid().as_raw()),
        );
        let ids = Translation::of(&crate::mechanism::ChildMap::Delegated {
            mapper: &crate::DirectMapper::new(),
            map: &map,
        });

        let (frames, stream) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let drained = std::thread::spawn(move || {
            let mut frames_read = Vec::new();
            io::copy(&mut std::fs::File::from(frames), &mut frames_read).unwrap();
            frames_read
        });
        walk(stream.as_fd(), open_source(&source).unwrap(), &source, &ids)
            .expect("the walk succeeds");
        drop(stream);
        let frames = drained.join().expect("the frames are read");

        // The header `name`'s stat makes, field by field at the frame's widths.
        #[allow(clippy::unnecessary_cast)]
        let header = |tag: u8, name: &CStr| {
            let stat = fs::statat(&tree, name, AtFlags::SYMLINK_NOFOLLOW).unwrap();
            let mut bytes = vec![tag];
            bytes.extend_from_slice(&(name.to_bytes().len() as u16).to_le_bytes());
            bytes.extend_from_slice(name.to_bytes());
            bytes.extend_from_slice(&(stat.st_mode as u32).to_le_bytes());
            bytes.extend_from_slice(&7u32.to_le_bytes());
            bytes.extend_from_slice(&9u32.to_le_bytes());
            bytes.extend_from_slice(&(stat.st_mtime as i64).to_le_bytes());
            bytes
        };
        let holds = |expected: &[u8]| frames.windows(expected.len()).any(|at| at == expected);

        let mut file = header(COPY_FILE, c"file");
        file.extend_from_slice(&0x0102u64.to_le_bytes());
        assert!(holds(&file), "{frames:?}");
        assert!(holds(&header(COPY_DIR, c"sub")), "{frames:?}");
        let mut link = header(COPY_SYMLINK, c"link");
        link.extend_from_slice(&4u16.to_le_bytes());
        link.extend_from_slice(b"file");
        assert!(holds(&link), "{frames:?}");
    }

    /// Walks the tree at `source` on a thread whose stack is `stack` bytes, and
    /// answers what the walk did, its frames read and dropped.
    fn walked_on(stack: usize, source: &Path) -> Result<CopyReport, ProvisionError> {
        let map = compose_child_map(&IdentityMap::Single, None).expect("the single map");
        let ids = Translation::of(&map.child_map());
        let (frames, stream) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let drained = std::thread::spawn(move || {
            io::copy(&mut std::fs::File::from(frames), &mut io::sink()).unwrap()
        });
        let source = source.to_path_buf();
        let walked = std::thread::Builder::new()
            .stack_size(stack)
            .spawn(move || walk(stream.as_fd(), open_source(&source)?, &source, &ids))
            .expect("the thread starts")
            .join()
            .expect("the walk returns");
        drained.join().expect("the frames are read");
        walked
    }

    /// A write that broke on a child that reported nothing is that child lost,
    /// which its own report, or an error of the writer's own, is told before.
    #[test]
    fn a_child_lost_while_the_tree_is_sent_is_said_to_be_lost() {
        let io =
            |kind: io::ErrorKind| ProvisionError::io("copying", Path::new("/src/a"), kind.into());
        let rootfs = Path::new("/srv/rootfs");
        let of = |reported, kind| match unfinished(reported, io(kind), rootfs) {
            ProvisionError::Io { op, path, source } => (op, path, source.to_string()),
            other => panic!("an I/O failure, not {other:?}"),
        };
        assert_eq!(
            of(None, io::ErrorKind::BrokenPipe),
            (
                "copying the tree",
                rootfs.to_path_buf(),
                "the process doing it ended without saying why".to_owned()
            )
        );
        assert_eq!(of(None, io::ErrorKind::PermissionDenied).0, "copying");
        let reported = CopyFailure::Step {
            step: crate::mechanism::CopyStep::Create,
            errno: rustix::io::Errno::ISDIR.raw_os_error(),
            entry: b"a".to_vec(),
        };
        let (op, path, _) = of(Some(reported), io::ErrorKind::BrokenPipe);
        assert_eq!((op, path), ("creating a file", rootfs.join("a")));
    }

    /// Set in the rerun of the test below, which takes `SIGPIPE` at its
    /// default action, as a caller may.
    const SIGPIPE_DEFAULT: &str = "FERRODAY_CAGE_TEST_COPY_SIGPIPE_DEFAULT";

    #[test]
    fn a_copy_whose_child_has_gone_reports_it_rather_than_raising_sigpipe() {
        // Rust ignores `SIGPIPE`, and a caller of the library need not, so the
        // copy runs again in a process of its own at the signal's default
        // action, where a write to a child that has gone would end it.
        if std::env::var_os(SIGPIPE_DEFAULT).is_some() {
            crate::mechanism::sys::set_disposition(
                rustix::process::Signal::PIPE,
                crate::mechanism::sys::Disposition::Default,
            )
            .expect("SIGPIPE takes its default action");
            let scratch = Scratch::for_test("copyin", "sigpipe");
            let (source, dest) = (scratch.join("source"), scratch.join("dest"));
            std::fs::create_dir_all(dest.join("a")).unwrap();
            std::fs::write(dest.join("a/kept"), b"kept").unwrap();
            // A file where the destination holds a directory with something in
            // it, which the child refuses as it reads the file's header, and
            // more data behind the header than anything between the two holds,
            // which is written after the child has gone.
            std::fs::create_dir(&source).unwrap();
            std::fs::write(source.join("a"), vec![0x5a; 8 << 20]).unwrap();
            match CopyIn::new(&source, &dest).run() {
                Err(ProvisionError::Io { path, .. }) => assert_eq!(path, dest.join("a")),
                other => panic!("expected the child's refusal of a, got {other:?}"),
            }
            return;
        }
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let mut rerun = ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
            a_copy_whose_child_has_gone_reports_it_rather_than_raising_sigpipe
        ));
        rerun.env(SIGPIPE_DEFAULT, "1");
        let output = ferroday_cage_testkit::process::run_bounded(
            &mut rerun,
            std::time::Duration::from_secs(60),
        );
        assert!(
            output.status.success(),
            "the rerun failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn a_destination_the_source_holds_is_refused_before_anything_is_copied() {
        // A copy into a directory of the tree it copies would descend into what
        // it had just written, however the destination is named.
        let scratch = Scratch::for_test("copyin", "dest-inside");
        let source = scratch.join("source");
        std::fs::create_dir_all(source.join("etc")).unwrap();
        std::fs::write(source.join("etc/hosts"), b"127.0.0.1 localhost\n").unwrap();
        std::fs::create_dir(source.join("root")).unwrap();
        std::os::unix::fs::symlink("source/root", scratch.join("alias")).unwrap();
        for dest in [source.clone(), source.join("root"), scratch.join("alias")] {
            match CopyIn::new(&source, &dest).run() {
                Err(ProvisionError::CopyDestInside { path, tree }) => {
                    assert_eq!(path, dest);
                    assert_eq!(tree, source);
                }
                other => panic!("expected {} refused, got {other:?}", dest.display()),
            }
        }
        assert!(
            !source.join("root/etc").exists(),
            "nothing was copied into the source"
        );
    }

    #[test]
    fn a_tree_as_deep_as_the_walk_goes_is_walked_on_a_small_stack() {
        // musl gives a thread 128 KiB of stack, and a walk of call frames, one
        // a level, each holding what reads a link, needs several times that.
        let scratch = Scratch::for_test("copyin", "deep");
        let mut deepest = scratch.join("source");
        for _ in 0..MAX_DEPTH - 1 {
            deepest.push("d");
        }
        std::fs::create_dir_all(&deepest).unwrap();
        std::fs::write(deepest.join("file"), b"contents").unwrap();
        std::os::unix::fs::symlink("file", deepest.join("link")).unwrap();
        let report = walked_on(128 * 1024, &scratch.join("source")).expect("the tree is walked");
        assert_eq!(report, CopyReport::default());

        // One level more is refused, naming the directory.
        deepest.push("d");
        std::fs::create_dir(&deepest).unwrap();
        match walked_on(128 * 1024, &scratch.join("source")) {
            Err(ProvisionError::EntryRefused { path, reason }) => {
                assert_eq!(path, deepest);
                assert!(reason.contains("deeper"), "{reason}");
            }
            other => panic!("expected the tree refused, got {other:?}"),
        }
    }

    #[test]
    fn a_name_that_stopped_holding_the_file_typed_is_refused_without_waiting() {
        // The walk types an entry, then opens it to stream it. A named pipe put
        // at the name in between would hold a blocking open until something
        // wrote to it, and another file would be streamed under the first one's
        // metadata. Both are refused at once as a source that changed.
        use std::sync::mpsc;
        use std::time::Duration;

        let dir = Scratch::new("copyin-typed");
        let source = open_source(&dir).expect("the scratch directory opens");
        let typed = |name: &CStr| {
            fs::statat(source.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW).expect("the entry stats")
        };

        std::fs::write(dir.join("intact"), b"x").unwrap();
        let intact = typed(c"intact");
        open_typed_file(source.as_fd(), c"intact", &intact, &dir).expect("the file opens");

        std::fs::write(dir.join("piped"), b"x").unwrap();
        let piped = typed(c"piped");
        std::fs::remove_file(dir.join("piped")).unwrap();
        fs::mknodat(
            source.as_fd(),
            c"piped",
            fs::FileType::Fifo,
            fs::Mode::RUSR,
            0,
        )
        .unwrap();
        let (sent, received) = mpsc::channel();
        let pipe_dir = dir.to_path_buf();
        std::thread::spawn(move || {
            let source = open_source(&pipe_dir).expect("the scratch directory opens");
            let _ = sent.send(open_typed_file(source.as_fd(), c"piped", &piped, &pipe_dir));
        });
        let outcome = received
            .recv_timeout(Duration::from_secs(10))
            .expect("the open waited on the named pipe");
        assert!(
            matches!(outcome, Err(ProvisionError::SourceChanged { .. })),
            "{outcome:?}",
        );

        // The replacement exists before the original goes, so it cannot be
        // given the original's freed inode number.
        std::fs::write(dir.join("swapped"), b"x").unwrap();
        let swapped = typed(c"swapped");
        std::fs::write(dir.join("replacement"), b"another file").unwrap();
        std::fs::rename(dir.join("replacement"), dir.join("swapped")).unwrap();
        assert!(
            matches!(
                open_typed_file(source.as_fd(), c"swapped", &swapped, &dir),
                Err(ProvisionError::SourceChanged { .. })
            ),
            "a different file was opened under the typed one's metadata",
        );
    }

    #[test]
    fn a_file_matching_its_recorded_size_streams_cleanly() {
        let dir = Scratch::new("copyin-intact");
        let path = dir.join("file");
        std::fs::write(&path, b"exactly this").unwrap();
        stream_at(&path, 12).expect("an unchanged file copies");
    }

    #[test]
    fn a_file_shorter_than_its_recorded_size_is_padded_and_refused() {
        // The padding keeps the frame the length the child is counting on, and
        // the refusal is what stops a zero-padded binary being reported as a
        // copy. Both, not either.
        let dir = Scratch::new("copyin-short");
        let path = dir.join("file");
        std::fs::write(&path, b"short").unwrap();
        match stream_at(&path, 4096) {
            Err(ProvisionError::SourceChanged {
                path: changed,
                recorded,
            }) => {
                assert_eq!(changed, path);
                assert_eq!(recorded, 4096, "the frame's committed length is reported");
            }
            other => panic!("expected a source-changed refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_file_longer_than_its_recorded_size_is_refused_too() {
        // The grown case truncates rather than pads, and was the quieter of the
        // two: the loop simply stops at the declared length with nothing to
        // notice. One read past the end is what notices.
        let dir = Scratch::new("copyin-grown");
        let path = dir.join("file");
        std::fs::write(&path, b"much more than was recorded").unwrap();
        match stream_at(&path, 4) {
            Err(ProvisionError::SourceChanged { recorded, .. }) => assert_eq!(recorded, 4),
            other => panic!("expected a source-changed refusal, got {other:?}"),
        }
    }

    /// A capability value of `revision` granting `CAP_NET_RAW`, rooted at
    /// `root` where the revision names one.
    fn capability(revision: u8, root: Option<u32>) -> Vec<u8> {
        let mut value = vec![1, 0, 0, revision];
        value.extend_from_slice(&[0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        if let Some(root) = root {
            value.extend_from_slice(&root.to_le_bytes());
        }
        value
    }

    #[test]
    fn each_attribute_is_carried_restated_or_reported() {
        // A subordinate map: inside 0 is host 100000.
        let extent = vec![IdRange {
            inside: 0,
            outside: 100_000,
            count: 65_536,
        }];
        let map = crate::ResolvedMap::new(extent.clone(), extent);
        let ids = Translation::of(&crate::mechanism::ChildMap::Delegated {
            mapper: &crate::DirectMapper::new(),
            map: &map,
        });
        const NONE: u32 = ferroday_cage_testkit::xattr::NO_ID;
        let masked = |named: u32| {
            ferroday_cage_testkit::xattr::acl(&[
                (0x01, 6, NONE),
                (0x02, 6, named),
                (0x04, 0, NONE),
                (0x10, 6, NONE),
                (0x20, 0, NONE),
            ])
        };
        // `masked` without its named user, the mask still bounding the owning
        // group.
        let unnamed = ferroday_cage_testkit::xattr::acl(&[
            (0x01, 6, NONE),
            (0x04, 0, NONE),
            (0x10, 6, NONE),
            (0x20, 0, NONE),
        ]);
        let read: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (
                b"security.selinux".to_vec(),
                b"system_u:object_r:etc_t:s0".to_vec(),
            ),
            (b"user.overlay.opaque".to_vec(), b"y".to_vec()),
            (b"user.comment".to_vec(), b"kept".to_vec()),
            (b"trusted.md5".to_vec(), b"x".to_vec()),
            (b"security.SMACK64".to_vec(), b"_".to_vec()),
            (b"security.other".to_vec(), b"x".to_vec()),
            (b"system.nfs4_acl".to_vec(), b"x".to_vec()),
            (b"system.posix_acl_access".to_vec(), masked(5)),
            (
                b"security.capability".to_vec(),
                capability(3, Some(100_000)),
            ),
        ];
        let (attributes, skipped) = judge(read, fs::FileType::RegularFile, 0o4660, &ids);

        // The user attribute as it stands, and the capability rooted at the
        // map's root inside. The host's own labels and the overlay's
        // bookkeeping are left out unreported. The access list names host uid
        // 5, which the map has no inside id for: it is carried without that
        // entry and reported, and the entry keeps its own mode.
        assert_eq!(
            attributes.carried,
            vec![
                (b"security.capability".to_vec(), capability(3, Some(0))),
                (b"system.posix_acl_access".to_vec(), unnamed.clone()),
                (b"user.comment".to_vec(), b"kept".to_vec()),
            ],
        );
        assert_eq!(attributes.mode, None);
        let reasons: Vec<(&[u8], AttributeSkip)> = skipped
            .iter()
            .map(|(name, reason)| (name.as_slice(), *reason))
            .collect();
        assert_eq!(
            reasons,
            vec![
                (&b"trusted.md5"[..], AttributeSkip::Unsettable),
                (b"security.other", AttributeSkip::Unsettable),
                (b"system.nfs4_acl", AttributeSkip::Unsettable),
                (b"system.posix_acl_access", AttributeSkip::UnmappedId),
            ],
        );

        // A list the map can name lands naming the inside id.
        let (attributes, skipped) = judge(
            vec![
                (b"system.posix_acl_access".to_vec(), masked(100_042)),
                (b"system.posix_acl_default".to_vec(), masked(100_042)),
            ],
            fs::FileType::Directory,
            0o770,
            &ids,
        );
        assert!(skipped.is_empty(), "{skipped:?}");
        assert_eq!(attributes.mode, None);
        assert_eq!(
            attributes.carried,
            vec![
                (b"system.posix_acl_access".to_vec(), masked(42)),
                (b"system.posix_acl_default".to_vec(), masked(42)),
            ],
        );

        // A default list naming an id the map cannot name is carried without
        // that entry, so what the directory's new entries inherit is no more
        // open than it was; a capability rooted outside the map, or of a
        // revision the kernel will not store, is left off.
        let (attributes, skipped) = judge(
            vec![
                (b"security.capability".to_vec(), capability(3, Some(7))),
                (b"system.posix_acl_default".to_vec(), masked(5)),
            ],
            fs::FileType::Directory,
            0o770,
            &ids,
        );
        assert_eq!(
            attributes.carried,
            vec![(b"system.posix_acl_default".to_vec(), unnamed)],
        );
        assert_eq!(
            skipped,
            vec![
                (b"security.capability".to_vec(), AttributeSkip::UnmappedId),
                (
                    b"system.posix_acl_default".to_vec(),
                    AttributeSkip::UnmappedId
                ),
            ],
        );
        let (_, skipped) = judge(
            vec![(b"security.capability".to_vec(), capability(1, None))],
            fs::FileType::RegularFile,
            0o755,
            &ids,
        );
        assert_eq!(
            skipped,
            vec![(b"security.capability".to_vec(), AttributeSkip::Unsettable)]
        );

        // A link holds nothing anything unprivileged can set.
        let (attributes, skipped) = judge(
            vec![(b"trusted.link".to_vec(), b"x".to_vec())],
            fs::FileType::Symlink,
            0o777,
            &ids,
        );
        assert!(attributes.carried.is_empty());
        assert_eq!(
            skipped,
            vec![(b"trusted.link".to_vec(), AttributeSkip::Unsettable)]
        );
    }

    #[test]
    fn a_file_capability_is_copied_rooted_at_the_rootfs_root() {
        // Nothing unprivileged can give a file a capability outside a user
        // namespace, so the source is staged by the copy's own child, as the
        // namespace's root: the plain form it is handed lands rooted at the
        // namespace's root, the caller. A copy of that tree into another rootfs
        // reads the root across the map and lands it at the same place.
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let dir = Scratch::new("copyin-capability");
        let staged = dir.join("staged");
        let rootfs = dir.join("rootfs");
        std::fs::create_dir_all(&staged).unwrap();
        std::fs::create_dir_all(&rootfs).unwrap();

        let mut frames = vec![COPY_FILE];
        frames.extend_from_slice(&4u16.to_le_bytes());
        frames.extend_from_slice(b"ping");
        frames.extend_from_slice(&0o755u32.to_le_bytes());
        frames.extend_from_slice(&0u32.to_le_bytes());
        frames.extend_from_slice(&0u32.to_le_bytes());
        frames.extend_from_slice(&0i64.to_le_bytes());
        frames.extend_from_slice(&3u64.to_le_bytes());
        frames.push(frame::RUN_DATA);
        frames.extend_from_slice(&3u64.to_le_bytes());
        frames.extend_from_slice(b"elf");
        let plain = capability(2, None);
        frames.extend_from_slice(&1u16.to_le_bytes());
        frames.extend_from_slice(&(file_capability::NAME.to_bytes().len() as u16).to_le_bytes());
        frames.extend_from_slice(file_capability::NAME.to_bytes());
        frames.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        frames.extend_from_slice(&plain);
        frames.push(COPY_END);
        let map = compose_child_map(&IdentityMap::Single, None).expect("the single map");
        let staged_c = CString::new(staged.as_os_str().as_bytes()).unwrap();
        let child = start_copy_in(&staged_c, map.child_map()).expect("the child starts");
        put(child.stream(), &frames, &staged).expect("the frames are sent");
        child.finish().expect("the child gives the capability");

        let held = |path: &Path| {
            let name = file_capability::NAME.to_str().expect("the name is text");
            ferroday_cage_testkit::xattr::get(path, name).expect("the file holds a capability")
        };
        let caller = rustix::process::geteuid().as_raw();
        let staged_capability = held(&staged.join("ping"));
        assert_eq!(
            staged_capability,
            capability(3, Some(caller)),
            "a capability set inside a namespace is rooted at its root",
        );

        let report = CopyIn::new(&staged, &rootfs)
            .run()
            .expect("the copy succeeds");
        assert_eq!(report, CopyReport::default());
        assert_eq!(held(&rootfs.join("ping")), staged_capability);
    }

    #[test]
    fn a_sparse_file_is_copied_sparse() {
        // A sandbox makes a file eight tebibytes long with `truncate -s 8T`
        // and no data; ext4 holds a file up to a block short of sixteen.
        // Copied as the zeros it reads as, it would fill the destination's
        // disk; copied as runs, it costs its data.
        use std::os::unix::fs::{FileExt, MetadataExt};

        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        const SIZE: u64 = 8 << 40;
        let dir = Scratch::new("copyin-sparse");
        let (source, rootfs) = (dir.join("source"), dir.join("rootfs"));
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&rootfs).unwrap();
        let file = std::fs::File::create(source.join("big")).unwrap();
        file.set_len(SIZE).unwrap();
        for (at, data) in [(0, &b"head"[..]), (1 << 30, b"middle"), (SIZE - 4, b"tail")] {
            file.write_all_at(data, at).unwrap();
        }
        drop(file);
        let held = std::fs::metadata(source.join("big")).unwrap();
        if held.blocks() * 512 >= 1 << 30 {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem keeps no holes in a sparse file");
            return;
        }

        let report = CopyIn::new(&source, &rootfs)
            .run()
            .expect("the sparse file copies");
        assert_eq!(report, CopyReport::default());
        let copied = std::fs::File::open(rootfs.join("big")).unwrap();
        let meta = copied.metadata().unwrap();
        assert_eq!(meta.len(), SIZE);
        assert!(
            meta.blocks() <= held.blocks() * 2,
            "the copy holds {} blocks where the source holds {}",
            meta.blocks(),
            held.blocks(),
        );
        // Whatever either file holds as data, both read the same there; the
        // rest of each is a hole, and reads as zeros.
        let source = std::fs::File::open(source.join("big")).unwrap();
        for file in [&source, &copied] {
            let mut at = 0;
            while let Ok(start) = rustix::fs::seek(file, rustix::fs::SeekFrom::Data(at)) {
                let end = rustix::fs::seek(file, rustix::fs::SeekFrom::Hole(start)).unwrap();
                let len = usize::try_from(end - start).unwrap();
                let (mut want, mut got) = (vec![0u8; len], vec![0u8; len]);
                source.read_exact_at(&mut want, start).unwrap();
                copied.read_exact_at(&mut got, start).unwrap();
                assert!(got == want, "the bytes from {start} to {end} differ");
                at = end;
            }
        }
    }

    #[test]
    fn an_empty_file_recorded_as_empty_is_not_a_change() {
        // The zero-length case reads nothing and must not look like a file that
        // vanished: the check past the end is what tells them apart.
        let dir = Scratch::new("copyin-empty");
        let path = dir.join("file");
        std::fs::write(&path, b"").unwrap();
        stream_at(&path, 0).expect("an empty file copies");
    }

    #[test]
    fn a_rootfs_holding_a_nul_is_refused_naming_the_nul() {
        let source = Scratch::for_test("copyin", "nul-rootfs");
        let rootfs = Path::new("/rootfs\0beside");
        let err = CopyIn::new(&source, rootfs)
            .run()
            .expect_err("no path holds a NUL");
        assert!(
            matches!(
                &err,
                ProvisionError::Io { op: "copying into", path, source }
                    if path == rootfs
                        && source.kind() == io::ErrorKind::InvalidInput
                        && source.to_string().contains("nul byte")
            ),
            "{err:?}",
        );
    }
}
