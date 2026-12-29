//! Where an entry is placed: its path held to its rules ([`validate_path`]),
//! the directory it resolves to inside the root, over a base where there is one
//! ([`open_parent`]), and what is done with whatever already holds its name.

use std::cell::RefCell;
use std::ffi::CString;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::rc::Rc;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::super::containment::{self, Made};
use super::super::error::ProvisionError;
use super::super::overlay::{self, Reached};
use super::deferred::{DeferredDirs, DirMeta};
use super::{CONTAINMENT, Tree};
use crate::path::{self, LeadingSlash, Refused};

/// The mode of a directory the extraction implies but no entry names.
///
/// An archive that carries `usr/lib/x` without an entry for `usr/lib` leaves
/// the mode of that directory unstated; the conventional `0755` is the only
/// answer available, and it is the one every other extractor gives.
const IMPLIED_DIR_MODE: u32 = 0o755;

/// Opens the directory at `path`, a tree an extraction writes into or reads
/// as a base, as the anchor every resolve beneath it starts from.
pub(super) fn open_root(path: &Path) -> Result<OwnedFd, ProvisionError> {
    containment::open_top(path, OFlags::RDONLY).map_err(ProvisionError::at("opening", path))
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
pub(super) fn validate_path(
    raw: &[u8],
    context: &[u8],
    noun: &str,
) -> Result<Vec<Vec<u8>>, ProvisionError> {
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
pub(super) struct Parent {
    /// The directory itself, in the extraction root.
    pub(super) dir: OwnedFd,
    /// The base's own directory at the same path, where the extraction is
    /// layered and the overlay shows the base there. What an entry that is not
    /// a directory consults before superseding the name; see
    /// [`refuse_superseding_a_base_directory`].
    lower: Option<OwnedFd>,
}

/// The directory the entry before was placed in, where the tree is layered, for
/// an entry of the same parent to be placed in without the chain being walked
/// again.
///
/// The walk through the merged view ([`overlay::copy_up`]) costs several calls a
/// component in each layer, and an archive lists what one directory holds
/// together. The root holds every name on the chain once it is walked, so what
/// the chain resolves to changes only where one of those names comes to hold
/// something else. [`forget`](Self::forget) is what every step that could do
/// that calls: the placing of a directory, of a symbolic link and of a hard
/// link, and of any entry that takes a name something held
/// ([`create_replacing`]), which can be a link the chain itself goes through.
///
/// It serves one archive, or one host tree, whose entries are all that is
/// written to the tree meanwhile. An extraction that is not layered has none,
/// and resolves each entry's parent from the root: there it is the one call.
#[derive(Default)]
pub(super) struct LastParent(RefCell<Option<Resolved>>);

/// A chain of directories, and the one it names.
type Resolved = (Vec<Vec<u8>>, Rc<Parent>);

impl LastParent {
    /// The directory `chain` names, where the entry before was placed in it.
    fn at(&self, chain: &[Vec<u8>]) -> Option<Rc<Parent>> {
        match &*self.0.borrow() {
            Some((last, parent)) if last == chain => Some(Rc::clone(parent)),
            _ => None,
        }
    }

    /// Holds `parent` as the directory `chain` names.
    fn hold(&self, chain: &[Vec<u8>], parent: &Rc<Parent>) {
        *self.0.borrow_mut() = Some((chain.to_vec(), Rc::clone(parent)));
    }

    /// Lets go of the directory, whose chain may lead elsewhere by now.
    pub(super) fn forget(&self) {
        *self.0.borrow_mut() = None;
    }
}

/// Opens an entry's parent directory beneath the root, creating missing
/// intermediate directories.
///
/// Resolution is kernel-scoped to the root ([`CONTAINMENT`]): a link in the
/// chain, absolute or climbing with `..`, resolves inside the root as the root
/// itself resolves it, and nothing resolves outside. Where the tree is layered, the
/// chain is first walked through the merged view with the root made to hold
/// what that view holds along it ([`overlay::copy_up`]), so the kernel's
/// resolution then goes where the mounted overlay would, and an entry with the
/// parent of the one before it is given that one's ([`LastParent`]).
///
/// A directory created here is a parent the archive implied but never named,
/// and gets the conventional `0755` at once, or, where it stands in for one of
/// the base's, the base's own mode and modification time. Those are recorded in
/// `dir_meta`, the deferred metadata the caller applies once every entry is
/// written, rather than applied: the parent's contents are still to be
/// created, and a mode denying its owner write or search would refuse them. It
/// is created `0700` until they are.
pub(super) fn open_parent(
    tree: Tree<'_>,
    components: &[Vec<u8>],
    entry_path: &[u8],
    dir_meta: &mut DeferredDirs,
) -> Result<Rc<Parent>, ProvisionError> {
    let parent = &components[..components.len() - 1];
    if let Some(last) = tree.last_parent.at(parent) {
        return Ok(last);
    }
    let lower = match walk_merged(tree, parent, dir_meta) {
        Ok(Some(Reached::Directory(found))) => found,
        Ok(Some(Reached::Short) | None) => None,
        Err(errno) => return Err(parent_error(errno, entry_path)),
    };
    let dir = containment::create_dirs(tree.root, parent, CONTAINMENT, &mut |made| {
        place_made(made, dir_meta)
    })
    .map_err(|errno| parent_error(errno, entry_path))?;
    let opened = Rc::new(Parent { dir, lower });
    if tree.lower.is_some() {
        tree.last_parent.hold(parent, &opened);
    }
    Ok(opened)
}

/// Makes the root hold, along `components`, what the merged view of a layered
/// extraction shows there ([`overlay::copy_up`]), recording what it carries
/// up; `None` where the extraction is not layered and the root is all there is.
pub(super) fn walk_merged(
    tree: Tree<'_>,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<Option<Reached>, Errno> {
    let Some(base) = tree.lower else {
        return Ok(None);
    };
    overlay::copy_up(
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
            DirMeta::of(stat.st_mode & 0o7777, Some(overlay::modified(stat))),
        ),
        None => {
            dir_meta.forget(&rustix::fs::fstat(made.dir)?);
            rustix::fs::fchmod(made.dir, Mode::from_raw_mode(IMPLIED_DIR_MODE))?;
        }
    }
    Ok(())
}

/// The own path of the directory `components` names, which an entry of
/// `entry_path` has just been written at: the path with no link on it, by which
/// the deferred pass opens the directory again.
///
/// What the entry's name resolves through is its parent, since the directory
/// itself is no link.
pub(super) fn own_path(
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
            crate::path::from_bytes(entry_path),
            errno.into(),
        ),
    }
}

/// Resolves `components` beneath the root as a directory, without following
/// magic links and without leaving the root.
///
/// `O_PATH`: the descriptor is only ever the anchor of a later `*at` call.
pub(super) fn open_dir_at(root: BorrowedFd<'_>, components: &[Vec<u8>]) -> Result<OwnedFd, Errno> {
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
pub(super) fn prepare_dir(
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
    let creating = |errno: Errno| {
        ProvisionError::io(
            "creating",
            crate::path::from_bytes(entry_path),
            errno.into(),
        )
    };
    rustix::fs::mkdirat(parent, leaf, Mode::from_raw_mode(0o700)).map_err(creating)?;
    if tree.lower.is_some() {
        let dir = crate::provision::containment::open_child_dir(parent, leaf, OFlags::RDONLY)
            .map_err(creating)?;
        overlay::mark_opaque(dir.as_fd()).map_err(creating)?;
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
pub(super) fn refuse_superseding_a_base_directory(
    parent: &Parent,
    leaf: &CString,
    entry_path: &[u8],
) -> Result<(), ProvisionError> {
    let Some(below) = &parent.lower else {
        return Ok(());
    };
    let inspecting = |errno: Errno| {
        ProvisionError::io(
            "inspecting",
            crate::path::from_bytes(entry_path),
            errno.into(),
        )
    };
    match rustix::fs::statat(&parent.dir, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) != FileType::Directory => return Ok(()),
        Ok(_) => {
            if overlay::child_is_opaque(parent.dir.as_fd(), leaf).map_err(inspecting)? {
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

/// What placing a directory found at its name, and so what is recorded for it.
pub(super) enum Placed {
    /// The directory was made: at a free name, or in place of a file, a
    /// symlink to a non-directory, or a dangling symlink, which it replaces per
    /// the tar convention that a later entry supersedes an earlier one.
    Made,
    /// A real directory was there, made for an entry beneath it or by an
    /// earlier entry, and is kept.
    Existing,
    /// A symlink that resolves within the tree to a directory was there — a
    /// merged-usr alias such as `/lib -> usr/lib`. Kept untouched: the
    /// directory is present through the alias, and the entry's children resolve
    /// through it exactly as a file entry's parent does. No metadata is applied,
    /// which would otherwise fall on the symlink or its target.
    Alias,
}

/// Places the directory `leaf` under `parent`, which `components` name in the
/// tree: makes it where the name is free, keeps a directory or an alias of one
/// that holds the name, and replaces anything else that does.
///
/// The merged-usr case is the reason a name already taken is not a plain
/// is-a-directory test. A usrmerged rootfs ships `/lib`, `/bin`, `/sbin` (and
/// their multilib siblings) as symlinks into `/usr`; the dynamic linker is
/// reachable only through them. A package's own bare directory entry for such a
/// path — a kernel image's `./lib/` for `/lib/modules`, say — must not replace
/// the symlink with a real directory, or the linker at `/usr/lib/.../ld-linux-*`
/// stops resolving as `/lib/ld-linux-*` and nothing dynamically linked can run.
/// `dpkg` applies the same aliasing. The rule is general — a symlink resolving
/// to a directory is satisfied — so it covers every aliased path without naming
/// any. The tree's root anchors the contained follow that recognizes the alias,
/// and an absolute alias (`bin -> /usr/bin`) is one as much as a relative one.
///
/// The tree's [`LastParent`] is let go of, since a chain can lead through the
/// name to somewhere else once it holds a directory.
///
/// A directory made is owner-only until the pass after the walk gives it its
/// mode, since `mkdirat` honors the umask and the mode may deny its owner the
/// writes beneath it.
pub(super) fn place_dir(
    tree: Tree<'_>,
    parent: &OwnedFd,
    leaf: &CString,
    components: &[Vec<u8>],
    entry_path: &[u8],
) -> Result<Placed, ProvisionError> {
    tree.last_parent.forget();
    match rustix::fs::mkdirat(parent, leaf, Mode::from_raw_mode(0o700)) {
        Ok(()) => return Ok(Placed::Made),
        Err(Errno::EXIST) => {}
        Err(errno) => {
            return Err(ProvisionError::io(
                "creating",
                crate::path::from_bytes(entry_path),
                errno.into(),
            ));
        }
    }
    let stat = rustix::fs::statat(parent, leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(
        ProvisionError::at("inspecting", crate::path::from_bytes(entry_path)),
    )?;
    let file_type = FileType::from_raw_mode(stat.st_mode);
    if file_type.is_dir() {
        return Ok(Placed::Existing);
    }
    if file_type.is_symlink() {
        match open_dir_at(tree.root, components) {
            // The symlink resolves, following in-tree, to a directory: an alias.
            Ok(_) => return Ok(Placed::Alias),
            // What it leads to cannot be told, so it is not taken for a link
            // to nothing.
            Err(Errno::ACCESS) => return Err(resolve_error(Errno::ACCESS, entry_path)),
            Err(_) => {}
        }
    }
    remove_at(parent, leaf, entry_path)?;
    make_replacement_dir(tree, parent, leaf, entry_path)?;
    Ok(Placed::Made)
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
pub(super) fn resolve_error(errno: Errno, entry_path: &[u8]) -> ProvisionError {
    match errno {
        Errno::XDEV => entry_unsafe(entry_path, "the path resolves outside the extraction root"),
        Errno::LOOP => entry_refused(
            entry_path,
            "the path resolves through a loop of symbolic links, or through more of them than \
             the kernel follows",
        ),
        Errno::NOTDIR => entry_refused(entry_path, "a parent component is not a directory"),
        errno => ProvisionError::io(
            "resolving",
            crate::path::from_bytes(entry_path),
            errno.into(),
        ),
    }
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
///
/// What held the name may be a link another entry's parent resolves through, so
/// one that is replaced takes the tree's [`LastParent`] with it.
pub(super) fn create_replacing<T>(
    tree: Tree<'_>,
    entry_path: &[u8],
    mut create: impl FnMut() -> Result<T, Errno>,
    parent: &OwnedFd,
    leaf: &CString,
) -> Result<T, ProvisionError> {
    let mut held = false;
    containment::replacing(parent, leaf, || {
        // Asked again only once what held the name is gone.
        if std::mem::replace(&mut held, true) {
            tree.last_parent.forget();
        }
        create()
    })
    .map_err(|errno| creating_error(errno, entry_path))
}

/// A replacing creation's failure, as [`create_replacing`] reports it.
pub(super) fn creating_error(errno: Errno, entry_path: &[u8]) -> ProvisionError {
    if errno == Errno::EXIST {
        ProvisionError::io(
            "creating",
            crate::path::from_bytes(entry_path),
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the name could not be replaced",
            ),
        )
    } else {
        ProvisionError::io(
            "creating",
            crate::path::from_bytes(entry_path),
            errno.into(),
        )
    }
}

/// [`containment::remove_at`], reported as this side's failure: naming the
/// archive entry a caller can act on rather than the errno the kernel gave.
fn remove_at(parent: &OwnedFd, leaf: &CString, entry_path: &[u8]) -> Result<(), ProvisionError> {
    containment::remove_at(parent, leaf).map_err(ProvisionError::at(
        "replacing",
        crate::path::from_bytes(entry_path),
    ))
}

/// Joins path components with `/`.
pub(super) fn join(components: &[Vec<u8>]) -> Vec<u8> {
    components.join(&b'/')
}

/// Splits an entry's path, which names something, into the name it is placed at
/// and the directories that name is in.
pub(super) fn split_leaf<'a>(
    components: &'a [Vec<u8>],
    entry_path: &[u8],
) -> Result<(CString, &'a [Vec<u8>]), ProvisionError> {
    let (leaf, chain) = components.split_last().expect("non-empty");
    Ok((component_cstr(leaf, entry_path)?, chain))
}

/// A single path component as a `CString` (components are pre-validated,
/// so a NUL cannot occur; the error path is defensive).
fn component_cstr(component: &[u8], entry_path: &[u8]) -> Result<CString, ProvisionError> {
    CString::new(component.to_vec())
        .map_err(|_| entry_unsafe(entry_path, "the path contains a NUL byte"))
}

/// Builds [`ProvisionError::EntryUnsafe`], for an entry that tried to reach
/// outside the extraction root.
pub(super) fn entry_unsafe(path: &[u8], reason: impl Into<String>) -> ProvisionError {
    ProvisionError::EntryUnsafe {
        path: crate::path::from_bytes(path).to_path_buf(),
        reason: reason.into(),
    }
}

/// Builds [`ProvisionError::EntryRefused`], for an entry the extractor cannot
/// write for a reason that is not a containment failure — a malformed archive,
/// rather than one reaching for the host.
pub(super) fn entry_refused(path: &[u8], reason: impl Into<String>) -> ProvisionError {
    ProvisionError::entry_refused(crate::path::from_bytes(path), reason)
}
