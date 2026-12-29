//! Opening a directory the kernel keeps inside a tree.
//!
//! Both halves of provisioning walk a tree they do not trust — the extractor
//! writes an archive's entries into one, the host-side steps read and write a
//! rootfs that untrusted code has already run in — and both walk it the same
//! way: `openat2` against a descriptor for the tree's root, with a resolve flag
//! that makes the kernel, not a text inspection of the path, the thing that
//! keeps the walk inside.
//!
//! [`open_dir`] is that call. What each caller decides is the containment flag
//! and the access the descriptor is for; everything else about the call is the
//! same wherever it is made, and is stated here once. [`create_dirs`] is the
//! same walk for a chain whose missing links are to be made.
//!
//! # The two containment flags
//!
//! `RESOLVE_IN_ROOT` re-anchors an absolute symbolic link at the tree's root,
//! which is what such a link means to a tree that is a root filesystem: `/lib
//! -> /usr/lib` inside a rootfs names the rootfs's own `/usr/lib`, both to the
//! sandbox that pivots into it and to the host-side step writing to it
//! beforehand. Every tree provisioning writes is one, so the extractor and the
//! host-side steps both resolve this way. `RESOLVE_BENEATH` refuses every
//! absolute link instead, including one whose target would land back inside
//! the tree; it suits a walk that follows no link at all, where the two agree.
//!
//! Either way the walk cannot leave the tree. The flags differ only in what
//! they do with a link that names a path from a root.
//!
//! # Creating over what is already there
//!
//! [`replacing`] is here for the same reason [`open_dir`] is. Both halves of
//! provisioning create entries in a tree that may already hold something at the
//! name, and so does the copy-in child laying a host tree into a root. All of
//! them answer it the same way: remove whatever is there, an empty directory
//! included, and create again. What differs between them is only what a failure
//! is called — the extractor reports a `ProvisionError` naming the archive
//! entry, the host-side steps an errno the operation's own error carries, the
//! child a step and an errno — so the errno-level algorithm is stated once and
//! each caller says what its failures are.
//!
//! # Opening what a walk found or made
//!
//! A walk that inspects a name and then opens it can find something else
//! there by the time it opens it. [`open_typed_file`] opens a regular file the
//! caller has just looked at, and [`open_created_fifo`] a named pipe it has
//! just made. Neither waits on whatever has taken the name, and each refuses
//! anything but the entry the caller meant. Both allocate nothing, so the
//! mechanism's post-fork walks use them as the host-side steps do, and so does
//! [`read_link`], which reads the target of a link a walk found into a buffer
//! of the caller's and says when the target did not fit it.

#[cfg(feature = "tarball")]
pub(crate) use crate::mechanism::postfork::containment::remove_at;
pub(crate) use crate::mechanism::postfork::containment::{
    link_replacing, open_child_dir, open_child_dir_on_mount, open_created_fifo, open_dir_path,
    open_typed_file, read_link, rename_noreplace, replacing,
};

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, Stat};
use rustix::io::Errno;

use super::status::EntryId;
#[cfg(feature = "tarball")]
use crate::mechanism::bounds::LINK_BUF;

/// Whether the directory `dir` holds is the one `tree` holds, or lies beneath
/// it, as the kernel reaches each rather than as a path spells it.
///
/// `dir`, and each directory above it in turn, is compared with `tree` by
/// device and inode, up to the root of this process's view. A directory above
/// is reached through `..`, which the kernel answers from where a directory
/// is rather than from any name, so a link cannot lead the walk astray. A link
/// in either path, a `..` in it, and a second path a bind mount presents a
/// directory at all give the one answer, since a bind mount presents the inode
/// it binds.
///
/// Every check that two trees one call names are apart asks this: a copy whose
/// destination would be a tree it is still reading, an export into the tree it
/// archives, and a layered build's upper and base.
pub(crate) fn lies_within(dir: BorrowedFd<'_>, tree: BorrowedFd<'_>) -> io::Result<bool> {
    let id = |dir: BorrowedFd<'_>| rustix::fs::fstat(dir).map(|stat| EntryId::of(&stat));
    let tree = id(tree)?;
    let up = |at: BorrowedFd<'_>| {
        rustix::fs::openat(
            at,
            c"..",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
    };
    let mut here = id(dir)?;
    if here == tree {
        return Ok(true);
    }
    let mut at = up(dir)?;
    loop {
        let above = id(at.as_fd())?;
        // The root of this process's view is its own `..`.
        if above == here {
            return Ok(false);
        }
        if above == tree {
            return Ok(true);
        }
        here = above;
        at = up(at.as_fd())?;
    }
}

/// The mode a directory is created with before its caller states the one it
/// keeps.
///
/// Owner-only, so a directory never sits at a permissive mode in the window
/// before its own; and owner-writable, so the chain beneath it can be created.
pub(super) const CREATION_MODE: u32 = 0o700;

/// The components joined with `/` into one path, `.` for none.
///
/// The one place a chain of components becomes the string a `*at` call takes.
/// A component holding a NUL cannot be named to the kernel at all, and is
/// `EINVAL`.
fn joined<C: AsRef<[u8]>>(components: &[C]) -> Result<CString, Errno> {
    if components.is_empty() {
        return Ok(c".".to_owned());
    }
    let mut path = Vec::new();
    for (at, component) in components.iter().enumerate() {
        if at > 0 {
            path.push(b'/');
        }
        path.extend_from_slice(component.as_ref());
    }
    CString::new(path).map_err(|_| Errno::INVAL)
}

/// Opens the directory at `path`, a path of the caller's own: the top of a tree,
/// which everything beneath it is then resolved against.
///
/// Its links are followed, one at the last name included, since it is the caller
/// that named the tree. `access` is what the descriptor is for, as in
/// [`open_dir`], and `O_DIRECTORY` and `O_CLOEXEC` are unconditional as they are
/// there.
pub(crate) fn open_top(path: impl AsRef<Path>, access: OFlags) -> Result<OwnedFd, Errno> {
    rustix::fs::open(
        path.as_ref(),
        access | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Holds the directory at `path`, the top of a tree the caller named, as
/// [`open_top`] opens it: by a descriptor that reads nothing, which is what
/// comparing the directory and resolving names beneath it take.
pub(crate) fn hold_top(path: impl AsRef<Path>) -> io::Result<OwnedFd> {
    Ok(open_top(path, OFlags::PATH)?)
}

/// Opens `components` as a directory, resolved against `anchor` under
/// `containment`. No components names the anchor itself.
///
/// `access` is what the descriptor is for: `O_PATH` where it is only ever the
/// anchor of a later `*at` call, and `O_RDONLY` where something is done to the
/// directory itself — an `O_PATH` descriptor does not accept `fchmod`. A caller
/// that must not follow a symbolic link at the final component adds
/// `O_NOFOLLOW`, which the containment flag does not cover: either flag keeps
/// a follow inside the tree, and staying inside the tree is not the same as
/// landing on the entry that was named.
///
/// `O_DIRECTORY` and `O_CLOEXEC` are unconditional: every caller wants a
/// directory, and a descriptor that outlived an exec would be one the sandbox
/// could inherit. `RESOLVE_NO_MAGICLINKS` is unconditional for the same kind of
/// reason — a `/proc/*/fd/*` entry re-opens whatever it names, from anywhere on
/// the host, and no path in a tree being provisioned has a use for one.
///
/// The lookup goes through [`resolve::openat2`], so the `EAGAIN` the kernel
/// answers when a rename raced the walk is retried rather than reported. A
/// caller that took it for a failure would report a root filesystem as unwritable
/// because something moved underneath it.
///
/// [`resolve::openat2`]: crate::mechanism::resolve::openat2
pub(crate) fn open_dir<C: AsRef<[u8]>>(
    anchor: BorrowedFd<'_>,
    components: &[C],
    access: OFlags,
    containment: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    open_dir_path(anchor, &joined(components)?, access, containment)
}

/// How many symbolic links a walk that resolves links itself follows before it
/// gives a path up: the kernel's own bound, so the walk ends exactly where the
/// resolution it stands in for would.
pub(crate) const MAX_FOLLOWS: u32 = 40;

/// The names of `path` a lookup steps through: its components, without the empty
/// ones and the `.` ones, which name the directory they stand in. `..` is among
/// them, since a link's target holds one as readily as a name.
pub(crate) fn names(path: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|byte| *byte == b'/')
        .filter(|name| !name.is_empty() && *name != b".")
}

/// The names a walk that resolves links itself has still to go through.
///
/// A walk made by hand is path resolution over again: an empty name and `.` say
/// nothing, `..` climbs, a link's target goes before what was left of the path,
/// and only so many links are followed. That much is here. Where the walk is,
/// what holds each name, and what an absolute link or a `..` out of the tree
/// means are each walk's own.
pub(crate) struct Follow {
    /// The names still to go through, the next one first, none of them one that
    /// says nothing.
    pending: VecDeque<Vec<u8>>,
    /// How many links have been followed.
    follows: u32,
}

/// The next step of a walk that resolves links itself.
pub(crate) enum Step {
    /// To the directory above.
    Up,
    /// To what holds this name.
    To(Vec<u8>),
}

impl Follow {
    /// A walk of `components`, the names of a path.
    #[cfg(feature = "tarball")]
    pub(super) fn through<C: AsRef<[u8]>>(components: &[C]) -> Follow {
        Follow {
            pending: components
                .iter()
                .flat_map(|name| names(name.as_ref()))
                .map(<[u8]>::to_vec)
                .collect(),
            follows: 0,
        }
    }

    /// A walk of the names `path` is made of. Whether it is absolute is the
    /// caller's to have dealt with.
    pub(crate) fn of(path: &[u8]) -> Follow {
        let mut walk = Follow {
            pending: VecDeque::new(),
            follows: 0,
        };
        walk.before(path);
        walk
    }

    /// Puts the names of `path` before the names still to go through.
    fn before(&mut self, path: &[u8]) {
        for name in names(path).rev() {
            self.pending.push_front(name.to_vec());
        }
    }

    /// The next step, or `None` where the walk has come to its end.
    pub(crate) fn next(&mut self) -> Option<Step> {
        let name = self.pending.pop_front()?;
        Some(match name.as_slice() {
            b".." => Step::Up,
            _ => Step::To(name),
        })
    }

    /// Goes on through `target`, where the link the walk has come to leads, or
    /// answers `false` where that is a link more than [`MAX_FOLLOWS`].
    #[must_use]
    pub(crate) fn follow(&mut self, target: &[u8]) -> bool {
        self.follows += 1;
        if self.follows > MAX_FOLLOWS {
            return false;
        }
        self.before(target);
        true
    }

    /// Whether the walk has come to its end.
    pub(crate) fn is_over(&self) -> bool {
        self.pending.is_empty()
    }

    /// Whether a `..` is among the names still to go through.
    pub(crate) fn climbs(&self) -> bool {
        self.rest().any(|name| matches!(name, b".."))
    }

    /// The names still to go through.
    pub(crate) fn rest(&self) -> impl Iterator<Item = &[u8]> {
        self.pending.iter().map(Vec::as_slice)
    }

    /// Goes through the names of `path` in place of those left. The links
    /// followed so far still count.
    pub(super) fn go_to(&mut self, path: &[u8]) {
        self.pending.clear();
        self.before(path);
    }
}

/// The names from `root` down to the directory `components` reaches there, with
/// no link among them.
///
/// For a directory that is to be opened again later, when the links it was
/// reached through may name something else, or stand in a directory that can
/// no longer be searched. These names are the directory's own, so nothing but
/// the directories that hold it stands between the root and it, and how many
/// they are is how deep it is.
///
/// Links resolve as `RESOLVE_IN_ROOT` resolves them: an absolute one from the
/// root, where `..` stays. The kernel is asked first whether there is a link on
/// the path at all, which for nearly every path there is not, and only a path
/// with one is walked here. Each step of that walk is resolved with no link
/// followed, so what it reads is the tree's own whatever is renamed meanwhile.
///
/// `ELOOP` is a path with more links than [`MAX_FOLLOWS`], and
/// `ENAMETOOLONG` a link on it whose target is too long to read whole, as
/// [`read_link`] reads one.
#[cfg(feature = "tarball")]
pub(super) fn real_path<C: AsRef<[u8]>>(
    root: BorrowedFd<'_>,
    components: &[C],
) -> Result<Vec<Vec<u8>>, Errno> {
    match open_unlinked(root, components) {
        Ok(_) => return Ok(components.iter().map(|c| c.as_ref().to_vec()).collect()),
        Err(Errno::LOOP) => {}
        Err(errno) => return Err(errno),
    }
    walk_real(root, components, |_, _| Ok(()))
}

/// Opens `components` as a directory of the tree at `root`, with no link among
/// them followed: a directory's own path, as [`real_path`] gives it.
#[cfg(feature = "tarball")]
pub(super) fn open_unlinked<C: AsRef<[u8]>>(
    root: BorrowedFd<'_>,
    components: &[C],
) -> Result<OwnedFd, Errno> {
    open_dir(
        root,
        components,
        OFlags::PATH,
        ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS,
    )
}

/// The walk [`real_path`] makes, asking `enter` of each directory on the way,
/// with its own path, before a name is looked up in it.
///
/// For a walk that has to change a directory to go through it, and so cannot
/// have the kernel resolve the whole path at once. The directory the walk ends
/// at is not asked about, since nothing is looked up in it.
#[cfg(feature = "tarball")]
pub(super) fn walk_real<C: AsRef<[u8]>>(
    root: BorrowedFd<'_>,
    components: &[C],
    mut enter: impl FnMut(BorrowedFd<'_>, &[Vec<u8>]) -> Result<(), Errno>,
) -> Result<Vec<Vec<u8>>, Errno> {
    let mut real: Vec<Vec<u8>> = Vec::new();
    let mut walk = Follow::through(components);
    let mut buffer = [0u8; LINK_BUF];
    while let Some(step) = walk.next() {
        let Step::To(name) = step else {
            real.pop();
            continue;
        };
        let dir = open_unlinked(root, &real)?;
        enter(dir.as_fd(), &real)?;
        let leaf = joined(std::slice::from_ref(&name))?;
        let target = match read_link(dir.as_fd(), &leaf, &mut buffer) {
            Ok(Some(target)) => target,
            // A target too long to read whole is refused as a name too long.
            Ok(None) => return Err(Errno::NAMETOOLONG),
            // Not a link, so a directory, or the next step's failure.
            Err(Errno::INVAL) => {
                real.push(name);
                continue;
            }
            Err(errno) => return Err(errno),
        };
        if !walk.follow(target) {
            return Err(Errno::LOOP);
        }
        if target.first() == Some(&b'/') {
            real.clear();
        }
    }
    Ok(real)
}

/// A directory a chain walk made, handed to the caller so it can state the
/// directory's mode.
pub(super) struct Made<'a> {
    /// Where the directory is, as a slash-joined path from the anchor.
    pub(super) path: &'a [u8],
    /// The directory itself, opened `O_RDONLY | O_NOFOLLOW`, so a mode applied
    /// through it lands on the directory the walk made and on nothing a racer
    /// put at the name since.
    pub(super) dir: BorrowedFd<'a>,
    /// The lower layer's directory this one stands in for, where [`copy_up`]
    /// made it to carry one up. Its mode and modification time are the ones the
    /// merged view showed before the upper held anything there, and the
    /// caller's to state. The walk has already given the new directory the lower
    /// one's extended attributes, and recorded the ownership it is owed.
    ///
    /// [`copy_up`]: crate::provision::overlay::copy_up
    pub(super) copied: Option<&'a Stat>,
}

/// Opens `components` beneath `anchor` as a directory, creating the missing
/// links of the chain. The descriptor is for resolving from and creating in:
/// one of a directory that was there is `O_PATH`.
///
/// The chain that exists is resolved from the anchor rather than descended
/// into, so an in-tree symbolic link mid-path — a merged-usr alias — keeps
/// working under either containment flag. Its deepest directory is found by
/// halving: a prefix resolves only where every shorter one does, so the walk
/// asks a logarithm's worth of prefixes rather than one per component. Below
/// it, every directory is one this call makes, and each is made in the one
/// above through the descriptor that one's creation returned, so a chain the
/// tree does not hold costs a step per component rather than a resolution per
/// component of every prefix.
///
/// Every directory this creates is made at [`CREATION_MODE`] and handed to
/// `made`, which is where the caller states the mode it keeps. Every caller
/// applies it once the chain's contents are written, since a mode denying the
/// owner write or search would refuse them: through a descriptor it keeps, or
/// recorded for a pass that opens the directory again without following a
/// link. Nothing here sets a mode by name, so no symbolic link a racer leaves
/// at the name can redirect one.
///
/// A name in the chain held by something that does not resolve to a directory
/// — a file, or a link that dangles — fails with `ENOTDIR`, whatever the kernel
/// said about the link: the `mkdirat` that found the name taken is what shows
/// it, and the caller reports a path it cannot create a directory at rather
/// than the detail of why. A link the containment flag refuses fails as the
/// kernel refused it, `EXDEV` or `ELOOP`, before anything is created. Below
/// the first directory this makes, a name something else took meanwhile is
/// taken only where it is a directory, and never through a link.
pub(super) fn create_dirs<C: AsRef<[u8]>>(
    anchor: BorrowedFd<'_>,
    components: &[C],
    containment: ResolveFlags,
    made: &mut dyn FnMut(Made<'_>) -> Result<(), Errno>,
) -> Result<OwnedFd, Errno> {
    match open_dir(anchor, components, OFlags::PATH, containment) {
        Ok(fd) => return Ok(fd),
        Err(Errno::NOENT) => {}
        Err(errno) => return Err(errno),
    }

    // `resolved` is the deepest prefix known to resolve, the anchor itself at
    // first, and `missing` the shallowest known not to, with how it failed.
    let (mut resolved, mut missing, mut failed) = (0, components.len(), Errno::NOENT);
    let mut above = None;
    while missing - resolved > 1 {
        let mid = resolved + (missing - resolved) / 2;
        match open_dir(anchor, &components[..mid], OFlags::PATH, containment) {
            Ok(fd) => (resolved, above) = (mid, Some(fd)),
            Err(errno) => (missing, failed) = (mid, errno),
        }
    }
    if failed != Errno::NOENT {
        return Err(failed);
    }
    let above = match above {
        Some(fd) => fd,
        None => open_dir(anchor, &components[..resolved], OFlags::PATH, containment)?,
    };

    let mut path = joined(&components[..resolved])?.into_bytes();
    if resolved == 0 {
        path.clear();
    }
    let mut parent = above;
    for (depth, component) in components.iter().enumerate().skip(resolved) {
        let leaf = joined(std::slice::from_ref(component))?;
        if depth > 0 {
            path.push(b'/');
        }
        path.extend_from_slice(component.as_ref());
        parent = match make_dir(parent.as_fd(), &leaf) {
            Ok(dir) => {
                made(Made {
                    path: &path,
                    dir: dir.as_fd(),
                    copied: None,
                })?;
                dir
            }
            // Something already holds the name. At the first directory this
            // makes, a directory that arrived since the resolve above is taken
            // as it stands, and anything else did not resolve to a directory
            // there and still does not. Below it, the name is in a directory
            // this call made, and is taken only as a directory itself.
            Err(Errno::EXIST) if depth == resolved => {
                open_dir(anchor, &components[..=depth], OFlags::PATH, containment)
                    .map_err(|_| Errno::NOTDIR)?
            }
            Err(Errno::EXIST) => {
                open_child_dir(parent.as_fd(), &leaf, OFlags::PATH).map_err(|_| Errno::NOTDIR)?
            }
            Err(errno) => return Err(errno),
        };
    }
    // The last directory itself, as it was made or met, rather than what its
    // path names by now.
    Ok(parent)
}

/// Opens the directory `components` name beneath `root`, creating the missing
/// links of the chain, each at `mode` whatever the umask, and following no
/// symbolic link in it.
///
/// [`create_dirs`] for a directory whose place is its caller's to say, such as
/// a package cache's: a link in the chain fails the call, `ELOOP`, rather than
/// leading what is written there anywhere else. The descriptor is `O_PATH`, or
/// one of the directory this made.
pub(crate) fn create_dirs_unlinked<C: AsRef<[u8]>>(
    root: BorrowedFd<'_>,
    components: &[C],
    mode: u32,
) -> io::Result<OwnedFd> {
    let made = create_dirs(
        root,
        components,
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        &mut |made| rustix::fs::fchmod(made.dir, Mode::from_raw_mode(mode)),
    );
    made.map_err(io::Error::from)
}

/// Creates the directory `leaf` in `parent` at [`CREATION_MODE`] and opens the
/// directory it created.
///
/// `O_NOFOLLOW` refuses a leaf replaced by a symbolic link in between, and
/// `O_DIRECTORY` one replaced by anything else, so the descriptor is the
/// directory this made or the call fails.
pub(super) fn make_dir(parent: BorrowedFd<'_>, leaf: &CStr) -> Result<OwnedFd, Errno> {
    rustix::fs::mkdirat(parent, leaf, Mode::from_raw_mode(CREATION_MODE))?;
    open_child_dir(parent, leaf, OFlags::RDONLY)
}

/// Creates the regular file `leaf` in `parent`, where nothing holds the name,
/// and opens it for writing.
///
/// Its owner alone can read or write it until the caller gives it the mode it
/// is to have, through the descriptor, once it holds what it is to hold. Under
/// [`replacing`], what held the name goes first.
pub(super) fn create_file(parent: BorrowedFd<'_>, leaf: &CStr) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(
        parent,
        leaf,
        OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
}

/// Timestamps that set the modification time to `time` and leave the access time
/// as it is.
pub(super) fn modified_at(time: rustix::fs::Timespec) -> rustix::fs::Timestamps {
    rustix::fs::Timestamps {
        last_access: rustix::fs::Timespec {
            tv_sec: 0,
            tv_nsec: rustix::fs::UTIME_OMIT,
        },
        last_modification: time,
    }
}

/// The entries of the directory `dir` holds, `.` and `..` left out, each as its
/// directory entry records it: the name, and the type, which is
/// [`FileType::Unknown`] where the filesystem keeps none there.
///
/// Read through a descriptor of the listing's own, `.` opened beneath `dir`:
/// reading a directory moves its descriptor's offset, and the caller goes on
/// resolving entries against the descriptor it holds. So `dir` may be an
/// `O_PATH` descriptor, which cannot be read itself. A failure to read an
/// entry is an item of the listing, for the caller to stop at or pass over.
///
/// It allocates, so a post-fork child reads a directory through
/// `rustix::fs::RawDir` and a buffer of its own instead.
pub(crate) fn dir_entries(
    dir: BorrowedFd<'_>,
) -> Result<impl Iterator<Item = Result<rustix::fs::DirEntry, Errno>>, Errno> {
    let listing = rustix::fs::Dir::new(open_child_dir(dir, c".", OFlags::RDONLY)?)?;
    Ok(listing.filter(|entry| {
        !entry
            .as_ref()
            .is_ok_and(|entry| matches!(entry.file_name().to_bytes(), b"." | b".."))
    }))
}

/// Whether an extended attribute is one the host holding a tree assigns, rather
/// than one the tree carries.
///
/// A security module labels the files it sees: SELinux as `security.selinux`,
/// Smack as `security.SMACK64` and its relatives, AppArmor as
/// `security.apparmor`. The integrity subsystem records a measurement or a
/// signature as `security.ima` and `security.evm`. Overlayfs keeps its own
/// bookkeeping on an upper's files as `user.overlay.*` and `trusted.overlay.*`.
/// Btrfs lists a property of how it stores a file, such as
/// `btrfs.compression`, among its attributes, and gives a new file the one its
/// directory holds. None of it is the tree's. It describes the host the tree
/// sat on and that host's policy, and it differs between two hosts holding the
/// same tree.
///
/// The one answer to the question. An export leaves these out of the archive,
/// so one tree's archive is the same from any host; a copy into a root leaves
/// them off what it creates, as the destination's host labels it afresh; and a
/// layered build's carry leaves them off the upper's copy of a base directory,
/// as the overlay's own copy-up does.
///
/// Most of these an unprivileged sandbox cannot set at all. A `user.overlay.`
/// one is the exception: on a root filesystem that is a plain directory, a
/// sandbox owns the files it writes and can set it. It is left out all the
/// same, since an overlay mounted with `userxattr`, as every one this library
/// mounts is, reads that namespace as its own bookkeeping. A carried
/// `user.overlay.opaque` would hide a lower layer's directory there.
pub(super) fn host_assigned_xattr(name: &[u8]) -> bool {
    matches!(
        name,
        b"security.selinux" | b"security.apparmor" | b"security.ima" | b"security.evm"
    ) || name.starts_with(b"security.SMACK64")
        || name.starts_with(b"user.overlay.")
        || name.starts_with(b"trusted.overlay.")
        || name.starts_with(b"btrfs.")
}

/// The path that names the entry `held` is a descriptor of: its `proc` entry,
/// which leads to the entry itself whatever its name holds by now.
///
/// For what is asked of an entry by path alone, where the entry cannot be
/// opened to be asked through a descriptor. A call that takes the path follows
/// the link it ends in, which is the kernel's own.
pub(super) fn held_path(held: BorrowedFd<'_>) -> CString {
    CString::new(format!("/proc/self/fd/{}", held.as_raw_fd())).expect("a number holds no NUL")
}

/// Whether `caller`, this process's effective user, may change the mode of the
/// entry `stat` describes and then give it back whole.
///
/// An entry's owner may set its mode. The kernel takes the set-group-ID bit
/// from an entry whose mode its owner sets from outside its group, so one that
/// carries the bit for another group would come back without it.
pub(super) fn is_restorable(stat: &Stat, caller: rustix::process::Uid) -> bool {
    stat.st_uid == caller.as_raw()
        && (!Mode::from_raw_mode(stat.st_mode).contains(Mode::SGID)
            || stat.st_gid == rustix::process::getegid().as_raw())
}

/// Does `act` to the entry `held` is a descriptor of as its owner, the caller,
/// whose own mode bits on it deny that.
///
/// An owner may change an entry's mode, so a mode that denies one something is
/// a statement and no bound. The entry is given `permission` beside its own mode
/// for as long as `act` takes, and then its own mode back. `held` is an `O_PATH`
/// descriptor, which an entry is opened for whatever its mode, and `act` is
/// given the path that leads to the entry it holds ([`held_path`]). Where the
/// kernel would not give the mode back whole is the caller's to know
/// ([`is_restorable`]).
pub(super) fn as_owner<T>(
    held: BorrowedFd<'_>,
    permission: Mode,
    act: impl FnOnce(&CStr) -> Result<T, Errno>,
) -> Result<T, Errno> {
    let path = held_path(held);
    let mode = Mode::from_raw_mode(rustix::fs::fstat(held)?.st_mode & 0o7777);
    chmod_held(held, mode | permission)?;
    let acted = act(&path);
    chmod_held(held, mode)?;
    acted
}

/// Sets the mode of the entry `held` is a descriptor of, whatever the entry's
/// own mode allows of it.
///
/// `held` is an `O_PATH` descriptor, which an entry is opened for whatever its
/// mode, where `fchmod` wants one opened for reading or writing: a directory
/// that denies its owner read, or a socket, opens for neither. The mode is set
/// by the kernel's link to what the descriptor holds ([`held_path`]).
pub(super) fn chmod_held(held: BorrowedFd<'_>, mode: Mode) -> Result<(), Errno> {
    // The call `clippy.toml` refuses a path of the caller's, which follows every
    // link on it. This one's one link is the kernel's own, to the entry held.
    #[expect(clippy::disallowed_methods)]
    rustix::fs::chmod(held_path(held), mode)
}

/// Sets the mode of the socket `name` the caller just created in `dir`: one
/// given where the socket was made is narrowed by the umask, and a socket opens
/// for nothing a descriptor's mode could be set through.
///
/// The socket is held with `O_PATH`, never through a link, and its mode set by
/// the kernel's link to what that descriptor holds. Anything that is not a
/// socket is `EEXIST`: the name no longer holds the entry the caller created.
pub(super) fn chmod_created_socket(
    dir: BorrowedFd<'_>,
    name: &CStr,
    mode: Mode,
) -> Result<(), Errno> {
    let held = rustix::fs::openat(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if FileType::from_raw_mode(rustix::fs::fstat(&held)?.st_mode) != FileType::Socket {
        return Err(Errno::EXIST);
    }
    chmod_held(held.as_fd(), mode)
}

/// A stand-in for a filesystem that refuses `RENAME_NOREPLACE`, such as NFS,
/// for the tests of a rename that replaces nothing.
///
/// No filesystem a test can make refuses the flag, so the test runs again as a
/// process of its own, under a seccomp filter that answers `renameat2` with
/// `EINVAL` wherever the flag is set, as such a filesystem answers it.
#[cfg(all(test, feature = "hardening", target_pointer_width = "64"))]
pub(crate) mod without_noreplace {
    use rustix::fs::{CWD, RenameFlags};
    use rustix::io::Errno;

    use crate::{Restriction, SeccompAction, SeccompArg, SeccompPolicy, SeccompRules};

    /// What tells the test run again that it runs under the filter.
    const UNDER: &str = "FERRODAY_CAGE_TEST_WITHOUT_NOREPLACE";

    /// Whether this process runs under the stand-in, so the test's body runs
    /// here.
    ///
    /// Where it does not, the test `test` names, by its path as the harness
    /// lists it ([`test_name!`](ferroday_cage_testkit::test_name)), runs again
    /// under the stand-in, and fails here where it fails there. A kernel
    /// without seccomp skips it.
    pub(crate) fn stood_in(test: &str) -> bool {
        if std::env::var_os(UNDER).is_some() {
            // The kernel answers a rename of nothing with `ENOENT`; only the
            // filter answers `EINVAL` before it looks. The call is made
            // directly to see that answer, which `rename_noreplace`, where
            // `clippy.toml` sends every other call, falls back from rather
            // than returns.
            #[expect(clippy::disallowed_methods)]
            let renamed = rustix::fs::renameat_with(CWD, c"", CWD, c"", RenameFlags::NOREPLACE);
            assert_eq!(renamed, Err(Errno::INVAL), "the filter stands in");
            return true;
        }
        if !ferroday_cage_testkit::require::seccomp() {
            return false;
        }
        let flag = u64::from(RenameFlags::NOREPLACE.bits());
        let rules = SeccompRules::denying([])
            .rule(
                SeccompRules::syscall("renameat2").expect("renameat2 is a syscall here"),
                [SeccompArg::masked_eq_dword(4, flag, flag)],
            )
            .listed_action(SeccompAction::Errno(
                u16::try_from(Errno::INVAL.raw_os_error()).expect("an errno is a u16"),
            ));
        let output = Restriction::builder()
            .command(std::env::current_exe().expect("the test binary has a path"))
            .args(ferroday_cage_testkit::process::rerun_args(test))
            .env(UNDER, "1")
            .seccomp(SeccompPolicy::Rules(rules))
            // The unix-socket restriction is a Landlock filesystem right, and
            // a domain that handles one refuses a rename into another
            // directory, which a removal's walk makes, with `EXDEV`.
            .landlock_resolve_unix(false)
            .build()
            .expect("the restriction is valid")
            .output()
            .expect("the test runs again");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{test} under the stand-in:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
        false
    }
}

#[cfg(all(test, feature = "tarball"))]
mod tests {
    use std::os::unix::fs::symlink;

    use ferroday_cage_testkit::scratch::{Scratch, mode_of, set_mode};

    use super::*;

    #[test]
    fn an_entry_opened_as_its_owner_has_its_mode_back_where_the_open_fails() {
        let root = Scratch::for_test("containment", "as-owner");
        let path = root.join("file");
        std::fs::write(&path, "held").unwrap();
        set_mode(&path, 0o4111);
        let held = rustix::fs::open(&path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).unwrap();
        let mode = || mode_of(&path);
        for outcome in [Ok(()), Err(Errno::MFILE)] {
            let acted = as_owner(held.as_fd(), Mode::RUSR, |_| {
                assert_eq!(mode(), 0o4511, "for as long as it is opened");
                outcome
            });
            assert_eq!(acted, outcome);
            assert_eq!(mode(), 0o4111);
        }
    }

    #[test]
    fn a_directory_lies_within_a_tree_by_what_it_is_and_not_by_its_name() {
        let root = Scratch::for_test("containment", "lies-within");
        let tree = root.join("tree");
        std::fs::create_dir_all(tree.join("a/b")).unwrap();
        std::fs::create_dir(root.join("apart")).unwrap();
        symlink("tree/a", root.join("alias")).unwrap();
        let held = |path: &std::path::Path| hold_top(path).unwrap();
        let within = |dir: &std::path::Path, of: &std::path::Path| {
            lies_within(held(dir).as_fd(), held(of).as_fd()).unwrap()
        };
        // The tree itself, and any depth beneath it, by any name.
        assert!(within(&tree, &tree));
        assert!(within(&tree.join("a/b"), &tree));
        assert!(within(&root.join("alias/b"), &tree));
        assert!(within(&root.join("alias"), &tree.join("a")));
        assert!(within(&tree.join("a/b/.."), &tree.join("a")));
        // Not a directory above it, nor one beside it.
        assert!(!within(&root, &tree));
        assert!(!within(&tree, &tree.join("a")));
        assert!(!within(&root.join("apart"), &tree));
        // Everything lies within the root of the view, which lies within
        // nothing else.
        assert!(within(&tree, std::path::Path::new("/")));
        assert!(!within(std::path::Path::new("/"), &tree));
    }

    #[test]
    fn a_created_chain_ends_at_the_directory_it_made() {
        // What is answered is the directory made, held since it was, so what a
        // racer puts at its name afterwards is never written into in its place.
        let root = Scratch::for_test("containment", "created-chain");
        let fd = open_dir(
            rustix::fs::CWD,
            &[root.as_os_str().as_encoded_bytes()],
            OFlags::PATH,
            ResolveFlags::empty(),
        )
        .unwrap();
        let identity = |fd: BorrowedFd<'_>| {
            let stat = rustix::fs::fstat(fd).unwrap();
            EntryId::of(&stat)
        };
        let mut made = None;
        let opened = create_dirs(
            fd.as_fd(),
            &["a", "b"],
            ResolveFlags::IN_ROOT,
            &mut |each| {
                if each.path == b"a/b" {
                    made = Some(identity(each.dir));
                    std::fs::rename(root.join("a/b"), root.join("aside")).unwrap();
                    std::fs::create_dir(root.join("a/b")).unwrap();
                }
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(Some(identity(opened.as_fd())), made);
        // One already there is answered as it stands.
        let there = create_dirs(fd.as_fd(), &["a", "b"], ResolveFlags::IN_ROOT, &mut |_| {
            panic!("the chain is there")
        })
        .unwrap();
        assert_ne!(Some(identity(there.as_fd())), made);
    }

    #[test]
    fn a_real_path_holds_no_link() {
        let root = Scratch::for_test("containment", "real-path");
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        std::fs::create_dir_all(root.join("usr/lib")).unwrap();
        symlink("usr/lib", root.join("lib")).unwrap();
        symlink("/a/b", root.join("absolute")).unwrap();
        symlink("../../a/./b", root.join("usr/lib/relative")).unwrap();
        symlink("../../../../a", root.join("a/b/climbs")).unwrap();
        symlink("absolute/../b/climbs", root.join("chained")).unwrap();
        symlink("missing", root.join("dangling")).unwrap();
        symlink("loop", root.join("loop")).unwrap();
        let fd = open_dir(
            rustix::fs::CWD,
            &[root.as_os_str().as_encoded_bytes()],
            OFlags::PATH,
            ResolveFlags::empty(),
        )
        .unwrap();
        let real = |path: &str| {
            let components: Vec<&[u8]> = path
                .split('/')
                .filter(|component| !component.is_empty())
                .map(str::as_bytes)
                .collect();
            real_path(fd.as_fd(), &components)
                .map(|names| String::from_utf8(names.join(&b'/')).unwrap())
        };
        for (path, expected) in [
            ("", ""),
            ("a/b/c", "a/b/c"),
            ("lib", "usr/lib"),
            ("absolute/c", "a/b/c"),
            ("lib/relative/c", "a/b/c"),
            ("a/b/climbs/b", "a/b"),
            ("chained/b/c", "a/b/c"),
        ] {
            assert_eq!(real(path).as_deref(), Ok(expected), "{path}");
            // It is the directory the kernel resolves the path to.
            let names: Vec<&[u8]> = expected
                .split('/')
                .filter(|name| !name.is_empty())
                .map(str::as_bytes)
                .collect();
            let given: Vec<&[u8]> = path
                .split('/')
                .filter(|name| !name.is_empty())
                .map(str::as_bytes)
                .collect();
            let [by_name, by_path] = [names, given].map(|components| {
                let dir =
                    open_dir(fd.as_fd(), &components, OFlags::PATH, ResolveFlags::IN_ROOT).unwrap();
                let stat = rustix::fs::fstat(&dir).unwrap();
                EntryId::of(&stat)
            });
            assert_eq!(by_name, by_path, "{path}");
        }
        assert_eq!(real("dangling"), Err(Errno::NOENT));
        assert_eq!(real("loop"), Err(Errno::LOOP));
        assert_eq!(real("a/missing"), Err(Errno::NOENT));
    }

    /// The longest target Linux stores, `PATH_MAX` less its terminator, is
    /// followed whole. Each `./` of it stays where it is, so its last byte
    /// alone names where it leads: read short, it would lead to the root.
    #[test]
    fn the_longest_link_target_is_followed_whole() {
        let root = Scratch::for_test("containment", "real-path-longest");
        std::fs::create_dir(root.join("d")).unwrap();
        let longest = format!("{}d", "./".repeat(2047));
        assert_eq!(longest.len(), 4095);
        symlink(&longest, root.join("l")).unwrap();
        let fd = open_dir(
            rustix::fs::CWD,
            &[root.as_os_str().as_encoded_bytes()],
            OFlags::PATH,
            ResolveFlags::empty(),
        )
        .unwrap();
        assert_eq!(real_path(fd.as_fd(), &[b"l"]), Ok(vec![b"d".to_vec()]));
    }

    #[test]
    fn the_attributes_the_host_assigns_are_told_from_the_trees() {
        for host in [
            &b"security.selinux"[..],
            b"security.SMACK64EXEC",
            b"security.apparmor",
            b"security.ima",
            b"security.evm",
            b"user.overlay.opaque",
            b"trusted.overlay.origin",
            b"btrfs.compression",
        ] {
            assert!(
                host_assigned_xattr(host),
                "{}",
                String::from_utf8_lossy(host)
            );
        }
        for tree in [
            &b"user.comment"[..],
            b"user.pax.flags",
            b"security.capability",
            b"system.posix_acl_access",
            b"system.posix_acl_default",
            b"trusted.md5",
        ] {
            assert!(
                !host_assigned_xattr(tree),
                "{}",
                String::from_utf8_lossy(tree)
            );
        }
    }
}
