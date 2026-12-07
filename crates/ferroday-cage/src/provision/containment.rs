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

use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags, Stat};
use rustix::io::Errno;

use crate::mechanism::bounds::LINK_BUF;
use crate::mechanism::resolve;

/// How many times a create is retried when something already occupies the name.
///
/// One replacement always suffices; the bound exists so a pathological
/// filesystem state — an entry something else keeps putting back — cannot loop
/// forever.
const REPLACE_ATTEMPTS: u32 = 3;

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
pub(crate) fn open_dir<C: AsRef<[u8]>>(
    anchor: BorrowedFd<'_>,
    components: &[C],
    access: OFlags,
    containment: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    open_dir_path(anchor, &joined(components)?, access, containment)
}

/// [`open_dir`] for a path already joined and terminated, with everything that
/// function states.
///
/// The one form that allocates nothing, so the copy-in child calls it after
/// the fork: it takes no lock and cannot panic either, and the child assembles
/// the path from the destination's root in a fixed buffer of its own.
pub(crate) fn open_dir_path(
    anchor: BorrowedFd<'_>,
    path: &CStr,
    access: OFlags,
    containment: ResolveFlags,
) -> Result<OwnedFd, Errno> {
    resolve::openat2(
        anchor,
        path,
        access | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        containment | ResolveFlags::NO_MAGICLINKS,
    )
}

/// How many symbolic links a walk that resolves links itself follows before it
/// gives a path up: the kernel's own bound, so the walk ends exactly where the
/// resolution it stands in for would.
#[cfg(feature = "tarball")]
pub(super) const MAX_FOLLOWS: u32 = 40;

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
    let unlinked = |components: &[Vec<u8>]| {
        open_dir(
            root,
            components,
            OFlags::PATH,
            ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS,
        )
    };
    let given: Vec<Vec<u8>> = components.iter().map(|c| c.as_ref().to_vec()).collect();
    match unlinked(&given) {
        Ok(_) => return Ok(given),
        Err(Errno::LOOP) => {}
        Err(errno) => return Err(errno),
    }
    let mut real: Vec<Vec<u8>> = Vec::new();
    let mut pending = std::collections::VecDeque::from(given);
    let mut follows = 0u32;
    let mut buffer = [0u8; LINK_BUF];
    while let Some(name) = pending.pop_front() {
        match name.as_slice() {
            b"" | b"." => continue,
            b".." => {
                real.pop();
                continue;
            }
            _ => {}
        }
        let dir = unlinked(&real)?;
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
        follows += 1;
        if follows > MAX_FOLLOWS {
            return Err(Errno::LOOP);
        }
        if target.first() == Some(&b'/') {
            real.clear();
        }
        splice(target, &mut pending);
    }
    Ok(real)
}

/// Puts the names of a symbolic link's `target` before the names `pending`
/// still to resolve, as path resolution goes on from a link it follows.
#[cfg(feature = "tarball")]
pub(super) fn splice(target: &[u8], pending: &mut std::collections::VecDeque<Vec<u8>>) {
    for component in target.split(|byte| *byte == b'/').rev() {
        pending.push_front(component.to_vec());
    }
}

/// A directory a chain walk made, handed to the caller so it can state the
/// directory's mode.
pub(super) struct Made<'a> {
    /// Where the directory is, as a slash-joined path from the anchor.
    // Read by an extraction alone, for its deferred pass: the host-side steps
    // keep the descriptor instead.
    #[cfg_attr(not(feature = "tarball"), allow(dead_code))]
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

/// Opens the directory `leaf` of `parent` itself, never through a link, for
/// `access`: `O_RDONLY` to act on the directory or list it, `O_PATH` to
/// resolve from it.
///
/// One component from a descriptor the caller already holds inside the tree,
/// so there is nothing for a resolve flag to contain: `O_NOFOLLOW` keeps the
/// open on the entry that is there, and `O_DIRECTORY` refuses anything else
/// that took the name. Given a `&CStr`, it allocates nothing, so a post-fork
/// child calls it.
pub(crate) fn open_child_dir(
    parent: impl AsFd,
    leaf: impl rustix::path::Arg,
    access: OFlags,
) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(
        parent,
        leaf,
        access | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// The entries of the directory `dir` holds, `.` and `..` left out, each as its
/// directory entry records it: the name, and the type, which is
/// [`FileType::Unknown`](rustix::fs::FileType::Unknown) where the filesystem
/// keeps none there.
///
/// Read through a descriptor of the listing's own, `.` opened beneath `dir`:
/// reading a directory moves its descriptor's offset, and the caller goes on
/// resolving entries against the descriptor it holds. So `dir` may be an
/// `O_PATH` descriptor, which cannot be read itself. A failure to read an
/// entry is an item of the listing, for the caller to stop at or pass over.
///
/// It allocates, so a post-fork child reads a directory through
/// `rustix::fs::RawDir` and a buffer of its own instead.
pub(super) fn dir_entries(
    dir: BorrowedFd<'_>,
) -> Result<impl Iterator<Item = Result<rustix::fs::DirEntry, Errno>>, Errno> {
    let listing = rustix::fs::Dir::new(open_child_dir(dir, c".", OFlags::RDONLY)?)?;
    Ok(listing.filter(|entry| {
        !entry
            .as_ref()
            .is_ok_and(|entry| matches!(entry.file_name().to_bytes(), b"." | b".."))
    }))
}

/// [`open_child_dir`], for reading, where `leaf` is a directory of `parent`'s
/// own mount: `EBUSY`, as `rmdir` answers for a mount point, where a mount
/// stands over it.
///
/// For a walk that removes what it reaches: what a mount shows at a name of the
/// tree is not the tree's. `RESOLVE_NO_XDEV` refuses the step onto a mount, a
/// bind mount of the same filesystem included, so a mount made after the walk
/// looked at the name is refused as one it found there. It allocates nothing,
/// so a post-fork child calls it.
pub(crate) fn open_child_dir_on_mount(
    parent: BorrowedFd<'_>,
    leaf: &CStr,
) -> Result<OwnedFd, Errno> {
    let access = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match resolve::openat2(parent, leaf, access, Mode::empty(), ResolveFlags::NO_XDEV) {
        Err(Errno::XDEV) => Err(Errno::BUSY),
        opened => opened,
    }
}

/// Whether an extended attribute is one the host holding a tree assigns, rather
/// than one the tree carries.
///
/// A security module labels the files it sees: SELinux as `security.selinux`,
/// Smack as `security.SMACK64` and its relatives, AppArmor as
/// `security.apparmor`. The integrity subsystem records a measurement or a
/// signature as `security.ima` and `security.evm`. Overlayfs keeps its own
/// bookkeeping on an upper's files as `user.overlay.*` and `trusted.overlay.*`.
/// None of it is the tree's. It describes the host the tree sat on and that
/// host's policy, and it differs between two hosts holding the same tree.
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
}

/// Opens `name` under `dir` for `access` as the regular file `typed` describes,
/// refusing whatever has taken the name since.
///
/// The one answer to opening a file a walk has just inspected. `typed` is the
/// `stat` the caller took of the name, without following a link, to decide that
/// it was a regular file worth opening. Between that and the open, anything can
/// take the name. The open therefore waits on nothing: a named pipe put there
/// would hold a blocking open until something opened its other end, and
/// `O_NOCTTY` keeps a terminal from becoming the caller's. The descriptor is
/// then checked against `typed` by kind, device, and inode, so what is read or
/// written is the file the walk looked at. Anything else is `ESTALE`, which
/// each caller reports as the tree having changed underneath it. A regular file
/// ignores the `O_NONBLOCK` the descriptor keeps.
///
/// It allocates nothing, so the export's post-fork walk calls it as the
/// copy-in's host-side walk and `rooted::Rooted` do.
pub(crate) fn open_typed_file(
    dir: BorrowedFd<'_>,
    name: &CStr,
    typed: &Stat,
    access: OFlags,
) -> Result<OwnedFd, Errno> {
    let file = rustix::fs::openat(
        dir,
        name,
        access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let opened = rustix::fs::fstat(&file)?;
    if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile
        || opened.st_dev != typed.st_dev
        || opened.st_ino != typed.st_ino
    {
        return Err(Errno::STALE);
    }
    Ok(file)
}

/// The target of the symbolic link `name` names in `dir`, read into `buffer`,
/// or `None` where the target fills it.
///
/// The one answer to reading a link's target, which every reader takes into a
/// buffer of a bound's size. `readlinkat` truncates a target too long for the
/// buffer and reports the truncated length as a success, so a full buffer is
/// the only signal there is, and a target that exactly fills one cannot be
/// told from one that did not fit. Every caller refuses `None` rather than
/// take what was read for the target, which would make a link that points
/// somewhere else entirely. Linux stores a target of at most `PATH_MAX - 1`
/// bytes, one short of the buffer, so `None` answers for a filesystem that
/// holds a longer one.
///
/// The buffer is the caller's and the read allocates nothing, so the export's
/// post-fork walk and the sandbox's symlink op call it as the host-side steps
/// do.
pub(crate) fn read_link<'b>(
    dir: BorrowedFd<'_>,
    name: &CStr,
    buffer: &'b mut [u8; LINK_BUF],
) -> Result<Option<&'b [u8]>, Errno> {
    // The call `clippy.toml` sends every other site here for: this is that
    // answer.
    #[expect(clippy::disallowed_methods)]
    let read = rustix::fs::readlinkat_raw(dir, name, &mut buffer[..])?;
    Ok((read < LINK_BUF).then_some(&buffer[..read]))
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

/// Does `act` to the entry `held` is a descriptor of as its owner, the caller,
/// whose own mode bits on it deny that.
///
/// An owner may change an entry's mode, so a mode that denies one something is
/// a statement and no bound. The entry is given `permission` beside its own mode
/// for as long as `act` takes, and then its own mode back. `held` is an `O_PATH`
/// descriptor, which an entry is opened for whatever its mode, and `act` is
/// given the path that leads to the entry it holds ([`held_path`]). Where the
/// kernel would not give the mode back whole, as it takes the set-group-ID bit
/// from an owner outside the entry's group, is the caller's to know.
pub(super) fn as_owner<T>(
    held: BorrowedFd<'_>,
    permission: Mode,
    act: impl FnOnce(&CStr) -> Result<T, Errno>,
) -> Result<T, Errno> {
    let path = held_path(held);
    let mode = Mode::from_raw_mode(rustix::fs::fstat(held)?.st_mode & 0o7777);
    // The one link on the path is the kernel's own, and what it leads to is the
    // entry the caller holds.
    #[expect(clippy::disallowed_methods)]
    let give = |mode| rustix::fs::chmod(&path, mode);
    give(mode | permission)?;
    let acted = act(&path);
    give(mode)?;
    acted
}

/// Opens the named pipe `name` the caller just created in `dir`, so its
/// metadata can be applied through a descriptor rather than by name.
///
/// `O_RDONLY | O_NONBLOCK` opens a pipe at once, whether or not anything holds
/// its other end. `O_NOFOLLOW` refuses a name a racer replaced with a symbolic
/// link since the `mknodat`, and `O_NOCTTY` keeps a terminal put there from
/// becoming the caller's controlling one before the check below refuses it.
/// Anything that is not a pipe is `EEXIST`: the name no longer holds the entry
/// the caller created.
///
/// It allocates nothing, so the copy-in child calls it after the fork as the
/// extractor does in process.
pub(crate) fn open_created_fifo(dir: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, Errno> {
    let fifo = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if FileType::from_raw_mode(rustix::fs::fstat(&fifo)?.st_mode) != FileType::Fifo {
        return Err(Errno::EXIST);
    }
    Ok(fifo)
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
    // The call `clippy.toml` refuses a path of the caller's, which follows every
    // link on it. This one's one link is the kernel's own, to the socket held.
    #[expect(clippy::disallowed_methods)]
    rustix::fs::chmod(held_path(held.as_fd()), mode)
}

/// Runs `create`, unlinking whatever occupies `leaf` in `parent` and trying
/// again on `EEXIST`.
///
/// `EEXIST` is the only failure acted on: every other errno is the caller's to
/// report, and so is the `EEXIST` that survives [`REPLACE_ATTEMPTS`] rounds.
///
/// `parent` is a descriptor for the directory holding the name, so the unlink
/// and the create act on the same entry the kernel already resolved — nothing
/// here re-walks a path, and the containment that got the caller its descriptor
/// is what keeps this inside the tree.
///
/// It allocates nothing, so the copy-in child replaces what holds a name after
/// the fork as the extractor and the host-side steps do in process. A `create`
/// that allocates nothing keeps it that way.
pub(crate) fn replacing<T>(
    parent: impl AsFd,
    leaf: &CStr,
    mut create: impl FnMut() -> Result<T, Errno>,
) -> Result<T, Errno> {
    for _ in 0..REPLACE_ATTEMPTS {
        match create() {
            Ok(value) => return Ok(value),
            Err(Errno::EXIST) => remove_at(parent.as_fd(), leaf)?,
            Err(errno) => return Err(errno),
        }
    }
    Err(Errno::EXIST)
}

/// Makes `leaf` in `parent` another name for the entry `target_leaf` of
/// `target_dir`, replacing whatever else holds the name as [`replacing`] does.
///
/// A name that already holds that entry is already done. It is the same rule
/// GNU tar applies, and the replacement cannot apply it for itself: what it
/// would unlink to make room is a name of the very file the link is to, and
/// where the two names are one, a link whose target is its own name or a name
/// reached through a directory alias such as merged-usr's `bin -> usr/bin`,
/// the unlink removes the file and the link after it fails with `ENOENT`. GNU
/// tar writes such an entry wherever it lists a multiply-linked path twice.
///
/// The two are compared by device and inode, without following a link at
/// either name, once the link has been refused for the name being taken.
/// Neither final component is followed by the link either: `linkat` without
/// `AT_SYMLINK_FOLLOW` links a symbolic link as itself.
///
/// It allocates nothing, so the copy-in child links after the fork as the
/// extractor does in process.
pub(crate) fn link_replacing(
    target_dir: BorrowedFd<'_>,
    target_leaf: &CStr,
    parent: BorrowedFd<'_>,
    leaf: &CStr,
) -> Result<(), Errno> {
    replacing(parent, leaf, || {
        match rustix::fs::linkat(target_dir, target_leaf, parent, leaf, AtFlags::empty()) {
            Err(Errno::EXIST) if same_entry(target_dir, target_leaf, parent, leaf)? => Ok(()),
            linked => linked,
        }
    })
}

/// Whether `leaf_a` of `dir_a` and `leaf_b` of `dir_b` name one entry, by
/// device and inode, following a link at neither.
fn same_entry(
    dir_a: BorrowedFd<'_>,
    leaf_a: &CStr,
    dir_b: BorrowedFd<'_>,
    leaf_b: &CStr,
) -> Result<bool, Errno> {
    let a = rustix::fs::statat(dir_a, leaf_a, AtFlags::SYMLINK_NOFOLLOW)?;
    let b = rustix::fs::statat(dir_b, leaf_b, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(a.st_dev == b.st_dev && a.st_ino == b.st_ino)
}

/// Renames `old` in `old_dir` to `new` in `new_dir` where nothing holds `new`,
/// and answers `EEXIST` where something does.
///
/// The one answer to a rename that replaces nothing, the opposite of
/// [`replacing`]. `RENAME_NOREPLACE` makes it one call. A filesystem that
/// cannot promise it, such as NFS, refuses the flag with `EINVAL`, and there
/// the name is looked up first and the rename made plainly, which replaces
/// what took the name between the two where a plain rename replaces it.
///
/// It allocates nothing, so the removal child renames after the fork as the
/// host-side steps do.
pub(crate) fn rename_noreplace(
    old_dir: BorrowedFd<'_>,
    old: &CStr,
    new_dir: BorrowedFd<'_>,
    new: &CStr,
) -> Result<(), Errno> {
    // The call `clippy.toml` sends every other site here for: this is that
    // answer.
    #[expect(clippy::disallowed_methods)]
    let renamed = rustix::fs::renameat_with(old_dir, old, new_dir, new, RenameFlags::NOREPLACE);
    match renamed {
        Err(Errno::INVAL) => match rustix::fs::statat(new_dir, new, AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => rustix::fs::renameat(old_dir, old, new_dir, new),
            Ok(_) => Err(Errno::EXIST),
            Err(errno) => Err(errno),
        },
        renamed => renamed,
    }
}

/// Removes the entry at `leaf` in `parent`, whichever kind it is.
///
/// An empty directory is removed; a non-empty one keeps the `ENOTEMPTY` the
/// kernel gave, which is what every caller wants to report — a tar entry does
/// not supersede a directory that still holds entries, and neither does a
/// host-side write or an entry a copy lays in.
pub(crate) fn remove_at(parent: impl AsFd, leaf: &CStr) -> Result<(), Errno> {
    let parent = parent.as_fd();
    match rustix::fs::unlinkat(parent, leaf, AtFlags::empty()) {
        Ok(()) => Ok(()),
        Err(Errno::ISDIR) => rustix::fs::unlinkat(parent, leaf, AtFlags::REMOVEDIR),
        Err(errno) => Err(errno),
    }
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
    /// lists it, runs again under the stand-in, and fails here where it fails
    /// there. A kernel without seccomp skips it.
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

    use super::*;
    use crate::scratch::Scratch;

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
            (stat.st_dev, stat.st_ino)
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
                (stat.st_dev, stat.st_ino)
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
}
