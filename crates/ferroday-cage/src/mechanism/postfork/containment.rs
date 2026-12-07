//! Containment's primitives that allocate nothing, take no lock and cannot
//! panic, so a forked child calls them as the caller does: each a system call
//! or two over values in hand.

use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, RenameFlags, ResolveFlags, Stat};
use rustix::io::Errno;

use super::resolve;
use crate::mechanism::bounds::LINK_BUF;

/// How many times a create is retried when something already occupies the name.
///
/// One replacement always suffices; the bound exists so a pathological
/// filesystem state — an entry something else keeps putting back — cannot loop
/// forever.
const REPLACE_ATTEMPTS: u32 = 3;

/// [`open_dir`] for a path already joined and terminated, with everything that
/// function states.
///
/// The one form that allocates nothing, so the copy-in child calls it after
/// the fork: it takes no lock and cannot panic either, and the child assembles
/// the path from the destination's root in a fixed buffer of its own.
///
/// [`open_dir`]: crate::provision::containment::open_dir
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
    Ok(buffer.get(..read).filter(|target| target.len() < LINK_BUF))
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
