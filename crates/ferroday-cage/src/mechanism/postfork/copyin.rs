//! The copy child's half: what runs in the child a copy-in forks, from
//! entering the map to the outcome record. It reads the frames the
//! [protocol](crate::mechanism::copyin) describes and creates each entry
//! they name, under the post-fork discipline.

use std::ffi::CStr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, ResolveFlags, Timestamps};
use rustix::io::Errno;

use super::child::MapFailure;
use super::frame::{self, Meta, OwnFrame, StreamFailure};
use super::sys;
use crate::mechanism::bounds::{LINK_BUF, MAX_DEPTH, NAME_MAX, XATTR_NAME_MAX, XATTR_SIZE_MAX};
use crate::mechanism::copyin::{
    COPY_DIR, COPY_END, COPY_FIFO, COPY_FILE, COPY_LEAVE, COPY_LINK, COPY_OWN, COPY_SYMLINK,
    CopyStep, OUTCOME_MAX,
};
use crate::mechanism::gate::ChildMap;
use crate::path;
use crate::provision::containment;

/// The child: unshare, gate, create, report. Never returns.
pub(in crate::mechanism) fn copy_child(
    stream: BorrowedFd<'_>,
    gate: BorrowedFd<'_>,
    rootfs: &CStr,
    map: &ChildMap<'_>,
) -> ! {
    let fail = |step: CopyStep, errno: Errno| -> ! {
        report(gate, step.wire(), errno.raw_os_error(), &[]);
        sys::exit_group(1)
    };

    // The gate is kept: unlike the export's, it is also the channel the
    // outcome record goes back on.
    let keep = [stream.as_raw_fd(), gate.as_raw_fd()];
    if let Err(failure) = crate::mechanism::postfork::child::enter_mapped_namespace(
        &keep,
        rustix::thread::UnshareFlags::empty(),
        map.duty(),
        Some(gate),
    ) {
        match failure {
            // The caller left without applying the map; its own error is the
            // diagnostic, and the gate a report would travel on is closed.
            MapFailure::Abandoned => sys::exit_group(1),
            MapFailure::Step(step, errno) => fail(step.into(), errno),
        }
    }

    let root = match fs::open(
        rootfs,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(errno) => fail(CopyStep::OpenRoot, errno),
    };

    let mut at = AtEntry::new();
    match consume(stream, root, &mut at) {
        Ok(()) => {
            report(gate, frame::RECORD_DONE, 0, &[]);
            sys::exit_group(0)
        }
        Err((step, errno)) => {
            report(gate, step.wire(), errno.raw_os_error(), at.path());
            sys::exit_group(1)
        }
    }
}

/// Reads frames until end of input and creates what they name.
///
/// The directory stack is the only state that grows, and it is bounded by
/// [`MAX_DEPTH`]. Deferred metadata rides alongside each open directory this
/// walk created: a directory's own mode is applied on the way out, because a
/// mode denying write would otherwise stop its contents being created, and its
/// modification time last of all, because creating those contents changes it. A
/// directory the root already had is left as it is; see [`enter_dir`].
///
/// The root descriptor is duplicated before the walk begins. Every other
/// descriptor moves onto the stack as the walk descends, but an alias and a
/// [`COPY_LINK`] anchor both resolve from the root, so one copy has to stay put
/// for the whole tree. The [`Trail`] is the current directory's path from it.
///
/// `at` names the entry each frame acts on while it acts, so a failure is
/// reported against it.
fn consume(
    stream: BorrowedFd<'_>,
    root: OwnedFd,
    at: &mut AtEntry,
) -> Result<(), (CopyStep, Errno)> {
    let anchor_root =
        rustix::io::fcntl_dupfd_cloexec(&root, 0).map_err(|errno| (CopyStep::OpenRoot, errno))?;
    let mut stack: [Option<Level>; MAX_DEPTH] = [const { None }; MAX_DEPTH];
    let mut depth: usize = 0;
    let mut current = root;
    let mut trail = Trail::new();

    loop {
        at.clear();
        let mut tag = [0u8; 1];
        match frame::read_full_or_eof(stream, &mut tag) {
            Ok(true) => {}
            // End of input with no COPY_END: the parent died. Report it rather
            // than claiming the tree was copied.
            Ok(false) => return Err((CopyStep::ReadFrame, Errno::PIPE)),
            Err(errno) => return Err((CopyStep::ReadFrame, errno)),
        }
        match tag[0] {
            COPY_END => {
                // The stream ends where it began. A COPY_END with directories
                // still open would leave every one of them at its creation
                // mode 0700 with no ownership or modification time applied,
                // reported to the caller as a complete copy — the one
                // malformed shape in this loop that could pass for success.
                if depth != 0 {
                    return Err((CopyStep::ReadFrame, Errno::INVAL));
                }
                return Ok(());
            }
            COPY_DIR => {
                let (name, meta) = read_named(stream)?;
                let Some(slot) = stack.get_mut(depth) else {
                    return Err((CopyStep::TooDeep, Errno::NAMETOOLONG));
                };
                let name = name.component()?;
                at.set_in(&mut trail, name);
                let (opened, created) = enter_dir(&anchor_root, &current, &mut trail, name)?;
                *slot = Some(Level {
                    parent: std::mem::replace(&mut current, opened),
                    meta,
                    created,
                    trail: trail.mark(),
                });
                trail.push(name);
                depth = depth.saturating_add(1);
            }
            COPY_LEAVE => {
                depth = depth
                    .checked_sub(1)
                    .ok_or((CopyStep::ReadFrame, Errno::INVAL))?;
                let level = stack
                    .get_mut(depth)
                    .and_then(Option::take)
                    .ok_or((CopyStep::ReadFrame, Errno::INVAL))?;
                if let Some(left) = trail.current() {
                    at.set(left);
                }
                if level.created {
                    apply_meta(current.as_fd(), &level.meta)?;
                    apply_xattrs(stream, Some(current.as_fd()))?;
                } else {
                    apply_xattrs(stream, None)?;
                }
                current = level.parent;
                trail.restore(level.trail);
            }
            COPY_FILE => {
                let (name, meta) = read_named(stream)?;
                let mut size = [0u8; 8];
                read_full(stream, &mut size)?;
                let size = u64::from_le_bytes(size);
                let name = name.component()?;
                at.set_in(&mut trail, name);
                // O_EXCL, replacing what holds the name, rather than O_TRUNC:
                // an existing entry may be a symlink, and truncating through
                // one would write outside the tree.
                let file = containment::replacing(&current, name, || {
                    fs::openat(
                        &current,
                        name,
                        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                        Mode::from_bits_truncate(0o600),
                    )
                })
                .map_err(|errno| (CopyStep::Create, errno))?;
                frame::receive_runs(stream, file.as_fd(), size).map_err(
                    |failure| match failure {
                        StreamFailure::Stream(errno) => (CopyStep::ReadFrame, errno),
                        StreamFailure::File(errno) => (CopyStep::Write, errno),
                    },
                )?;
                apply_meta(file.as_fd(), &meta)?;
                apply_xattrs(stream, Some(file.as_fd()))?;
            }
            COPY_SYMLINK => {
                let (name, meta) = read_named(stream)?;
                let mut raw = [0u8; LINK_BUF];
                let target = read_bytes_u16(stream, &mut raw)?;
                let mut terminated = [0u8; LINK_BUF + 1];
                let target = cstr_in(&mut terminated, target)?;
                let name = name.component()?;
                at.set_in(&mut trail, name);
                containment::replacing(&current, name, || fs::symlinkat(target, &current, name))
                    .map_err(|errno| (CopyStep::Symlink, errno))?;
                // A symlink carries ownership and a modification time but no
                // mode: the kernel fixes a symlink's mode at 0777 and ignores an
                // attempt to change it. Both calls resolve the name without
                // following it, so they act on the link rather than on whatever
                // it points at.
                let (uid, gid) = stated_owner(meta.uid, meta.gid)?;
                fs::chownat(
                    &current,
                    name,
                    Some(uid),
                    Some(gid),
                    AtFlags::SYMLINK_NOFOLLOW,
                )
                .map_err(|errno| (CopyStep::Chown, errno))?;
                set_times_at(&current, name, meta.mtime)?;
            }
            COPY_FIFO => {
                let (name, meta) = read_named(stream)?;
                let name = name.component()?;
                at.set_in(&mut trail, name);
                // Created 0600 and widened below, for the reason a directory
                // is: the copy owns the window between creation and the final
                // mode, and a permissive one should not exist inside it.
                containment::replacing(&current, name, || {
                    fs::mknodat(
                        &current,
                        name,
                        rustix::fs::FileType::Fifo,
                        Mode::from_bits_truncate(0o600),
                        0,
                    )
                })
                .map_err(|errno| (CopyStep::Fifo, errno))?;
                // Applied through a descriptor, as every other entry's is, so
                // a source-chosen mode lands on this pipe and on nothing a
                // racer put at the name since.
                let fifo = containment::open_created_fifo(current.as_fd(), name)
                    .map_err(|errno| (CopyStep::Fifo, errno))?;
                apply_meta(fifo.as_fd(), &meta)?;
                apply_xattrs(stream, Some(fifo.as_fd()))?;
            }
            COPY_LINK => {
                let name = read_bare_name(stream)?;
                let mut raw = [0u8; LINK_BUF + 1];
                let anchor = read_path(stream, &mut raw)?;
                let name = name.component()?;
                at.set_in(&mut trail, name);
                // The link shares the anchor's inode, so it carries the
                // ownership, mode, and modification time already applied to
                // it — there is nothing further to set, which is the whole
                // point of recording it as a link.
                link_to_anchor(&anchor_root, anchor, &current, name)?;
            }
            COPY_OWN => {
                let mut raw = [0u8; LINK_BUF + 1];
                let path = read_path(stream, &mut raw)?;
                let mut block = [0u8; frame::OWN_LEN];
                read_full(stream, &mut block)?;
                let owner = OwnFrame::decode(block);
                at.set(path.split_last().map_or(&[][..], |(_, bare)| bare));
                own_at(&anchor_root, path, &owner)?;
            }
            _ => return Err((CopyStep::ReadFrame, Errno::INVAL)),
        }
    }
}

/// One open directory on the stack: the parent it was opened from, the
/// metadata to apply when it is left, and what to restore on leaving it.
struct Level {
    parent: OwnedFd,
    meta: Meta,
    /// Whether this walk created the directory, and so owes it the metadata.
    /// A directory the root already had is adopted as it stands.
    created: bool,
    /// The [`Trail`]'s length before the directory's name was pushed.
    trail: Option<usize>,
}

/// Opens the directory `name` names under `current`, creating it where nothing
/// is there, and reports whether this walk created it.
///
/// A copy adds to a root filesystem rather than rebuilding it, so an entry the
/// root already has at the name is used as it stands where it can be:
///
/// - A directory is adopted, and its owner, mode and modification time are not
///   set from the frame.
///   The source's directory says where its contents go, not what the root's
///   `/etc` should be: a source staged under umask 077 would otherwise leave the
///   root's `/etc` at `0700`, and a file under a home directory would re-own the
///   home.
/// - A symbolic link that resolves inside the root to a directory is an alias,
///   merged-usr's `bin -> usr/bin` among them, and is adopted the same way. The
///   link is resolved from the root with `RESOLVE_IN_ROOT`, so an absolute
///   target means the root's own path, as it does to the sandbox, and nothing
///   resolves outside the root.
/// - Anything else is replaced by a directory, as a file entry replaces what
///   occupies its name.
///
/// `provision::extract::overlay::overlay_tree`, the other way a host tree is laid into
/// a root, follows the same policy, and its documentation states where it
/// differs and why.
///
/// A directory this walk creates is created `0700` and widened on the way out:
/// one whose final mode denies the owner write cannot have its contents created
/// under it. `O_NOFOLLOW` on each open is what keeps a symbolic link from being
/// taken for a directory anywhere but the alias step.
fn enter_dir(
    root: &OwnedFd,
    current: &OwnedFd,
    trail: &mut Trail,
    name: &CStr,
) -> Result<(OwnedFd, bool), (CopyStep, Errno)> {
    // The step names which directory failed to open: one this walk just
    // created, or one the root already held.
    let open = |step: CopyStep| {
        crate::provision::containment::open_child_dir(current, name, OFlags::RDONLY)
            .map_err(|errno| (step, errno))
    };
    let create = || {
        fs::mkdirat(current, name, Mode::from_bits_truncate(0o700))
            .map_err(|errno| (CopyStep::Mkdir, errno))
    };
    match create() {
        Ok(()) => return Ok((open(CopyStep::OpenDir)?, true)),
        Err((_, Errno::EXIST)) => {}
        Err(err) => return Err(err),
    }
    match open(CopyStep::AdoptDir) {
        Ok(fd) => return Ok((fd, false)),
        // A symbolic link answers ENOTDIR (ELOOP on older kernels), and so does
        // anything else that is not a directory.
        Err((_, Errno::NOTDIR | Errno::LOOP)) => {}
        Err(err) => return Err(err),
    }
    let path = trail
        .with(name)
        .map_err(|errno| (CopyStep::AdoptDir, errno))?;
    match containment::open_dir_path(root.as_fd(), path, OFlags::RDONLY, ResolveFlags::IN_ROOT) {
        Ok(fd) => return Ok((fd, false)),
        // Dangling, a link to something that is not a directory, or a loop:
        // not an alias, and replaced like any other entry in the way.
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => {}
        Err(errno) => return Err((CopyStep::AdoptDir, errno)),
    }
    fs::unlinkat(current, name, AtFlags::empty()).map_err(|errno| (CopyStep::Unlink, errno))?;
    create()?;
    Ok((open(CopyStep::OpenDir)?, true))
}

/// Links `name` under `current` onto the file at `anchor`, a path from the
/// destination root that [`contained_path`] has already admitted, replacing
/// what holds `name` as every other entry the copy lays in does.
///
/// A `name` that already holds the anchor's file is already done, through
/// [`containment::link_replacing`]. A source tree whose `bin/x` and
/// `usr/bin/x` are one file copies into a merged-usr root, where `bin` is a
/// link to `usr/bin`, as one name reached twice, and replacing it would remove
/// the file the link is to.
///
/// `anchor` is the path followed by its terminator. The directory part is
/// resolved from the root with `RESOLVE_IN_ROOT`, so no component of it — an
/// alias [`enter_dir`] adopted included — can take the resolution out of the
/// root. The final component is linked without `AT_SYMLINK_FOLLOW`, so it is
/// never traversed. The separator before it is overwritten with a terminator
/// to split the two in place, once, before any link is tried.
fn link_to_anchor(
    root: &OwnedFd,
    anchor: &mut [u8],
    current: &OwnedFd,
    name: &CStr,
) -> Result<(), (CopyStep, Errno)> {
    let (dir, leaf) = parent_in_root(root, anchor, CopyStep::Link)?;
    let dir = dir.as_ref().map_or(root.as_fd(), AsFd::as_fd);
    containment::link_replacing(dir, leaf, current.as_fd(), name)
        .map_err(|errno| (CopyStep::Link, errno))
}

/// Splits `path`, a path from the destination root that [`contained_path`] has
/// already admitted followed by its terminator, into the directory holding its
/// final component and that component.
///
/// The directory is resolved from the root with `RESOLVE_IN_ROOT`, so no
/// component of it — an alias [`enter_dir`] adopted included — can take the
/// resolution out of the root. `None` is the root itself, for a path of one
/// component. The final component is only named, for an `*at` call that does
/// not follow it. The separator before it is overwritten with a terminator to
/// split the two in place, once, before anything acts on either. `step` is what
/// a failed resolution reports.
fn parent_in_root<'p>(
    root: &OwnedFd,
    path: &'p mut [u8],
    step: CopyStep,
) -> Result<(Option<OwnedFd>, &'p CStr), (CopyStep, Errno)> {
    let malformed = |_| (CopyStep::BadName, Errno::INVAL);
    let Some(split) = path.iter().rposition(|byte| *byte == b'/') else {
        return Ok((None, CStr::from_bytes_with_nul(path).map_err(malformed)?));
    };
    let (dir, leaf) = path
        .split_at_mut_checked(split.saturating_add(1))
        .ok_or((CopyStep::BadName, Errno::INVAL))?;
    if let Some(separator) = dir.last_mut() {
        *separator = 0;
    }
    let dir = CStr::from_bytes_with_nul(dir).map_err(malformed)?;
    let leaf = CStr::from_bytes_with_nul(leaf).map_err(malformed)?;
    let dir = containment::open_dir_path(root.as_fd(), dir, OFlags::PATH, ResolveFlags::IN_ROOT)
        .map_err(|errno| (step, errno))?;
    Ok((Some(dir), leaf))
}

/// Gives the entry at `path` — a path from the destination root, as
/// [`parent_in_root`] takes one — the owner `owner` names, where it is still
/// the entry `owner` identifies.
///
/// The parent records an entry's device and inode when it lays the entry down
/// or carries it up from a base, and names it here later, after other writers
/// have had the tree: the rest of an extraction, a caller's files laid over
/// it, a script. A name that holds anything else by then, or nothing, is left
/// as it is. The entry the owner was stated for is gone, and giving its owner
/// to whatever took the name would re-own an unrelated entry.
///
/// The final component is never followed. The name is opened `O_PATH`, which
/// opens anything without acting on it, and held to the recorded identity
/// before anything else is done, so a socket, a device, or an overlay whiteout
/// that took the name is left alone rather than opened. The entry is given its
/// owner through that descriptor, as the thing it is: a symbolic link as the
/// link, a pipe without waiting on it.
///
/// A `chown` clears a regular file's setuid and setgid bits, and a setuid or
/// setgid helper is the commonest file an owner is stated for, so a regular
/// file is opened again for reading, held to the identity once more, and its
/// mode put back as it was through that descriptor. So is a directory: the
/// kernel keeps a directory's set-group-ID bit, but a filesystem that cleared
/// it would change what new entries beneath the directory inherit. Nothing else
/// loses a mode bit to a `chown`.
fn own_at(root: &OwnedFd, path: &mut [u8], owner: &OwnFrame) -> Result<(), (CopyStep, Errno)> {
    let (uid, gid) = stated_owner(owner.uid, owner.gid)?;
    let (uid, gid) = (Some(uid), Some(gid));
    let (dir, leaf) = parent_in_root(root, path, CopyStep::Own)?;
    let dir = dir.as_ref().map_or(root.as_fd(), AsFd::as_fd);
    let held = match fs::openat(
        dir,
        leaf,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(held) => held,
        Err(Errno::NOENT | Errno::NOTDIR) => return Ok(()),
        Err(errno) => return Err((CopyStep::Own, errno)),
    };
    let stat = fs::fstat(&held).map_err(|errno| (CopyStep::Own, errno))?;
    if !is_entry(&stat, owner) {
        return Ok(());
    }
    if !matches!(
        FileType::from_raw_mode(stat.st_mode),
        FileType::RegularFile | FileType::Directory
    ) {
        return fs::chownat(&held, c"", uid, gid, AtFlags::EMPTY_PATH)
            .map_err(|errno| (CopyStep::Chown, errno));
    }
    let entry = match fs::openat(
        dir,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(entry) => entry,
        // Gone, or replaced by something else, since it was held.
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::NXIO) => return Ok(()),
        Err(errno) => return Err((CopyStep::Own, errno)),
    };
    let stat = fs::fstat(&entry).map_err(|errno| (CopyStep::Own, errno))?;
    if !is_entry(&stat, owner) {
        return Ok(());
    }
    fs::fchown(&entry, uid, gid).map_err(|errno| (CopyStep::Chown, errno))?;
    fs::fchmod(&entry, Mode::from_bits_truncate(stat.st_mode & 0o7777))
        .map_err(|errno| (CopyStep::Metadata, errno))
}

/// Whether `stat` is the entry `owner` was recorded for.
fn is_entry(stat: &fs::Stat, owner: &OwnFrame) -> bool {
    stat.st_dev == owner.dev && stat.st_ino == owner.ino
}

/// The path from the destination root to the directory the walk holds open,
/// for the resolutions that start at the root rather than at that directory.
///
/// Held in a fixed buffer, since the child cannot allocate one, as each name
/// followed by a separator. A path that outgrows the buffer is longer than
/// `PATH_MAX`, which `openat2` refuses anyway, so it is recorded as lost rather
/// than truncated, and a resolution that needs it fails with `ENAMETOOLONG`.
/// The walk itself goes on: only an alias deeper than that cannot be resolved.
struct Trail {
    buf: [u8; LINK_BUF],
    /// Bytes in use, or `None` once a push did not fit.
    len: Option<usize>,
}

impl Trail {
    /// The root's own trail: empty.
    fn new() -> Trail {
        Trail {
            buf: [0; LINK_BUF],
            len: Some(0),
        }
    }

    /// The length to [`restore`](Self::restore) on leaving the directory about
    /// to be entered.
    fn mark(&self) -> Option<usize> {
        self.len
    }

    /// Returns to a length [`mark`](Self::mark) recorded.
    fn restore(&mut self, mark: Option<usize>) {
        self.len = mark;
    }

    /// Appends a directory the walk has entered.
    fn push(&mut self, name: &CStr) {
        self.len = self.len.and_then(|len| {
            let name = name.to_bytes();
            // Room is kept for the terminator `with` writes after the separator.
            let end = len
                .checked_add(name.len())?
                .checked_add(1)
                .filter(|end| *end < self.buf.len())?;
            let (separator, held) = self.buf.get_mut(len..end)?.split_last_mut()?;
            held.copy_from_slice(name);
            *separator = b'/';
            Some(end)
        });
    }

    /// The current directory's path from the root, without its separator:
    /// empty for the root itself, and `None` once the trail was lost.
    fn current(&self) -> Option<&[u8]> {
        self.buf.get(..self.len?.saturating_sub(1))
    }

    /// `name` in the current directory, as a terminated path from the root.
    fn with(&mut self, name: &CStr) -> Result<&CStr, Errno> {
        let len = self.len.ok_or(Errno::NAMETOOLONG)?;
        let name = name.to_bytes_with_nul();
        let end = len.checked_add(name.len()).ok_or(Errno::NAMETOOLONG)?;
        let path = self.buf.get_mut(..end).ok_or(Errno::NAMETOOLONG)?;
        let (_, tail) = path.split_at_mut_checked(len).ok_or(Errno::NAMETOOLONG)?;
        tail.copy_from_slice(name);
        CStr::from_bytes_with_nul(path).map_err(|_| Errno::INVAL)
    }
}

/// The owner a frame states, as `chown` takes one, refused with `EINVAL` where
/// either id is `u32::MAX`.
///
/// That value is no id. The kernel reads it as "leave this one as it is", so
/// an entry stated to belong to it would keep whichever owner created it, and
/// rustix's constructors assert against it, which in a debug build is a panic
/// after the fork. No identity map holds it, so the caller never states it,
/// and a stream that does is not one to act on.
fn stated_owner(uid: u32, gid: u32) -> Result<(fs::Uid, fs::Gid), (CopyStep, Errno)> {
    if uid == u32::MAX || gid == u32::MAX {
        return Err((CopyStep::Chown, Errno::INVAL));
    }
    Ok((fs::Uid::from_raw(uid), fs::Gid::from_raw(gid)))
}

/// Applies ownership, then mode, then modification time to an open entry.
///
/// Ownership first: a `chown` clears the setuid and setgid bits, so applying
/// the mode afterwards is what keeps a setgid helper setgid.
fn apply_meta(fd: BorrowedFd<'_>, meta: &Meta) -> Result<(), (CopyStep, Errno)> {
    // The ids come from the source tree's own metadata and mean whatever the
    // rootfs means by them, which is the point: inside the map this process is
    // root and may set any of them.
    let (uid, gid) = stated_owner(meta.uid, meta.gid)?;
    fs::fchown(fd, Some(uid), Some(gid)).map_err(|errno| (CopyStep::Chown, errno))?;
    fs::fchmod(fd, Mode::from_bits_truncate(meta.mode & 0o7777))
        .map_err(|errno| (CopyStep::Metadata, errno))?;
    let stamp = rustix::fs::Timespec {
        tv_sec: meta.mtime,
        tv_nsec: 0,
    };
    fs::futimens(
        fd,
        &Timestamps {
            last_access: stamp,
            last_modification: stamp,
        },
    )
    .map_err(|errno| (CopyStep::Metadata, errno))
}

/// Reads an attribute block from the stream and gives each attribute to the
/// entry `fd` holds, or reads the block past where there is no entry to give
/// it to: a directory the copy adopted rather than created.
///
/// The value is read into a buffer of [`XATTR_SIZE_MAX`], the kernel's own
/// bound, so a frame declaring more is a stream the child does not understand.
/// So is a name that is empty or carries a NUL. A failure to set one is the
/// copy's failure: the parent sends only attributes the sandbox's root can set,
/// so one the destination refuses is a filesystem that cannot hold what the
/// source does, which is not something to pass over in silence.
///
/// Kept out of line, so its buffer is on the stack only while a block is read.
#[inline(never)]
fn apply_xattrs(
    stream: BorrowedFd<'_>,
    fd: Option<BorrowedFd<'_>>,
) -> Result<(), (CopyStep, Errno)> {
    let mut count = [0u8; 2];
    read_full(stream, &mut count)?;
    let mut value = [0u8; XATTR_SIZE_MAX];
    for _ in 0..u16::from_le_bytes(count) {
        let mut raw = [0u8; XATTR_NAME_MAX];
        let name = read_bytes_u16(stream, &mut raw)?;
        if name.is_empty() {
            return Err((CopyStep::BadName, Errno::INVAL));
        }
        let mut terminated = [0u8; XATTR_NAME_MAX + 1];
        let name = cstr_in(&mut terminated, name)?;
        let mut size = [0u8; 4];
        read_full(stream, &mut size)?;
        let size = usize::try_from(u32::from_le_bytes(size)).unwrap_or(usize::MAX);
        let held = value
            .get_mut(..size)
            .ok_or((CopyStep::ReadFrame, Errno::TOOBIG))?;
        read_full(stream, held)?;
        if let Some(fd) = fd {
            fs::fsetxattr(fd, name, held, fs::XattrFlags::empty())
                .map_err(|errno| (CopyStep::Xattr, errno))?;
        }
    }
    Ok(())
}

/// Applies a modification time to an entry named relative to an open directory,
/// without following a symbolic link.
///
/// The access time is set alongside it, to the same value: a copy has no access
/// time of its own to carry, and leaving it at the moment of the copy would make
/// the destination differ from run to run.
fn set_times_at(dir: &OwnedFd, name: &CStr, mtime: i64) -> Result<(), (CopyStep, Errno)> {
    let stamp = rustix::fs::Timespec {
        tv_sec: mtime,
        tv_nsec: 0,
    };
    fs::utimensat(
        dir,
        name,
        &Timestamps {
            last_access: stamp,
            last_modification: stamp,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|errno| (CopyStep::Metadata, errno))
}

/// Reads a frame's name alone, for a frame that carries no metadata block.
fn read_bare_name(stream: BorrowedFd<'_>) -> Result<Name, (CopyStep, Errno)> {
    let mut buf = [0u8; NAME_MAX + 1];
    let len = read_bytes_u16(stream, &mut buf[..NAME_MAX])?.len();
    if let Some(terminator) = buf.get_mut(len) {
        *terminator = 0;
    }
    Ok(Name { buf, len })
}

/// Reads a frame's name and metadata block.
fn read_named(stream: BorrowedFd<'_>) -> Result<(Name, Meta), (CopyStep, Errno)> {
    let name = read_bare_name(stream)?;
    let mut block = [0u8; frame::META_LEN];
    read_full(stream, &mut block)?;
    Ok((name, Meta::decode(block)))
}

/// Reads a `u16`-prefixed byte string into `buf`, refusing one that does not
/// fit.
fn read_bytes_u16<'b>(
    stream: BorrowedFd<'_>,
    buf: &'b mut [u8],
) -> Result<&'b [u8], (CopyStep, Errno)> {
    frame::read_bytes_u16(stream, buf).map_err(|errno| match errno {
        // A declared length past the buffer is a name this build cannot hold,
        // which is the frame's fault rather than the stream's.
        Errno::NAMETOOLONG => (CopyStep::BadName, errno),
        errno => (CopyStep::ReadFrame, errno),
    })
}

/// A frame's name: the bytes the frame carried, terminated for the `*at` calls,
/// and the length the frame declared for them.
///
/// The length is kept rather than recovered from the terminator, because the
/// two disagree exactly when a frame names something with a NUL inside it — and
/// [`Name::component`] refuses such a name rather than accept the prefix.
struct Name {
    /// The name, followed by its terminator.
    buf: [u8; NAME_MAX + 1],
    /// The declared length, excluding the terminator.
    len: usize,
}

impl Name {
    /// The name as a `CStr`, refusing anything that is not a single, ordinary
    /// path component.
    ///
    /// This is where a hostile stream is stopped. Every entry is created with an
    /// `*at` call relative to the directory currently held open, so a name that
    /// is a single component cannot reach outside the destination however the
    /// source tree is shaped: `..`, `.`, an embedded separator, an embedded NUL,
    /// and an empty name are all refused rather than resolved.
    /// [`path::is_ordinary_component`] is that rule, and the walk's host side
    /// refuses the same shapes before sending a frame at all.
    ///
    /// The NUL is refused for the reason the rest are, one step earlier. A name
    /// carrying one is not a name any filesystem can hold, so a frame naming
    /// `a\0b` is a stream this walk does not understand; taking the `a` it
    /// happens to begin with would create an entry the source does not have and
    /// call the tree copied.
    fn component(&self) -> Result<&CStr, (CopyStep, Errno)> {
        let bytes = self
            .buf
            .get(..self.len)
            .ok_or((CopyStep::BadName, Errno::INVAL))?;
        if !path::is_ordinary_component(bytes) {
            return Err((CopyStep::BadName, Errno::INVAL));
        }
        let terminated = self
            .buf
            .get(..=self.len)
            .ok_or((CopyStep::BadName, Errno::INVAL))?;
        CStr::from_bytes_with_nul(terminated).map_err(|_| (CopyStep::BadName, Errno::INVAL))
    }
}

/// Turns a hardlink anchor's bytes into a `CStr`, refusing any path that is
/// written to climb.
///
/// It stops a path from *naming* somewhere outside the destination. An
/// absolute path is refused here rather than resolved, and every component must
/// be an ordinary one — which refuses a `..`, an empty component, a `.`, and an
/// embedded NUL. None of those is anything an anchor the walk records can be,
/// so a frame carrying one is malformed, and refusing it costs nothing.
///
/// The per-component rule is [`path::is_ordinary_component`], the one the
/// walk's frames are held to; nothing is dropped or normalized on the way, so a
/// path that merely *reduces* to something ordinary is refused too. An anchor
/// is a path this walk itself emitted, and it emits neither.
///
/// It does not by itself keep the *resolution* inside the tree. What does is
/// [`link_to_anchor`] resolving the anchor's directory with `RESOLVE_IN_ROOT`.
///
/// `bytes` is the anchor followed by its null terminator.
fn contained_path(bytes: &[u8]) -> Result<&CStr, (CopyStep, Errno)> {
    let anchor = bytes
        .split_last()
        .filter(|(last, _)| **last == 0)
        .map(|(_, rest)| rest)
        .ok_or((CopyStep::BadName, Errno::INVAL))?;
    if matches!(anchor.first(), None | Some(b'/')) {
        return Err((CopyStep::BadName, Errno::INVAL));
    }
    if !anchor
        .split(|byte| *byte == b'/')
        .all(path::is_ordinary_component)
    {
        return Err((CopyStep::BadName, Errno::INVAL));
    }
    CStr::from_bytes_with_nul(bytes).map_err(|_| (CopyStep::BadName, Errno::INVAL))
}

/// Reads a path from the destination root into `buf`, followed by its
/// terminator, and holds it to [`contained_path`]: the path a
/// [`COPY_LINK`](crate::mechanism::COPY_LINK) or
/// [`COPY_OWN`](crate::mechanism::COPY_OWN) frame carries, as
/// [`parent_in_root`] takes one.
fn read_path<'b>(
    stream: BorrowedFd<'_>,
    buf: &'b mut [u8; LINK_BUF + 1],
) -> Result<&'b mut [u8], (CopyStep, Errno)> {
    let len = read_bytes_u16(stream, &mut buf[..LINK_BUF])?.len();
    let terminated = buf
        .get_mut(..=len)
        .ok_or((CopyStep::BadName, Errno::INVAL))?;
    if let Some(terminator) = terminated.last_mut() {
        *terminator = 0;
    }
    contained_path(terminated)?;
    Ok(terminated)
}

/// Fills `buf` completely, treating a short stream as a truncated frame.
fn read_full(stream: BorrowedFd<'_>, buf: &mut [u8]) -> Result<(), (CopyStep, Errno)> {
    frame::read_full(stream, buf).map_err(|errno| (CopyStep::ReadFrame, errno))
}

/// Writes a null-terminated copy of `bytes` into `buf` and returns it as a
/// `CStr`.
fn cstr_in<'b>(buf: &'b mut [u8], bytes: &[u8]) -> Result<&'b CStr, (CopyStep, Errno)> {
    let malformed = (CopyStep::BadName, Errno::INVAL);
    if bytes.contains(&0) {
        return Err(malformed);
    }
    let terminated = buf.get_mut(..=bytes.len()).ok_or(malformed)?;
    let (terminator, held) = terminated.split_last_mut().ok_or(malformed)?;
    held.copy_from_slice(bytes);
    *terminator = 0;
    CStr::from_bytes_with_nul(terminated).map_err(|_| malformed)
}

/// Writes the outcome message to the gate, best effort: the record, and
/// `entry`, the path of the entry the copy failed on, where there is one.
///
/// One write, so the seqpacket carries it as one message, and the record alone
/// where `entry` is empty, which is the message every gate reader reads.
fn report(gate: BorrowedFd<'_>, wire: u32, errno: i32, entry: &[u8]) {
    let entry = entry.get(..LINK_BUF).unwrap_or(entry);
    let record = frame::encode_record(wire, errno);
    let mut message = [0u8; OUTCOME_MAX];
    if let Ok(message) = frame::assemble(&mut message, [&record[..], entry]) {
        let _ = rustix::io::write(gate, message);
    }
}

/// The path, from the destination root, of the entry the frame being acted on
/// names, which a failure is reported against.
///
/// Held in a fixed buffer, as the [`Trail`] it is copied from is, since the
/// child cannot allocate one; empty between frames and for a frame that names
/// no entry.
struct AtEntry {
    buf: [u8; LINK_BUF],
    len: usize,
}

impl AtEntry {
    fn new() -> AtEntry {
        AtEntry {
            buf: [0; LINK_BUF],
            len: 0,
        }
    }

    /// Names no entry.
    fn clear(&mut self) {
        self.len = 0;
    }

    /// Names the entry at `path`, or none where it does not fit.
    fn set(&mut self, path: &[u8]) {
        self.len = 0;
        if let Some(held) = self.buf.get_mut(..path.len()) {
            held.copy_from_slice(path);
            self.len = path.len();
        }
    }

    /// Names `name` in the directory `trail` leads to, or none where the trail
    /// was lost.
    fn set_in(&mut self, trail: &mut Trail, name: &CStr) {
        match trail.with(name) {
            Ok(path) => self.set(path.to_bytes()),
            Err(_) => self.clear(),
        }
    }

    /// The path named, empty where none is.
    fn path(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    /// A frame's name and metadata block are read as the parent writes them:
    /// the name after its length, then the mode, the owner, the group and the
    /// modification time, each little-endian at its width. Every field holds a
    /// value whose bytes read as no other field's.
    #[test]
    fn a_header_is_read_field_by_field() {
        let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&5u16.to_le_bytes());
        frame.extend_from_slice(b"entry");
        frame.extend_from_slice(&0x0001_81A4u32.to_le_bytes());
        frame.extend_from_slice(&0x0203_0405u32.to_le_bytes());
        frame.extend_from_slice(&0x0607_0809u32.to_le_bytes());
        frame.extend_from_slice(&0x0A0B_0C0D_0E0F_1011i64.to_le_bytes());
        frame::write_full(write.as_fd(), &frame).unwrap();
        let (name, meta) = read_named(read.as_fd()).expect("the header reads");
        assert_eq!(name.component().ok(), Some(c"entry"));
        assert_eq!(
            (meta.mode, meta.uid, meta.gid, meta.mtime),
            (0x0001_81A4, 0x0203_0405, 0x0607_0809, 0x0A0B_0C0D_0E0F_1011),
        );
    }

    /// A directory the root already holds that cannot be entered fails as
    /// one the root holds, and an entry in a directory's way that cannot be
    /// removed fails as its removal: neither as a directory just created, nor
    /// as a creation.
    #[test]
    fn entering_a_directory_names_what_failed() {
        use std::os::unix::fs::PermissionsExt as _;

        if rustix::process::geteuid().is_root() {
            // Root reads and writes past the modes the test sets.
            return;
        }
        let dir = Scratch::new("copyin-enter-steps");
        std::fs::create_dir_all(dir.join("held/sealed")).unwrap();
        std::fs::write(dir.join("held/in-the-way"), b"").unwrap();
        let mode = |path: &str, mode| {
            std::fs::set_permissions(dir.join(path), std::fs::Permissions::from_mode(mode))
                .unwrap();
        };
        mode("held/sealed", 0o000);
        mode("held", 0o500);
        let open = |path: &std::path::Path| {
            fs::open(
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap()
        };
        let (root, current) = (open(dir.path()), open(&dir.join("held")));
        let mut trail = Trail::new();
        trail.push(c"held");

        let sealed = enter_dir(&root, &current, &mut trail, c"sealed").map(drop);
        let in_the_way = enter_dir(&root, &current, &mut trail, c"in-the-way").map(drop);
        mode("held", 0o700);
        mode("held/sealed", 0o700);
        assert_eq!(sealed, Err((CopyStep::AdoptDir, Errno::ACCESS)));
        assert_eq!(in_the_way, Err((CopyStep::Unlink, Errno::ACCESS)));
    }

    /// The anchor path is the one thing a frame carries that is not a single
    /// component, so it is the one place a hostile or broken stream could aim
    /// a link outside the destination. Every shape that could is refused
    /// before it reaches `linkat`.
    #[test]
    fn a_hardlink_anchor_that_could_leave_the_tree_is_refused() {
        let refused = |bytes: &[u8]| {
            let mut buf = bytes.to_vec();
            buf.push(0);
            assert!(
                contained_path(&buf).is_err(),
                "{:?} was accepted as an anchor",
                String::from_utf8_lossy(bytes),
            );
        };

        refused(b"/etc/shadow");
        refused(b"..");
        refused(b"../outside");
        refused(b"usr/../../outside");
        refused(b"usr//bin/tool");
        refused(b".");
        refused(b"usr/./bin");
        refused(b"");
        refused(b"trailing/");
    }

    /// An ordinary in-tree path is accepted whole, including the dotted names
    /// that only look like traversal.
    #[test]
    fn an_in_tree_hardlink_anchor_is_accepted() {
        let accepted = |bytes: &[u8]| {
            let mut buf = bytes.to_vec();
            buf.push(0);
            let path = contained_path(&buf).unwrap_or_else(|err| {
                panic!("{:?} was refused: {err:?}", String::from_utf8_lossy(bytes))
            });
            assert_eq!(path.to_bytes(), bytes);
        };

        accepted(b"busybox");
        accepted(b"usr/bin/busybox");
        accepted(b"usr/lib/.build-id/ab/cdef");
        // Three dots is a legal file name; two is the one that climbs.
        accepted(b"usr/.../odd");
    }

    /// A missing terminator is a malformed frame, not a path to resolve.
    #[test]
    fn an_unterminated_hardlink_anchor_is_refused() {
        assert!(contained_path(b"usr/bin/tool").is_err());
    }

    /// One `COPY_DIR` frame for `name`, with the caller's own ownership so the
    /// `fchown` of a matching `COPY_LEAVE` is permitted outside a map.
    fn dir_frame(name: &[u8], mode: u32) -> Vec<u8> {
        let mut frame = vec![COPY_DIR];
        frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
        frame.extend_from_slice(name);
        frame.extend_from_slice(&mode.to_le_bytes());
        frame.extend_from_slice(&rustix::process::getuid().as_raw().to_le_bytes());
        frame.extend_from_slice(&rustix::process::getgid().as_raw().to_le_bytes());
        frame.extend_from_slice(&0i64.to_le_bytes());
        frame
    }

    /// One `COPY_SYMLINK` frame: name, metadata, and target. The ownership is
    /// the caller's own, so the `chownat` is permitted outside a map.
    fn symlink_frame(name: &[u8], target: &[u8], mtime: i64) -> Vec<u8> {
        let mut frame = vec![COPY_SYMLINK];
        frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
        frame.extend_from_slice(name);
        frame.extend_from_slice(&0o777u32.to_le_bytes());
        frame.extend_from_slice(&rustix::process::getuid().as_raw().to_le_bytes());
        frame.extend_from_slice(&rustix::process::getgid().as_raw().to_le_bytes());
        frame.extend_from_slice(&mtime.to_le_bytes());
        frame.extend_from_slice(&(target.len() as u16).to_le_bytes());
        frame.extend_from_slice(target);
        frame
    }

    /// A `COPY_LEAVE` frame with an empty attribute block.
    const LEAVE: [u8; 3] = [COPY_LEAVE, 0, 0];

    /// One `COPY_FILE` frame holding `data`, owned by the caller, with no
    /// attributes.
    fn file_frame(name: &[u8], mode: u32, data: &[u8]) -> Vec<u8> {
        file_frame_with(name, mode, data, &[])
    }

    /// One `COPY_FILE` frame holding `data` and the attributes `xattrs`.
    fn file_frame_with(name: &[u8], mode: u32, data: &[u8], xattrs: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut frame = vec![COPY_FILE];
        frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
        frame.extend_from_slice(name);
        frame.extend_from_slice(&mode.to_le_bytes());
        frame.extend_from_slice(&rustix::process::getuid().as_raw().to_le_bytes());
        frame.extend_from_slice(&rustix::process::getgid().as_raw().to_le_bytes());
        frame.extend_from_slice(&0i64.to_le_bytes());
        frame.extend_from_slice(&(data.len() as u64).to_le_bytes());
        if !data.is_empty() {
            frame.push(frame::RUN_DATA);
            frame.extend_from_slice(&(data.len() as u64).to_le_bytes());
            frame.extend_from_slice(data);
        }
        frame.extend(attribute_block(xattrs));
        frame
    }

    /// An attribute block holding `xattrs`.
    fn attribute_block(xattrs: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut block = (xattrs.len() as u16).to_le_bytes().to_vec();
        for (name, value) in xattrs {
            block.extend_from_slice(&(name.len() as u16).to_le_bytes());
            block.extend_from_slice(name);
            block.extend_from_slice(&(value.len() as u32).to_le_bytes());
            block.extend_from_slice(value);
        }
        block
    }

    /// One `COPY_LINK` frame: `name` as a second name for the file at `anchor`.
    fn link_frame(name: &[u8], anchor: &[u8]) -> Vec<u8> {
        let mut frame = vec![COPY_LINK];
        frame.extend_from_slice(&(name.len() as u16).to_le_bytes());
        frame.extend_from_slice(name);
        frame.extend_from_slice(&(anchor.len() as u16).to_le_bytes());
        frame.extend_from_slice(anchor);
        frame
    }

    /// A [`COPY_OWN`] frame naming `path`, to be given `uid` and `gid` where
    /// it is still the entry `path_on_disk` is now.
    fn own_frame(path: &[u8], uid: u32, gid: u32, path_on_disk: &std::path::Path) -> Vec<u8> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path_on_disk).expect("the entry exists");
        own_frame_at(path, uid, gid, meta.dev(), meta.ino())
    }

    /// A [`COPY_OWN`] frame naming `path` as the entry `dev` and `ino` name.
    fn own_frame_at(path: &[u8], uid: u32, gid: u32, dev: u64, ino: u64) -> Vec<u8> {
        let mut frame = vec![COPY_OWN];
        frame.extend_from_slice(&(path.len() as u16).to_le_bytes());
        frame.extend_from_slice(path);
        frame.extend_from_slice(&uid.to_le_bytes());
        frame.extend_from_slice(&gid.to_le_bytes());
        frame.extend_from_slice(&dev.to_le_bytes());
        frame.extend_from_slice(&ino.to_le_bytes());
        frame
    }

    /// The caller's own ids, which an unprivileged process may give a file it
    /// owns, where root is one it may not.
    fn own_ids() -> (u32, u32) {
        (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        )
    }

    #[test]
    fn an_owned_entry_keeps_its_setuid_bit() {
        // A `chown` clears the setuid and setgid bits of a file, and a helper
        // that is given an owner is the entry that most needs them. Giving a
        // file to its own owner clears them for an unprivileged caller all the
        // same, which is what makes this observable without privilege.
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("copyin-own-setuid");
        std::fs::create_dir_all(dir.join("usr/libexec")).unwrap();
        let helper = dir.join("usr/libexec/helper");
        std::fs::write(&helper, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o4750)).unwrap();
        let (uid, gid) = own_ids();

        let mut frames = own_frame(b"usr/libexec/helper", uid, gid, &helper);
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));
        assert_eq!(mode_and_mtime(&helper).0, 0o4750);
    }

    #[test]
    fn an_entry_whose_name_holds_something_else_is_left_alone() {
        // Root is an owner an unprivileged caller cannot give, so an attempt
        // fails, and an entry left alone is one with no attempt made.
        if !ferroday_cage_testkit::require::not_root(
            "the test needs a caller other than root, to whom a chown to root is refused",
        ) {
            return;
        }
        let dir = Scratch::new("copyin-own-replaced");
        std::fs::write(dir.join("file"), b"laid down\n").unwrap();
        let frame = own_frame(b"file", 0, 0, &dir.join("file"));

        // Replaced since: another inode at the name. The original is kept
        // elsewhere, so its inode number is not the one the replacement takes.
        std::fs::rename(dir.join("file"), dir.join("kept")).unwrap();
        std::fs::write(dir.join("file"), b"a replacement\n").unwrap();
        let mut frames = frame.clone();
        frames.extend(own_frame_at(b"gone", 0, 0, 1, 1));
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));

        // The entry itself is acted on, which is the refusal.
        let mut frames = own_frame(b"file", 0, 0, &dir.join("file"));
        frames.push(COPY_END);
        assert_eq!(
            consume_frames_in(dir.path(), &frames),
            Err((CopyStep::Chown, Errno::PERM)),
        );
    }

    #[test]
    fn an_owned_socket_is_owned_without_being_opened() {
        // A socket refuses an open for reading, so an entry is held to its
        // identity, and given its owner, through a descriptor that opens
        // anything.
        let dir = Scratch::new("copyin-own-socket");
        let socket = dir.join("socket");
        let _bound = std::os::unix::net::UnixListener::bind(&socket).expect("the socket binds");
        let (uid, gid) = own_ids();
        let mut frames = own_frame(b"socket", uid, gid, &socket);
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));
    }

    #[test]
    fn an_owned_symbolic_link_is_owned_as_itself() {
        // The link is never followed: a frame naming the link acts on the
        // link, and an outside target is neither opened nor changed.
        if !ferroday_cage_testkit::require::not_root(
            "the test needs a caller other than root, to whom a chown to root is refused",
        ) {
            return;
        }
        let dir = Scratch::new("copyin-own-link");
        let outside = Scratch::new("copyin-own-link-outside");
        let target = outside.join("target");
        std::fs::write(&target, b"outside\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("link")).unwrap();

        let mut frames = own_frame(b"link", 0, 0, &dir.join("link"));
        frames.push(COPY_END);
        assert_eq!(
            consume_frames_in(dir.path(), &frames),
            Err((CopyStep::Chown, Errno::PERM)),
            "the link itself is what the owner is given to",
        );

        // Named by the target's identity, the link is not the entry, and the
        // target is not reached through it.
        let mut frames = own_frame(b"link", 0, 0, &target);
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));
    }

    #[test]
    fn an_entry_to_own_is_named_inside_the_root() {
        // The directory part resolves in the root, an absolute link included,
        // and a path that climbs out is a frame the child does not understand.
        let dir = Scratch::new("copyin-own-in-root");
        std::fs::create_dir_all(dir.join("run")).unwrap();
        std::fs::create_dir_all(dir.join("var")).unwrap();
        std::os::unix::fs::symlink("/run", dir.join("var/run")).unwrap();
        std::fs::write(dir.join("run/socketdir"), b"").unwrap();
        let (uid, gid) = own_ids();

        let mut frames = own_frame(b"var/run/socketdir", uid, gid, &dir.join("run/socketdir"));
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));

        for path in [&b"../escape"[..], b"/etc/passwd", b"a//b", b"a/./b"] {
            let mut frames = own_frame_at(path, uid, gid, 0, 0);
            frames.push(COPY_END);
            assert_eq!(
                consume_frames_in(dir.path(), &frames),
                Err((CopyStep::BadName, Errno::INVAL)),
                "{}",
                String::from_utf8_lossy(path),
            );
        }
    }

    /// The permission bits and modification time of `path`, without following
    /// a symbolic link at it.
    fn mode_and_mtime(path: &std::path::Path) -> (u32, i64) {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::symlink_metadata(path).expect("the entry exists");
        (meta.mode() & 0o7777, meta.mtime())
    }

    /// A directory the root already has is adopted as it stands, and one the
    /// copy creates takes the frame's metadata.
    ///
    /// The source's directory says where its contents go, not what the root's
    /// own directory should be: a source staged under umask 077 would otherwise
    /// leave the root's `/etc` at `0700`.
    #[test]
    fn a_directory_the_root_already_has_keeps_its_own_metadata() {
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::new("copyin-adopt");
        std::fs::create_dir(dir.join("etc")).unwrap();
        std::fs::set_permissions(dir.join("etc"), PermissionsExt::from_mode(0o755)).unwrap();
        let stamp = rustix::fs::Timespec {
            tv_sec: 1_000_000_000,
            tv_nsec: 0,
        };
        fs::utimensat(
            fs::CWD,
            dir.join("etc"),
            &Timestamps {
                last_access: stamp,
                last_modification: stamp,
            },
            AtFlags::empty(),
        )
        .unwrap();

        let mut frames = dir_frame(b"etc", 0o700);
        frames.extend(LEAVE);
        frames.extend(dir_frame(b"new", 0o750));
        frames.extend(LEAVE);
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));

        assert_eq!(
            mode_and_mtime(&dir.join("etc")),
            (0o755, 1_000_000_000),
            "the root's own directory was rewritten",
        );
        assert_eq!(mode_and_mtime(&dir.join("new")), (0o750, 0));
    }

    /// A directory entry lands through a symbolic link the root has at its
    /// name when the link resolves inside the root to a directory, and the link
    /// stays a link.
    ///
    /// Merged-usr's `bin -> usr/bin` is the relative case. `var/run -> /run`
    /// is the absolute one: it names the root's own `/run`, as it does to the
    /// sandbox, and resolving it anywhere else would write outside the root.
    #[test]
    fn a_directory_lands_through_an_alias_the_root_resolves() {
        let dir = Scratch::new("copyin-alias");
        std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
        std::fs::create_dir_all(dir.join("run")).unwrap();
        std::fs::create_dir_all(dir.join("var")).unwrap();
        std::os::unix::fs::symlink("usr/bin", dir.join("bin")).unwrap();
        std::os::unix::fs::symlink("/run", dir.join("var/run")).unwrap();

        let mut frames = dir_frame(b"bin", 0o755);
        frames.extend(file_frame(b"tool", 0o755, b"#!/bin/sh\n"));
        frames.extend(LEAVE);
        frames.extend(dir_frame(b"var", 0o755));
        frames.extend(dir_frame(b"run", 0o755));
        frames.extend(file_frame(b"marker", 0o644, b"in the root's /run\n"));
        frames.extend(LEAVE);
        frames.extend(LEAVE);
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));

        assert_eq!(
            std::fs::read(dir.join("usr/bin/tool")).unwrap(),
            b"#!/bin/sh\n"
        );
        assert_eq!(
            std::fs::read(dir.join("run/marker")).unwrap(),
            b"in the root's /run\n",
        );
        for alias in ["bin", "var/run"] {
            assert!(
                std::fs::symlink_metadata(dir.join(alias))
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "{alias} was replaced rather than laid through",
            );
        }
    }

    /// A hard link's anchor resolves from the root, so a path through an
    /// absolute alias names the root's own file rather than the host's.
    #[test]
    fn a_hardlink_anchor_resolves_inside_the_root() {
        use std::os::unix::fs::MetadataExt;

        let dir = Scratch::new("copyin-anchor");
        std::fs::create_dir_all(dir.join("run")).unwrap();
        std::fs::create_dir_all(dir.join("var")).unwrap();
        std::os::unix::fs::symlink("/run", dir.join("var/run")).unwrap();

        let mut frames = dir_frame(b"var", 0o755);
        frames.extend(dir_frame(b"run", 0o755));
        frames.extend(file_frame(b"first", 0o644, b"shared\n"));
        frames.extend(LEAVE);
        frames.extend(LEAVE);
        frames.extend(link_frame(b"second", b"var/run/first"));
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));

        let ino = |path: &str| std::fs::symlink_metadata(dir.join(path)).unwrap().ino();
        assert_eq!(
            ino("second"),
            ino("run/first"),
            "the link is not onto the root's file"
        );
    }

    /// An attribute block gives a file its attributes after its data and
    /// metadata, gives a directory the copy created its own once it is left,
    /// and is read past for a directory the root already had, which keeps
    /// what it holds.
    #[test]
    fn an_attribute_block_lands_on_the_entry_the_copy_created() {
        let dir = Scratch::new("copyin-attributes");
        if !ferroday_cage_testkit::xattr::holds_user_attributes(dir.path()) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no user extended attributes");
            return;
        }
        std::fs::create_dir(dir.join("kept")).unwrap();
        let block = |value: &[u8]| attribute_block(&[(b"user.origin", value)]);

        let mut frames = dir_frame(b"made", 0o755);
        frames.extend(file_frame_with(
            b"file",
            0o644,
            b"contents\n",
            &[(b"user.origin", b"the file")],
        ));
        frames.push(COPY_LEAVE);
        frames.extend(block(b"the directory"));
        frames.extend(dir_frame(b"kept", 0o700));
        frames.push(COPY_LEAVE);
        frames.extend(block(b"not the root's"));
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));

        assert_eq!(
            ferroday_cage_testkit::xattr::get(&dir.join("made/file"), "user.origin").as_deref(),
            Some(&b"the file"[..]),
        );
        assert_eq!(std::fs::read(dir.join("made/file")).unwrap(), b"contents\n");
        assert_eq!(
            ferroday_cage_testkit::xattr::get(&dir.join("made"), "user.origin").as_deref(),
            Some(&b"the directory"[..]),
        );
        assert_eq!(
            ferroday_cage_testkit::xattr::get(&dir.join("kept"), "user.origin"),
            None
        );
    }

    /// A block declaring a value past the kernel's own bound, or a name that is
    /// empty, is a stream the child does not understand.
    #[test]
    fn an_attribute_block_past_its_bounds_is_refused() {
        let mut frames = file_frame(b"file", 0o644, b"");
        frames.truncate(frames.len() - 2);
        frames.extend_from_slice(&1u16.to_le_bytes());
        frames.extend_from_slice(&6u16.to_le_bytes());
        frames.extend_from_slice(b"user.x");
        frames.extend_from_slice(&(XATTR_SIZE_MAX as u32 + 1).to_le_bytes());
        assert_eq!(
            consume_frames("copyin-attribute-oversized", &frames),
            Err((CopyStep::ReadFrame, Errno::TOOBIG)),
        );

        let mut frames = file_frame(b"file", 0o644, b"");
        frames.truncate(frames.len() - 2);
        frames.extend_from_slice(&1u16.to_le_bytes());
        frames.extend_from_slice(&0u16.to_le_bytes());
        frames.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            consume_frames("copyin-attribute-unnamed", &frames),
            Err((CopyStep::BadName, Errno::INVAL)),
        );
    }

    /// A link onto a name that already holds the anchor's file is already
    /// done: `bin/x` and `usr/bin/x` are one name where `bin` is a link to
    /// `usr/bin`, and replacing the name would remove the file.
    #[test]
    fn a_link_onto_a_name_already_holding_the_file_is_already_done() {
        let dir = Scratch::new("copyin-link-same");
        std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
        std::os::unix::fs::symlink("usr/bin", dir.join("bin")).unwrap();

        let mut frames = dir_frame(b"bin", 0o755);
        frames.extend(file_frame(b"x", 0o755, b"#!/bin/sh\n"));
        frames.extend(LEAVE);
        frames.extend(dir_frame(b"usr", 0o755));
        frames.extend(dir_frame(b"bin", 0o755));
        frames.extend(link_frame(b"x", b"bin/x"));
        frames.extend(LEAVE);
        frames.extend(LEAVE);
        // And a link naming itself.
        frames.extend(file_frame(b"self", 0o644, b"once\n"));
        frames.extend(link_frame(b"self", b"self"));
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));
        assert_eq!(
            std::fs::read(dir.join("usr/bin/x")).unwrap(),
            b"#!/bin/sh\n"
        );
        assert_eq!(std::fs::read(dir.join("self")).unwrap(), b"once\n");
    }

    /// Anything else at a directory's name is replaced, as a file entry
    /// replaces what occupies its own: a file, and a link that resolves to
    /// nothing.
    #[test]
    fn a_non_directory_in_the_way_of_a_directory_is_replaced() {
        let dir = Scratch::new("copyin-replace");
        std::fs::write(dir.join("was-a-file"), b"in the way\n").unwrap();
        std::os::unix::fs::symlink("nowhere", dir.join("was-dangling")).unwrap();

        let mut frames = Vec::new();
        for name in [&b"was-a-file"[..], b"was-dangling"] {
            frames.extend(dir_frame(name, 0o755));
            frames.extend(LEAVE);
        }
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));

        for name in ["was-a-file", "was-dangling"] {
            assert!(
                std::fs::symlink_metadata(dir.join(name))
                    .unwrap()
                    .file_type()
                    .is_dir(),
                "{name} is not a directory",
            );
        }
    }

    /// `frame`, one of the builders' above for an entry named `name`, with
    /// its owner restated as `uid` and `gid`.
    fn owned_by(mut frame: Vec<u8>, name: &[u8], uid: u32, gid: u32) -> Vec<u8> {
        // The tag, the name's length and the name, then the mode.
        let owner = 1 + 2 + name.len() + 4;
        frame[owner..owner + 4].copy_from_slice(&uid.to_le_bytes());
        frame[owner + 4..owner + 8].copy_from_slice(&gid.to_le_bytes());
        frame
    }

    /// `u32::MAX` is no id: `chown` reads it as "leave this one as it is", so
    /// an entry stated to belong to it would keep whoever created it, and a
    /// debug build's rustix asserts against it, after the fork. No identity
    /// map holds it, so a stream that states it is refused, for every kind of
    /// frame that states an owner and for either id.
    #[test]
    fn an_owner_that_is_no_id_is_refused() {
        let (uid, gid) = own_ids();
        for (stated_uid, stated_gid) in [(u32::MAX, gid), (uid, u32::MAX)] {
            let refused = Err((CopyStep::Chown, Errno::INVAL));

            let mut frames = owned_by(
                file_frame(b"file", 0o644, b""),
                b"file",
                stated_uid,
                stated_gid,
            );
            frames.push(COPY_END);
            assert_eq!(consume_frames("copyin-no-id-file", &frames), refused);

            let mut frames = owned_by(dir_frame(b"dir", 0o755), b"dir", stated_uid, stated_gid);
            frames.extend(LEAVE);
            frames.push(COPY_END);
            assert_eq!(consume_frames("copyin-no-id-dir", &frames), refused);

            let link = symlink_frame(b"link", b"target", 0);
            let mut frames = owned_by(link, b"link", stated_uid, stated_gid);
            frames.push(COPY_END);
            assert_eq!(consume_frames("copyin-no-id-link", &frames), refused);

            let dir = Scratch::new("copyin-no-id-own");
            std::fs::write(dir.join("file"), b"").unwrap();
            let mut frames = own_frame(b"file", stated_uid, stated_gid, &dir.join("file"));
            frames.push(COPY_END);
            assert_eq!(consume_frames_in(dir.path(), &frames), refused);
        }
    }

    /// Runs `frames` through the consuming walk against `dir`.
    fn consume_frames_in(dir: &std::path::Path, frames: &[u8]) -> Result<(), (CopyStep, Errno)> {
        let (read, write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("a pipe");
        rustix::io::write(&write, frames).expect("the frames fit the pipe buffer");
        drop(write);
        let root = fs::open(
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the destination opens");
        consume(read.as_fd(), root, &mut AtEntry::new())
    }

    /// A failure names the entry the frame was acting on, by its path from the
    /// root.
    #[test]
    fn a_failure_names_the_entry_it_was_met_on() {
        let dir = Scratch::new("copyin-blame");
        std::fs::create_dir_all(dir.join("etc/passwd/held")).unwrap();
        let mut frames = dir_frame(b"etc", 0o755);
        frames.extend(file_frame(b"passwd", 0o644, b"root:x:0:0::/root:/bin/sh\n"));
        frames.extend_from_slice(&LEAVE);
        frames.push(COPY_END);

        let (read, write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("a pipe");
        rustix::io::write(&write, &frames).expect("the frames fit the pipe buffer");
        drop(write);
        let root = fs::open(
            dir.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the destination opens");
        let mut at = AtEntry::new();
        let failed = consume(read.as_fd(), root, &mut at);
        assert!(
            matches!(failed, Err((CopyStep::Create, _))),
            "a non-empty directory holds the name: {failed:?}"
        );
        assert_eq!(at.path(), b"etc/passwd");
    }

    /// Runs `frames` through the consuming walk against a fresh destination.
    fn consume_frames(tag: &str, frames: &[u8]) -> Result<(), (CopyStep, Errno)> {
        let dir = Scratch::new(tag);
        consume_frames_in(dir.path(), frames)
    }

    /// A stream that ends with directories still open is malformed: every one
    /// of them would keep its creation mode 0700 with no ownership or
    /// modification time applied, and the caller would be told the copy was
    /// complete. Every other malformed shape in the walk is refused, and this
    /// is the one whose consequence is silent.
    #[test]
    fn a_copy_end_at_a_non_zero_depth_is_refused() {
        let mut frames = dir_frame(b"sub", 0o755);
        frames.push(COPY_END);
        assert_eq!(
            consume_frames("copyin-unbalanced", &frames),
            Err((CopyStep::ReadFrame, Errno::INVAL))
        );

        // The balanced stream the writer actually produces is accepted.
        let mut frames = dir_frame(b"sub", 0o755);
        frames.extend(LEAVE);
        frames.push(COPY_END);
        assert_eq!(consume_frames("copyin-balanced", &frames), Ok(()));
    }

    /// A name with a NUL inside it is refused, not read as the prefix before
    /// it.
    ///
    /// No filesystem holds such a name, so a frame carrying one is a stream the
    /// walk does not understand. Creating the prefix would put an entry in the
    /// destination that the source does not have, under a name the caller never
    /// asked for, and report the tree copied.
    #[test]
    fn a_name_carrying_an_embedded_nul_is_refused() {
        let dir = Scratch::new("copyin-embedded-nul");
        let mut frames = dir_frame(b"a\0b", 0o755);
        frames.push(COPY_END);
        assert_eq!(
            consume_frames_in(dir.path(), &frames),
            Err((CopyStep::BadName, Errno::INVAL))
        );
        assert_eq!(
            std::fs::read_dir(dir.path())
                .expect("the destination is readable")
                .count(),
            0,
            "the name was truncated at the NUL and its prefix created",
        );
    }

    /// A symbolic link carries the modification time its frame names.
    ///
    /// The link's own, not its target's: the copy is the mirror of an export
    /// that records one, and a tree that copies in with every link stamped at
    /// the moment of the copy is not the tree that was copied.
    #[test]
    fn a_symlink_carries_the_modification_time_its_frame_names() {
        use std::os::unix::fs::MetadataExt;

        let dir = Scratch::new("copyin-symlink-mtime");
        let mut frames = symlink_frame(b"link", b"target", 1_000_000_000);
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));

        let meta = std::fs::symlink_metadata(dir.join("link")).expect("the link was created");
        assert!(meta.is_symlink(), "the entry is not a symbolic link");
        assert_eq!(meta.mtime(), 1_000_000_000);
    }

    /// The trail holds the path to the directory the walk is in, without its
    /// last separator, and keeps room for the terminator `with` writes: a
    /// directory whose name and separator would fill the buffer to its last
    /// byte loses the trail, and one that leaves that byte keeps it.
    #[test]
    fn a_trail_names_its_directory_and_is_lost_where_it_would_fill_its_buffer() {
        let mut trail = Trail::new();
        assert_eq!(trail.current(), Some(&b""[..]));
        trail.push(c"etc");
        trail.push(c"apk");
        assert_eq!(trail.current(), Some(&b"etc/apk"[..]));

        let fits = std::ffi::CString::new(vec![b'd'; LINK_BUF - 2]).expect("no NUL");
        let mut trail = Trail::new();
        trail.push(&fits);
        assert_eq!(trail.current(), Some(fits.as_bytes()));

        let fills = std::ffi::CString::new(vec![b'd'; LINK_BUF - 1]).expect("no NUL");
        let mut trail = Trail::new();
        trail.push(&fills);
        assert_eq!(trail.current(), None);
    }

    /// An attribute whose name is the longest the kernel takes,
    /// `XATTR_NAME_MAX` bytes with its namespace, lands whole: the child holds
    /// it and its terminator.
    #[test]
    fn an_attribute_with_the_longest_name_lands_whole() {
        let dir = Scratch::new("copyin-longest-attribute");
        if !ferroday_cage_testkit::xattr::holds_user_attributes(dir.path()) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no user extended attributes");
            return;
        }
        let mut name = b"user.".to_vec();
        name.resize(XATTR_NAME_MAX, b'n');
        let mut frames = file_frame_with(b"file", 0o644, b"", &[(&name, b"long")]);
        frames.push(COPY_END);
        assert_eq!(consume_frames_in(dir.path(), &frames), Ok(()));

        let name = std::str::from_utf8(&name).expect("ASCII");
        assert_eq!(
            ferroday_cage_testkit::xattr::get(&dir.join("file"), name).as_deref(),
            Some(&b"long"[..]),
        );
    }
}
