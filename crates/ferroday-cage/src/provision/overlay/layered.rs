//! The walk through an overlay's merged view, which only a layered build makes,
//! and so only a build with a provisioner in it: the increment's extraction and
//! the host-side steps after it both write the upper through this walk.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, ResolveFlags, Stat, Timespec, Timestamps, XattrFlags,
};
use rustix::io::Errno;
use rustix::process::Uid;

use super::{OPAQUE, is_opaque, is_whiteout};
use crate::file_capability;
use crate::mechanism::bounds::LINK_BUF;
use crate::provision::containment::{
    CREATION_MODE, MAX_FOLLOWS, Made, as_owner, held_path, host_assigned_xattr, make_dir,
    open_child_dir, open_dir, read_link, splice,
};
use crate::provision::reown::{Owed, Owner};
use crate::provision::xattr::{self, Holder};

/// The extended attributes that hold a POSIX access control list: one for
/// the directory itself, and the default its new entries inherit.
const ACLS: [&CStr; 2] = [xattr::ACCESS_ACL, xattr::DEFAULT_ACL];

/// Whether the directory `leaf` of an upper's directory `dir` is opaque
/// ([`is_opaque`]), whether or not the caller may read it.
///
/// # Errors
///
/// `EACCES` where the directory carries the marker's name and the caller
/// cannot come to read its value, which is another id's directory whose
/// mode denies the caller.
pub(in crate::provision) fn child_is_opaque(
    dir: BorrowedFd<'_>,
    leaf: &CStr,
) -> Result<bool, Errno> {
    let (opened, readable) = open_upper(dir, leaf)?;
    upper_is_opaque(opened.as_fd(), readable)
}

/// Opens the upper's directory `leaf` of `dir`, for reading where the caller
/// may and as an anchor where it may not, and answers which.
fn open_upper(dir: BorrowedFd<'_>, leaf: &CStr) -> Result<(OwnedFd, bool), Errno> {
    match open_child_dir(dir, leaf, OFlags::RDONLY) {
        Err(Errno::ACCESS) => Ok((open_child_dir(dir, leaf, OFlags::PATH)?, false)),
        opened => Ok((opened?, true)),
    }
}

/// Whether the upper's directory `dir`, as [`open_upper`] opened it, is
/// opaque.
fn upper_is_opaque(dir: BorrowedFd<'_>, readable: bool) -> Result<bool, Errno> {
    match readable {
        true => is_opaque(dir),
        false => unreadable_is_opaque(dir, rustix::process::geteuid()),
    }
}

/// Whether the directory `dir`, which `caller` may not read, is opaque.
///
/// The overlay reads the marker as whoever mounted it, the sandbox's root,
/// whom no mode denies, so it honours one on a directory whatever the
/// directory's mode. The names of a directory's attributes are listed to
/// anyone who reaches it, so one that does not carry the marker is known not
/// to. Its value is given only to who may read the directory, which its
/// owner may come to ([`as_owner`]).
///
/// Anyone else is answered with `EACCES`: taken for a marker or for none, the
/// walk would go where the overlay does not. So is an owner outside the
/// group of a set-group-ID directory, whose mode the kernel would not give
/// back whole.
fn unreadable_is_opaque(dir: BorrowedFd<'_>, caller: Uid) -> Result<bool, Errno> {
    if !xattr::lists(&held_path(dir), OPAQUE).map_err(|_| Errno::ACCESS)? {
        return Ok(false);
    }
    let stat = rustix::fs::fstat(dir)?;
    let mode = Mode::from_raw_mode(stat.st_mode & 0o7777);
    let in_group = stat.st_gid == rustix::process::getegid().as_raw();
    if stat.st_uid != caller.as_raw() || (mode.contains(Mode::SGID) && !in_group) {
        return Err(Errno::ACCESS);
    }
    // Asked while the permission lasts: an attribute is read under the
    // directory's mode as it stands, whatever its descriptor was opened for.
    as_owner(dir, Mode::RUSR, |path| {
        let access = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        is_opaque(rustix::fs::open(path, access, Mode::empty())?.as_fd())
    })
}

/// Marks the directory `dir` opaque, so the overlay shows nothing of a lower
/// layer beneath it.
pub(in crate::provision) fn mark_opaque(dir: BorrowedFd<'_>) -> Result<(), Errno> {
    rustix::fs::fsetxattr(dir, OPAQUE, b"y", rustix::fs::XattrFlags::empty())
}

/// What [`copy_up`] found at the end of the chain it walked.
pub(in crate::provision) enum Reached {
    /// Every component resolved to a directory of the merged view, and the
    /// upper now holds each one. Carries the lower layer's own directory at
    /// the end of the chain, where the overlay shows the lower through there.
    Directory(Option<OwnedFd>),
    /// The walk stopped before the end of the chain: at a name the merged view
    /// does not hold, which the caller creates, or at a link only the kernel's
    /// own resolution can rule on. The upper holds the link, so that
    /// resolution reaches the same verdict through it.
    Short,
}

/// One directory of the merged view a [`copy_up`] walk is in, held open in each
/// layer.
struct Level {
    /// The upper's directory, read-only where it can be opened so.
    upper: OwnedFd,
    /// The lower layer's directory at the same path, where the overlay shows
    /// the lower through: absent beneath an opaque upper directory, a
    /// whiteout, or anything in the lower that is not a directory.
    lower: Option<OwnedFd>,
}

/// How many of the directories on its path a [`copy_up`] walk holds open, the
/// deepest ones, at two descriptors each.
///
/// Holding all of them would put how deep a tree a layered build can write at
/// half the process's descriptor limit, where a whole root has no such bound.
const HELD_LEVELS: usize = 32;

/// The directories on a [`copy_up`] walk's path, from the anchor down, the
/// deepest [`HELD_LEVELS`] of them held.
///
/// A `..` goes back to the one above, which may be one that was let go. It is
/// then opened again from the anchor, by the names on the path: each is a
/// directory of the upper, since the walk made or found it one, and is entered
/// as the walk entered it.
struct Path {
    /// The root of the walk, held throughout.
    anchor: Level,
    /// The directories below it, by name.
    below: Vec<(Vec<u8>, Option<Level>)>,
}

impl Path {
    /// The directory the walk is in, opened again where it was let go.
    fn top(&mut self) -> Result<&Level, Errno> {
        if self.below.last().is_some_and(|(_, held)| held.is_none()) {
            for (name, _) in std::mem::take(&mut self.below) {
                let leaf = CString::new(name.clone()).map_err(|_| Errno::INVAL)?;
                let level = descend_upper(self.held(), &leaf)?;
                self.enter(name, level);
            }
        }
        Ok(self.held())
    }

    /// The directory the walk is in, which [`top`](Self::top) has answered or
    /// [`enter`](Self::enter) has just been given.
    fn held(&self) -> &Level {
        match self.below.last() {
            None => &self.anchor,
            Some((_, held)) => held.as_ref().expect("the walk's own directory is held"),
        }
    }

    /// Goes down into `level`, the directory `name` of the one the walk is in.
    fn enter(&mut self, name: Vec<u8>, level: Level) {
        if let Some(at) = self.below.len().checked_sub(HELD_LEVELS - 1) {
            self.below[at].1 = None;
        }
        self.below.push((name, Some(level)));
    }

    /// The slash-joined path from the anchor to `name` in the directory the walk
    /// is in.
    fn to(&self, name: &[u8]) -> Vec<u8> {
        let mut path = Vec::new();
        for (above, _) in &self.below {
            path.extend_from_slice(above);
            path.push(b'/');
        }
        path.extend_from_slice(name);
        path
    }
}

/// Makes `upper` hold, along `components`, what an overlay of `upper` over
/// `lower` shows there.
///
/// The walk goes through the merged view one name at a time: an entry the
/// upper holds is the one the overlay shows, and where it holds none, the
/// lower's is. A directory only the lower holds is created in the upper,
/// given the lower one's extended attributes ([`carry_xattrs`]), and handed
/// to `made` with the lower's own [`Stat`], so the caller can give it the
/// mode and time the merged view showed. A symbolic link only the lower
/// holds is copied into the upper verbatim, with the lower's modification
/// time, and followed; a link the upper holds is followed as it stands.
/// Following one splices its target into the rest of the walk, as path
/// resolution does. The owner and group of what is carried, where the copy
/// was not given them, are recorded in `owed` ([`owes`]).
///
/// After the walk the upper resolves the chain, by itself, to where the merged
/// view does, so the caller's own kernel-contained resolution and
/// [`create_dirs`] then do in the upper what they would do in the mounted
/// overlay: an entry under `lib64/`, where the lower holds `lib64 ->
/// usr/lib64`, is created at `usr/lib64` in the upper, and the upper's copy of
/// the link keeps the merged `/lib64` a link.
///
/// The walk honours the overlay's own markers. A whiteout in either layer is
/// nothing, and one in the upper hides the lower beneath it too; an opaque
/// directory in the upper hides the lower beneath it, one the caller cannot
/// read included. A whiteout in the upper
/// on the chain is replaced by an opaque directory, which is what the overlay
/// itself makes when a directory is created over one: the name held nothing in
/// the merged view, so the directory starts empty there. The lower's own
/// opaque markers mean nothing to an overlay with one lower layer, and are not
/// read.
///
/// `containment` is the flag the caller resolves the tree under, and the walk
/// keeps to it rather than ruling on a link itself. Under `RESOLVE_BENEATH` an
/// absolute link, or a `..` climbing out of the tree, stops the walk with the
/// link in place, and the caller's own resolution refuses it exactly as it
/// refuses one the tree held all along; under `RESOLVE_IN_ROOT` an absolute
/// link restarts at the root and `..` stops there. A walk past
/// [`MAX_FOLLOWS`] links stops the same way, for the kernel to refuse the loop.
///
/// The lower is only ever read. Every directory of it is opened with
/// `O_NOFOLLOW` from the one above, starting from a descriptor contained under
/// `containment`, so a link in the lower is only ever read as a link, never
/// followed by the kernel.
///
/// # Errors
///
/// `ENOTDIR` where the merged view holds something other than a directory at a
/// name on the chain, which no caller can create a directory beneath.
/// `EACCES` where what the view holds beneath a directory of the upper cannot
/// be told, since the caller can neither read its opaque marker nor come to
/// ([`child_is_opaque`]). `ENAMETOOLONG` where a link on the chain holds a
/// target too long to read whole, as [`read_link`] reads one. Any other
/// failure is the errno of the call that made it.
pub(in crate::provision) fn copy_up<C: AsRef<[u8]>>(
    upper: BorrowedFd<'_>,
    lower: BorrowedFd<'_>,
    components: &[C],
    containment: ResolveFlags,
    made: &mut dyn FnMut(Made<'_>) -> Result<(), Errno>,
    owed: &mut Vec<Owed>,
) -> Result<Reached, Errno> {
    let mut path = Path {
        anchor: Level {
            upper: open_dir(upper, &[] as &[&[u8]], OFlags::RDONLY, containment)?,
            lower: Some(open_dir(lower, &[] as &[&[u8]], OFlags::PATH, containment)?),
        },
        below: Vec::new(),
    };
    let mut pending: VecDeque<Vec<u8>> = components
        .iter()
        .map(|component| component.as_ref().to_vec())
        .collect();
    let mut follows = 0u32;
    let mut buffer = [0u8; LINK_BUF];

    while let Some(name) = pending.pop_front() {
        match name.as_slice() {
            b"" | b"." => continue,
            b".." => {
                if path.below.pop().is_none() && containment.contains(ResolveFlags::BENEATH) {
                    return Ok(Reached::Short);
                }
                continue;
            }
            _ => {}
        }
        let leaf = CString::new(name.clone()).map_err(|_| Errno::INVAL)?;
        let top = path.top()?;

        // What the upper holds at the name is what the overlay shows there.
        let target = match lookup(top.upper.as_fd(), &leaf)? {
            Some(stat) => match FileType::from_raw_mode(stat.st_mode) {
                FileType::Directory => {
                    let level = descend_upper(top, &leaf)?;
                    path.enter(name, level);
                    continue;
                }
                FileType::Symlink => match read_link(top.upper.as_fd(), &leaf, &mut buffer)? {
                    Some(target) => target,
                    // A target too long to read whole is refused as a name
                    // too long.
                    None => return Err(Errno::NAMETOOLONG),
                },
                _ if is_whiteout(&stat) => {
                    let level = replace_whiteout(&path, &name, &leaf, made)?;
                    path.enter(name, level);
                    continue;
                }
                _ => return Err(Errno::NOTDIR),
            },
            // Nothing in the upper: the lower's entry, where the overlay shows
            // the lower here at all.
            None => {
                let Some(below) = top.lower.as_ref() else {
                    return Ok(Reached::Short);
                };
                let Some(stat) = lookup(below.as_fd(), &leaf)? else {
                    return Ok(Reached::Short);
                };
                match FileType::from_raw_mode(stat.st_mode) {
                    FileType::Directory => {
                        let level = carry_dir(&path, &name, &leaf, &stat, made, owed)?;
                        path.enter(name, level);
                        continue;
                    }
                    FileType::Symlink => carry_link(&path, &name, &leaf, &stat, owed, &mut buffer)?,
                    _ if is_whiteout(&stat) => return Ok(Reached::Short),
                    _ => return Err(Errno::NOTDIR),
                }
            }
        };

        follows += 1;
        if follows > MAX_FOLLOWS {
            return Ok(Reached::Short);
        }
        if target.first() == Some(&b'/') {
            if containment.contains(ResolveFlags::BENEATH) {
                return Ok(Reached::Short);
            }
            path.below.clear();
        }
        splice(target, &mut pending);
    }
    path.top()?;
    let reached = match path.below.pop() {
        None => path.anchor,
        Some((_, held)) => held.expect("the walk's own directory is held"),
    };
    Ok(Reached::Directory(reached.lower))
}

/// The entry at `leaf` in `dir`, without following it; `None` where there is
/// none.
fn lookup(dir: BorrowedFd<'_>, leaf: &CStr) -> Result<Option<Stat>, Errno> {
    match rustix::fs::statat(dir, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// The level for a directory the upper already holds at `leaf`.
fn descend_upper(top: &Level, leaf: &CStr) -> Result<Level, Errno> {
    let (upper, readable) = open_upper(top.upper.as_fd(), leaf)?;
    let opaque = || upper_is_opaque(upper.as_fd(), readable);
    let lower = match &top.lower {
        Some(below) if readable => match opaque()? {
            true => None,
            false => lower_dir(below.as_fd(), leaf)?,
        },
        // One the caller cannot read is asked only where it may hide
        // something, since it may not be there to answer.
        Some(below) => match lower_dir(below.as_fd(), leaf)? {
            Some(_) if opaque()? => None,
            found => found,
        },
        None => None,
    };
    Ok(Level { upper, lower })
}

/// The lower's directory at `leaf`, or `None` where the lower holds no
/// directory there for the overlay to merge with.
fn lower_dir(below: BorrowedFd<'_>, leaf: &CStr) -> Result<Option<OwnedFd>, Errno> {
    match open_child_dir(below, leaf, OFlags::PATH) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// Replaces the upper's whiteout at `leaf` with an opaque directory, and
/// returns its level.
fn replace_whiteout(
    path: &Path,
    name: &[u8],
    leaf: &CStr,
    made: &mut dyn FnMut(Made<'_>) -> Result<(), Errno>,
) -> Result<Level, Errno> {
    let top = path.held();
    rustix::fs::unlinkat(top.upper.as_fd(), leaf, AtFlags::empty())?;
    let dir = make_dir(top.upper.as_fd(), leaf)?;
    mark_opaque(dir.as_fd())?;
    made(Made {
        path: &path.to(name),
        dir: dir.as_fd(),
        copied: None,
    })?;
    Ok(Level {
        upper: dir,
        lower: None,
    })
}

/// Creates in the upper the directory only the lower holds at `leaf`, and
/// returns its level.
fn carry_dir(
    path: &Path,
    name: &[u8],
    leaf: &CStr,
    stat: &Stat,
    made: &mut dyn FnMut(Made<'_>) -> Result<(), Errno>,
    owed: &mut Vec<Owed>,
) -> Result<Level, Errno> {
    let top = path.held();
    let below = top
        .lower
        .as_ref()
        .expect("a directory is carried up only from a lower the overlay shows");
    let lower = lower_dir(below.as_fd(), leaf)?;
    let dir = make_dir(top.upper.as_fd(), leaf)?;
    carry_xattrs(below.as_fd(), leaf, dir.as_fd())?;
    // An access control list's owner entry is the owner's mode, so one the
    // carry gave the directory can deny its owner the writes still to be
    // made beneath it. It goes back to the creation mode until the caller
    // states the one it keeps; that mode puts the list's owner, mask, and
    // other entries back as the base's mode shows them, and the named
    // entries are never touched by a mode.
    rustix::fs::fchmod(&dir, Mode::from_raw_mode(CREATION_MODE))?;
    let own = path.to(name);
    owed.extend(owes(&own, stat, &rustix::fs::fstat(&dir)?));
    made(Made {
        path: &own,
        dir: dir.as_fd(),
        copied: Some(stat),
    })?;
    Ok(Level { upper: dir, lower })
}

/// Gives the upper's new directory `upper` the extended attributes of the
/// lower's directory `leaf` of `below`, as the overlay's own copy-up gives
/// the copy it makes.
///
/// Every attribute the tree carries is copied, POSIX access control lists
/// and `user.` attributes among them, read through [`xattr::read_all`] as
/// every step that lays one tree into another reads them. What the host assigns rather than the
/// tree carries is not ([`host_assigned_xattr`]): the overlay's own
/// bookkeeping would mean something else in the upper, and a security
/// module labels the new directory as it creates it. A `trusted.` attribute
/// is never listed for an unprivileged caller, and the overlay a sandbox
/// mounts cannot read one either. Nor is a file capability, which the
/// kernel reads at an exec of a regular file alone: on a directory it
/// grants nothing, and the calling user, outside the namespace a sandbox
/// that set one ran in, is refused setting it.
///
/// An access control list the new directory inherited from a default on its
/// parent, where the lower's directory carries none, is removed: the copy
/// holds what the lower's directory holds and nothing more. A failure to set
/// a `user.` attribute the upper's filesystem does not support is passed
/// over, as the overlay passes it over; one to set an access control list is
/// the caller's to report, since the copy would grant other access than the
/// base does.
///
/// A lower directory the caller cannot open for reading is one the walk can
/// still carry up, since it needs only search permission through it: a
/// directory another id owns and only that id may list. Its access control
/// lists are read through its `/proc` path ([`xattr::read_followed`]), which
/// the kernel answers whoever asks, so its copy holds them, and the mode the
/// caller gives it, whose group bits are the list's mask, means what the
/// base's does. A `user.` attribute the kernel gives no one who may not read
/// the directory, and its copy carries none.
fn carry_xattrs(below: BorrowedFd<'_>, leaf: &CStr, upper: BorrowedFd<'_>) -> Result<(), Errno> {
    let lower = match open_child_dir(below, leaf, OFlags::RDONLY) {
        Ok(lower) => lower,
        Err(Errno::ACCESS) => return carry_lists(below, leaf, upper),
        Err(errno) => return Err(errno),
    };
    let mut carried = [false; ACLS.len()];
    for (name, value) in xattr::read_all(Holder::Fd(lower.as_fd()))? {
        if host_assigned_xattr(&name) || name == file_capability::NAME.to_bytes() {
            continue;
        }
        let Ok(name) = CString::new(name) else {
            continue;
        };
        let acl = ACLS.iter().position(|acl| *acl == name.as_c_str());
        match rustix::fs::fsetxattr(upper, &name, &value, XattrFlags::empty()) {
            Ok(()) => {}
            Err(Errno::NOTSUP) if acl.is_none() => continue,
            Err(errno) => return Err(errno),
        }
        if let Some(at) = acl {
            carried[at] = true;
        }
    }
    for (acl, carried) in ACLS.iter().zip(carried) {
        if !carried {
            xattr::remove_list(upper, acl)?;
        }
    }
    Ok(())
}

/// Gives the upper's new directory `upper` the access control lists of the
/// lower's directory `leaf` of `below`, read through its `/proc` path, and
/// takes off one it inherited where the lower's carries none: the carry of a
/// directory the caller may search and not read ([`carry_xattrs`]).
fn carry_lists(below: BorrowedFd<'_>, leaf: &CStr, upper: BorrowedFd<'_>) -> Result<(), Errno> {
    let lower = open_child_dir(below, leaf, OFlags::PATH)?;
    let path = held_path(lower.as_fd());
    for acl in ACLS {
        match xattr::read_followed(&path, acl)? {
            Some(value) => rustix::fs::fsetxattr(upper, acl, &value, XattrFlags::empty())?,
            None => xattr::remove_list(upper, acl)?,
        }
    }
    Ok(())
}

/// The ownership the entry a carry made at `path`, which `upper` describes,
/// is owed, where the lower's entry it stands in for is held at an owner or
/// a group the new one was not given.
///
/// The carry is the calling user's, so the new entry belongs to the
/// caller's own ids, or to its parent's group where the parent is
/// set-group-ID. A lower entry at the same two ids is owed nothing, and
/// that is every entry of a base built under the single-identity map.
/// The record names the new entry by its device and inode too, so the
/// owner reaches it and nothing that takes its name before it is given.
fn owes(path: &[u8], lower: &Stat, upper: &Stat) -> Option<Owed> {
    let given = (upper.st_uid, upper.st_gid) == (lower.st_uid, lower.st_gid);
    (!given).then(|| Owed {
        path: path.to_vec(),
        owner: Owner::Host {
            uid: lower.st_uid,
            gid: lower.st_gid,
        },
        dev: upper.st_dev,
        ino: upper.st_ino,
    })
}

/// Copies the lower's symbolic link at `leaf` into the upper, and returns its
/// target, read into `buffer`.
///
/// A target too long to read whole is refused as a name too long, as the
/// upper's `symlinkat` refuses one.
fn carry_link<'b>(
    path: &Path,
    name: &[u8],
    leaf: &CStr,
    stat: &Stat,
    owed: &mut Vec<Owed>,
    buffer: &'b mut [u8; LINK_BUF],
) -> Result<&'b [u8], Errno> {
    let top = path.held();
    let below = top
        .lower
        .as_ref()
        .expect("a link is carried up only from a lower the overlay shows");
    let Some(target) = read_link(below.as_fd(), leaf, buffer)? else {
        return Err(Errno::NAMETOOLONG);
    };
    rustix::fs::symlinkat(target, top.upper.as_fd(), leaf)?;
    let made = rustix::fs::statat(top.upper.as_fd(), leaf, AtFlags::SYMLINK_NOFOLLOW)?;
    owed.extend(owes(&path.to(name), stat, &made));
    let modified = modified(stat);
    rustix::fs::utimensat(
        top.upper.as_fd(),
        leaf,
        &Timestamps {
            last_access: modified,
            last_modification: modified,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    )?;
    Ok(target)
}

/// The modification time `stat` records.
///
/// The fields are the architecture's own `stat`, unsigned on x86_64 and signed
/// on aarch64, so the cast is the identity on some targets and a conversion on
/// others. `allow` is the attribute that holds on both, as the export walk's
/// own conversions say.
#[allow(clippy::unnecessary_cast)]
pub(in crate::provision) fn modified(stat: &Stat) -> Timespec {
    Timespec {
        tv_sec: stat.st_mtime as i64,
        tv_nsec: stat.st_mtime_nsec as i64,
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    #[test]
    fn a_marker_another_owner_keeps_to_itself_is_not_guessed() {
        // The owner alone can come to read the value. To anyone else the name
        // is what there is, and a directory without it is known not to be
        // marked.
        if !ferroday_cage_testkit::require::not_root(
            "the test needs a caller other than root, whom a directory's mode does not bind",
        ) {
            return;
        }
        let scratch = Scratch::for_test("containment", "unreadable-marker");
        if !ferroday_cage_testkit::require::OVERLAY.holds(
            ferroday_cage_testkit::xattr::holds_user_attributes(&scratch),
            "this filesystem holds no user. attributes",
        ) {
            return;
        }
        let caller = rustix::process::geteuid();
        let other = rustix::process::Uid::from_raw(caller.as_raw() + 1);
        for (name, value) in [("plain", None), ("x", Some(b"x")), ("opaque", Some(b"y"))] {
            let path = scratch.join(name);
            std::fs::create_dir(&path).unwrap();
            if let Some(value) = value {
                rustix::fs::setxattr(&path, OPAQUE, value, rustix::fs::XattrFlags::empty())
                    .unwrap();
            }
            for mode in [0o311, 0o000] {
                let mode_of = || {
                    let stat = rustix::fs::stat(&path).unwrap();
                    stat.st_mode & 0o7777
                };
                let dir = open_dir(
                    rustix::fs::CWD,
                    &[path.as_os_str().as_encoded_bytes()],
                    OFlags::RDONLY,
                    ResolveFlags::empty(),
                )
                .unwrap();
                rustix::fs::fchmod(&dir, Mode::from_raw_mode(mode)).unwrap();
                assert_eq!(
                    open_dir(
                        rustix::fs::CWD,
                        &[path.as_os_str().as_encoded_bytes()],
                        OFlags::RDONLY,
                        ResolveFlags::empty(),
                    )
                    .err(),
                    Some(Errno::ACCESS),
                );
                let held = open_dir(
                    rustix::fs::CWD,
                    &[path.as_os_str().as_encoded_bytes()],
                    OFlags::PATH,
                    ResolveFlags::empty(),
                )
                .unwrap();
                assert_eq!(
                    unreadable_is_opaque(held.as_fd(), caller),
                    Ok(value == Some(b"y")),
                    "{name} {mode:o}",
                );
                assert_eq!(mode_of(), mode, "{name}: the mode is given back");
                assert_eq!(
                    unreadable_is_opaque(held.as_fd(), other),
                    match value {
                        None => Ok(false),
                        Some(_) => Err(Errno::ACCESS),
                    },
                    "{name} {mode:o}",
                );
                assert_eq!(mode_of(), mode, "{name}");
                rustix::fs::fchmod(&dir, Mode::from_raw_mode(0o755)).unwrap();
            }
        }
    }
}
