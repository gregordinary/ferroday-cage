//! What the command reaches at a path the mount profile names.
//!
//! The command looks a path up from the sandbox's root, through every mount
//! and every symbolic link on the way. The setup looks it up beneath the mount
//! it lies in instead (see [`Profile`]), which no rename of the directories
//! above that mount can mislead. The two agree for as long as the path stays in
//! the mount. A link that leaves it, an absolute one or one whose `..` climbs
//! past the mount's root, leads the command out into the rest of the sandbox.
//!
//! [`Profile::reach`] is the answer for both. The kernel resolves the path
//! beneath the mount and refuses a link that leaves it, and the setup then
//! follows that link itself: to the path it names, which is looked up as any
//! path of the profile is, beneath the mount it lies in. So a path hidden,
//! made read-only or mounted over through a link lands where the command finds
//! it, and nowhere else. The build reads the profile the same way, over the
//! trees it is made from, in `spec::landing`.
//!
//! One kind of link leads the two apart however it is followed: a procfs's
//! `self`, and `thread-self`, `mounts` and `net`, which lead through it,
//! resolve to the entry of the process that reads them. The setup runs in the
//! sandbox's init, so a path through one leads it to the init's entry, where
//! the command finds its own. [`Profile::reach`] refuses such a path rather
//! than land a mount where the command does not look.

use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{self, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use super::mount::open_in_root;
use super::profile::{Anchor, Identity, MountSlot, Profile};
use super::stack::StackBuf;
use crate::mechanism::bounds::LINK_BUF;
use crate::mechanism::postfork::resolve;
use crate::provision::containment::{self, MAX_FOLLOWS};

/// What a path of the profile leads to.
pub(super) struct Reached {
    /// A descriptor of it.
    pub(super) fd: OwnedFd,
    /// The op whose mount it is the root of, where the path names the target
    /// of an earlier op whose mount the setup holds.
    pub(super) on: Option<usize>,
}

impl Reached {
    /// A path opened beneath a mount, or from the root.
    fn opened(fd: OwnedFd) -> Reached {
        Reached { fd, on: None }
    }
}

/// How a path that is an earlier op's own target is resolved.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Own {
    /// From the descriptor the setup holds of that op's mount: the mount a step
    /// stacks onto, whatever its name leads to meanwhile.
    Held,
    /// By name from the nearest mount above it, which crosses into whatever is
    /// mounted there: the mount a step has just made by path.
    Crossed,
}

/// What one lookup of a path beneath the mount it lies in answers.
enum Look {
    /// What the path leads to.
    Reached(Reached),
    /// The path leaves the mount through a link.
    Leaves {
        /// The op whose target the path lies beneath.
        op: usize,
        /// The root of the mount the lookup started from.
        dir: OwnedFd,
        /// How much of the path, from its end, lies beneath that target.
        beneath: usize,
    },
}

impl Profile<'_> {
    /// Opens what the command reaches at `path`, as the `before`th op finds
    /// it: with the mounts of the ops before that one in place. The empty path
    /// is the root.
    ///
    /// The path is resolved beneath the latest mount it lies in by its name, or
    /// from the root where there is none. A symbolic link that stays there is
    /// followed there, and one that leaves is followed as the command follows
    /// it: an absolute one from the sandbox's root, and a `..` past the mount's
    /// root into the directory the mount stands in.
    ///
    /// A magic link is refused with `ELOOP`, as [`open_in_root`] refuses one,
    /// and so is a path that a link leads into a procfs (see
    /// [`led_into_procfs`]).
    pub(super) fn reach(
        &self,
        before: usize,
        path: &CStr,
        oflags: OFlags,
        own: Own,
    ) -> Result<Reached, Errno> {
        let reached = match self.look(before, path, oflags, own)? {
            Look::Reached(reached) => reached,
            Look::Leaves { .. } => self.follow(before, path, oflags, own)?,
        };
        if led_into_procfs(self.root, path, reached.fd.as_fd())? {
            self.led_into_procfs.set(true);
            return Err(Errno::LOOP);
        }
        Ok(reached)
    }

    /// Whether there is an entry at `path`, which `anchor` is the mount of, with
    /// no link on the way to it, nor at it. One reached through a link is
    /// answered `false`, as one whose lookup failed is, for
    /// [`reach`](Self::reach) to follow or refuse.
    pub(super) fn stands(&self, anchor: Option<Anchor>, path: &CStr) -> bool {
        let look = |at: BorrowedFd<'_>, path: &CStr| {
            resolve::openat2(
                at,
                path,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
            )
        };
        let found = match anchor {
            None => look(self.root, path),
            Some(anchor) => match self.beneath(anchor, path) {
                // The mount itself.
                Some(beneath) if beneath.is_empty() => return true,
                Some(beneath) => self.within(anchor, |at| look(at, beneath)),
                None => return false,
            },
        };
        found.is_ok()
    }

    /// Looks `path` up once, beneath the mount it lies in.
    fn look(&self, before: usize, path: &CStr, oflags: OFlags, own: Own) -> Result<Look, Errno> {
        if path.is_empty() {
            return open_again(self.root).map(|fd| Look::Reached(Reached::opened(fd)));
        }
        let anchor = match own {
            Own::Held => self.anchor(before, path),
            Own::Crossed => self.anchor_above(before, path),
        };
        let Some(anchor) = anchor else {
            return open_in_root(self.root, path, oflags)
                .map(|fd| Look::Reached(Reached::opened(fd)));
        };
        let beneath = self.beneath(anchor, path).ok_or(Errno::INVAL)?;
        let root = self.slots.get(anchor.held).and_then(MountSlot::root);
        let directory = root.is_some_and(|root| root.directory);
        self.within(anchor, |at| {
            if beneath.is_empty() {
                // `O_DIRECTORY` holds for the mount as an open would hold to it.
                if oflags.contains(OFlags::DIRECTORY) && !directory {
                    return Err(Errno::NOTDIR);
                }
                return Ok(Look::Reached(Reached {
                    fd: rustix::io::fcntl_dupfd_cloexec(at, 0)?,
                    on: Some(anchor.held),
                }));
            }
            match open_beneath(at, beneath, oflags) {
                Ok(fd) => Ok(Look::Reached(Reached::opened(fd))),
                Err(Errno::XDEV) => Ok(Look::Leaves {
                    op: anchor.op,
                    dir: open_again(at)?,
                    beneath: beneath.count_bytes(),
                }),
                Err(errno) => Err(errno),
            }
        })
    }

    /// [`reach`](Self::reach) for a path that leaves the mount it lies in: the
    /// links on it followed one at a time.
    ///
    /// Each step starts from a descriptor, so a directory renamed meanwhile is
    /// still the one the walk is in. A path an absolute link names starts over
    /// as a path of the profile, from the mount it lies in by name, and so does
    /// one that climbs out of a mount into a directory the profile has a name
    /// for. Where it has none, since the mount's own name ran through a link,
    /// the walk goes on from the directory the mount stands in.
    ///
    /// The walk ends: a name is taken off the path at every step, and at most
    /// [`MAX_FOLLOWS`] links put more on it.
    fn follow(
        &self,
        before: usize,
        path: &CStr,
        oflags: OFlags,
        own: Own,
    ) -> Result<Reached, Errno> {
        let mut ahead = Ahead::of(path)?;
        let mut target = [0u8; LINK_BUF];
        let mut follows = 0u32;
        'named: loop {
            self.settle_view(before, ahead.as_cstr())?;
            let (op, mut dir) = match self.look(before, ahead.as_cstr(), oflags, own)? {
                Look::Reached(reached) => return Ok(reached),
                Look::Leaves { op, dir, beneath } => {
                    ahead.keep(beneath);
                    (op, dir)
                }
            };
            // The profile's name for the mount's root, which `depth` counts the
            // directories entered from.
            let mut named = self.ops.get(op).and_then(|op| op.action.arrival());
            let mut depth = 0usize;
            loop {
                let rest = match ahead.as_cstr() {
                    rest if rest.is_empty() => c".",
                    rest => rest,
                };
                match open_beneath(dir.as_fd(), rest, oflags) {
                    Err(Errno::XDEV) => {}
                    opened => return opened.map(Reached::opened),
                }
                let Some(name) = ahead.next() else {
                    return Err(Errno::XDEV);
                };
                if matches!(name.to_bytes(), b"..") {
                    if let Some(up) = depth.checked_sub(1) {
                        (dir, depth) = (open_above(dir.as_fd())?, up);
                        continue;
                    }
                    if Identity::of(dir.as_fd())?.is(self.root_identity()?) {
                        // `..` stays at the sandbox's root.
                        continue;
                    }
                    dir = open_above(dir.as_fd())?;
                    if let Some((over, _)) = named.take() {
                        let (parent, _) = parent_and_name(over);
                        if self.is_named(before, parent, dir.as_fd())? {
                            ahead.lead(parent)?;
                            continue 'named;
                        }
                    }
                    continue;
                }
                match containment::read_link(dir.as_fd(), name, &mut target) {
                    Ok(Some(link)) => {
                        follows = follows.saturating_add(1);
                        if follows > MAX_FOLLOWS {
                            return Err(Errno::LOOP);
                        }
                        ahead.lead(link)?;
                        if link.first() == Some(&b'/') {
                            continue 'named;
                        }
                    }
                    Ok(None) => return Err(Errno::NAMETOOLONG),
                    // No link, so a directory the path goes on from.
                    Err(Errno::INVAL) => {
                        dir = containment::open_child_dir(dir.as_fd(), name, OFlags::PATH)?;
                        depth = depth.saturating_add(1);
                    }
                    Err(errno) => return Err(errno),
                }
            }
        }
    }

    /// Whether `path`, a name of the profile's with no link left to follow out
    /// of its mount, leads to the directory `dir`.
    fn is_named(&self, before: usize, path: &[u8], dir: BorrowedFd<'_>) -> Result<bool, Errno> {
        let mut text = StackBuf::<LINK_BUF>::new();
        text.push(path);
        self.settle_view(before, text.as_cstr())?;
        let oflags = OFlags::PATH | OFlags::DIRECTORY;
        match self.look(before, text.as_cstr(), oflags, Own::Held) {
            Ok(Look::Reached(reached)) => {
                Ok(Identity::of(reached.fd.as_fd())?.is(Identity::of(dir)?))
            }
            Ok(Look::Leaves { .. }) | Err(_) => Ok(false),
        }
    }
}

/// Whether `reached`, what the profile's `path` leads to, is an entry of a
/// procfs that a symbolic link led to, rather than one `path` names by itself.
///
/// A procfs resolves `self`, and `thread-self`, `mounts` and `net`, which lead
/// through it, to the entry of the process that reads them. The setup runs in
/// the sandbox's init, so a path through one of them leads it to the init's
/// own entry, and a mount there covers that entry and leaves the command's as
/// it was: a hide of `/proc/self/mountinfo` would hide nothing of the
/// command's. Every other link of a procfs is a magic link, which the walk
/// refuses already. So `path` is looked up again from the root with no link
/// followed at all, and only where that lands on `reached` is the entry one the
/// command finds at `path` too. A link of a tree that names an entry of a procfs
/// by its number is refused with the others, which is the price of telling them
/// apart without walking the path a name at a time.
///
/// The question costs one `fstatfs` for a target outside every procfs.
fn led_into_procfs(
    root: BorrowedFd<'_>,
    path: &CStr,
    reached: BorrowedFd<'_>,
) -> Result<bool, Errno> {
    if fs::fstatfs(reached)?.f_type != fs::PROC_SUPER_MAGIC {
        return Ok(false);
    }
    let named = resolve::openat2(
        root,
        path,
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS,
    );
    match named {
        Ok(named) => Ok(!Identity::of(named.as_fd())?.is(Identity::of(reached)?)),
        // Not there by its own name: a link was on the way. Any failure is
        // read so, since `ENOENT` would let a hide hide nothing.
        Err(_) => Ok(true),
    }
}

/// Opens `path` beneath `at`, following a symbolic link only where it stays
/// beneath it: one that leaves is refused with `EXDEV`.
fn open_beneath(at: BorrowedFd<'_>, path: &CStr, oflags: OFlags) -> Result<OwnedFd, Errno> {
    resolve::openat2(
        at,
        path,
        oflags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
    )
}

/// A descriptor of its own for the directory `dir` is open on.
fn open_again(dir: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    fs::openat(
        dir,
        c".",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// The directory above `dir`, out of `dir`'s mount where `dir` is its root.
///
/// A directory taken out of the tree since it was opened has none the command
/// reaches, which is `ESTALE` rather than the kernel's `ENOENT`: a path that
/// leads nowhere any more is not one with nothing at its end.
fn open_above(dir: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    fs::openat(
        dir,
        c"..",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| match errno {
        Errno::NOENT => Errno::STALE,
        errno => errno,
    })
}

/// The directory `path` is named in, empty where that is the root, and its
/// name there.
///
/// A second answer beside [`path::parent_of`](crate::path::parent_of), which
/// takes and gives a `Path`: this one slices the frozen C string, and gives the
/// name with it.
pub(super) fn parent_and_name(path: &CStr) -> (&[u8], &CStr) {
    let bytes = path.to_bytes_with_nul();
    let name = match bytes.iter().rposition(|byte| *byte == b'/') {
        Some(slash) => slash.saturating_add(1),
        None => 0,
    };
    let parent = bytes.get(..name.saturating_sub(1)).unwrap_or_default();
    let name = bytes
        .get(name..)
        .and_then(|name| CStr::from_bytes_with_nul(name).ok())
        .unwrap_or_default();
    (parent, name)
}

/// The part of a path a walk has still to take, root-relative, in a buffer it
/// takes names off the front of and puts a link's target back at the front of.
///
/// The text stands at the buffer's end, whose last byte is always the
/// terminator, so a target is put in front of it without moving it.
pub(super) struct Ahead {
    buffer: [u8; LINK_BUF],
    start: usize,
}

impl Ahead {
    /// The whole of `path`.
    pub(super) fn of(path: &CStr) -> Result<Ahead, Errno> {
        let mut ahead = Ahead {
            buffer: [0u8; LINK_BUF],
            start: LINK_BUF.saturating_sub(1),
        };
        ahead.lead(path.to_bytes())?;
        Ok(ahead)
    }

    /// What is left of the path.
    pub(super) fn as_cstr(&self) -> &CStr {
        self.buffer
            .get(self.start..)
            .and_then(|text| CStr::from_bytes_until_nul(text).ok())
            .unwrap_or_default()
    }

    /// Leaves the last `length` bytes of what is left of the path.
    fn keep(&mut self, length: usize) {
        self.start = LINK_BUF.saturating_sub(1).saturating_sub(length);
    }

    /// Takes the first name off the path, or `None` where no name is left.
    fn next(&mut self) -> Option<&CStr> {
        let from = self.start;
        let text = self.buffer.get_mut(from..LINK_BUF.saturating_sub(1))?;
        if text.is_empty() {
            return None;
        }
        let length = match text.iter().position(|byte| *byte == b'/') {
            Some(slash) => {
                *text.get_mut(slash)? = 0;
                self.start = from.saturating_add(slash).saturating_add(1);
                slash
            }
            None => {
                let length = text.len();
                self.start = LINK_BUF.saturating_sub(1);
                length
            }
        };
        let end = from.saturating_add(length).saturating_add(1);
        CStr::from_bytes_with_nul(self.buffer.get(from..end)?).ok()
    }

    /// Puts the names of `path` before what is left, without the empty ones and
    /// the `.` ones, which name the directory they stand in. A path that does
    /// not fit is `ENAMETOOLONG`, as the kernel answers one.
    pub(super) fn lead(&mut self, path: &[u8]) -> Result<(), Errno> {
        let names = path.split(|byte| *byte == b'/').rev();
        for name in names.filter(|name| !name.is_empty() && *name != b".") {
            let separator = usize::from(!self.as_cstr().is_empty());
            let end = self.start.checked_sub(separator);
            let start = end.and_then(|end| end.checked_sub(name.len()));
            let (Some(start), Some(end)) = (start, end) else {
                return Err(Errno::NAMETOOLONG);
            };
            if let Some(slot) = self.buffer.get_mut(start..end) {
                slot.copy_from_slice(name);
            }
            if separator == 1
                && let Some(slot) = self.buffer.get_mut(end)
            {
                *slot = b'/';
            }
            self.start = start;
        }
        Ok(())
    }
}
