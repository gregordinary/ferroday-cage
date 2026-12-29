//! The export child's half: what runs in the child an export forks, from
//! entering the map to the last frame. It walks the tree and writes the
//! frames the [protocol](crate::mechanism::export) describes, under the
//! post-fork discipline, in the arenas its caller allocated before the fork.

use std::cell::Cell;
use std::cmp::Ordering;
use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use rustix::fs::{self, AtFlags, FileType, Mode, OFlags, RawDir};
use rustix::io::Errno;

use super::child::MapFailure;
use super::frame::{
    self, FILE_META_LEN, FileMeta, Gathered, Holes, META_LEN, Meta, Sink, StreamFailure,
};
use super::sys;
use crate::mechanism::bounds::{LINK_BUF, MAX_DEPTH, NAME_MAX, XATTR_SIZE_MAX};
use crate::mechanism::export::{
    DATA_FAILED, ExportStep, FRAME_DIR, FRAME_END, FRAME_ERROR, FRAME_FILE, FRAME_LEAVE,
    FRAME_SYMLINK, REPLY_SEND, REPLY_SKIP, XATTR_FAILED, XATTR_GONE,
};
use crate::mechanism::gate::ChildMap;
use crate::provision::containment;

/// Whether the child asks the parent before streaming a file's data: always
/// where the export is `filtered`, and otherwise for a file with more than
/// `nlink` one. Both ends ask this, so they agree on which frames are
/// answered.
pub(crate) fn asks_for_file(filtered: bool, nlink: u64) -> bool {
    filtered || nlink > 1
}

/// The child's ends of its frame pipe and its replies socket, and whether the
/// export is filtered.
pub(in crate::mechanism) struct Ends<'a> {
    pub(in crate::mechanism) stream: BorrowedFd<'a>,
    /// Where the frames are gathered, between one write of the stream and the
    /// next: allocated by the caller before the fork, as the [`Arena`] is.
    pub(in crate::mechanism) buffer: &'a mut [u8],
    pub(in crate::mechanism) replies: BorrowedFd<'a>,
    pub(in crate::mechanism) filtered: bool,
}

/// The child: unshare, establish the map, walk, and stream. Never returns.
///
/// Takes the gate by value so the handshake can close it: past the go byte the
/// gate has nothing left to say, and the walk that follows is long.
pub(in crate::mechanism) fn export_child(
    ends: Ends<'_>,
    gate: Option<OwnedFd>,
    rootfs: &CStr,
    map: &ChildMap<'_>,
    arena: Arena<'_>,
) -> ! {
    let stream = ends.stream;
    let fail = |step: ExportStep, errno: Errno| -> ! {
        emit_error(stream, step, errno, &[]);
        sys::exit_group(1)
    };

    let keep = [
        stream.as_raw_fd(),
        ends.replies.as_raw_fd(),
        gate.as_ref().map_or(-1 as RawFd, |gate| gate.as_raw_fd()),
    ];
    if let Err(failure) = crate::mechanism::postfork::child::enter_mapped_namespace(
        &keep,
        rustix::thread::UnshareFlags::empty(),
        map.duty(),
        gate.as_ref().map(OwnedFd::as_fd),
    ) {
        match failure {
            // The caller left without applying the map; its own error is the
            // diagnostic, and it is no longer reading the stream a report
            // would travel on.
            MapFailure::Abandoned => sys::exit_group(1),
            MapFailure::Step(step, errno) => fail(step.into(), errno),
        }
    }
    // The map is in force and the gate has served its purpose; the walk below
    // carries the rest of the conversation on the stream, and it is long.
    drop(gate);

    let root = match fs::open(
        rootfs,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(errno) => fail(ExportStep::Open, errno),
    };

    let stream = Gathered::new(stream, ends.buffer);
    let walker = Walker::new(&stream, ends.replies, ends.filtered);
    let code = match walker.walk_root(root.as_fd(), arena) {
        Ok(()) => {
            let _ = put(&stream, &[FRAME_END]);
            0
        }
        // Carried in the entry's frame already.
        Err(_) if walker.reported.get() => 1,
        Err((step, errno)) => {
            let (name, len) = walker.blamed();
            emit_error(&stream, step, errno, name.get(..len).unwrap_or_default());
            1
        }
    };
    // Best effort: a parent that is gone is already the caller's problem.
    let _ = stream.flush();
    sys::exit_group(code)
}

/// The directory-iteration buffer, one per open level.
const DIRENTS_BUF: usize = 2048;
/// The bytes of entry names the walk can hold at once: those of every
/// directory it is inside, since each is read whole and sorted before its
/// entries are visited.
///
/// Each name costs its length and two bytes. Sixteen MiB holds several hundred
/// thousand names of an ordinary length; a rootfs directory with five figures
/// of entries uses a few percent of it.
pub(in crate::mechanism) const NAMES_ARENA: usize = 16 << 20;
/// How many entries the walk can hold at once, across the directories it is
/// inside, and so the most one directory may have.
pub(in crate::mechanism) const ORDER_ARENA: usize = 1 << 20;

// A stored name's length is one byte.
// The compiler evaluates the check, so it cannot panic after a fork.
#[expect(clippy::disallowed_macros)]
const _: () = assert!(NAME_MAX <= u8::MAX as usize);

/// Where the walk keeps the names of the directories it is inside, for sorting.
///
/// Allocated by the caller before the fork, since the child cannot allocate,
/// and split as the walk descends: a directory takes what its own names need
/// from the front and hands the rest to the directories below it. A tree whose
/// open directories together need more than the arenas hold fails the export
/// with [`ExportStep::Crowded`] rather than being walked out of order.
pub(in crate::mechanism) struct Arena<'a> {
    /// Each name as a length byte, the name, and a NUL, back to back.
    pub(in crate::mechanism) names: &'a mut [u8],
    /// The offset in `names` of each entry, sorted in place by the name there.
    pub(in crate::mechanism) order: &'a mut [u32],
}

/// Carries the frame stream through the recursive walk. Holds no growing
/// state: the per-level memory is the directory-iteration buffer and the part
/// of the [`Arena`] the level's own names take, and the large metadata buffers
/// live in the leaf helpers so they never span a recursive call.
struct Walker<'a> {
    /// The frame stream, gathered. The walk sends what it holds before it waits
    /// for a [reply](Self::sent), and the child sends the last of it.
    stream: &'a Gathered<'a, BorrowedFd<'a>>,
    /// Where the parent's [replies](self#replies) arrive.
    replies: BorrowedFd<'a>,
    /// Whether the export is filtered, so every entry is asked of.
    filtered: bool,
    /// The name, in the directory the parent holds as current, of the entry a
    /// failure was met on, and its length: set by [`blame`](Self::blame) where
    /// one was, and empty where the walk failed on that directory itself.
    blamed: Cell<([u8; NAME_MAX], usize)>,
    /// Whether the failure the walk ends on went in the frame it was met in,
    /// by [`in_band`](Self::in_band), so no error frame follows it.
    reported: Cell<bool>,
}

impl<'a> Walker<'a> {
    /// A walk streaming to `stream` and reading the parent's replies from
    /// `replies`, asking of every entry where `filtered`.
    fn new(
        stream: &'a Gathered<'a, BorrowedFd<'a>>,
        replies: BorrowedFd<'a>,
        filtered: bool,
    ) -> Walker<'a> {
        Walker {
            stream,
            replies,
            filtered,
            blamed: Cell::new(([0; NAME_MAX], 0)),
            reported: Cell::new(false),
        }
    }

    /// Puts a failure met inside an entry's frame into the frame, in band:
    /// `marker`, in place of what failed, and the outcome record, whole or not
    /// at all. Hands the failure back for the walk to end on.
    ///
    /// Where the write fails, the parent is gone, and the failure handed back
    /// is that one, for which no error frame would arrive either.
    fn in_band(&self, marker: &[u8], step: ExportStep, errno: Errno) -> (ExportStep, Errno) {
        let record = frame::encode_record(step.wire(), errno.raw_os_error());
        let mut carried = [0u8; 4 + frame::RECORD_LEN];
        let Ok(carried) = frame::assemble(&mut carried, [marker, &record[..]]) else {
            return (step, errno);
        };
        if let Err(failure) = put(self.stream, carried) {
            return failure;
        }
        self.reported.set(true);
        (step, errno)
    }

    /// Records that the failure about to be returned was met on `name`, an
    /// entry of the directory the parent holds as current, and hands it back.
    fn blame(&self, name: &CStr, failure: (ExportStep, Errno)) -> (ExportStep, Errno) {
        let name = name.to_bytes();
        let name = name.get(..NAME_MAX).unwrap_or(name);
        let mut held = [0; NAME_MAX];
        if let Some(slot) = held.get_mut(..name.len()) {
            slot.copy_from_slice(name);
        }
        self.blamed.set((held, name.len()));
        failure
    }

    /// The name [`blame`](Self::blame) recorded, empty where none was.
    fn blamed(&self) -> ([u8; NAME_MAX], usize) {
        self.blamed.get()
    }

    /// Walks the export root, emitting it as a `.` directory entry — the
    /// rootfs's own mode, ownership, mtime, and xattrs — then its contents,
    /// then a leave.
    ///
    /// The root frame is what makes the archive equal `tar -C rootfs .`: the
    /// parent's path stack starts at `.`, so the first member is `./` and every
    /// child is `./`-prefixed (`./boot/`, `./boot/vmlinuz`). Without it the
    /// stack starts empty, top-level entries get bare names (`boot`,
    /// `boot/vmlinuz`), and the tar diverges from the `tar -C rootfs .`
    /// convention consumers select members against.
    fn walk_root(&self, root: BorrowedFd<'_>, arena: Arena<'_>) -> Result<(), (ExportStep, Errno)> {
        let stat = fs::fstat(root).map_err(|e| (ExportStep::Stat, e))?;
        self.emit_meta(FRAME_DIR, c".", &stat, root)?;
        if !self.filtered || self.sent()? {
            self.walk_dir(root, 0, arena)?;
        }
        emit_tag(self.stream, FRAME_LEAVE)
    }

    /// Walks `dir` in sorted name order, emitting a frame per entry and
    /// descending into subdirectories. Symlinks are never followed and the walk
    /// never leaves the tree: every step opens a single component from the
    /// current descriptor.
    ///
    /// The order is deterministic so the archive is byte-reproducible, and it is
    /// produced without the heap the post-fork child cannot use. The directory
    /// is read once, its names copied into the front of the [`Arena`], and their
    /// offsets sorted in place by the name each one locates — an unstable sort
    /// over a slice, which allocates nothing. A directory's names are unique,
    /// so the order is total. The cost is a directory's size times its
    /// logarithm, however large it is, until the arena runs out.
    ///
    /// The walk recurses once per level, through this and
    /// [`visit_entry`](Self::visit_entry), and refuses a tree deeper than
    /// [`MAX_DEPTH`]. That bounds the stack it takes, since nothing larger than
    /// the directory-iteration buffer is in either frame: the helpers holding
    /// the large buffers, the attributes' two of `XATTR_SIZE_MAX`, a link
    /// target's and a file's data, are kept out of line, so their buffers are
    /// on the stack only while one runs and never once per level. At
    /// [`MAX_DEPTH`] levels of a few kilobytes each, the walk stays well inside
    /// the stack of the thread that forked it.
    fn walk_dir(
        &self,
        dir: BorrowedFd<'_>,
        depth: u32,
        arena: Arena<'_>,
    ) -> Result<(), (ExportStep, Errno)> {
        if depth as usize >= MAX_DEPTH {
            return Err((ExportStep::Depth, Errno::LOOP));
        }
        let Arena { names, order } = arena;
        let crowded = (ExportStep::Crowded, Errno::NOBUFS);
        let mut used: usize = 0;
        let mut count: usize = 0;
        // From the first entry, whatever the descriptor has already read.
        fs::seek(dir, fs::SeekFrom::Start(0)).map_err(|e| (ExportStep::ReadDir, e))?;
        let mut buf = [MaybeUninit::uninit(); DIRENTS_BUF];
        let mut entries = RawDir::new(dir, &mut buf);
        while let Some(entry) = entries.next() {
            let entry = entry.map_err(|e| (ExportStep::ReadDir, e))?;
            let name = entry.file_name().to_bytes();
            if name == b"." || name == b".." {
                continue;
            }
            if name.len() > NAME_MAX {
                return Err((ExportStep::ReadDir, Errno::NAMETOOLONG));
            }
            let end = used
                .checked_add(name.len())
                .and_then(|end| end.checked_add(2))
                .ok_or(crowded)?;
            let (Some([length, stored @ .., terminator]), Some(slot)) =
                (names.get_mut(used..end), order.get_mut(count))
            else {
                return Err(crowded);
            };
            *length = name.len() as u8;
            stored.copy_from_slice(name);
            *terminator = 0;
            *slot = u32::try_from(used).map_err(|_| crowded)?;
            used = end;
            count = count.saturating_add(1);
        }

        let (mine, names) = names.split_at_mut_checked(used).ok_or(crowded)?;
        let (sorted, order) = order.split_at_mut_checked(count).ok_or(crowded)?;
        let mine: &[u8] = mine;
        sorted.sort_unstable_by(|a, b| by_name(mine, *a, *b));
        for &at in sorted.iter() {
            let name = stored_cstr(mine, at).ok_or((ExportStep::ReadDir, Errno::INVAL))?;
            let below = Arena {
                names: &mut *names,
                order: &mut *order,
            };
            self.visit_entry(dir, name, depth, below)?;
        }
        Ok(())
    }

    /// Emits one entry: a directory, descending into it and closing with a
    /// leave; a regular file, followed by its data; or a symlink. Character and
    /// block devices, FIFOs, and sockets are dropped, as a deployed image's
    /// runtime provides its own.
    ///
    /// A regular file is opened through [`containment::open_typed_file`]:
    /// without waiting, and checked against what was inspected before it is
    /// read. A named pipe put in its place between the two would otherwise hold
    /// the walk forever on a blocking open, and a different file would be read
    /// under the first one's metadata.
    ///
    /// A failure on the entry itself is [blamed](Self::blame) on its name. One
    /// met inside a directory it descends into is that directory's walk's,
    /// which the parent holds as current by then, and is left as it is.
    fn visit_entry(
        &self,
        dir: BorrowedFd<'_>,
        name: &CStr,
        depth: u32,
        arena: Arena<'_>,
    ) -> Result<(), (ExportStep, Errno)> {
        let on_entry = |failure| self.blame(name, failure);
        let stat = fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| on_entry((ExportStep::Stat, e)))?;
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => {
                let child =
                    crate::provision::containment::open_child_dir(dir, name, OFlags::RDONLY)
                        .map_err(|e| on_entry((ExportStep::Open, e)))?;
                // Emit the directory (with its xattrs) before descending; the
                // 64 KiB xattr buffers are freed on return, so they never
                // overlap the recursion's stack.
                self.emit_meta(FRAME_DIR, name, &stat, child.as_fd())
                    .map_err(on_entry)?;
                if !self.filtered || self.sent()? {
                    self.walk_dir(child.as_fd(), depth.saturating_add(1), arena)?;
                }
                emit_tag(self.stream, FRAME_LEAVE)
            }
            FileType::RegularFile => {
                let file = containment::open_typed_file(dir, name, &stat, OFlags::RDONLY).map_err(
                    |e| match e {
                        Errno::STALE => on_entry((ExportStep::Changed, e)),
                        e => on_entry((ExportStep::Open, e)),
                    },
                )?;
                self.emit_meta(FRAME_FILE, name, &stat, file.as_fd())
                    .map_err(on_entry)?;
                // Widened as `emit_meta` widens it; see there.
                #[allow(clippy::useless_conversion)]
                let nlink = u64::from(stat.st_nlink);
                if asks_for_file(self.filtered, nlink) && !self.sent().map_err(on_entry)? {
                    return Ok(());
                }
                self.stream_data(file.as_fd(), stat.st_size as u64)
                    .map_err(on_entry)
            }
            FileType::Symlink => self.emit_symlink(dir, name, &stat).map_err(on_entry),
            _ => Ok(()),
        }
    }

    /// Emits a directory or file metadata frame: tag, name, mode, ownership,
    /// mtime, the file-only size/dev/ino/nlink block, and the xattrs read from
    /// `fd`.
    fn emit_meta(
        &self,
        tag: u8,
        name: &CStr,
        stat: &fs::Stat,
        fd: BorrowedFd<'_>,
    ) -> Result<(), (ExportStep, Errno)> {
        let meta = meta_of(stat).encode();
        if tag == FRAME_FILE {
            // `st_nlink` is u32 or u64 depending on the architecture's `stat`;
            // normalize to the 8-byte field the parent decodes.
            //
            // `allow` rather than `expect`, and a conversion rather than a
            // cast, because either lint fires on some targets and not others:
            // the conversion is the identity where the field is already 64 bits
            // and a widening where it is 32, so an expectation of one is
            // unfulfilled on the targets the other applies to — which fails the
            // clippy job there. `allow` is the attribute that holds either way.
            #[allow(clippy::useless_conversion)]
            let nlink = u64::from(stat.st_nlink);
            let file = FileMeta {
                size: stat.st_size as u64,
                dev: stat.st_dev,
                ino: stat.st_ino,
                nlink,
            }
            .encode();
            self.emit_header_and_xattrs(tag, name, &[&meta, &file], fd)
        } else {
            self.emit_header_and_xattrs(tag, name, &[&meta], fd)
        }
    }

    /// Emits an entry's header, `tag`, `name` and `blocks`, then its xattr
    /// block: a count, then each name and value. Reads the name list and each
    /// value into bounded stack buffers, the kernel's 64 KiB cap on both
    /// keeping them finite. A filesystem or entry with no xattr support emits
    /// an empty block.
    ///
    /// The names are listed before the header goes out, so a failure to list
    /// them is the entry's, for an error frame of its own. A value that fails
    /// to read once the header is out goes [in band](Self::in_band).
    ///
    /// Kept out of line, so its buffers are never in a level of the walk's
    /// frame; see [`walk_dir`](Self::walk_dir).
    #[inline(never)]
    fn emit_header_and_xattrs(
        &self,
        tag: u8,
        name: &CStr,
        blocks: &[&[u8]],
        fd: BorrowedFd<'_>,
    ) -> Result<(), (ExportStep, Errno)> {
        let stream = self.stream;
        // Neither buffer is zeroed: most entries hold no attribute, and use
        // neither.
        let mut names = [MaybeUninit::uninit(); XATTR_SIZE_MAX];
        let list: &[u8] = match fs::flistxattr(fd, &mut names[..]) {
            Ok((list, _)) => list,
            Err(Errno::NOTSUP) | Err(Errno::NODATA) => &[],
            Err(e) => return Err((ExportStep::Xattr, e)),
        };

        // Count the NUL-terminated names first, so the count leads the block.
        let count = list.iter().filter(|b| **b == 0).count();
        let count = u16::try_from(count).map_err(|_| (ExportStep::Xattr, Errno::RANGE))?;
        put_header(stream, tag, name.to_bytes(), blocks)?;
        put(stream, &count.to_le_bytes())?;

        let mut value = [MaybeUninit::uninit(); XATTR_SIZE_MAX];
        // Each name with its terminator is a valid C string; bytes after the
        // last terminator are no name. Every name was counted, so each is
        // emitted, one that does not read as a C string as a failure in band.
        let terminated = list
            .split_inclusive(|byte| *byte == 0)
            .filter(|name| name.ends_with(&[0]));
        for name in terminated {
            let Ok(name) = CStr::from_bytes_with_nul(name) else {
                put_bytes_u16(stream, name)?;
                return Err(self.in_band(
                    &XATTR_FAILED.to_le_bytes(),
                    ExportStep::Xattr,
                    Errno::INVAL,
                ));
            };
            self.emit_xattr(fd, name, &mut value)?;
        }
        Ok(())
    }

    /// Emits the attribute `name` of `fd`, its value read into `value`.
    ///
    /// The count ahead of it is out already, so one removed since the listing
    /// is said to be gone rather than left out, and one that fails to read is
    /// reported [in band](Self::in_band).
    fn emit_xattr(
        &self,
        fd: BorrowedFd<'_>,
        name: &CStr,
        value: &mut [MaybeUninit<u8>],
    ) -> Result<(), (ExportStep, Errno)> {
        let stream = self.stream;
        let read = fs::fgetxattr(fd, name, value);
        put_bytes_u16(stream, name.to_bytes())?;
        let held: &[u8] = match read {
            Ok((held, _)) => held,
            Err(Errno::NODATA) => return put(stream, &XATTR_GONE.to_le_bytes()),
            Err(errno) => {
                return Err(self.in_band(&XATTR_FAILED.to_le_bytes(), ExportStep::Xattr, errno));
            }
        };
        put(stream, &(held.len() as u32).to_le_bytes())?;
        put(stream, held)
    }

    /// Emits a symlink frame: metadata then the link target, and no attribute
    /// block.
    ///
    /// The kernel confines a symlink's extended attributes to the `security`
    /// and `trusted` namespaces — the `user` namespace is refused on anything
    /// but a regular file or a directory — and neither is one an unprivileged
    /// export can read in full or an unprivileged extraction restore. Reading
    /// them would also mean an `O_PATH` descriptor and a `/proc/self/fd` detour,
    /// since `flistxattr` refuses one; the frame format leaves the door open by
    /// simply having no block here.
    ///
    /// Kept out of line for the reason
    /// [`emit_header_and_xattrs`](Self::emit_header_and_xattrs) is.
    #[inline(never)]
    fn emit_symlink(
        &self,
        dir: BorrowedFd<'_>,
        name: &CStr,
        stat: &fs::Stat,
    ) -> Result<(), (ExportStep, Errno)> {
        let mut buffer = [0u8; LINK_BUF];
        // A target too long to read whole is refused as a name too long.
        let target = containment::read_link(dir, name, &mut buffer)
            .map_err(|e| (ExportStep::ReadLink, e))?
            .ok_or((ExportStep::ReadLink, Errno::NAMETOOLONG))?;
        let stream = self.stream;
        let meta = meta_of(stat).encode();
        put_header(stream, FRAME_SYMLINK, name.to_bytes(), &[&meta])?;
        put_bytes_u16(stream, target)
    }

    /// Waits for the parent's [reply](self#replies) to the entry just emitted:
    /// whether it writes the entry's data or contents into the archive. What
    /// the stream has gathered goes first, the entry in it.
    ///
    /// A parent gone, or a byte that is neither reply, ends the walk as a
    /// failed stream.
    fn sent(&self) -> Result<bool, (ExportStep, Errno)> {
        self.stream.flush().map_err(|e| (ExportStep::Stream, e))?;
        let mut reply = [0u8; 1];
        frame::read_full(self.replies, &mut reply).map_err(|e| (ExportStep::Stream, e))?;
        match reply[0] {
            REPLY_SEND => Ok(true),
            REPLY_SKIP => Ok(false),
            _ => Err((ExportStep::Stream, Errno::PROTO)),
        }
    }

    /// Streams exactly `size` bytes of a file's data, then the status byte
    /// saying whether the file still held exactly that many, or that reading
    /// it failed, [in band](Self::in_band).
    ///
    /// [`frame::stream_exact`] keeps the parent's framing in step with a file
    /// that a live writer grew or shrank, which a quiesced rootfs does not.
    /// The status is what keeps the parent from calling the result an archive
    /// of the file: it reports the change for an entry it keeps, as a copy into
    /// a rootfs does.
    ///
    /// A sparse file's holes read as zeros and are streamed as data. Nothing
    /// here bounds a file's length, so the bound on an archive is its sink's,
    /// as the `Export` documentation says: a file's data is streamed only
    /// where the parent writes it there, which its [reply](self#replies) says
    /// where it might not.
    fn stream_data(&self, fd: BorrowedFd<'_>, size: u64) -> Result<(), (ExportStep, Errno)> {
        match frame::stream_exact(fd, self.stream, size, Holes::Zeros) {
            Ok(changed) => put(self.stream, &[u8::from(changed)]),
            // The data is whole, its rest zeros, so the failure takes the
            // status's place.
            Err(StreamFailure::File(errno)) => {
                Err(self.in_band(&[DATA_FAILED], ExportStep::ReadData, errno))
            }
            Err(StreamFailure::Stream(errno)) => Err((ExportStep::Stream, errno)),
        }
    }
}

/// A name [`Walker::walk_dir`] stored at `at` in its arena: the bytes after
/// the length byte, without the terminator.
fn stored_name(names: &[u8], at: u32) -> &[u8] {
    let Some((&len, rest)) = names.get(at as usize..).and_then(<[u8]>::split_first) else {
        return &[];
    };
    rest.get(..usize::from(len)).unwrap_or_default()
}

/// How the names stored at `a` and `b` order, by their bytes.
///
/// Out of line, since a sort's routine holds its comparison at every place it
/// compares: with this one written into each, the walk's sort is nearly three
/// times the code.
#[inline(never)]
fn by_name(names: &[u8], a: u32, b: u32) -> Ordering {
    stored_name(names, a).cmp(stored_name(names, b))
}

/// A name [`Walker::walk_dir`] stored at `at`, with its terminator, for the
/// `*at` calls that resolve it.
fn stored_cstr(names: &[u8], at: u32) -> Option<&CStr> {
    let (&len, rest) = names.get(at as usize..)?.split_first()?;
    CStr::from_bytes_with_nul(rest.get(..=usize::from(len))?).ok()
}

/// Writes `data` in full to the frame stream, retrying short writes and
/// interruptions. A stream failure is a gone parent, reported as
/// [`ExportStep::Stream`].
fn put(stream: impl Sink, data: &[u8]) -> Result<(), (ExportStep, Errno)> {
    stream.write_full(data).map_err(|e| (ExportStep::Stream, e))
}

/// Writes a `u16` length prefix and the bytes it counts.
fn put_bytes_u16(stream: impl Sink, data: &[u8]) -> Result<(), (ExportStep, Errno)> {
    frame::write_bytes_u16(stream, data).map_err(|e| (ExportStep::Stream, e))
}

/// Writes an entry's header, through [`frame::write_header`]:
/// `tag`, `name`, and `blocks`, a metadata block and, for a file, the file
/// block after it.
///
/// Its buffer holds the longest of them, a file's under a name of
/// [`NAME_MAX`], which the walk refuses anything longer than before it emits.
/// It is a few hundred bytes, smaller than the directory-iteration buffer
/// [`Walker::walk_dir`] holds, so the walk's bound on its frames holds with it
/// inlined.
fn put_header(
    stream: impl Sink,
    tag: u8,
    name: &[u8],
    blocks: &[&[u8]],
) -> Result<(), (ExportStep, Errno)> {
    let mut header = [0u8; frame::header_len(NAME_MAX, META_LEN + FILE_META_LEN)];
    frame::write_header(stream, &mut header, tag, name, blocks).map_err(|e| (ExportStep::Stream, e))
}

/// The metadata block of the entry `stat` describes, as the walk emits it.
///
/// `st_mtime` is unsigned on some architectures' `stat` and signed on others,
/// so the cast is a reinterpretation on one and the identity on the other: the
/// same eight bytes either way. `allow` for the reason the link count's
/// conversion carries in [`Walker::emit_meta`].
#[allow(clippy::unnecessary_cast)]
fn meta_of(stat: &fs::Stat) -> Meta {
    Meta {
        mode: stat.st_mode,
        uid: stat.st_uid,
        gid: stat.st_gid,
        mtime: stat.st_mtime as i64,
    }
}

/// Emits a lone tag byte, a directory-leave.
fn emit_tag(stream: impl Sink, tag: u8) -> Result<(), (ExportStep, Errno)> {
    put(stream, &[tag])
}

/// The most bytes an error frame takes: the tag, the outcome record, and a
/// name of [`NAME_MAX`] behind its two length bytes.
const ERROR_FRAME_MAX: usize = 1 + frame::RECORD_LEN + 2 + NAME_MAX;

/// Emits an error frame: the tag, the outcome record naming the step and the
/// errno, and `name`, the entry it was met on, empty where none was.
///
/// One write, of at most [`ERROR_FRAME_MAX`] bytes, which is under `PIPE_BUF`,
/// so a frame written to the pipe itself arrives whole or not at all.
fn emit_error(stream: impl Sink, step: ExportStep, errno: Errno, name: &[u8]) {
    let name = name.get(..NAME_MAX).unwrap_or(name);
    let record = frame::encode_record(step.wire(), errno.raw_os_error());
    let len = (name.len() as u16).to_le_bytes();
    let mut error = [0u8; ERROR_FRAME_MAX];
    let parts = [&[FRAME_ERROR][..], &record, &len, name];
    if let Ok(error) = frame::assemble(&mut error, parts) {
        let _ = stream.write_full(error);
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    /// A frame stream into a scratch file, which no reader has to drain.
    fn stream_into(dir: &std::path::Path) -> OwnedFd {
        fs::open(
            dir.join("stream"),
            OFlags::CREATE | OFlags::RDWR | OFlags::TRUNC | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .expect("the stream file opens")
    }

    /// What was written to a stream from `stream_into`.
    fn written(dir: &std::path::Path) -> Vec<u8> {
        std::fs::read(dir.join("stream")).expect("the stream file reads")
    }

    /// The sink a walk takes, over a stream from `stream_into`, gathering
    /// nothing, so what is written is there to be read back at once.
    fn through(stream: &OwnedFd) -> Gathered<'_, BorrowedFd<'_>> {
        Gathered::new(stream.as_fd(), &mut [])
    }

    /// The entry the parent is asked about reaches it before the walk waits for
    /// the answer, which it would otherwise wait for without end.
    #[test]
    fn an_entry_is_sent_before_the_walk_waits_for_its_reply() {
        let dir = Scratch::new("export-asks");
        std::fs::create_dir_all(dir.join("tree")).unwrap();
        std::fs::write(dir.join("tree/file"), b"data").unwrap();
        let tree = std::fs::File::open(dir.join("tree")).unwrap();
        let stream = stream_into(&dir);
        // No reply comes: the walk ends where it reads one.
        let (replies, _) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let mut buffer = [0u8; 4096];
        let gathered = Gathered::new(stream.as_fd(), &mut buffer);
        let walker = Walker::new(&gathered, replies.as_fd(), true);
        let (mut names, mut order) = (vec![0u8; 4096], vec![0u32; 16]);
        let arena = Arena {
            names: &mut names,
            order: &mut order,
        };
        assert_eq!(
            walker.visit_entry(tree.as_fd(), c"file", 0, arena),
            Err((ExportStep::Stream, Errno::PIPE)),
        );
        assert!(written(&dir).starts_with(b"\x03\x04\0file"));
    }

    /// A file or a directory the parent skips crosses the stream as its
    /// metadata alone, and one it keeps with its data or its contents.
    #[test]
    fn what_the_parent_skips_does_not_cross_the_stream() {
        let dir = Scratch::new("export-replies");
        std::fs::create_dir_all(dir.join("tree/sub")).unwrap();
        std::fs::write(dir.join("tree/file"), b"data").unwrap();
        std::fs::write(dir.join("tree/sub/inner"), b"inner").unwrap();
        let tree = fs::open(
            dir.join("tree"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let visited = |name: &CStr, replies: &[u8]| {
            let stream = stream_into(&dir);
            let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
            frame::write_full(write.as_fd(), replies).unwrap();
            let stream = through(&stream);
            let walker = Walker::new(&stream, read.as_fd(), true);
            let (mut names, mut order) = (vec![0u8; 4096], vec![0u32; 16]);
            let arena = Arena {
                names: &mut names,
                order: &mut order,
            };
            walker
                .visit_entry(tree.as_fd(), name, 0, arena)
                .expect("the entry is visited");
            written(&dir)
        };
        let ends_with = |stream: &[u8], tail: &[u8]| stream.ends_with(tail);

        let sent = visited(c"file", &[REPLY_SEND]);
        assert!(ends_with(&sent, b"data\0"), "{sent:?}");
        let skipped = visited(c"file", &[REPLY_SKIP]);
        assert_eq!(skipped.len(), sent.len() - b"data\0".len());
        assert_eq!(skipped, sent[..skipped.len()]);

        // A directory kept is walked, its file asked of in turn.
        let walked = visited(c"sub", &[REPLY_SEND, REPLY_SEND]);
        assert!(ends_with(
            &walked,
            &[b'i', b'n', b'n', b'e', b'r', 0, FRAME_LEAVE]
        ));
        // One skipped is its own frame and its leave, with nothing between.
        let pruned = visited(c"sub", &[REPLY_SKIP]);
        let (leave, meta) = pruned.split_last().expect("the directory is emitted");
        assert_eq!(*leave, FRAME_LEAVE);
        assert_eq!(meta, &walked[..meta.len()]);
        assert_eq!(walked[meta.len()], FRAME_FILE);
    }

    /// An attribute removed between the listing and the read of its value is
    /// said to be gone, not given as empty, which no archive records.
    #[test]
    fn an_attribute_removed_since_it_was_listed_is_said_to_be_gone() {
        let dir = Scratch::new("export-xattr-gone");
        std::fs::write(dir.join("file"), b"").unwrap();
        if !ferroday_cage_testkit::xattr::set(&dir.join("file"), "user.kept", b"v") {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("the scratch directory's filesystem holds no user. attribute");
            return;
        }
        let file = std::fs::File::open(dir.join("file")).unwrap();
        let emitted = |name: &CStr| {
            let stream = stream_into(&dir);
            let gathered = through(&stream);
            let walker = Walker::new(&gathered, stream.as_fd(), false);
            walker
                .emit_xattr(file.as_fd(), name, &mut [MaybeUninit::uninit(); 16])
                .expect("the attribute is emitted");
            written(&dir)
        };
        assert_eq!(emitted(c"user.kept"), b"\x09\0user.kept\x01\0\0\0v");
        assert_eq!(emitted(c"user.gone"), b"\x09\0user.gone\xff\xff\xff\xff");
    }

    /// A failure met once an entry's frame has begun goes in the frame, in
    /// place of what failed, with the outcome record after it: in a value's
    /// length's place, and in the data's status's, the data then completed
    /// with zeros. No error frame follows it.
    #[test]
    fn a_failure_inside_an_entrys_frame_goes_in_the_frame() {
        let dir = Scratch::new("export-in-band");
        std::fs::write(dir.join("file"), b"").unwrap();
        let in_band = |step: ExportStep, errno: Errno| {
            frame::encode_record(step.wire(), errno.raw_os_error())
        };

        // A descriptor that holds the file without opening it reads no
        // attribute.
        let held = fs::open(
            dir.join("file"),
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let stream = stream_into(&dir);
        let gathered = through(&stream);
        let walker = Walker::new(&gathered, stream.as_fd(), false);
        let failure =
            walker.emit_xattr(held.as_fd(), c"user.note", &mut [MaybeUninit::uninit(); 16]);
        assert_eq!(failure, Err((ExportStep::Xattr, Errno::BADF)));
        assert!(walker.reported.get());
        let mut expected = b"\x09\0user.note".to_vec();
        expected.extend_from_slice(&XATTR_FAILED.to_le_bytes());
        expected.extend_from_slice(&in_band(ExportStep::Xattr, Errno::BADF));
        assert_eq!(written(&dir), expected);

        // A directory reads no data.
        let directory = fs::open(
            dir.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let stream = stream_into(&dir);
        let gathered = through(&stream);
        let walker = Walker::new(&gathered, stream.as_fd(), false);
        let failure = walker.stream_data(directory.as_fd(), 5);
        assert_eq!(failure, Err((ExportStep::ReadData, Errno::ISDIR)));
        assert!(walker.reported.get());
        let mut expected = vec![0u8; 5];
        expected.push(DATA_FAILED);
        expected.extend_from_slice(&in_band(ExportStep::ReadData, Errno::ISDIR));
        assert_eq!(written(&dir), expected);
    }

    /// A file streams exactly its declared size whatever it holds, and the
    /// status byte after the data says whether that was all of it.
    #[test]
    fn a_file_that_changed_size_is_flagged_after_its_data() {
        let dir = Scratch::new("export-status");
        std::fs::write(dir.join("file"), b"12345").unwrap();
        for (declared, data, status) in [
            (5, &b"12345"[..], 0),
            (8, b"12345\0\0\0", 1),
            (3, b"123", 1),
        ] {
            let stream = stream_into(&dir);
            let file = fs::open(
                dir.join("file"),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap();
            let (replies, _) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
            Walker::new(&through(&stream), replies.as_fd(), false)
                .stream_data(file.as_fd(), declared)
                .expect("the data streams");
            let mut expected = data.to_vec();
            expected.push(status);
            assert_eq!(written(&dir), expected, "declared {declared}");
        }
    }

    /// A file's, a directory's and a link's frame open with the tag, the name
    /// after its length, and the entry's mode, owner, group and modification
    /// time, and a file's then carries its size, device, inode and link count,
    /// each little-endian at the width the parent reads it at. A link's
    /// target follows after its length.
    ///
    /// Every field holds a value whose bytes read as no other field's: the
    /// times are set apart, the file is linked twice and is not a power of
    /// two long, and where the caller belongs to a second group the file is
    /// given it, so its owner and its group differ.
    #[test]
    fn a_header_carries_each_field_at_its_width_in_order() {
        let dir = Scratch::new("export-header");
        std::fs::create_dir_all(dir.join("tree/sub")).unwrap();
        std::fs::write(dir.join("tree/file"), vec![b'x'; 0x0102]).unwrap();
        std::fs::hard_link(dir.join("tree/file"), dir.join("tree/again")).unwrap();
        std::os::unix::fs::symlink("file", dir.join("tree/link")).unwrap();
        let tree = fs::open(
            dir.join("tree"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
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
        let own = rustix::process::getegid();
        if let Some(other) = rustix::process::getgroups()
            .unwrap()
            .into_iter()
            .find(|group| *group != own)
        {
            fs::chownat(&tree, c"file", None, Some(other), AtFlags::empty()).unwrap();
        }

        // What the walker emits for `name`, which the parent skips.
        let emitted = |name: &CStr| {
            let stream = stream_into(&dir);
            let (read, write) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
            frame::write_full(write.as_fd(), &[REPLY_SKIP]).unwrap();
            let (mut names, mut order) = (vec![0u8; 4096], vec![0u32; 16]);
            let arena = Arena {
                names: &mut names,
                order: &mut order,
            };
            Walker::new(&through(&stream), read.as_fd(), true)
                .visit_entry(tree.as_fd(), name, 0, arena)
                .expect("the entry is visited");
            written(&dir)
        };
        // The header `name`'s stat makes, field by field at the frame's widths.
        #[allow(clippy::unnecessary_cast)]
        let header = |tag: u8, name: &CStr| {
            let stat = fs::statat(&tree, name, AtFlags::SYMLINK_NOFOLLOW).unwrap();
            let mut bytes = vec![tag];
            bytes.extend_from_slice(&(name.to_bytes().len() as u16).to_le_bytes());
            bytes.extend_from_slice(name.to_bytes());
            bytes.extend_from_slice(&(stat.st_mode as u32).to_le_bytes());
            bytes.extend_from_slice(&(stat.st_uid as u32).to_le_bytes());
            bytes.extend_from_slice(&(stat.st_gid as u32).to_le_bytes());
            bytes.extend_from_slice(&(stat.st_mtime as i64).to_le_bytes());
            if tag == FRAME_FILE {
                bytes.extend_from_slice(&(stat.st_size as u64).to_le_bytes());
                bytes.extend_from_slice(&(stat.st_dev as u64).to_le_bytes());
                bytes.extend_from_slice(&(stat.st_ino as u64).to_le_bytes());
                bytes.extend_from_slice(&(stat.st_nlink as u64).to_le_bytes());
            }
            bytes
        };

        let file = emitted(c"file");
        let expected = header(FRAME_FILE, c"file");
        assert_eq!(file[..expected.len()], expected[..]);
        let sub = emitted(c"sub");
        let expected = header(FRAME_DIR, c"sub");
        assert_eq!(sub[..expected.len()], expected[..]);
        let mut expected = header(FRAME_SYMLINK, c"link");
        expected.extend_from_slice(&4u16.to_le_bytes());
        expected.extend_from_slice(b"file");
        assert_eq!(emitted(c"link"), expected);
    }

    /// A directory with more entries than the arena holds is refused before
    /// anything of it is emitted, rather than walked out of order.
    #[test]
    fn a_directory_the_arena_cannot_hold_is_refused() {
        let dir = Scratch::new("export-crowded");
        std::fs::create_dir(dir.join("tree")).unwrap();
        // Created out of order, so neither the order a filesystem lists them
        // in by creation nor its reverse is the sorted one.
        for name in ["entry-c", "entry-a", "entry-e", "entry-b", "entry-d"] {
            std::fs::write(dir.join("tree").join(name), b"x").unwrap();
        }
        let tree = fs::open(
            dir.join("tree"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let stream = stream_into(&dir);
        let (replies, _) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let stream = through(&stream);
        let walker = Walker::new(&stream, replies.as_fd(), false);

        let (mut names, mut order) = (vec![0u8; 4096], vec![0u32; 4]);
        let arena = Arena {
            names: &mut names,
            order: &mut order,
        };
        assert_eq!(
            walker.walk_dir(tree.as_fd(), 0, arena),
            Err((ExportStep::Crowded, Errno::NOBUFS)),
        );
        let (mut names, mut order) = (vec![0u8; 8], vec![0u32; 16]);
        let arena = Arena {
            names: &mut names,
            order: &mut order,
        };
        assert_eq!(
            walker.walk_dir(tree.as_fd(), 0, arena),
            Err((ExportStep::Crowded, Errno::NOBUFS)),
        );
        assert!(
            written(&dir).is_empty(),
            "the walk emitted part of a directory"
        );

        // With room, the same directory walks, in name order.
        let (mut names, mut order) = (vec![0u8; 4096], vec![0u32; 16]);
        let arena = Arena {
            names: &mut names,
            order: &mut order,
        };
        walker
            .walk_dir(tree.as_fd(), 0, arena)
            .expect("the directory walks");
        let frames = written(&dir);
        let mut seen = Vec::new();
        for name in ["entry-a", "entry-b", "entry-c", "entry-d", "entry-e"] {
            let at = frames
                .windows(name.len())
                .position(|window| window == name.as_bytes())
                .expect("every entry is emitted");
            seen.push(at);
        }
        assert!(
            seen.is_sorted(),
            "the entries are not in name order: {seen:?}"
        );
    }

    /// A failure on an entry names it, and one met inside a directory the
    /// walk descended into names nothing more: the parent holds that directory
    /// as current by then. The error frame carries the name.
    #[test]
    fn a_failure_names_the_entry_it_was_met_on() {
        let dir = Scratch::new("export-blame");
        std::fs::create_dir_all(dir.join("tree/crowded")).unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(dir.join("tree/crowded").join(name), b"x").unwrap();
        }
        let tree = fs::open(
            dir.join("tree"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        let stream = stream_into(&dir);
        let (replies, _) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).unwrap();
        let visit = |name: &CStr, order: usize| {
            let stream = through(&stream);
            let walker = Walker::new(&stream, replies.as_fd(), false);
            let (mut names, mut order) = (vec![0u8; 4096], vec![0u32; order]);
            let arena = Arena {
                names: &mut names,
                order: &mut order,
            };
            let failed = walker.visit_entry(tree.as_fd(), name, 0, arena);
            let (blamed, len) = walker.blamed();
            (failed, blamed[..len].to_vec())
        };

        let (failed, blamed) = visit(c"absent", 16);
        assert_eq!(failed, Err((ExportStep::Stat, Errno::NOENT)));
        assert_eq!(blamed, b"absent");
        let (failed, blamed) = visit(c"crowded", 2);
        assert_eq!(failed, Err((ExportStep::Crowded, Errno::NOBUFS)));
        assert_eq!(blamed, b"", "the directory's own walk failed");

        // The frame: the tag, the record, and the name behind its length.
        let stream = stream_into(&dir);
        emit_error(stream.as_fd(), ExportStep::Stat, Errno::NOENT, b"absent");
        let frame = written(&dir);
        let at = 1 + frame::RECORD_LEN;
        assert_eq!(frame[0], FRAME_ERROR);
        assert_eq!(&frame[at..at + 2], &6u16.to_le_bytes());
        assert_eq!(&frame[at + 2..], b"absent");
    }
}
