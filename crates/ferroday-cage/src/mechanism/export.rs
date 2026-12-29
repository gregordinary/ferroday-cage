//! Map-assisted rootfs export: read a tree whose files a range-mapped sandbox
//! chowned to subordinate ids, at the ownership the tree intends.
//!
//! A range-mapped sandbox writes real ownership, so a file the rootfs means as
//! uid 42 is stored on the host as `100000 + 42`. Only a process re-entered
//! into the same identity map, as root of the mapped namespace, sees that file
//! as uid 42 again — and only such a process can read the `security.*` xattrs a
//! setcap'd binary carries. This module forks a child that unshares a user
//! namespace and either writes its own single-identity map or holds at a gate
//! while the caller's delegate establishes a range map, then walks the tree as
//! root of the mapped namespace and streams every entry's metadata and data to
//! the parent.
//!
//! The division of labor is deliberate. The child does only the privileged,
//! must-be-in-map work — `statat`, `flistxattr`/`fgetxattr`, `readlinkat`, and
//! reading file data — under the post-fork rule [`postfork`](super::postfork)
//! states (no allocation, no locks, no panic, rustix syscalls only). Its memory
//! is a stack frame per level of the tree, two arenas its caller allocates
//! before the fork, which hold the names of the directories it is inside while
//! it sorts them, and the buffer it gathers its frames in. It never assembles a path, tracks hardlinks, or formats a tar header:
//! those want a heap. It emits a flat stream of [frames](#frame-protocol)
//! instead, and the parent — in ordinary `std` context, with an allocator —
//! reassembles paths, coalesces hardlinks, and encodes the archive (see
//! [`provision::export`](crate::provision)).
//!
//! # Frame protocol
//!
//! The child writes little-endian frames to a stream pipe, each led by a
//! one-byte tag:
//!
//! - [`FRAME_DIR`]: a directory is entered. Its metadata and xattrs follow; the
//!   parent pushes its name and every later frame is a descendant until the
//!   matching [`FRAME_LEAVE`]. The walk opens with one such frame for the
//!   rootfs root itself, named `.`, so the archive equals `tar -C rootfs .`:
//!   every member is `./`-prefixed (see the export child's
//!   `Walker::walk_root`).
//! - [`FRAME_LEAVE`]: the current directory is finished; the parent pops it.
//! - [`FRAME_FILE`]: a regular file. Its metadata, xattrs, exactly `size` bytes
//!   of data, and a status byte follow. The status is zero when the file read
//!   back exactly `size` bytes, and one when it grew or shrank while it was
//!   read, the data then cut or zero-padded to keep the stream in step. It is
//!   [`DATA_FAILED`] when reading the file failed, the rest of the data then
//!   zeros, and the failure's outcome record follows it.
//! - [`FRAME_SYMLINK`]: a symbolic link. Its metadata and link target follow.
//! - [`FRAME_END`]: the walk finished cleanly.
//! - [`FRAME_ERROR`]: a syscall failed; a step discriminant and errno follow,
//!   then the name of the entry it failed on in the current directory, as a
//!   `u16`-prefixed string, empty where it failed on the current directory
//!   itself, and the child exits.
//!
//! An entry's xattrs are a `u16` count, then for each its name as a
//! `u16`-prefixed string, and its value after a `u32` length, or
//! [`XATTR_GONE`] in the length's place for one removed since it was listed.
//! The names are listed before the entry's frame begins, so a failure to list
//! them is an error frame of its own, naming the entry.
//!
//! A failure met once an entry's frame has begun is carried in the frame, in
//! place of what failed: [`XATTR_FAILED`] in a value's length's place, and
//! [`DATA_FAILED`] in the status's, each followed by the outcome record, the
//! step and the errno, as an error frame carries them. The child exits after
//! it, and the parent reports the failure on the entry whose frame it was
//! reading. Without it the parent would read an error frame's bytes as the
//! entry's, and report a malformed stream naming nothing.
//!
//! Character and block devices, FIFOs, and sockets are skipped: a deployed OS
//! image carries none that a runtime does not provide, and the tar reader on
//! the other end drops them regardless.
//!
//! # Replies
//!
//! The parent answers some frames on a stream socket, one byte each:
//! [`REPLY_SEND`] or [`REPLY_SKIP`]. A file's data, and a directory's
//! contents, cross the stream only where the parent writes them into the
//! archive. A filtered export is asked of every directory and every file, and
//! an unfiltered one of every file with more than one link, whose later names
//! the archive records as hard links rather than as their data. The child
//! waits for the answer after the entry's metadata. On [`REPLY_SKIP`] a file
//! frame ends there, without data or a status byte, and a directory frame is
//! followed by its [`FRAME_LEAVE`] alone. Without this, every name of a file
//! and every file of an excluded subtree crossed the stream in full and was
//! discarded, which nothing the archive was written to could bound: a sparse
//! file of terabytes, linked a thousand times, cost its writer nothing.

pub(crate) use super::postfork::export::asks_for_file;

use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{self, OFlags};
use rustix::io::Errno;
use rustix::net::{AddressFamily, SocketFlags, SocketType};

use super::bounds::DATA_BUF;
use super::channel::Incoming;
use super::frame;
use super::gate::ChildMap;
use super::postfork::export::{Arena, Ends, NAMES_ARENA, ORDER_ARENA, export_child};
use super::postfork::process::Forked;
use super::sys::{self, PidfdFork};
use crate::idmap::IdMapError;
use crate::wire::wire_enum;

/// Frame tag: a directory is entered.
pub(crate) const FRAME_DIR: u8 = 1;
/// Frame tag: the current directory is finished.
pub(crate) const FRAME_LEAVE: u8 = 2;
/// Frame tag: a regular file, followed by its data.
pub(crate) const FRAME_FILE: u8 = 3;
/// Frame tag: a symbolic link, followed by its target.
pub(crate) const FRAME_SYMLINK: u8 = 4;
/// Frame tag: the walk finished cleanly.
pub(crate) const FRAME_END: u8 = 5;
/// Frame tag: a syscall failed; a step discriminant and errno follow.
pub(crate) const FRAME_ERROR: u8 = 6;

/// In place of an attribute's length: the attribute was removed between the
/// listing that counted it and the read of its value, so no value follows and
/// the entry has no such attribute.
pub(crate) const XATTR_GONE: u32 = u32::MAX;

/// In place of an attribute's length: reading its value failed, and the
/// outcome record follows; see [in band](self#frame-protocol).
pub(crate) const XATTR_FAILED: u32 = u32::MAX - 1;

/// In place of a file's status byte: reading the file failed, its data was
/// completed with zeros, and the outcome record follows; see
/// [in band](self#frame-protocol).
pub(crate) const DATA_FAILED: u8 = 2;

/// Reply: the parent writes this entry into the archive, so the child streams
/// its data, or walks its contents.
pub(crate) const REPLY_SEND: u8 = 1;
/// Reply: the parent writes nothing of this entry's data or contents, so the
/// child sends none.
pub(crate) const REPLY_SKIP: u8 = 0;

wire_enum! {
    /// What the export child was doing when a syscall failed, carried in a
    /// [`FRAME_ERROR`] frame and by [`StartError`].
    ///
    /// The explicit discriminants are the frame's wire encoding, which both
    /// ends of a single build write and read. They are not a stable protocol: a
    /// step inserted in a later release may renumber the ones after it.
    pub(crate) enum ExportStep {
        map {
            ResetSignals = 1 => "resetting the export process's signal dispositions",
            SweepFds = 2 => "closing the export process's inherited descriptors",
            Unshare = 3 => "unsharing the export namespace",
            DenySetgroups = 4 => "denying setgroups in the export namespace",
            WriteGidMap = 14 => "writing the export gid map",
            WriteUidMap = 15 => "writing the export uid map",
            AwaitMap = 5 => "establishing the export identity map",
        }
        /// Forking the export process or speaking to it. Reported by the caller
        /// alone: the child has no channel to report it on.
        Spawn = 0 => "spawning the export process",
        /// Reading a directory's entries failed.
        ReadDir = 6 => "reading a directory in the exported tree",
        /// Stat-ing an entry failed.
        Stat = 7 => "inspecting an entry in the exported tree",
        /// Opening an entry failed.
        Open = 8 => "opening an entry in the exported tree",
        /// Reading a symlink target failed.
        ReadLink = 9 => "reading a symlink in the exported tree",
        /// Reading an entry's extended attributes failed.
        Xattr = 10 => "reading extended attributes in the exported tree",
        /// Reading a file's data failed.
        ReadData = 11 => "reading file data in the exported tree",
        /// The tree is nested deeper than the export walks.
        Depth = 12 => "walking the exported tree, which nests too deeply",
        /// Streaming a frame to the parent failed; the parent is gone.
        Stream = 13 => "streaming the exported tree to the archiver",
        /// The entry opened was not the regular file the walk had inspected:
        /// another process changed the tree while it was being exported.
        Changed = 16 => "reading an entry in the exported tree, which changed while it was being read",
        /// A directory held more entries than the export can sort.
        Crowded = 17 => "sorting a directory in the exported tree, which holds more entries than the export can order",
    }
}

/// A failure to start the export before the child began streaming.
pub(crate) enum StartError {
    /// A syscall of the spawn machinery failed.
    Spawn(Errno),
    /// The child failed before it reached the map gate and named the step on
    /// the stream, where this caller read it back rather than reporting the
    /// lost child it looked like from the gate's side.
    Reported {
        /// What the child was doing.
        step: ExportStep,
        /// What the kernel answered it with.
        errno: Errno,
    },
    /// The delegate failed to apply the map; its own error is the diagnostic.
    Map(IdMapError),
}

/// A running export child: the parent reads [`stream`](Self::stream) to
/// completion, then calls [`finish`](Self::finish) to reap it.
pub(crate) struct ExportChild {
    /// The child process.
    child: Forked,
    /// The read end of the frame stream.
    stream: OwnedFd,
    /// The write end of the replies.
    replies: OwnedFd,
}

impl ExportChild {
    /// The frame stream to read to [`FRAME_END`] or [`FRAME_ERROR`], which ends
    /// once the child is gone.
    pub(crate) fn stream(&self) -> Incoming<'_> {
        Incoming {
            stream: self.stream.as_fd(),
            child: &self.child,
        }
    }

    /// Where the parent writes its [replies](self#replies).
    pub(crate) fn replies(&self) -> BorrowedFd<'_> {
        self.replies.as_fd()
    }

    /// Reaps the child once its stream is drained, reporting only whether the
    /// wait itself succeeded.
    ///
    /// The wait status is deliberately not judged. What the child made of the
    /// tree is carried by the stream — [`FRAME_END`] for a completed walk,
    /// [`FRAME_ERROR`] for a failed one — and the parent has already read it by
    /// the time this is called. A status is the weaker evidence besides: the
    /// terminator is written before `exit_group`, so a child signalled between
    /// the two produced a complete archive and would be reported as a failure,
    /// while a child killed mid-walk truncated the stream and is reported by the
    /// reader that ran into the end of it.
    pub(crate) fn finish(self) -> Result<(), Errno> {
        drop(self.stream);
        drop(self.replies);
        self.child.reap().map(|_| ())
    }
}

/// Forks the export child and establishes its identity map.
///
/// On return the child is walking `rootfs` and streaming frames; the caller
/// reads [`ExportChild::stream`] to [`FRAME_END`] or [`FRAME_ERROR`], answering
/// on [`ExportChild::replies`] what the [replies](self#replies) say it is asked
/// where the export is `filtered`, then calls [`ExportChild::finish`]. A
/// child-side walk failure surfaces in the stream as [`FRAME_ERROR`], not here;
/// this returns only spawn failures and, for a delegated map, the delegate's own
/// apply failure.
pub(crate) fn start_export(
    rootfs: &CStr,
    map: ChildMap<'_>,
    filtered: bool,
) -> Result<ExportChild, StartError> {
    let (stream_read, stream_write) =
        rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).map_err(StartError::Spawn)?;
    // This caller's end alone: `Incoming` waits where it can watch the child,
    // and `early_report` does not wait at all. The child's writes block.
    fs::fcntl_setfl(&stream_read, OFlags::NONBLOCK).map_err(StartError::Spawn)?;
    // A stream socket rather than a pipe, as the copy-in's frame stream is: the
    // caller writes it, and the child it writes to can die before it reads.
    let (replies_read, replies_write) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(StartError::Spawn)?;

    // The arenas the child sorts each directory's names in, allocated here
    // because the child cannot allocate. Zeroed, so the pages are the kernel's
    // own until the child writes to them, and this caller never does.
    let mut names = vec![0u8; NAMES_ARENA];
    let mut order = vec![0u32; ORDER_ARENA];
    let mut frames = vec![0u8; DATA_BUF];

    // The gate exists only for a delegated map; a self-mapped child needs no
    // handshake.
    let gate = match map {
        ChildMap::Delegated { .. } => Some(
            rustix::net::socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .map_err(StartError::Spawn)?,
        ),
        ChildMap::SelfMap { .. } => None,
    };

    // SAFETY: the child branch runs `export_child`, which performs raw rustix
    // syscalls over the frozen paths and descriptors — no allocation, no
    // locking, no panic — and never returns: every path ends in `exit_group`.
    match unsafe { sys::fork_with_pidfd() } {
        Err(errno) => Err(StartError::Spawn(errno)),
        Ok(PidfdFork::Child) => sys::in_child(|| {
            // The fork duplicated the caller's ends into this process; close
            // what this child does not use, so it pins nothing of the caller's.
            // The read end of its own frame pipe matters most: holding it would
            // make `write` on the stream succeed forever, so a child orphaned
            // by the caller's death would fill the pipe and block in `write`
            // rather than fail with `EPIPE` and exit. Closing an owned
            // descriptor is a bare `close`, which the post-fork discipline
            // permits; everything else the caller had open is closed by the
            // sweep inside `export_child`.
            drop(stream_read);
            drop(replies_write);
            let gate_child = gate.map(|(caller, child)| {
                drop(caller);
                child
            });
            let arena = Arena {
                names: &mut names,
                order: &mut order,
            };
            let ends = Ends {
                stream: stream_write.as_fd(),
                buffer: &mut frames,
                replies: replies_read.as_fd(),
                filtered,
            };
            export_child(ends, gate_child, rootfs, &map, arena)
        }),
        Ok(PidfdFork::ParentOf(child)) => {
            drop(stream_write);
            drop(replies_read);
            // The child has its own copy of the arenas and the buffer; this
            // side's is unused.
            drop((names, order, frames));
            if let (Some((caller, child_end)), ChildMap::Delegated { mapper, map }) = (gate, &map) {
                drop(child_end);
                // Anything but a released child leaves one blocked at the gate
                // in an unmapped namespace, having read nothing and written
                // nothing the caller will read.
                if let Err(failure) = super::gate::release(caller.as_fd(), &child, *mapper, map) {
                    let err = unreleased(failure);
                    drop(caller);
                    // A child that failed on its way to the gate reported on
                    // the stream, as it reports every other failure — and this
                    // caller was blocked on the gate, so it has not read it.
                    // Reading it now is what turns "the child is gone" into the
                    // step it went on; the copy-in path preserves its child's
                    // diagnostic the same way, through
                    // `Unreleased::EarlyRecord`.
                    return Err(early_report(stream_read.as_fd()).unwrap_or(err));
                }
            }
            Ok(ExportChild {
                child,
                stream: stream_read,
                replies: replies_write,
            })
        }
    }
}

/// The export's failure to start where the map gate did not release its
/// child, before the child's own report is looked for.
fn unreleased(failure: super::gate::Unreleased) -> StartError {
    match failure {
        // The export child reports its failures on the stream, not on the
        // gate, so a record here is a malfunction rather than a step it named.
        // Both read as a lost child.
        super::gate::Unreleased::EarlyRecord(_) | super::gate::Unreleased::ChildLost => {
            StartError::Spawn(Errno::PROTO)
        }
        super::gate::Unreleased::Io(errno) => StartError::Spawn(errno),
        super::gate::Unreleased::Map(err) => StartError::Map(err),
    }
}

/// The failure an export child put on the stream before it reached the gate, or
/// `None` where it put nothing there.
///
/// Read without waiting, which this end of the stream never does, because neither a frame nor an end of input is
/// guaranteed to arrive: a sibling process the caller forked concurrently holds
/// its own copy of the child's write end — a fork copies the whole
/// descriptor table — so even a dead child's end-of-file can be held off
/// indefinitely. The child is already dead by the time this runs, so whatever it
/// wrote is queued in full: an error frame is one write of at most the export
/// child's `ERROR_FRAME_MAX` bytes, well under `PIPE_BUF`, and a pipe write
/// that small is atomic.
///
/// Only an error frame is read back, and one naming no entry, since a child
/// that has not reached the gate has not reached the tree either. A child past
/// the gate is walking rather than reporting, and this runs only for one that
/// never got there.
fn early_report(stream: BorrowedFd<'_>) -> Option<StartError> {
    let mut error = [0u8; 1 + frame::RECORD_LEN + 2];
    let read = frame::retry_on_intr!(rustix::io::read(stream, &mut error)).ok()?;
    let [tag, rest @ ..] = error;
    let (record, unnamed) = rest.split_at(frame::RECORD_LEN);
    if read != error.len() || tag != FRAME_ERROR || unnamed != [0, 0] {
        return None;
    }
    let (wire, errno) = frame::decode_record(record.try_into().ok()?);
    Some(StartError::Reported {
        step: ExportStep::from_wire(wire)?,
        errno: Errno::from_raw_os_error(errno),
    })
}

/// Sends a signal to the export child, used to tear it down when the parent
/// abandons the archive early.
pub(crate) fn kill_export(export: &ExportChild) {
    export.child.kill();
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    /// Every step decodes back to itself, and every step names itself in prose.
    ///
    /// The round trip is structural now — the decoder's match arms are the same
    /// literals the variants are declared with, so a value used twice is a
    /// duplicate discriminant and a duplicate pattern, both of which the
    /// compiler refuses. What this still checks is that the list of steps and
    /// the encoding agree about which values exist, and that no step was left
    /// without a description.
    #[test]
    fn export_step_wire_round_trip() {
        for &step in ExportStep::ALL {
            assert_eq!(ExportStep::from_wire(step.wire()), Some(step));
            assert!(!step.describe().is_empty(), "{step:?} describes itself");
        }
    }

    #[test]
    fn export_step_unknown_wire_value_is_rejected() {
        assert_eq!(ExportStep::from_wire(ExportStep::past_the_last()), None);
        assert_eq!(ExportStep::from_wire(u32::MAX), None);
    }

    /// An export child the map gate did not release is a spawn that failed,
    /// with the gate's own error where it had one, before its report on the
    /// stream is looked for; the delegate's refusal is its own error.
    #[test]
    fn a_child_the_gate_did_not_release_fails_by_how_the_gate_ended() {
        use super::super::gate::Unreleased;

        // The export child reports on the stream, so a record on the gate is
        // no step it named.
        let record = frame::encode_record(ExportStep::Unshare.wire(), Errno::PERM.raw_os_error());
        assert!(matches!(
            unreleased(Unreleased::EarlyRecord(record)),
            StartError::Spawn(Errno::PROTO)
        ));
        assert!(matches!(
            unreleased(Unreleased::ChildLost),
            StartError::Spawn(Errno::PROTO)
        ));
        assert!(matches!(
            unreleased(Unreleased::Io(Errno::CONNRESET)),
            StartError::Spawn(Errno::CONNRESET)
        ));
        assert!(matches!(
            unreleased(Unreleased::Map(IdMapError::unsatisfiable("refused"))),
            StartError::Map(err) if err.to_string() == "refused"
        ));
    }

    /// The export child closes every descriptor it inherited but its own two.
    ///
    /// The consequence is the point: a caller that exports while a sandbox runs
    /// has a copy of that sandbox's control socket in the fork, and the
    /// supervisor's hangup detection — the whole of `stop_with_caller` — waits
    /// on the last copy closing. A pipe stands in for the socket here; once the
    /// caller drops its own end, the read end reaches end of stream only if the
    /// child has let go of its copy too.
    #[test]
    fn the_export_child_sweeps_the_descriptors_it_inherited() {
        if !ferroday_cage_testkit::require::userns() {
            // The child maps itself before it walks; without a user namespace
            // it fails before the sweep could matter.
            return;
        }

        let dir = Scratch::new("export-sweep");
        // Larger than a pipe's capacity, so the child is still blocked writing
        // frames while the check below runs. A tree the child could finish
        // streaming would close its inherited copy by exiting, and the check
        // would pass whether or not it ever swept.
        std::fs::write(dir.join("file"), vec![b'x'; 256 * 1024])
            .expect("the scratch file is writable");
        let rootfs = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();

        let (bystander_read, bystander_write) =
            rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC).expect("a pipe is creatable");

        let (uid_line, gid_line) = crate::idmap::single_identity_lines();
        let child = start_export(
            &rootfs,
            ChildMap::SelfMap {
                uid_line: &uid_line,
                gid_line: &gid_line,
            },
            false,
        )
        .unwrap_or_else(|_| panic!("the export child starts"));

        // The caller's own copy goes; the child's is all that could keep the
        // pipe open now.
        drop(bystander_write);
        assert!(
            ferroday_cage_testkit::fd::readable_by(
                &bystander_read,
                std::time::Instant::now() + std::time::Duration::from_secs(10),
            ),
            "the export child still holds the caller's descriptor",
        );
        let mut byte = [0u8; 1];
        assert_eq!(
            rustix::io::read(&bystander_read, &mut byte),
            Ok(0),
            "the pipe reached end of stream, so no copy of the write end remains",
        );

        // Drain the stream so the blocked child reaches its end and can be
        // reaped.
        let mut frames = Vec::new();
        child
            .stream()
            .read_to_end(&mut frames)
            .expect("the frame stream reads to its end");
        assert_eq!(frames.last(), Some(&FRAME_END), "the walk finished cleanly");
        child.finish().expect("the export child is reaped");
    }
}
