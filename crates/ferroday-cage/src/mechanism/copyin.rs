//! Map-assisted copy into a rootfs: write a tree whose entries carry the
//! ownership the rootfs intends, not the ownership the calling user can set.
//!
//! The mirror image of [`export`](super::export). That module forks a child
//! into an identity map, walks a tree as root of the mapped namespace, and
//! streams frames *out* to a parent that reassembles paths and encodes tar.
//! This reverses the direction: the parent walks the host source — its own
//! tree, read unprivileged — and streams frames *in*, and the child creates
//! each entry with the ownership the frame names.
//!
//! The reason is the one `cp` cannot answer. A caller running as an ordinary
//! user cannot create a file owned by anyone else, so laying a tree into a
//! rootfs leaves every entry owned by the caller — which a range map then
//! presents as root inside. A tree that is meant to ship a file owned by a
//! target uid has no way to say so. A child re-entered into the map is root of
//! that namespace and can, exactly as the export child can *read* such a file.
//!
//! The division of labor is the export's, unchanged. The child does only the
//! privileged, must-be-in-map work — `mkdirat`, `openat`, `symlinkat`,
//! `mknodat`, `linkat`, `fchownat`, and writing file data — under the post-fork
//! discipline (no allocation, no locks, no panic, rustix syscalls only), and
//! constant memory besides the tree's own depth. It decides nothing about what
//! to copy, which wants a heap and is the parent's. The one path it assembles is
//! the trail of directories it has entered, in a buffer of a fixed size, which
//! the kernel resolves from the root where a directory the root already holds
//! is an alias of one; see below.
//!
//! # Frame protocol
//!
//! The parent writes little-endian frames to a stream socket, each led by a
//! one-byte tag. Every frame names its own entry as a single path component,
//! never a path, which is most of the containment argument: the child creates
//! each entry with an `*at` call relative to the directory it currently holds
//! open, so there is no path for a `..` or a leading `/` to appear in.
//!
//! - [`COPY_DIR`]: enter a directory. Its name and metadata follow; the child
//!   creates it, or adopts the directory or in-root alias of one the root
//!   already has there, and every later frame lands inside it until the
//!   matching [`COPY_LEAVE`].
//! - [`COPY_LEAVE`]: the current directory is finished. Its attribute block
//!   follows. The child applies the deferred ownership, mode, and modification
//!   time, and then the attributes, if it created the directory; it reads the
//!   block past for one it adopted. Then it closes the directory.
//! - [`COPY_FILE`]: a regular file. Its name, metadata, its size, its data as
//!   the runs [`frame::receive_runs`] reads, and its attribute block follow. A
//!   hole in the source is a run of its own that carries no bytes, and the
//!   child leaves it a hole, so a sparse file costs the copy its data rather
//!   than its length.
//! - [`COPY_SYMLINK`]: a symbolic link. Its name, metadata, and target follow.
//!   The child applies the ownership and the modification time; the mode goes
//!   unused, since the kernel fixes a symlink's own at 0777.
//! - [`COPY_FIFO`]: a named pipe. Its name, metadata, and attribute block
//!   follow, and the child applies them through a descriptor for the pipe it
//!   created, opened without waiting for a peer that a copy has no reason to
//!   expect.
//! - [`COPY_LINK`]: a second or later name for a file already created. Its own
//!   name and the first name's path, relative to the destination root, follow.
//!   Metadata is the inode's and is already applied, so none is sent.
//! - [`COPY_OWN`]: an entry the root already holds, to be given an owner and a
//!   group. Its path from the destination root, the two ids, and the device and
//!   inode it must still be follow. Nothing is created. A provisioner that laid
//!   entries down as the calling user names here the owners only the map can
//!   give them: the base's owner, for each directory a layered build carried up
//!   into the upper, and the owner its package states, for an entry of one.
//! - [`COPY_END`]: the tree is finished.
//!
//! An attribute block is a count, then each extended attribute as its name and
//! its value, each led by its length: the name's in two bytes, held to
//! `XATTR_NAME_MAX`, the value's in four, held to `XATTR_SIZE_MAX`
//! ([`bounds`](super::bounds)). The child gives each to the entry through the
//! descriptor it holds, after the ownership and the mode, so a capability is
//! set after the `chown` that would clear it. What the block holds is the
//! parent's decision: the attributes the sandbox's root can set, each restated
//! for the map (see `provision::xattr`). A directory's comes when it is left,
//! once everything inside it is created, so a default access control list it
//! carries is not inherited by the entries the copy creates there.
//!
//! [`COPY_LINK`] and [`COPY_OWN`] are the frames that carry a path rather than
//! a single component. A hard link's two names may sit in different
//! directories and only the parent's walk knows where the first one was, and
//! an entry to own is named by where it sits in the root. Containment there
//! rests on two things:
//!
//! 1. The path's directory part is resolved from the destination root with
//!    `RESOLVE_IN_ROOT`, so whatever its components are — a merged-usr alias
//!    the walk adopted, an absolute link, something a concurrent writer put
//!    there — the resolution cannot leave the root.
//! 2. The final component is never traversed: a link is made without
//!    `AT_SYMLINK_FOLLOW`, and an entry to own is opened with `O_NOFOLLOW`.
//!
//! The child also refuses an absolute path and any component that is empty,
//! `.`, or `..`. None of those is anything the parent records, so a frame
//! naming one is a stream the child does not understand.
//!
//! A directory the root already has is resolved the same way when it is a
//! symbolic link: an alias such as `bin -> usr/bin` is followed from the root
//! with `RESOLVE_IN_ROOT`, and the walk lands through it. Every other step is
//! an `*at` call on a single component, relative to a directory the walk holds
//! open, and none follows a symbolic link at its leaf.
//!
//! The child reports its outcome on the gate rather than as a frame, since the
//! stream runs the other way and there is nothing to write a frame to: an
//! 8-byte record, the step it failed at and the errno, as the removal child's,
//! followed by the path from the root of the entry it failed on, where it
//! failed on one.

use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::net::{AddressFamily, RecvFlags, SocketFlags, SocketType};

use super::bounds::{DATA_BUF, LINK_BUF};
use super::channel::{self, Outgoing};
use super::frame;
use super::gate::ChildMap;
use super::postfork::copyin::copy_child;
use super::postfork::process::Forked;
use super::sys::{self, PidfdFork};
use crate::idmap::IdMapError;
use crate::wire::wire_enum;

/// Frame tag: enter a directory.
pub(crate) const COPY_DIR: u8 = 1;
/// Frame tag: the current directory is finished, followed by its attribute
/// block.
pub(crate) const COPY_LEAVE: u8 = 2;
/// Frame tag: a regular file, followed by its data and its attribute block.
pub(crate) const COPY_FILE: u8 = 3;
/// Frame tag: a symbolic link, followed by its target.
pub(crate) const COPY_SYMLINK: u8 = 4;
/// Frame tag: the tree is finished.
pub(crate) const COPY_END: u8 = 5;
/// Frame tag: a named pipe, followed by its attribute block.
pub(crate) const COPY_FIFO: u8 = 6;
/// Frame tag: another name for a file already created, followed by the first
/// name's path relative to the destination root.
pub(crate) const COPY_LINK: u8 = 7;
/// Frame tag: an entry the root already holds, followed by its path relative to
/// the destination root, the uid and gid to give it, and the device and inode
/// it must still be. See the copy child's `own_at`.
pub(crate) const COPY_OWN: u8 = 8;

wire_enum! {
    /// What the copy child was doing when a syscall failed.
    ///
    /// The explicit discriminants are the outcome record's wire encoding, which
    /// both ends of a single build write and read. They are not a stable
    /// protocol and they are not declaration order: a step added in a later
    /// release takes the next free value rather than renumbering the ones it
    /// was declared among.
    pub(crate) enum CopyStep {
        map {
            ResetSignals = 1 => "resetting the copy process's signal dispositions",
            SweepFds = 2 => "closing the copy process's inherited descriptors",
            Unshare = 3 => "unsharing the copy process's user namespace",
            DenySetgroups = 4 => "denying setgroups in the copy process's user namespace",
            WriteGidMap = 19 => "writing the copy process's gid map",
            WriteUidMap = 20 => "writing the copy process's uid map",
            AwaitMap = 5 => "waiting for the identity map to be applied",
        }
        /// Forking the copy process or speaking to it. Reported by the caller
        /// alone: the child has no channel to report it on.
        Spawn = 0 => "forking the copy process",
        /// The destination rootfs could not be opened.
        OpenRoot = 6 => "opening the destination rootfs",
        /// A frame could not be read from the parent.
        ReadFrame = 7 => "reading the tree to copy",
        /// A directory could not be created.
        Mkdir = 8 => "creating a directory",
        /// A directory could not be opened after creation.
        OpenDir = 9 => "opening a directory just created",
        /// A file could not be created.
        Create = 10 => "creating a file",
        /// A file's data could not be written.
        Write = 11 => "writing a file's contents",
        /// A symbolic link could not be created.
        Symlink = 12 => "creating a symbolic link",
        /// A named pipe could not be created.
        Fifo = 17 => "creating a named pipe",
        /// A second name for an already-created file could not be linked.
        Link = 18 => "linking a second name onto a file already copied",
        /// An entry's ownership could not be applied.
        Chown = 16 => "setting an entry's ownership, which an id the identity map cannot express refuses",
        /// An entry's mode or modification time could not be applied.
        Metadata = 13 => "applying an entry's mode or modification time",
        /// The tree is deeper than the copy descends.
        TooDeep = 14 => "descending into the source tree",
        /// A frame named something that is not a single path component.
        BadName = 15 => "reading an entry's name",
        /// An entry the root already holds could not be reached to be given
        /// its owner.
        Own = 21 => "opening an entry the root already holds, to give it its owner",
        /// An extended attribute could not be given to an entry the copy
        /// created.
        Xattr = 22 => "giving an entry an extended attribute, which the destination's filesystem may not hold",
        /// A directory the root already holds at a directory's name, or the
        /// directory an alias there leads to, could not be opened to be
        /// entered.
        AdoptDir = 23 => "opening a directory the root already holds",
        /// What holds a directory's name, and is neither a directory nor an
        /// alias of one, could not be removed to make way for it.
        Unlink = 24 => "removing an entry in the way of a directory",
    }
}

/// Why a copy failed.
#[derive(Debug)]
pub(crate) enum CopyFailure {
    /// A step failed with an OS error.
    Step {
        /// What the copy was doing.
        step: CopyStep,
        /// The raw OS error.
        errno: i32,
        /// The path, from the destination root, of the entry the copy was
        /// writing, or empty where it was writing none.
        entry: Vec<u8>,
    },
    /// The identity map could not be applied by the delegate.
    Map(IdMapError),
    /// The child's outcome record named no step this build carries, so the
    /// record is malformed.
    Malformed,
}

/// The started copy child: the frame stream to write, and the gate its outcome
/// arrives on.
pub(crate) struct CopyChild {
    /// The child process.
    child: Forked,
    /// The write end of the frame stream.
    stream: OwnedFd,
    /// The caller's end of the control socket.
    gate: OwnedFd,
}

impl CopyChild {
    /// The frame stream to write the tree to, which breaks once the child is
    /// gone.
    pub(crate) fn stream(&self) -> Outgoing<'_> {
        Outgoing {
            stream: self.stream.as_fd(),
            child: &self.child,
        }
    }

    /// Closes the frame stream, which is what tells the child the tree is over,
    /// then reads the child's outcome and reaps it.
    ///
    /// Called once, after the last frame. The stream must close before the
    /// outcome is read: the child is reading frames until end of input, so a
    /// held-open stream would deadlock both sides.
    pub(crate) fn finish(self) -> Result<(), CopyFailure> {
        let CopyChild {
            child,
            stream,
            gate,
        } = self;
        drop(stream);

        let read = match channel::receive(gate.as_fd(), &child, |gate| {
            receive_outcome(gate, RecvFlags::empty())
        }) {
            Ok(read) => read.flatten(),
            Err(errno) => {
                let _ = child.reap();
                return Err(CopyFailure::Step {
                    step: CopyStep::Spawn,
                    errno: errno.raw_os_error(),
                    entry: Vec::new(),
                });
            }
        };
        let outcome = child.reap();
        let Some((record, entry)) = read else {
            // The child died without reporting, or reported something that is
            // not a record. Its exit status is all there is to go on either
            // way: a clean exit here would mean it finished the tree and lost
            // only the record, which is not something to claim. The length is
            // checked rather than only the end of input because this is a
            // seqpacket — a short message is delivered whole and would
            // otherwise decode against the zero-filled rest of the buffer as a
            // step this child never reached, with errno 0. The gate's other two
            // readers hold the same line.
            let _ = outcome;
            return Err(CopyFailure::Step {
                step: CopyStep::Spawn,
                errno: Errno::PIPE.raw_os_error(),
                entry: Vec::new(),
            });
        };
        decode_record(record, entry)
    }

    /// Kills and reaps the child, for a parent abandoning the copy part-way,
    /// handing back the outcome the child had already reported.
    ///
    /// A parent abandons for one of two disjoint reasons, and the useful
    /// diagnostic differs between them. When a frame write failed, the child is
    /// already gone — a write fails only once the child has closed the stream
    /// or has exited, and it reports before it does either — so the record
    /// names the step that actually failed where the parent's own `EPIPE` names
    /// nothing. When the parent's walk failed on its own terms, the child is
    /// alive and mid-tree with nothing to report, and the parent's error is the
    /// whole story.
    ///
    /// The read below tells them apart without waiting on either.
    pub(crate) fn abandon(self) -> Option<CopyFailure> {
        let CopyChild {
            child,
            stream,
            gate,
        } = self;
        let reported = reported_outcome(gate.as_fd());
        child.kill();
        drop(stream);
        drop(gate);
        let _ = child.reap();
        reported
    }
}

/// Takes an outcome record the child has already sent, without waiting for one.
///
/// `MSG_DONTWAIT` rather than a blocking read, because neither a record nor an
/// end of input is guaranteed to arrive: a child killed part-way through the
/// tree may never report, and a sibling process this caller forked concurrently
/// holds its own copy of the child's gate end — a fork copies the whole
/// descriptor table — so even a dead child's end-of-file can be held off
/// indefinitely.
///
/// A record that decodes to success cannot arise here: the child writes one only
/// after a `COPY_END` frame, which a parent that is abandoning the copy never
/// sent. It is reported as no outcome rather than treated as a case of its own.
fn reported_outcome(gate: BorrowedFd<'_>) -> Option<CopyFailure> {
    // `EAGAIN`: nothing is queued, so the child has reported nothing.
    let (record, entry) = receive_outcome(gate, RecvFlags::DONTWAIT).ok()??;
    decode_record(record, entry).err()
}

/// The most bytes an outcome message takes: the record, and the path of the
/// entry it names, which the copy child's `Trail` bounds.
pub(super) const OUTCOME_MAX: usize = frame::RECORD_LEN + LINK_BUF;

/// An outcome message as received: the record, and the path of the entry it
/// names, empty where it names none.
type Outcome = ([u8; frame::RECORD_LEN], Vec<u8>);

/// Receives the child's outcome message, retrying `EINTR`: its record, and the
/// path of the entry it names, empty where it names none.
///
/// The message is the record alone, as [`frame::read_record`] reads one,
/// unless the copy failed on an entry, whose path follows it. One read is one
/// message on a seqpacket, so `None` is a message shorter than a record, end of
/// input included: what a child that exited without reporting leaves behind.
fn receive_outcome(gate: BorrowedFd<'_>, flags: RecvFlags) -> Result<Option<Outcome>, Errno> {
    let mut message = [0u8; OUTCOME_MAX];
    let (received, _) = frame::retry_on_intr!(rustix::net::recv(gate, &mut message[..], flags))?;
    let Some((record, entry)) = message[..received].split_first_chunk() else {
        return Ok(None);
    };
    Ok(Some((*record, entry.to_vec())))
}

/// Reads the child's outcome record: the copy finished, or the step that
/// failed and its errno, met on `entry` where that is not empty.
fn decode_record(record: [u8; frame::RECORD_LEN], entry: Vec<u8>) -> Result<(), CopyFailure> {
    let (wire, errno) = frame::decode_record(record);
    if wire == frame::RECORD_DONE {
        return Ok(());
    }
    let Some(step) = CopyStep::from_wire(wire) else {
        return Err(CopyFailure::Malformed);
    };
    Err(CopyFailure::Step { step, errno, entry })
}

/// Forks the copy child into `map` and returns the handle to stream a tree to.
///
/// `rootfs` is the destination, which must already exist. The child holds it
/// open as a directory and creates every entry beneath it relative to that
/// descriptor.
pub(crate) fn start_copy_in(rootfs: &CStr, map: ChildMap<'_>) -> Result<CopyChild, CopyFailure> {
    let spawn_failure = |errno: Errno| CopyFailure::Step {
        step: CopyStep::Spawn,
        errno: errno.raw_os_error(),
        entry: Vec::new(),
    };

    // A stream socket rather than a pipe: the caller writes it, and a write to
    // a pipe whose reader has died raises `SIGPIPE`, which a caller may take at
    // its default action. `frame::write_full` sends on a socket without it.
    let (stream_read, stream_write) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(spawn_failure)?;
    // One seqpacket pair carries the control conversation: ready out and go back
    // for a delegated map, then the outcome record either way. Unlike the
    // export's gate this is always created, since the outcome has nowhere else
    // to go — the stream runs the other way.
    let (gate_caller, gate_child) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(spawn_failure)?;

    // What the child reads the stream through, allocated here because the child
    // cannot allocate, and zeroed, so this caller never touches its pages.
    let mut frames = vec![0u8; DATA_BUF];

    // SAFETY: the child branch runs `copy_child`, which performs raw rustix
    // syscalls over the frozen paths and descriptors — no allocation, no
    // locking, no panic — and never returns: every path ends in `exit_group`.
    match unsafe { sys::fork_with_pidfd() } {
        Err(errno) => Err(spawn_failure(errno)),
        Ok(PidfdFork::Child) => sys::in_child(|| {
            // The fork duplicated the caller's ends into this process. Closing
            // the write end of its own frame stream is what lets the child see
            // end of input when the parent is done; holding it would make the
            // read block forever. Closing an owned descriptor is a bare
            // `close`, which the post-fork discipline permits; everything else
            // the caller had open is closed by the sweep inside `copy_child`.
            drop(stream_write);
            drop(gate_caller);
            copy_child(
                stream_read.as_fd(),
                &mut frames,
                gate_child.as_fd(),
                rootfs,
                &map,
            )
        }),
        Ok(PidfdFork::ParentOf(child)) => {
            drop(stream_read);
            drop(gate_child);
            drop(frames);
            if let ChildMap::Delegated { mapper, map } = &map {
                // Anything but a released child leaves one blocked at the gate
                // in an unmapped namespace, having created nothing.
                if let Err(failure) =
                    super::gate::release(gate_caller.as_fd(), &child, *mapper, map)
                {
                    return Err(unreleased(failure));
                }
            }
            Ok(CopyChild {
                child,
                stream: stream_write,
                gate: gate_caller,
            })
        }
    }
}

/// The copy-in's failure where the map gate did not release its child.
fn unreleased(failure: super::gate::Unreleased) -> CopyFailure {
    match failure {
        // A record before ready is a failure the child hit on the way to the
        // gate — its sweep, or its unshare — and it names the step it reached.
        // Decoding it here is what keeps that diagnostic rather than reporting
        // a child that vanished.
        super::gate::Unreleased::EarlyRecord(record) => {
            // A success record before ready is not something a child sends; it
            // is a malformed conversation.
            decode_record(record, Vec::new())
                .err()
                .unwrap_or(CopyFailure::Malformed)
        }
        super::gate::Unreleased::ChildLost => CopyFailure::Step {
            step: CopyStep::Spawn,
            errno: Errno::PROTO.raw_os_error(),
            entry: Vec::new(),
        },
        super::gate::Unreleased::Io(errno) => CopyFailure::Step {
            step: CopyStep::Spawn,
            errno: errno.raw_os_error(),
            entry: Vec::new(),
        },
        super::gate::Unreleased::Map(err) => CopyFailure::Map(err),
    }
}

#[cfg(test)]
mod tests {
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
    fn copy_step_wire_round_trip() {
        for &step in CopyStep::ALL {
            assert_eq!(CopyStep::from_wire(step.wire()), Some(step));
            assert!(!step.describe().is_empty(), "{step:?} describes itself");
        }
    }

    #[test]
    fn copy_step_unknown_wire_value_is_rejected() {
        assert_eq!(CopyStep::from_wire(CopyStep::past_the_last()), None);
        assert_eq!(CopyStep::from_wire(frame::RECORD_DONE), None);
    }

    /// A copy child the map gate did not release fails by how the gate ended:
    /// at the step a record before ready names, at the wait for the map where
    /// the child or the gate is lost, and with the delegate's own error where
    /// it refused the map.
    #[test]
    fn a_child_the_gate_did_not_release_fails_by_how_the_gate_ended() {
        use super::super::gate::Unreleased;

        let early = |wire: u32, errno: i32| {
            unreleased(Unreleased::EarlyRecord(frame::encode_record(wire, errno)))
        };
        assert!(matches!(
            early(CopyStep::Unshare.wire(), Errno::PERM.raw_os_error()),
            CopyFailure::Step { step: CopyStep::Unshare, errno, entry }
                if errno == Errno::PERM.raw_os_error() && entry.is_empty()
        ));
        // A child sends no success record before ready, and a step this build
        // does not carry is no step.
        assert!(matches!(
            early(frame::RECORD_DONE, 0),
            CopyFailure::Malformed
        ));
        assert!(matches!(
            early(CopyStep::past_the_last(), Errno::PERM.raw_os_error()),
            CopyFailure::Malformed
        ));

        // Lost, the child is the spawn's, as the removal's is: the wait for
        // the map is the child's own step, which it reports itself.
        assert!(matches!(
            unreleased(Unreleased::ChildLost),
            CopyFailure::Step { step: CopyStep::Spawn, errno, entry }
                if errno == Errno::PROTO.raw_os_error() && entry.is_empty()
        ));
        assert!(matches!(
            unreleased(Unreleased::Io(Errno::CONNRESET)),
            CopyFailure::Step { step: CopyStep::Spawn, errno, entry }
                if errno == Errno::CONNRESET.raw_os_error() && entry.is_empty()
        ));
        assert!(matches!(
            unreleased(Unreleased::Map(IdMapError::unsatisfiable("refused"))),
            CopyFailure::Map(err) if err.to_string() == "refused"
        ));
    }

    /// A record naming no step at all is not read as a step: the success
    /// record decodes as success, and anything else as a malformed record.
    #[test]
    fn an_outcome_record_naming_no_step_is_malformed() {
        let record = |wire: u32| frame::encode_record(wire, 0);
        assert!(decode_record(record(frame::RECORD_DONE), Vec::new()).is_ok());
        assert!(matches!(
            decode_record(record(CopyStep::ALL.len() as u32), Vec::new()),
            Err(CopyFailure::Malformed),
        ));
    }

    /// A copy child killed before it reports ends the wait for its outcome,
    /// while another process holds its end of the gate.
    #[test]
    fn a_child_gone_without_a_word_is_a_failed_copy_while_a_sibling_holds_the_gate() {
        use super::channel::testing::{ends, gone};

        let (gate, held) = rustix::net::socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("the pair is made");
        let stream = gate.try_clone().expect("the gate is cloned");
        let finished = ends(move || {
            let child = CopyChild {
                child: gone(),
                stream,
                gate,
            };
            child.finish()
        });
        assert!(matches!(
            finished,
            Err(CopyFailure::Step { step: CopyStep::Spawn, errno, .. })
                if errno == Errno::PIPE.raw_os_error()
        ));
        drop(held);
    }
}
