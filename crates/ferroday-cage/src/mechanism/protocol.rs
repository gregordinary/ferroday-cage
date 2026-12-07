//! The launch protocol: what travels on the channels between the caller and
//! the processes forked for a launch, which the [mechanism's](super)
//! documentation describes.
//!
//! - The status pipe carries one record of [`STATUS_RECORD_LEN`] bytes, the
//!   command's outcome and what it used ([`encode_status`],
//!   [`decode_status`]).
//! - The report pipe carries the setup's account of itself as tagged records,
//!   which the stages write ([`report`], [`report_created`], [`report_held`])
//!   and [`read_report`] reads up to the one that settles the launch.
//! - The control socket carries the caller's requests to the supervisor, each
//!   opening with one of three bytes.
//! - The terminal and listener channels, the proceed pipe and the map gate
//!   each carry single bytes, whose values are stated here.
//!
//! Every multi-byte field is little-endian, and every record is shorter than
//! `PIPE_BUF`, so the one write that carries it is atomic.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use rustix::fs;
use rustix::io::Errno;

use super::diagnose::wait_syscall_error;
use super::{frame, sys};
use crate::error::{Error, SetupStep};
use crate::status::{ExitStatus, ResourceUsage};

/// The wire encoding of the status record: the command exited with a code.
pub(crate) const STATUS_EXITED: u32 = 1;
/// The wire encoding of the status record: the command was terminated by a
/// signal.
pub(crate) const STATUS_SIGNALED: u32 = 2;
/// The wire encoding of the status record: the command was terminated by a
/// signal, and the kernel dumped its core.
pub(crate) const STATUS_DUMPED: u32 = 3;

/// The length of the status record the supervisor writes once it has collected
/// the command's exit, little-endian throughout:
///
/// | Bytes | Field |
/// | --- | --- |
/// | 0..4 | The kind, [`STATUS_EXITED`], [`STATUS_SIGNALED`], or [`STATUS_DUMPED`] |
/// | 4..8 | The exit code, or the signal number |
/// | 8..12 | 1 when the three fields below hold what `getrusage` reported, 0 when it failed |
/// | 12..20 | User processor time, in microseconds |
/// | 20..28 | System processor time, in microseconds |
/// | 28..36 | The peak resident set size, in kibibytes |
///
/// Short of `PIPE_BUF`, so the one write that carries it is atomic.
pub(crate) const STATUS_RECORD_LEN: usize = 36;

/// Encodes the status record [`STATUS_RECORD_LEN`] lays out.
///
/// Copies and integer arithmetic only, since the supervisor calls it after a
/// fork.
pub(crate) fn encode_status(
    kind: u32,
    value: i32,
    usage: Option<&sys::Rusage>,
) -> [u8; STATUS_RECORD_LEN] {
    let mut record = [0u8; STATUS_RECORD_LEN];
    record[0..4].copy_from_slice(&kind.to_le_bytes());
    record[4..8].copy_from_slice(&value.to_le_bytes());
    if let Some(usage) = usage {
        let rss = u64::try_from(usage.maxrss).unwrap_or(0);
        record[8..12].copy_from_slice(&1u32.to_le_bytes());
        record[12..20].copy_from_slice(&usage.utime.micros().to_le_bytes());
        record[20..28].copy_from_slice(&usage.stime.micros().to_le_bytes());
        record[28..36].copy_from_slice(&rss.to_le_bytes());
    }
    record
}

/// Decodes the status record [`encode_status`] writes, into the command's exit
/// status and, where the supervisor could read it, what the command used.
///
/// `None` for a kind, a usage flag, or an exit code wider than eight bits that
/// this build never writes, which is a defect in this library: the reader
/// reports it as a broken protocol rather than panicking, the same posture the
/// report decoder takes.
pub(crate) fn decode_status(
    record: [u8; STATUS_RECORD_LEN],
) -> Option<(ExitStatus, Option<ResourceUsage>)> {
    let word = |at: usize| u32::from_le_bytes(record[at..at + 4].try_into().expect("four bytes"));
    let wide = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().expect("eight bytes"));
    let value = word(4) as i32;
    let status = match word(0) {
        // `WEXITSTATUS` is eight bits wide, so a wider code is a defect too.
        STATUS_EXITED => ExitStatus::exited(u8::try_from(value).ok()?),
        STATUS_SIGNALED => ExitStatus::signaled(value),
        STATUS_DUMPED => ExitStatus::signaled_with_core_dump(value),
        _ => return None,
    };
    let usage = match word(8) {
        0 => None,
        1 => Some(ResourceUsage::of_processes(
            Duration::from_micros(wide(12)),
            Duration::from_micros(wide(20)),
            wide(28).saturating_mul(1024),
        )),
        _ => return None,
    };
    Some((status, usage))
}

/// The tag of a report record saying the setup created a file-bind target:
/// the mount op's index, then the created file's inode number as a
/// little-endian `u64`.
///
/// Above every step's wire value, which [`wire_enum`](crate::wire::wire_enum)
/// numbers from zero upward and so never reaches it, as
/// [`frame::RECORD_DONE`] is for the helper children's records.
pub(super) const REPORT_CREATED: u32 = u32::MAX;
/// The tag of a report record saying a gated command is at its gate, with
/// every setup step behind it. The tag is the whole record.
pub(super) const REPORT_HELD: u32 = u32::MAX - 1;
/// The length of a report record's tag, which opens every record.
const REPORT_TAG_LEN: usize = 4;
/// The length of a created-target record: the tag, the op index, and the inode
/// number.
pub(super) const REPORT_CREATED_LEN: usize = 16;
/// The length of a failure record: the step's wire value as the tag, the
/// errno, and the detail index.
pub(super) const REPORT_FAILURE_LEN: usize = 12;

/// Writes the failure record: the step discriminant, the errno, and the detail
/// index, all little-endian. Smaller than `PIPE_BUF`, the write is atomic. If it
/// fails the caller is gone and there is no one to report to.
pub(super) fn report(fd: BorrowedFd<'_>, step: SetupStep, errno: Errno, detail: u32) {
    let mut record = [0u8; REPORT_FAILURE_LEN];
    record[0..4].copy_from_slice(&(step as u32).to_le_bytes());
    record[4..8].copy_from_slice(&errno.raw_os_error().to_le_bytes());
    record[8..12].copy_from_slice(&detail.to_le_bytes());
    let _ = rustix::io::write(fd, &record);
}

/// Writes the created-target record for the `op`th mount op's file: the tag,
/// the op index, and the file's inode number, all little-endian. Smaller than
/// `PIPE_BUF`, the write is atomic. If it fails the caller is gone, and the file
/// stays in the root for want of anyone to remove it.
pub(super) fn report_created(fd: BorrowedFd<'_>, op: usize, file: &fs::Stat) {
    let mut record = [0u8; REPORT_CREATED_LEN];
    record[0..4].copy_from_slice(&REPORT_CREATED.to_le_bytes());
    record[4..8].copy_from_slice(&u32::try_from(op).unwrap_or(u32::MAX).to_le_bytes());
    record[8..16].copy_from_slice(&file.st_ino.to_le_bytes());
    let _ = rustix::io::write(fd, &record);
}

/// Writes the held record: the command is at its gate, with every setup step
/// behind it. If the write fails the caller is gone, and the gate's read reports
/// that next.
pub(super) fn report_held(fd: BorrowedFd<'_>) {
    let _ = rustix::io::write(fd, &REPORT_HELD.to_le_bytes());
}

/// A file-bind target the setup created in the root, as it reported it.
///
/// The inode number is the file's, taken through the descriptor the exclusive
/// create returned, so it names the file this launch made and not one that
/// took its name later. The caller side removes a target only while the name
/// still holds that inode.
///
/// The inode number is the whole of the identity, without the device, because
/// an overlay root reports its own device for every file in it. The number of
/// a file in the upper is the upper's own, whichever filesystems the layers
/// are on, so it is the one the caller side sees there too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CreatedTarget {
    /// The index of the mount op whose
    /// [`create_file`](crate::mechanism::MountOp::create_file) it is.
    pub(crate) op: usize,
    /// The created file's inode number.
    pub(crate) ino: u64,
}

/// What the report pipe has said when its reader stops.
pub(super) enum Report {
    /// End of input with no failure: every process that held a write end
    /// replaced its image or exited without reporting one, so the command is
    /// running.
    ExecSucceeded,
    /// A gated command is at its gate, with every setup step behind it.
    Held,
    /// A stage reported a failed setup step and exited. `detail` is the
    /// 1-based index of the step's subject within its own list, or zero; see
    /// [`Labels`].
    ///
    /// [`Labels`]: crate::mechanism::diagnose::Labels
    SetupFailed {
        step: SetupStep,
        errno: i32,
        detail: u32,
    },
}

/// Reads the report pipe up to the next record that settles it, appending each
/// created target on the way to `created`.
///
/// The records are the setup's account of itself, in the order it acted: a
/// [`REPORT_CREATED`] record for each file-bind target it created, at most
/// `ops` of them, then a [`REPORT_HELD`] record where the launch is gated, or a
/// failure. Each is shorter than `PIPE_BUF`, so each arrives whole however the
/// writers interleave, and the tag opening it says how long it is.
///
/// A failure is the last thing the pipe carries, since the stage that reports
/// one exits, so the read continues to end of input after it and anything more
/// is a broken protocol. So is a record cut short, a tag this build never
/// writes, or more created targets than the plan has mount ops. Each is an
/// `EPROTO`, which the caller tears the launch down over rather than trusting
/// a report it cannot decode, and none is a panic.
pub(super) fn read_report(
    fd: &OwnedFd,
    created: &mut Vec<CreatedTarget>,
    ops: usize,
) -> Result<Report, Error> {
    let fd = fd.as_fd();
    let broken = || wait_syscall_error(Errno::PROTO);
    // Inside a record, end of input is a record cut short.
    let rest = |buf: &mut [u8]| match frame::read_full(fd, buf) {
        Ok(()) => Ok(()),
        Err(Errno::PIPE) => Err(broken()),
        Err(errno) => Err(wait_syscall_error(errno)),
    };
    let word = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().expect("slice length is 4"));
    let wide = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().expect("slice length is 8"));
    loop {
        // Between records, end of input is the ending the protocol defines.
        let mut tag = [0u8; REPORT_TAG_LEN];
        match frame::read_full_or_short(fd, &mut tag).map_err(wait_syscall_error)? {
            0 => return Ok(Report::ExecSucceeded),
            REPORT_TAG_LEN => {}
            _ => return Err(broken()),
        }
        match u32::from_le_bytes(tag) {
            REPORT_HELD => return Ok(Report::Held),
            REPORT_CREATED => {
                let mut body = [0u8; REPORT_CREATED_LEN - REPORT_TAG_LEN];
                rest(&mut body)?;
                if created.len() >= ops {
                    return Err(broken());
                }
                created.push(CreatedTarget {
                    op: word(&body[0..4]) as usize,
                    ino: wide(&body[4..12]),
                });
            }
            wire => {
                // A step this build never writes is a defect, but the reader
                // still must not panic.
                let step = SetupStep::from_wire(wire).ok_or_else(broken)?;
                let mut body = [0u8; REPORT_FAILURE_LEN - REPORT_TAG_LEN];
                rest(&mut body)?;
                let mut beyond = [0u8; 1];
                if frame::read_full_or_short(fd, &mut beyond).map_err(wait_syscall_error)? != 0 {
                    return Err(broken());
                }
                return Ok(Report::SetupFailed {
                    step,
                    errno: word(&body[0..4]) as i32,
                    detail: word(&body[4..8]),
                });
            }
        }
    }
}

/// The control-socket request byte for graceful termination.
pub(crate) const CONTROL_TERMINATE: u8 = b'T';

/// The control-socket request byte that delivers a signal to the command, the
/// signal's number the request's second byte.
pub(crate) const CONTROL_SIGNAL: u8 = b'S';

/// The control-socket request byte that ends the sandbox, as a hangup does
/// under [`stop_with_caller`](crate::CageBuilder::stop_with_caller).
///
/// The caller sends it where it holds the control socket but not the
/// supervisor's pidfd, which is the one other way to end a launch: a launch
/// whose pidfd did not arrive; see `mechanism::launch::end_unreceived`.
pub(super) const CONTROL_END: u8 = b'E';

/// The payload byte the primary rides on over the terminal channel. Its value
/// is immaterial; a message of one byte with a descriptor is the primary, and
/// anything else is a broken protocol.
pub(super) const TERMINAL_BYTE: u8 = b'P';

/// The payload byte a seccomp filter's listener rides on over the listener
/// channel, on the terms [`TERMINAL_BYTE`] states for its own.
#[cfg(feature = "hardening")]
pub(super) const LISTENER_BYTE: u8 = b'L';

/// The go byte written to the proceed pipe to release a gated command. Its
/// value is immaterial; the child treats any byte as the signal to proceed.
pub(super) const PROCEED_BYTE: u8 = b'G';

/// The ready byte a stage sends on its map gate once it has unshared and is
/// blocked waiting for the identity map. Every child that waits for a
/// delegated map sends it: stage A, the command stage at its nested entry, the
/// export child, the copy-in child, and the removal child.
pub(super) const MAP_READY_BYTE: u8 = b'R';

/// The go byte the delegate sends on the map gate once the identity map is
/// established — the caller for a launch's own namespace, and the process that
/// forked the command for its nested one. The waiting side treats any byte as
/// the signal.
pub(super) const MAP_GO_BYTE: u8 = b'M';

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a status record carrying no usage.
    fn record(kind: u32, value: i32) -> [u8; STATUS_RECORD_LEN] {
        encode_status(kind, value, None)
    }

    #[test]
    fn a_status_record_decodes_both_kinds() {
        let (exited, usage) =
            decode_status(record(STATUS_EXITED, 42)).expect("a written kind decodes");
        assert_eq!(exited.code(), Some(42));
        assert_eq!(exited.signal(), None);
        assert_eq!(usage, None);

        let (signaled, _) =
            decode_status(record(STATUS_SIGNALED, 9)).expect("a written kind decodes");
        assert_eq!(signaled.code(), None);
        assert_eq!(signaled.signal(), Some(9));
    }

    #[test]
    fn a_status_record_carries_the_usage_through() {
        let usage = sys::children_usage().expect("the usage is read");
        let (status, decoded) = decode_status(encode_status(STATUS_EXITED, 0, Some(&usage)))
            .expect("a written record decodes");
        assert!(status.success());
        let decoded = decoded.expect("the usage was written");
        assert_eq!(
            decoded.user_time,
            Some(Duration::from_micros(usage.utime.micros()))
        );
        assert_eq!(
            decoded.system_time,
            Some(Duration::from_micros(usage.stime.micros()))
        );
        assert_eq!(
            decoded.peak_rss_bytes,
            Some(u64::try_from(usage.maxrss).expect("a size is not negative") * 1024)
        );
    }

    #[test]
    fn an_exit_code_no_wait_status_holds_decodes_to_nothing() {
        assert_eq!(
            decode_status(record(STATUS_EXITED, 255)).map(|(status, _)| status.code()),
            Some(Some(255)),
        );
        assert!(decode_status(record(STATUS_EXITED, 256)).is_none());
        assert!(decode_status(record(STATUS_EXITED, -1)).is_none());
    }

    #[test]
    fn an_unknown_usage_flag_decodes_to_nothing() {
        let mut written = record(STATUS_EXITED, 0);
        written[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert!(decode_status(written).is_none());
    }

    #[test]
    fn an_unknown_status_kind_decodes_to_nothing() {
        // The reader turns this into EPROTO rather than panicking: a kind this
        // build never writes is a defect, and a defect must not unwind through
        // the wait.
        assert!(decode_status(record(0, 0)).is_none());
        assert!(decode_status(record(99, 0)).is_none());
    }
}
