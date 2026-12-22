//! The records the forked processes write: the supervisor's status record
//! and the stages' reports, each one write of a buffer on the stack.

use std::os::fd::BorrowedFd;

use rustix::fs;
use rustix::io::Errno;

use super::sys;
use crate::error::SetupStep;
use crate::mechanism::protocol::{
    PIPES_LEN, REPORT_CREATED, REPORT_CREATED_LEN, REPORT_FAILURE_LEN, REPORT_HELD,
    STATUS_RECORD_LEN,
};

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

/// Writes the failure record: the step discriminant, the errno, and the detail
/// index, all little-endian. Smaller than `PIPE_BUF`, the write is atomic. If it
/// fails the caller is gone and there is no one to report to.
pub(in crate::mechanism) fn report(fd: BorrowedFd<'_>, step: SetupStep, errno: Errno, detail: u32) {
    let mut record = [0u8; REPORT_FAILURE_LEN];
    record[0..4].copy_from_slice(&(step as u32).to_le_bytes());
    record[4..8].copy_from_slice(&errno.raw_os_error().to_le_bytes());
    record[8..12].copy_from_slice(&detail.to_le_bytes());
    let _ = rustix::io::write(fd, &record);
}

/// The message that says the launch stage hands over no pipes, and why:
/// `step`'s wire value, or zero where there is none, and the errno, which is
/// never zero. [`PIPES_LEN`] describes it.
pub(in crate::mechanism) fn encode_pipes_failure(
    step: Option<SetupStep>,
    errno: Errno,
) -> [u8; PIPES_LEN] {
    let mut record = [0u8; PIPES_LEN];
    let wire = step.map_or(0, |step| step as u32);
    record[0..4].copy_from_slice(&wire.to_le_bytes());
    record[4..8].copy_from_slice(&errno.raw_os_error().to_le_bytes());
    record
}

/// Writes the created-target record for the `op`th mount op's file: the tag,
/// the op index, and the file's inode number, all little-endian. Smaller than
/// `PIPE_BUF`, the write is atomic. If it fails the caller is gone, and the file
/// stays in the root for want of anyone to remove it.
pub(in crate::mechanism) fn report_created(fd: BorrowedFd<'_>, op: usize, file: &fs::Stat) {
    let mut record = [0u8; REPORT_CREATED_LEN];
    record[0..4].copy_from_slice(&REPORT_CREATED.to_le_bytes());
    record[4..8].copy_from_slice(&u32::try_from(op).unwrap_or(u32::MAX).to_le_bytes());
    record[8..16].copy_from_slice(&file.st_ino.to_le_bytes());
    let _ = rustix::io::write(fd, &record);
}

/// Writes the held record: the command is at its gate, with every setup step
/// behind it. If the write fails the caller is gone, and the gate's read reports
/// that next.
pub(in crate::mechanism) fn report_held(fd: BorrowedFd<'_>) {
    let _ = rustix::io::write(fd, &REPORT_HELD.to_le_bytes());
}
