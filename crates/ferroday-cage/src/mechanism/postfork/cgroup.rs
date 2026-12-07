//! The cgroup probe's post-fork half: the child that makes the launch
//! stage's write.

use std::os::fd::{AsRawFd, BorrowedFd};

use super::sys;
use crate::mechanism::cgroup::{EXIT_JOINED, EXIT_SETUP_FAILED};

/// The probe child: the launch stage's write, answered as an exit code, the
/// errno where the kernel refused it. Every errno fits in the code's eight
/// bits.
///
/// Runs under the post-fork constraints of
/// [`child`](crate::mechanism::postfork::child).
pub(in crate::mechanism) fn join_child(procs: BorrowedFd<'_>) -> i32 {
    // A handler of the caller's must not run in this copy of it.
    if crate::mechanism::postfork::child::reset_signals(&sys::SigSet::empty()).is_err() {
        return EXIT_SETUP_FAILED;
    }
    // The caller's descriptors are closed for every forked child's reason,
    // which `sweep_fds_keeping` states; the probe needs only the cgroup's.
    if crate::mechanism::postfork::child::sweep_fds_keeping(&[procs.as_raw_fd()]).is_err() {
        return EXIT_SETUP_FAILED;
    }
    match rustix::io::write(procs, b"0") {
        Ok(_) => EXIT_JOINED,
        Err(errno) => errno.raw_os_error(),
    }
}
