//! What the stages' tests share: a root opened as the setup holds it, and a
//! mount profile run in a child of its own.

use std::cell::Cell;
use std::ffi::CStr;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};

use rustix::fs::{self, Mode, OFlags};
use rustix::mount::{self, MountPropagationFlags};
use rustix::net::{AddressFamily, SocketFlags, SocketType};
use rustix::thread;

use super::mount::Setattr;
use super::profile::{MountSlot, Profile, execute_op, last_led};
use super::userns::{HOST_PROCFS, MapDuty, enter_mapped_namespace};
use crate::mechanism::{MountAction, MountOp, sys};

/// Opens a directory the way the sandbox stage holds its new root.
pub(super) fn open_root(path: &std::path::Path) -> OwnedFd {
    fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .expect("the scratch directory opens")
}

/// A frozen op with nothing to create, performing `action`.
pub(super) fn op(action: MountAction) -> MountOp {
    MountOp {
        dirs: Vec::new(),
        create_file: None,
        action,
    }
}

/// Forks a child that enters a user and a mount namespace of its own,
/// executes the first of `ops` against `root`, waits while `between` runs
/// in this process, then executes the rest and answers with `check`'s
/// code. `procfs` names the op whose procfs a delegate would write through.
/// `check` and the ops run under the post-fork discipline.
pub(super) fn run_profile(
    root: &CStr,
    ops: &[MountOp],
    procfs: Option<usize>,
    between: impl FnOnce(),
    check: impl FnOnce(&Profile<'_>) -> i32,
) -> Option<i32> {
    let (uid_line, gid_line) = crate::idmap::single_identity_lines();
    let slots: Vec<MountSlot> = ops.iter().map(|_| MountSlot::default()).collect();
    let null = fs::open(c"/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
        .expect("/dev/null opens");
    let (parent_end, child_end) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .expect("the socket pair is created");
    // SAFETY: the child makes raw syscalls only, over data allocated
    // before the fork, and ends in `exit_group`.
    match unsafe { sys::fork_with_pidfd() }.expect("the fork succeeds") {
        sys::PidfdFork::Child => {
            let duty = MapDuty::Write {
                procfs: HOST_PROCFS,
                uid_line: &uid_line,
                gid_line: &gid_line,
            };
            let keep = [child_end.as_raw_fd(), null.as_raw_fd()];
            if enter_mapped_namespace(&keep, thread::UnshareFlags::NEWNS, duty, None).is_err()
                || mount::mount_change(
                    c"/",
                    MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
                )
                .is_err()
            {
                sys::exit_group(100)
            }
            let Ok(root) = fs::open(
                root,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            ) else {
                sys::exit_group(101)
            };
            let profile = Profile {
                root: root.as_fd(),
                ops,
                slots: &slots,
                procfs,
                setattr: Setattr::of_running_kernel(),
                last_led: last_led(ops),
                led_into_procfs: Cell::new(false),
            };
            if execute_op(&profile, 0, null.as_fd()).is_err() {
                sys::exit_group(102)
            }
            let mut byte = [0u8; 1];
            if rustix::io::write(&child_end, b"1").is_err()
                || rustix::io::read(&child_end, &mut byte).is_err()
            {
                sys::exit_group(103)
            }
            for index in 1..ops.len() {
                if execute_op(&profile, index, null.as_fd()).is_err() {
                    sys::exit_group(104)
                }
            }
            sys::exit_group(check(&profile))
        }
        sys::PidfdFork::ParentOf(child) => {
            drop(child_end);
            let mut byte = [0u8; 1];
            let ready = rustix::io::read(&parent_end, &mut byte);
            if ready == Ok(1) {
                between();
                let _ = rustix::io::write(&parent_end, b"1");
            }
            child.reap().expect("the child is collected")
        }
    }
}

/// The bytes a file holds, up to 16, or `None` where it cannot be read.
/// Post-fork safe.
pub(super) fn contents(path: &CStr) -> Option<([u8; 16], usize)> {
    let file = fs::open(path, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).ok()?;
    let mut buf = [0u8; 16];
    let len = rustix::io::read(&file, &mut buf).ok()?;
    Some((buf, len))
}

/// A path as a C string.
pub(super) fn c_path(path: &std::path::Path) -> std::ffi::CString {
    std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("the path holds no NUL")
}
