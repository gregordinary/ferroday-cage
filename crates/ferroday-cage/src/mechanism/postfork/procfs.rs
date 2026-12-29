//! The procfs probe's post-fork half: the child that enters the namespaces
//! and the grandchild that mounts.

use std::os::fd::AsFd;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::mount::{self, MountPropagationFlags};
use rustix::thread::UnshareFlags;

use super::child::{HOST_PROCFS, MapDuty, attach, enter_mapped_namespace, fresh_mount};
use super::sys;
use crate::mechanism::probe::{EXIT_ALLOWED, EXIT_INCONCLUSIVE, EXIT_REFUSED};
use crate::mechanism::procfs::FRESH_PROCFS;

/// The probe child: unshares the three namespaces, maps itself, and forks the
/// grandchild that tries the mount, answering with the grandchild's code.
///
/// Runs under the post-fork constraints of
/// [`child`](crate::mechanism::postfork::child).
pub(in crate::mechanism) fn probe_child(uid_line: &[u8], gid_line: &[u8]) -> i32 {
    // A procfs belongs to the PID namespace of the process that mounts it, and
    // mounting one takes `CAP_SYS_ADMIN` over that namespace's owner. Only a
    // PID namespace this user namespace owns grants it, so the mount is made by
    // a process inside one, which `unshare` gives the next child alone. The
    // probe keeps no descriptor.
    let duty = MapDuty::Write {
        procfs: HOST_PROCFS,
        uid_line,
        gid_line,
    };
    let also = UnshareFlags::NEWNS | UnshareFlags::NEWPID;
    if enter_mapped_namespace(&[], also, duty, None).is_err() {
        return EXIT_INCONCLUSIVE;
    }
    // SAFETY: `mount_in_namespace` keeps the same discipline as this child.
    match unsafe { sys::probe(mount_in_namespace) } {
        Ok(Some(code)) => code,
        Ok(None) | Err(_) => EXIT_INCONCLUSIVE,
    }
}

/// The grandchild, the new PID namespace's first process: privatizes its mount
/// tree and mounts a procfs over `/proc`.
///
/// `/proc` is a target the probe's caller already has, and in this private
/// mount namespace a procfs stacked on it changes nothing outside. The kernel
/// weighs every procfs the namespace holds rather than the one under the
/// target, so the target does not decide the answer: `fsmount` gives it, and
/// the attach that follows is the launch's own next step.
fn mount_in_namespace() -> i32 {
    if mount::mount_change(
        c"/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .is_err()
    {
        return EXIT_INCONCLUSIVE;
    }
    // A target the caller lacks says nothing about the rule.
    let Ok(target) = rustix::fs::open(
        c"/proc",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return EXIT_INCONCLUSIVE;
    };
    match fresh_mount(&FRESH_PROCFS).and_then(|procfs| attach(procfs.as_fd(), target.as_fd())) {
        Ok(()) => EXIT_ALLOWED,
        // A kernel without the mount API says nothing about the rule either.
        Err(Errno::NOSYS) => EXIT_INCONCLUSIVE,
        Err(_) => EXIT_REFUSED,
    }
}
