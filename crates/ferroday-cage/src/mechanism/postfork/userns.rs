//! The user namespace probe's post-fork half: the child that creates a user
//! namespace as a launch's first stage does and uses the capabilities it holds
//! there.
//!
//! The entry itself is [`enter_mapped_namespace`], which every provisioning
//! child and every probe that needs a mapped user namespace shares; this is
//! the probe that asks whether the namespace it gives can be used.

use rustix::io::Errno;
use rustix::mount::{self, MountPropagationFlags};
use rustix::thread::UnshareFlags;

use super::child::{HOST_PROCFS, MapDuty, MapFailure, MapStep, enter_mapped_namespace};
use crate::mechanism::probe::{EXIT_ALLOWED, EXIT_INCONCLUSIVE, EXIT_REFUSED};

/// The probe child: unshares a user and a mount namespace, writes its
/// single-identity map, and makes its mount tree private, the steps a launch's
/// first stage takes before any other that needs a capability; answers whether
/// the kernel refused one of them.
///
/// Runs under the post-fork constraints of
/// [`child`](crate::mechanism::postfork::child).
pub(in crate::mechanism) fn probe_child(uid_line: &[u8], gid_line: &[u8]) -> i32 {
    let duty = MapDuty::Write {
        procfs: HOST_PROCFS,
        uid_line,
        gid_line,
    };
    match enter_mapped_namespace(&[], UnshareFlags::NEWNS, duty, None) {
        Ok(()) => {}
        Err(MapFailure::Step(
            MapStep::Unshare | MapStep::DenySetgroups | MapStep::WriteGidMap | MapStep::WriteUidMap,
            errno,
        )) if refused(errno) => return EXIT_REFUSED,
        // The signal reset and the descriptor sweep ask nothing of the
        // namespace, and a probe awaits no map.
        Err(_) => return EXIT_INCONCLUSIVE,
    }
    match mount::mount_change(
        c"/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    ) {
        Ok(()) => EXIT_ALLOWED,
        Err(errno) if refused(errno) => EXIT_REFUSED,
        Err(_) => EXIT_INCONCLUSIVE,
    }
}

/// Whether `errno` is a refusal: a capability the process lacks, or a policy's
/// answer, as a security module gives one.
fn refused(errno: Errno) -> bool {
    matches!(errno, Errno::PERM | Errno::ACCESS)
}
