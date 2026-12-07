//! The session keyring of a launch's processes.
//!
//! No namespace a launch creates partitions the session keyring, so the launch
//! stage joins a fresh anonymous one in place of the caller's
//! ([`replace_session_keyring`]), and where the kernel refuses the join it
//! refuses the key syscalls to everything it forks instead, with a seccomp
//! filter. [`admit_filter_install`] sets what the kernel requires of that
//! install, and of the command's own filters, in a launch that creates no user
//! namespace.

use rustix::io::Errno;
#[cfg(feature = "hardening")]
use rustix::thread;
use syscalls::Sysno;

use super::super::sys;
use crate::mechanism::{LaunchPlan, seccomp};

/// `KEYCTL_JOIN_SESSION_KEYRING`: replace the session keyring, with a fresh
/// anonymous one when the name argument is null.
const KEYCTL_JOIN_SESSION_KEYRING: usize = 1;

/// Gives this process, and every process it forks, a session keyring of its
/// own in place of the one it inherited, or, where the kernel refuses that,
/// refuses them the key syscalls.
///
/// The session keyring is not partitioned by any namespace a launch creates.
/// A forked process inherits its parent's, and a process *possesses* every key
/// reachable from it, which is the one standing the default key permissions
/// grant reading and searching to. Left alone, a command in a fully isolated
/// sandbox could still read, through `keyctl`, every key the caller's login
/// session holds: a Kerberos ticket cache, an fscrypt or eCryptfs key, a secret
/// a desktop cached there. Joining a fresh anonymous keyring ends the
/// possession, and with it that reach.
///
/// What remains is what the kernel grants the key's owner, whom every sandbox
/// process is. A key whose permissions grant its owner *view* is still listed
/// in `/proc/keys`, description and all, much as the mount table stays
/// readable. One whose permissions grant its owner *read*, which the defaults
/// do not, stays readable by serial number. The user, user session, and
/// persistent keyrings belong to the user rather than the session: a sandbox's
/// user namespace gives it its own, while a restriction's command reaches the
/// caller's and can link them back in. The curated seccomp denylist, which
/// denies `keyctl`, closes what this does not.
///
/// # Where the join is refused
///
/// A kernel built without key support refuses the join with `ENOSYS`, and a
/// seccomp policy the launch runs under can refuse it too, with `EPERM` where
/// the policy was written to deny the call, as moby's default profile denies
/// `keyctl`. The inherited keyring then stays, and with it the possession of
/// every key it reaches. What else the policy refuses cannot be
/// read from the refusal: one can refuse the join and allow `KEYCTL_READ`, and
/// asking another operation answers for that operation alone. So nothing is
/// asked. Where the join is refused with either errno, this installs
/// [`seccomp::KEYRING_FILTER`], which refuses `add_key`, `request_key`, and
/// `keyctl` whole, before anything is forked. Every process of the sandbox
/// inherits it, so none reads, links, or searches a key through any
/// operation, whatever the policy allows.
///
/// The install needs what [`admit_filter_install`] sets. A filter that cannot
/// be installed fails the launch at this step, and so does a join refused with
/// any other errno.
/// `EDQUOT`, the calling user's key quota spent, is reported as
/// [`Error::KeyQuotaExhausted`](crate::Error::KeyQuotaExhausted).
///
/// Under the filter the sandbox still possesses the inherited keyring, and two
/// things follow from possession without a syscall. `/proc/keys` lists every
/// key it reaches whose permissions let a possessor view it, as the default
/// permissions do. And a kernel service that acts on the caller's keys on the
/// sandbox's behalf still finds them, as a network filesystem finds the
/// credentials it authenticates with. No syscall reaches a key's payload.
///
/// Post-fork safe: raw syscalls only, over a static program.
pub(super) fn replace_session_keyring(plan: &LaunchPlan) -> Result<(), Errno> {
    match join_anonymous_session_keyring() {
        Ok(()) => Ok(()),
        Err(Errno::PERM | Errno::NOSYS) => {
            admit_filter_install(plan)?;
            seccomp::install(seccomp::KEYRING_FILTER)
        }
        Err(errno) => Err(errno),
    }
}

/// Sets what the kernel requires of a seccomp filter's install that a launch
/// of `plan` holds nothing else for: no-new-privileges, where the launch
/// creates no user namespace.
///
/// The install needs no-new-privileges, or `CAP_SYS_ADMIN` in the calling
/// process's user namespace. A container's stages hold the capability, in the
/// user namespace each has entered or created, so the flag is left as the
/// launch would otherwise leave it: unset, unless a hardening control, a
/// run-as identity, or a presented identity sets it later. A restriction
/// creates no namespace, and always runs under no-new-privileges, which its
/// hardening sets before the exec; setting it earlier, before an install,
/// changes nothing the command sees. `LaunchPlan::sets_no_new_privileges`
/// states every place a launch sets it.
pub(super) fn admit_filter_install(plan: &LaunchPlan) -> Result<(), Errno> {
    match plan.confinement {
        crate::mechanism::Confinement::Container => Ok(()),
        #[cfg(feature = "hardening")]
        crate::mechanism::Confinement::Restriction => thread::set_no_new_privs(true),
    }
}

/// Joins a fresh anonymous session keyring, in place of the calling process's.
fn join_anonymous_session_keyring() -> Result<(), Errno> {
    // SAFETY: the operation takes a name pointer, and zero is the null name
    // the kernel reads as "anonymous", so no pointer is passed and none is
    // read.
    unsafe { syscalls::syscall!(Sysno::keyctl, KEYCTL_JOIN_SESSION_KEYRING, 0usize) }
        .map(|_| ())
        .map_err(sys::errno)
}
