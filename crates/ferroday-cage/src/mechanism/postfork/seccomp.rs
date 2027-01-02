//! The seccomp filter's install side: what a forked process runs to install a
//! filter, the command stage's check that a filter lets it hand its listener
//! over, and the probe children that find whether an install is possible at
//! all.

#[cfg(feature = "hardening")]
use std::os::fd::{FromRawFd, OwnedFd, RawFd};

use rustix::io::Errno;
use syscalls::Sysno;

use super::sys::errno;
use crate::mechanism::plan::SockFilter;
use crate::mechanism::seccomp::NetworkFilter;
#[cfg(feature = "hardening")]
use crate::mechanism::seccomp::RET_ACTION_FULL;
#[cfg(feature = "hardening")]
use crate::mechanism::seccomp::RET_LOG;
#[cfg(feature = "hardening")]
use crate::mechanism::seccomp::{RET_ALLOW, bpf, stmt};

/// `SECCOMP_SET_MODE_FILTER`: install a classic BPF filter.
const SECCOMP_SET_MODE_FILTER: usize = 1;

/// The kernel's `struct sock_fprog`: a filter program's length and pointer.
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

// The layout must match the kernel's, or the install would read a program
// length and a program address the caller never wrote. The size is stated
// against the pointer's own, since the padding between the two fields is the
// pointer's alignment: sixteen bytes on a 64-bit target, eight on a 32-bit
// one. The offsets pin the fields inside it, so a field added or widened
// fails the build even where the total happens to come out the same.
// The compiler evaluates the check, so it cannot panic after a fork.
#[expect(clippy::disallowed_macros)]
const _: () = {
    let pointer = size_of::<*const SockFilter>();
    assert!(size_of::<SockFprog>() == 2 * pointer);
    assert!(std::mem::offset_of!(SockFprog, len) == 0);
    assert!(std::mem::offset_of!(SockFprog, filter) == pointer);
};

/// Installs `program` on the calling thread, for it and every process it
/// starts.
///
/// The kernel accepts the install from a thread holding no-new-privileges, or
/// one holding `CAP_SYS_ADMIN` in its own user namespace, and refuses any
/// other with `EACCES`. A filter installed after another stacks on it: the
/// kernel runs the newest first and keeps the most severe action, and between
/// two that fail a syscall with an errno, the newer one's errno.
///
/// The length of every program that reaches here fits a `u16`. The launch's own
/// filters' are fixed, and the hardening layer refuses anything longer than
/// `BPF_MAXINSNS` (4096) at build time, so the narrowing cannot wrap.
pub(crate) fn install(program: &[SockFilter]) -> Result<(), Errno> {
    install_with(program, 0).map(|_| ())
}

/// Installs `program` with the `SECCOMP_FILTER_FLAG_*` bits of `flags`,
/// returning what the kernel answers: the listener's descriptor number where
/// the flags ask for one, and zero otherwise.
fn install_with(program: &[SockFilter], flags: usize) -> Result<usize, Errno> {
    let fprog = SockFprog {
        len: program.len() as u16,
        filter: program.as_ptr(),
    };
    // SAFETY: the fprog points at a program that outlives the call, with its
    // own length; the kernel copies the program before returning and writes
    // through neither pointer.
    unsafe {
        syscalls::syscall!(
            Sysno::seccomp,
            SECCOMP_SET_MODE_FILTER,
            flags,
            &fprog as *const SockFprog
        )
    }
    .map_err(errno)
}

/// `SECCOMP_FILTER_FLAG_NEW_LISTENER`: install the filter with a listener, a
/// descriptor its notifications are read from and answered through.
#[cfg(feature = "hardening")]
const FILTER_FLAG_NEW_LISTENER: usize = 1 << 3;

/// `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` (Linux 5.19): a call whose
/// notification the listener has received waits for the answer through every
/// signal but a fatal one.
#[cfg(feature = "hardening")]
const FILTER_FLAG_WAIT_KILLABLE_RECV: usize = 1 << 5;

/// Installs `program` as [`install`] does, with a listener, and returns the
/// listener: the descriptor the filter's notifications are read from and
/// answered through, close-on-exec as the kernel opens it.
///
/// Asks for `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV`, and installs without it
/// where the kernel does not know it (before Linux 5.19) and answers `EINVAL`.
/// Without it, a call that a signal interrupts while its notification waits is
/// notified again when it restarts.
///
/// A task can be under one filter with a listener at most: where one it
/// already runs under has one, the kernel answers `EBUSY`.
#[cfg(feature = "hardening")]
pub(crate) fn install_listening(program: &[SockFilter]) -> Result<OwnedFd, Errno> {
    let listener = match install_with(
        program,
        FILTER_FLAG_NEW_LISTENER | FILTER_FLAG_WAIT_KILLABLE_RECV,
    ) {
        Err(Errno::INVAL) => install_with(program, FILTER_FLAG_NEW_LISTENER)?,
        installed => installed?,
    };
    // SAFETY: the kernel opened the listener for this process as the install's
    // answer, and nothing else holds or closes that number.
    Ok(unsafe { OwnedFd::from_raw_fd(listener as RawFd) })
}

/// Whether the command stage's hand-over of a listener on `channel` runs under
/// `program`, a filter for calls under the audit architecture `arch`.
///
/// The hand-over is one `sendmsg` on the channel ([`frame::send_with_fd`]),
/// made after the filter is installed, since the install is what makes the
/// listener. A filter that refused it would hold the stage in a notification
/// no one could answer: the only listener is the one the stage was sending.
/// Only an answer that runs the call passes, allow or log.
///
/// The stage states two of the call's arguments, the channel and the flags. The
/// message's address is wherever the stage's stack is, the three registers
/// `sendmsg` does not take hold whatever they last did, and the call is made
/// from wherever the library was loaded. A filter that reads any of them on the
/// way to its answer does not pass, since what it would answer the real call
/// cannot be said beforehand.
///
/// [`frame::send_with_fd`]: crate::mechanism::frame::send_with_fd
#[cfg(feature = "hardening")]
pub(crate) fn hands_over(program: &[SockFilter], arch: u32, channel: RawFd) -> bool {
    let flags = u64::from(crate::mechanism::frame::SEND_WITH_FD_FLAGS.bits());
    let call = eval::Call::new(
        arch,
        Sysno::sendmsg.id() as u32,
        &[channel as u64, 0, flags],
    );
    eval::answer_whatever(program, &call, &[1, 3, 4, 5])
        .is_some_and(|ret| matches!(ret & RET_ACTION_FULL, RET_ALLOW | RET_LOG))
}

/// The probe child of [`installable`]: closes the caller's descriptors, takes
/// no-new-privileges, and installs the filter, answering the exit code the
/// parent reads.
///
/// The descriptors are closed for every forked child's reason, which
/// `sweep_fds_keeping` states. That close is not what is asked, so a sweep
/// that fails, as one does where `/proc` is not mounted, changes no answer.
///
/// [`installable`]: crate::mechanism::seccomp::installable
pub(in crate::mechanism) fn install_in_probe() -> i32 {
    let _ = crate::mechanism::postfork::child::sweep_fds_keeping(&[]);
    let installed = rustix::thread::set_no_new_privs(true).is_ok()
        && install(NetworkFilter::Vsock.program()).is_ok();
    if installed { 0 } else { 1 }
}

/// What [`install_listening_in_probe`] answers where a filter the process
/// already runs under holds a listener.
#[cfg(feature = "hardening")]
pub(in crate::mechanism) const LISTENER_HELD: i32 = 2;

/// The probe child of [`listener_blocker`], as [`install_in_probe`] is
/// [`installable`]'s: installs a filter that allows everything, with a
/// listener. Answers 0, [`LISTENER_HELD`], or 1 for any other refusal.
///
/// [`installable`]: crate::mechanism::seccomp::installable
/// [`listener_blocker`]: crate::mechanism::seccomp::listener_blocker
#[cfg(feature = "hardening")]
pub(in crate::mechanism) fn install_listening_in_probe() -> i32 {
    const ALLOW_ALL: [SockFilter; 1] = [stmt(bpf::RET_K, RET_ALLOW)];
    let _ = crate::mechanism::postfork::child::sweep_fds_keeping(&[]);
    if rustix::thread::set_no_new_privs(true).is_err() {
        return 1;
    }
    match install_with(&ALLOW_ALL, FILTER_FLAG_NEW_LISTENER) {
        Ok(_) => 0,
        Err(Errno::BUSY) => LISTENER_HELD,
        Err(_) => 1,
    }
}

/// A classic-BPF seccomp program, run the way the kernel runs it.
///
/// Four users: the listener of a filter whose refusals are reported, which
/// answers each notification with what the policy as compiled answers the
/// call; the command stage, which checks before installing such a filter that
/// it lets the stage hand the listener over (`hands_over`); the explanation of
/// what a launch's filters would answer a call, which runs each of them before
/// any launch; and the unit tests of every program the crate writes or
/// compiles.
///
/// Every instruction the kernel's seccomp verifier accepts is interpreted, so a
/// caller's precompiled program is run as faithfully as the crate's own. A
/// program the verifier would refuse answers `None` for every call, whichever
/// path the call takes through it, since the verifier reads the whole program
/// before it runs any of it. [`eval::accepted`] states what it refuses.
/// Post-fork safe: nothing here allocates, locks, or panics.
pub(crate) mod eval;

#[cfg(test)]
mod tests {
    #[cfg(feature = "hardening")]
    use super::*;
    #[cfg(feature = "hardening")]
    use crate::mechanism::seccomp::{AUDIT_ARCH_X86_64, RET_USER_NOTIF, jump};

    #[cfg(feature = "hardening")]
    #[test]
    fn the_hand_over_passes_only_a_filter_that_runs_its_sendmsg() {
        let sendmsg = Sysno::sendmsg.id() as u32;
        let arch = AUDIT_ARCH_X86_64;
        // A filter refusing sendmsg on one descriptor number, and logging it on
        // another.
        let program = [
            stmt(bpf::LD_W_ABS, bpf::OFF_NR),
            jump(bpf::JMP_JEQ_K, sendmsg, 0, 5),
            stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
            jump(bpf::JMP_JEQ_K, 9, 0, 1),
            stmt(bpf::RET_K, RET_USER_NOTIF),
            jump(bpf::JMP_JEQ_K, 10, 0, 1),
            stmt(bpf::RET_K, RET_LOG),
            stmt(bpf::RET_K, RET_ALLOW),
        ];
        assert!(!hands_over(&program, arch, 9));
        assert!(hands_over(&program, arch, 10));
        assert!(hands_over(&program, arch, 11));
        // A filter that reads a half of an argument the stage does not state,
        // the message's address among them, or the call's own address, passes
        // none, whatever it answers. The two the stage states decide.
        for (offset, decided) in [(8, false), (16, true), (24, false), (28, false)]
            .into_iter()
            .chain([(32, true), (40, false), (48, false), (60, false)])
        {
            let program = [
                stmt(bpf::LD_W_ABS, bpf::OFF_NR),
                jump(bpf::JMP_JEQ_K, sendmsg, 0, 3),
                stmt(bpf::LD_W_ABS, offset),
                jump(bpf::JMP_JEQ_K, 0, 1, 1),
                stmt(bpf::RET_K, RET_USER_NOTIF),
                stmt(bpf::RET_K, RET_ALLOW),
            ];
            assert_eq!(hands_over(&program, arch, 9), decided, "offset {offset}");
        }
    }
}
