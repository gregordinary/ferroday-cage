//! The process-level system calls the launch path makes itself: fork, exec,
//! exit, a signal's disposition, the signal mask, a descriptor signals are
//! read from, and what reaped children used. Beside them, the calling process's
//! process group, the two that name a unix socket's peer process, which rustix
//! does not wrap, and the request that reads a pidfd's user namespace.
//!
//! rustix keeps these in a module reserved for libc-like runtimes, whose name
//! it does not hold stable for anyone else, so they are issued here through the
//! `syscalls` conduit the crate already carries for `mount_setattr` and the
//! seccomp install. Every function is inline assembly and a register move:
//! none allocates, takes a lock, or touches a libc `errno` slot, so each is
//! usable under the post-fork rule [`postfork`](super) states.
//!
//! The kernel's signal constants and the layout of its `struct sigaction` are
//! per architecture. The values below are the ones every architecture the
//! mechanism's build gate admits agrees on, and the one layout difference
//! between them, riscv64 having no restorer field, is spelled out where it
//! applies. An architecture outside the gate does not build.

use std::ffi::{CStr, c_long, c_ulong};
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};

use rustix::fs::OFlags;
use rustix::io::Errno;
use rustix::process::{Pid, Signal};
use syscalls::Sysno;

use super::process::Forked;

/// Which side of a [`fork`] a process is on.
#[derive(Debug)]
pub(crate) enum Fork {
    /// The new process.
    Child,
    /// The process that called [`fork`], and the new process's pid.
    ParentOf(Pid),
}

/// Which side of a [`fork_with_pidfd`] or a [`fork_unseen`] a process is on.
#[derive(Debug)]
pub(crate) enum PidfdFork {
    /// The new process.
    Child,
    /// The process that forked, and the new process, named by its pid and the
    /// pidfd the fork opened for it.
    ParentOf(Forked),
}

/// `CLONE_PIDFD`: the kernel opens a pidfd for the new process as it creates
/// it, and stores the descriptor where the parent-tid argument points.
const CLONE_PIDFD: usize = 0x1000;

/// `SIGCHLD` as a fork's exit signal, in the low byte of `clone`'s flags.
const EXIT_SIGCHLD: usize = Signal::CHILD.as_raw() as usize;

/// Forks the calling process: `clone` with `SIGCHLD` as the exit signal and
/// no other flag, which is what the `fork` system call is on the architectures
/// that still have one.
///
/// Every other argument is zero, and with no flag that reads them the kernel
/// ignores them.
///
/// Every signal is blocked across the call, as `posix_spawn` blocks them. The
/// child process is a copy of one whose handlers are still installed in it,
/// and a handler that ran there — one that takes a lock, as a logging or
/// signal-forwarding library's does — would break the post-fork discipline
/// before the child process's first instruction could prevent it. The child
/// process therefore starts with every signal blocked, and unblocks none until
/// it has put the dispositions it inherited back to the default; the caller's
/// mask is restored in the parent process before this returns there.
/// `SIGKILL` and `SIGSTOP` cannot be blocked, and need no handler to be safe.
///
/// # Safety
///
/// The child is a copy of the calling process that holds only the calling
/// thread. Until it calls [`execve`] or [`exit_group`] it may do only what
/// [`child`](super::child) permits after a fork: no allocation, no lock, no
/// libc, no panic.
pub(crate) unsafe fn fork() -> Result<Fork, Errno> {
    // SAFETY: no flag reads a pointer argument, and the caller's contract is
    // this function's.
    let pid = unsafe { clone_process(EXIT_SIGCHLD, std::ptr::null_mut()) }?;
    Ok(match pid {
        Some(child) => Fork::ParentOf(child),
        None => Fork::Child,
    })
}

/// [`fork`], with a pidfd for the new process opened by the same call.
///
/// The kernel opens the pidfd as it creates the process, so it refers to that
/// process from its first instant. A pidfd opened afterwards with
/// `pidfd_open` names whatever holds the pid by then, which, once something
/// else in the caller has reaped the child, can be an unrelated process.
///
/// `clone` with `CLONE_PIDFD` rather than `clone3`, which carries the same
/// flag. Both arrived before the crate's kernel floor, and the container
/// runtimes' default seccomp profiles answer `clone3` with `ENOSYS` so that
/// their C libraries fall back to `clone`. The descriptor is stored through the
/// parent-tid argument, which is `clone`'s third on every architecture the
/// build admits; the arguments whose order differs between them, the child-tid
/// pointer and the thread pointer, are not read.
///
/// The descriptor is close-on-exec. The kernel stores its number into the
/// parent's memory after the child's memory was copied, and installs it in the
/// parent's descriptor table alone, so the child holds no copy of it.
///
/// Something else in the caller can collect the child first: a thread that
/// reaps whatever exits, or the kernel, where the caller ignores `SIGCHLD`. A
/// child whose exit code is its answer is forked by [`fork_unseen`] instead.
///
/// # Safety
///
/// As for [`fork`].
pub(crate) unsafe fn fork_with_pidfd() -> Result<PidfdFork, Errno> {
    // SAFETY: the caller's contract is the callee's.
    unsafe { fork_opening_pidfd(EXIT_SIGCHLD) }
}

/// [`fork_with_pidfd`], with no exit signal: a child nothing but its pidfd
/// collects, so that its exit code reaches the library whatever else in the
/// caller waits for children.
///
/// The kernel reaps a child by itself where the parent ignores `SIGCHLD`, and
/// shows one to a plain `waitpid(-1)`, only where `SIGCHLD` is the child's exit
/// signal. [`reap_via_pidfd`] asks for a child with any, through `__WALL`, and
/// so collects this one too. Only another wait that says the same takes it
/// first.
///
/// Such a child is the library's to reap on every path: it stays a zombie until
/// then, in a caller that ignores `SIGCHLD` too. A launch stage, which a
/// dropped handle leaves unreaped, is therefore not one. An `execve` in the
/// child puts `SIGCHLD` back, so a program is run by a child of such a child;
/// see `mechanism::tool`.
///
/// # Safety
///
/// As for [`fork`].
///
/// [`reap_via_pidfd`]: super::process::reap_via_pidfd
pub(crate) unsafe fn fork_unseen() -> Result<PidfdFork, Errno> {
    // SAFETY: the caller's contract is the callee's.
    unsafe { fork_opening_pidfd(0) }
}

/// The fork [`fork_with_pidfd`] and [`fork_unseen`] make, with `exit_signal` as
/// the child's.
///
/// # Safety
///
/// As for [`fork`].
unsafe fn fork_opening_pidfd(exit_signal: usize) -> Result<PidfdFork, Errno> {
    let mut pidfd: i32 = -1;
    // SAFETY: `pidfd` is a live local the kernel writes one `int` to, in this
    // process only, and the caller's contract is this function's.
    let pid = unsafe { clone_process(CLONE_PIDFD | exit_signal, &raw mut pidfd) }?;
    Ok(match pid {
        Some(child) => {
            // SAFETY: the kernel stored a fresh descriptor, owned by this
            // process and by nothing else, where `CLONE_PIDFD` asked it to.
            let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
            PidfdFork::ParentOf(Forked::new(child, pidfd))
        }
        None => PidfdFork::Child,
    })
}

/// Runs `child`, the whole of a forked child process's path, and ends the
/// process with `exit_group(127)` should that path unwind, or return, instead.
///
/// Every child process the crate forks ends in `execve` or `exit_group`, and
/// none returns. A panic there, which the post-fork discipline rules out,
/// would unwind out of the fork's frame and on into the caller's code, run by a
/// copy holding only the forking thread and the locks of threads that do not
/// exist in it. The guard this holds ends the copy as the unwinding reaches
/// it, and a stage forked from a process already inside one carries it too, in
/// the stack the fork copied.
///
/// It cannot keep the panic hook from running first, which allocates. A build
/// with `panic = "abort"` does not unwind: the abort ends the copy, and on musl
/// it first sends `SIGABRT` to the thread id musl cached, which in a copy is
/// the caller's forking thread, so the caller ends too.
pub(crate) fn in_child(child: impl FnOnce()) -> ! {
    let _unwound = ExitOnUnwind;
    child();
    exit_group(127)
}

/// Ends the process when it is dropped, which past a fork only unwinding does;
/// see [`in_child`].
struct ExitOnUnwind;

impl Drop for ExitOnUnwind {
    fn drop(&mut self) {
        exit_group(127)
    }
}

/// Runs `child` in a forked child process that exits with the code it returns,
/// and answers that code once the child is reaped: `None` where a signal ended
/// it.
///
/// The fork, the exit and the reap of every out-of-band probe, each a question
/// only a throwaway child can put to the kernel: an overlay or a procfs mount,
/// a cgroup join, a seccomp install. The child is [`fork_unseen`]'s, so neither
/// a caller that reaps children of its own nor one that ignores `SIGCHLD` takes
/// the answer first. A fork or a reap that fails is the `Err`, and the probe
/// then has no answer.
///
/// # Safety
///
/// `child` runs in the forked child, under the discipline [`fork`] states: no
/// allocation, no lock, no libc, no panic.
pub(crate) unsafe fn probe(child: impl FnOnce() -> i32) -> Result<Option<i32>, Errno> {
    // SAFETY: the new process runs `child`, whose discipline the caller
    // vouches for, and ends in `exit_group` with its answer, so it never
    // returns into the caller's code.
    match unsafe { fork_unseen() }? {
        PidfdFork::Child => in_child(|| exit_group(child())),
        PidfdFork::ParentOf(forked) => forked.reap(),
    }
}

/// The `clone` every fork makes: `flags`, whose low byte is the exit signal,
/// `parent_tid` as the third argument, and every other argument zero, with
/// every signal blocked across the call. `None` in the child, and the child's
/// pid in the parent.
///
/// # Safety
///
/// As for [`fork`]; and `parent_tid` is null or valid for the write a flag in
/// `flags` asks of it.
unsafe fn clone_process(flags: usize, parent_tid: *mut i32) -> Result<Option<Pid>, Errno> {
    // SAFETY: blocking signals runs nothing. The mask is the calling thread's
    // own, and the previous one is restored below on every path that returns
    // in this process.
    let previous = unsafe { sigprocmask(How::SetMask, Some(&SigSet::all())) }?;
    // SAFETY: `clone` with no flag that shares memory duplicates the process as
    // `fork` does; it writes `parent_tid` only for a flag that asks it to,
    // which the caller vouches for, and reads no other pointer. What the child
    // may do afterwards is the caller's contract.
    let pid =
        unsafe { syscalls::syscall!(Sysno::clone, flags, 0usize, parent_tid, 0usize, 0usize) }
            .map_err(errno);
    // The kernel answers 0 in the child and the child's pid, which is never 0,
    // in the parent.
    let forked = pid.map(|pid| Pid::from_raw(pid as i32));
    if !matches!(forked, Ok(None)) {
        // SAFETY: `previous` is the mask this thread ran under before the
        // block above, so restoring it lets run only what could run then. The
        // call cannot fail with a live set of the kernel's size, and a failure
        // would leave this thread blocked rather than run anything.
        let _ = unsafe { sigprocmask(How::SetMask, Some(&previous)) };
    }
    forked
}

/// Sends `signal` to every process the caller may signal, except itself and
/// the init of its PID namespace: `kill(-1, signal)`.
///
/// Sent by the init of a PID namespace, it reaches every other process of the
/// namespace, and of any namespace nested in it. rustix's `Pid` cannot spell
/// `-1`.
pub(crate) fn kill_all(signal: Signal) -> Result<(), Errno> {
    // SAFETY: the call takes two integers and touches no memory.
    unsafe { syscalls::syscall!(Sysno::kill, -1i32, signal.as_raw()) }
        .map(|_| ())
        .map_err(errno)
}

/// Whether any process is left that [`kill_all`] would reach: `kill(-1, 0)`,
/// which signals nothing and answers `ESRCH` where no process is.
///
/// Asked by the init of a PID namespace, it says whether the namespace holds a
/// process besides the init. Any answer but `ESRCH` counts as one left, so a
/// failure to ask never ends a sandbox early.
pub(crate) fn others_remain() -> bool {
    // SAFETY: the call takes two integers and touches no memory.
    let asked = unsafe { syscalls::syscall!(Sysno::kill, -1i32, 0i32) };
    !matches!(asked.map_err(errno), Err(Errno::SRCH))
}

/// Replaces the process image, returning only the reason it could not.
///
/// # Safety
///
/// `argv` and `envp` point at null-terminated arrays of pointers to
/// NUL-terminated strings, all of which stay valid for the call.
pub(crate) unsafe fn execve(path: &CStr, argv: *const *const u8, envp: *const *const u8) -> Errno {
    // SAFETY: `path` is a live C string and the caller vouches for the two
    // arrays. On success the call does not return.
    match unsafe { syscalls::syscall!(Sysno::execve, path.as_ptr(), argv, envp) } {
        Err(err) => errno(err),
        // `execve` answers only with an error; a success replaces this image.
        Ok(_) => Errno::NOEXEC,
    }
}

/// Ends the process with `code`.
///
/// `exit_group` does not return. A seccomp policy can nonetheless refuse it
/// with an errno, and then `exit` ends the calling thread, which after a fork
/// is the only one. A policy that refuses both leaves nothing to end the
/// process with, and this sleeps until a signal ends it instead.
pub(crate) fn exit_group(code: i32) -> ! {
    // SAFETY: the call takes an integer and touches no memory.
    let _ = unsafe { syscalls::syscall!(Sysno::exit_group, code) };
    loop {
        // SAFETY: as above.
        let _ = unsafe { syscalls::syscall!(Sysno::exit, code) };
        // SAFETY: a `ppoll` over no descriptors with no timeout and no mask
        // reads no memory and returns only when a signal interrupts it.
        let _ = unsafe { syscalls::syscall!(Sysno::ppoll, 0usize, 0usize, 0usize, 0usize) };
    }
}

/// What a signal does when it arrives.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Disposition {
    /// The signal's default action, `SIG_DFL`.
    Default,
    /// Nothing, `SIG_IGN`.
    Ignore,
}

impl Disposition {
    /// The handler value the kernel reads for this disposition. Neither is an
    /// address, which is what spares the call a restorer trampoline.
    fn handler(self) -> usize {
        match self {
            Disposition::Default => 0,
            Disposition::Ignore => 1,
        }
    }
}

/// The kernel's `struct sigaction`, as `rt_sigaction` reads it.
///
/// Not libc's: the kernel's has no union, a word of flags, a restorer where
/// the architecture has one, and a mask of the kernel's own size.
#[repr(C)]
struct KernelSigaction {
    handler: usize,
    flags: c_ulong,
    #[cfg(not(target_arch = "riscv64"))]
    restorer: usize,
    mask: SigSet,
}

/// Sets `signal`'s disposition.
///
/// # Errors
///
/// `EINVAL` for a signal whose disposition cannot be changed, `SIGKILL` and
/// `SIGSTOP`, and for a number the kernel reserves.
pub(crate) fn set_disposition(signal: Signal, disposition: Disposition) -> Result<(), Errno> {
    let action = KernelSigaction {
        handler: disposition.handler(),
        flags: 0,
        #[cfg(not(target_arch = "riscv64"))]
        restorer: 0,
        mask: SigSet::empty(),
    };
    // SAFETY: `action` is a live local of the layout the kernel reads, the old
    // action is not asked for, and the size is that of the kernel's mask. No
    // handler address is installed, so no signal can run code here.
    unsafe {
        syscalls::syscall!(
            Sysno::rt_sigaction,
            signal.as_raw(),
            std::ptr::from_ref(&action),
            0usize,
            size_of::<SigSet>()
        )
    }
    .map(|_| ())
    .map_err(errno)
}

/// Whether the process ignores `signal`: whether its disposition is `SIG_IGN`.
///
/// A blocked signal is queued whatever its disposition, since the disposition
/// may change before it is unblocked, so a caller reading a signal it blocked
/// asks this first to tell one the process would have ignored.
pub(crate) fn is_ignored(signal: Signal) -> Result<bool, Errno> {
    let mut action = KernelSigaction {
        handler: 0,
        flags: 0,
        #[cfg(not(target_arch = "riscv64"))]
        restorer: 0,
        mask: SigSet::empty(),
    };
    // SAFETY: no action is installed, the old one is written to a live local of
    // the layout the kernel writes, and the size is that of the kernel's mask.
    unsafe {
        syscalls::syscall!(
            Sysno::rt_sigaction,
            signal.as_raw(),
            0usize,
            std::ptr::from_mut(&mut action),
            size_of::<SigSet>()
        )
    }
    .map_err(errno)?;
    Ok(action.handler == Disposition::Ignore.handler())
}

/// The number of `unsigned long` words in the kernel's signal set: 64 signals
/// on every architecture the build admits.
const SIGSET_WORDS: usize = 64 / WORD_BITS;

/// The bits in one of a [`SigSet`]'s words.
const WORD_BITS: usize = c_ulong::BITS as usize;

/// The kernel's `sigset_t`: one bit per signal, signal `n` at bit `n - 1`,
/// in `unsigned long` words.
///
/// It is the type `rt_sigprocmask` and `signalfd4` take, and its size is the
/// size they are told.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SigSet([c_ulong; SIGSET_WORDS]);

impl SigSet {
    /// No signal.
    pub(crate) const fn empty() -> SigSet {
        SigSet([0; SIGSET_WORDS])
    }

    /// Every signal: the mask [`fork`] holds across the call, and leaves in
    /// force in the child process.
    pub(crate) const fn all() -> SigSet {
        SigSet([!0; SIGSET_WORDS])
    }

    /// Exactly `signals`.
    pub(crate) const fn of(mut signals: &[Signal]) -> SigSet {
        let mut set = SigSet::empty();
        while let [signal, rest @ ..] = signals {
            if let Some((word, bit)) = set.word(*signal) {
                *word |= bit;
            }
            signals = rest;
        }
        set
    }

    /// This set without `signals`.
    pub(crate) const fn without(mut self, mut signals: &[Signal]) -> SigSet {
        while let [signal, rest @ ..] = signals {
            if let Some((word, bit)) = self.word(*signal) {
                *word &= !bit;
            }
            signals = rest;
        }
        self
    }

    /// The word of the set that holds `signal`'s bit, and the bit; `None` for
    /// a number past the set's 64, which no signal has.
    const fn word(&mut self, signal: Signal) -> Option<(&mut c_ulong, c_ulong)> {
        let (word, bit) = SigSet::position(signal);
        match self.0.split_at_mut_checked(word) {
            Some((_, [word, ..])) => Some((word, bit)),
            _ => None,
        }
    }

    /// The word and bit `signal` occupies.
    const fn position(signal: Signal) -> (usize, c_ulong) {
        let bit = signal.as_raw().wrapping_sub(1) as usize;
        (
            bit / WORD_BITS,
            c_ulong::wrapping_shl(1, (bit % WORD_BITS) as u32),
        )
    }

    /// This set and `signal`.
    pub(crate) const fn with(mut self, signal: Signal) -> SigSet {
        if let Some((word, bit)) = self.word(signal) {
            *word |= bit;
        }
        self
    }

    /// Whether `signal` is in the set.
    pub(crate) fn contains(&self, signal: Signal) -> bool {
        let (word, bit) = SigSet::position(signal);
        self.0.get(word).is_some_and(|held| held & bit != 0)
    }
}

/// How [`sigprocmask`] combines a set with the mask in force.
///
/// The values are the kernel's on every architecture the build admits.
#[derive(Clone, Copy, Debug)]
pub(crate) enum How {
    /// Adds the set to the mask.
    Block = 0,
    /// Removes the set from the mask.
    Unblock = 1,
    /// Replaces the mask with the set.
    SetMask = 2,
}

/// Changes the calling thread's signal mask by `set` as `how` says, and
/// returns the mask that was in force. `None` changes nothing and only reads
/// it.
///
/// # Safety
///
/// Unblocking a signal lets it run whatever handler the process has for it,
/// so the caller answers for what runs, in particular after a fork.
pub(crate) unsafe fn sigprocmask(how: How, set: Option<&SigSet>) -> Result<SigSet, Errno> {
    let mut previous = SigSet::empty();
    let set = set.map_or(std::ptr::null(), std::ptr::from_ref);
    // SAFETY: `set` is null or a live `SigSet`, `previous` is a live local of
    // the same type, and the size is that type's. What unblocking lets run is
    // the caller's contract.
    unsafe {
        syscalls::syscall!(
            Sysno::rt_sigprocmask,
            how as usize,
            set,
            std::ptr::from_mut(&mut previous),
            size_of::<SigSet>()
        )
    }
    .map_err(errno)?;
    Ok(previous)
}

/// Runs `call` with `signals` blocked in the calling thread, and puts the
/// thread's mask back as it was.
///
/// For a call whose effect depends on a signal being blocked rather than on
/// what the signal would do, on a thread of the caller's that must not be left
/// with the block: the kernel lets a background process group take a terminal's
/// foreground without raising `SIGTTOU` only while the caller blocks or ignores
/// it, which [`Foreground`](crate::mechanism::Foreground) relies on. A signal of the set
/// that arrives meanwhile is delivered as the mask comes back, as it would have
/// been without the block.
pub(crate) fn with_blocked<T>(signals: &SigSet, call: impl FnOnce() -> T) -> Result<T, Errno> {
    // SAFETY: blocking signals runs nothing.
    let previous = unsafe { sigprocmask(How::Block, Some(signals)) }?;
    let result = call();
    // SAFETY: `previous` is the mask this thread ran under before the block,
    // so restoring it lets run only what could run before the call, a moment
    // late. A failure leaves the thread blocked rather than run anything.
    let _ = unsafe { sigprocmask(How::SetMask, Some(&previous)) };
    Ok(result)
}

/// `SFD_CLOEXEC`, so no exec'd descendant inherits a signal descriptor.
///
/// `signalfd4` takes the `O_*` bits under other names: `SFD_CLOEXEC` is
/// `O_CLOEXEC` and `SFD_NONBLOCK` is `O_NONBLOCK`. Those values differ by
/// architecture, so both are read from rustix's per-target table rather than
/// written out here.
const SFD_CLOEXEC: usize = OFlags::CLOEXEC.bits() as usize;
/// `SFD_NONBLOCK`, so draining a signal descriptor never blocks.
const SFD_NONBLOCK: usize = OFlags::NONBLOCK.bits() as usize;

/// The size of one `struct signalfd_siginfo`, the record a signal descriptor
/// yields per signal. Its first field is the signal number as a `__u32` in the
/// host's own byte order, and the struct is padded to a size the kernel
/// promises not to change.
pub(crate) const SIGINFO_LEN: usize = 128;

/// Opens a descriptor that yields the signals of `signals` as records of
/// [`SIGINFO_LEN`] bytes, non-blocking and close-on-exec.
///
/// The set must be blocked in the threads it is meant for: a signal that is not
/// blocked is acted on as it arrives and never reaches the descriptor. Reading
/// a record dequeues the signal it describes.
pub(crate) fn signalfd(signals: &SigSet) -> Result<OwnedFd, Errno> {
    // SAFETY: `signals` is a live reference to the kernel's own `sigset_t`
    // layout, and the size passed alongside it is that type's, which is what
    // `signalfd4` compares against. The first argument, -1, asks for a new
    // descriptor rather than modifying an existing one.
    let fd = unsafe {
        syscalls::syscall!(
            Sysno::signalfd4,
            -1i32,
            std::ptr::from_ref(signals),
            size_of::<SigSet>(),
            SFD_CLOEXEC | SFD_NONBLOCK
        )
    }
    .map_err(errno)?;
    // SAFETY: the call returned a fresh descriptor this process owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// `SOL_SOCKET`, the level of the options every socket has, on every
/// architecture the build admits.
const SOL_SOCKET: usize = 1;

/// `SO_PEERCRED`: the credentials of the process that connected a unix
/// socket's other end, as of the connection.
const SO_PEERCRED: usize = 17;

/// `SO_PEERPIDFD` (Linux 6.5): a pidfd for the process that connected a unix
/// socket's other end.
const SO_PEERPIDFD: usize = 77;

/// `PIDFD_GET_USER_NAMESPACE` (Linux 6.11), `_IO(0xFF, 9)`: a descriptor of
/// the user namespace of the process a pidfd refers to. An `_IO` request
/// carries no direction bits on the architectures the build admits.
const PIDFD_GET_USER_NAMESPACE: usize = 0xFF09;

/// The kernel's `struct ucred`, as `SO_PEERCRED` writes it: a pid and two ids,
/// each 32 bits on every architecture.
#[repr(C)]
#[derive(Default)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

/// Reads the socket option `option` of `socket` into `value`, returning how
/// many bytes the kernel wrote.
///
/// # Safety
///
/// `T` is the type the kernel writes for `option`, with no invalid bit
/// patterns, since the kernel may write fewer bytes than it holds.
unsafe fn getsockopt<T>(socket: BorrowedFd<'_>, option: usize, value: &mut T) -> Result<(), Errno> {
    let mut len = size_of::<T>() as u32;
    // SAFETY: `value` is a live, writable `T` and `len` its size, which bounds
    // what the kernel writes; that `T` is the option's type is the caller's
    // contract. The descriptor is borrowed for the call.
    unsafe {
        syscalls::syscall!(
            Sysno::getsockopt,
            socket.as_raw_fd(),
            SOL_SOCKET,
            option,
            std::ptr::from_mut(value),
            &raw mut len
        )
    }
    .map(drop)
    .map_err(errno)
}

/// The calling process's process group, or `None` where the group has no id in
/// this process's PID namespace.
///
/// A group made outside the namespace has none. The first process of a PID
/// namespace is in such a group until it makes one of its own, and what it
/// starts inherits it: everything beneath an init that is a plain shell script,
/// in a virtual machine or under `unshare --pid`.
///
/// Issued here rather than through rustix, whose `getpgrp` answers a `Pid`, a
/// type with no value for the 0 the kernel reports there.
pub(crate) fn process_group() -> Option<Pid> {
    // SAFETY: the call takes a pid by value, 0 for the caller, and touches no
    // memory.
    let group = unsafe { syscalls::syscall!(Sysno::getpgid, 0usize) };
    // The kernel refuses only a pid that names no process, which 0 always does.
    group
        .ok()
        .and_then(|group| i32::try_from(group).ok())
        .and_then(Pid::from_raw)
}

/// The credentials `SO_PEERCRED` gives the process that connected `socket`'s
/// other end, or that listened for it.
///
/// Issued here rather than through rustix, whose `UCred` holds the pid as a
/// `Pid`, a type with no value for the 0 the kernel reports for a process the
/// caller's PID namespace cannot see.
fn socket_peer_credentials(socket: BorrowedFd<'_>) -> Result<Ucred, Errno> {
    let mut cred = Ucred::default();
    // SAFETY: `SO_PEERCRED` writes a `struct ucred`, which `Ucred` is, and any
    // bits are valid for its three integers.
    unsafe { getsockopt(socket, SO_PEERCRED, &mut cred) }?;
    Ok(cred)
}

/// The pid of [`socket_peer_credentials`], as the caller's PID namespace
/// numbers it, or `None` where the process has no pid there.
pub(crate) fn socket_peer_pid(socket: BorrowedFd<'_>) -> Result<Option<Pid>, Errno> {
    Ok(Pid::from_raw(socket_peer_credentials(socket)?.pid))
}

/// The effective uid of [`socket_peer_credentials`], as the caller's user
/// namespace numbers it: the overflow uid where its map does not hold it.
pub(crate) fn socket_peer_uid(socket: BorrowedFd<'_>) -> Result<u32, Errno> {
    Ok(socket_peer_credentials(socket)?.uid)
}

/// A pidfd for the process that connected `socket`'s other end, through
/// `SO_PEERPIDFD`, close-on-exec as every pidfd is. `ENOPROTOOPT` before Linux
/// 6.5.
pub(crate) fn socket_peer_pidfd(socket: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    let mut fd: i32 = -1;
    // SAFETY: `SO_PEERPIDFD` writes an `int`, which `fd` is.
    unsafe { getsockopt(socket, SO_PEERPIDFD, &mut fd) }?;
    // SAFETY: the call succeeded, so the kernel installed a fresh descriptor
    // this process owns at `fd`.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A descriptor of the user namespace of the process `pidfd` refers to,
/// through `PIDFD_GET_USER_NAMESPACE`, close-on-exec. `ENOTTY` before Linux
/// 6.11, where a pidfd answers no request.
pub(crate) fn pidfd_user_namespace(pidfd: BorrowedFd<'_>) -> Result<OwnedFd, Errno> {
    // SAFETY: the request takes no argument and writes no memory; the
    // descriptor is borrowed for the call.
    let fd = unsafe {
        syscalls::syscall!(
            Sysno::ioctl,
            pidfd.as_raw_fd(),
            PIDFD_GET_USER_NAMESPACE,
            0usize
        )
    }
    .map_err(errno)?;
    // SAFETY: the call returned a fresh descriptor this process owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

/// Sends `signal` to the thread `tid` of this process, rather than to the
/// process as a whole, which delivers it to whichever thread has it unblocked.
///
/// # Safety
///
/// `tid` names a thread of this process that is still running, so a recycled
/// id cannot turn the call on another process's thread.
#[cfg(test)]
pub(crate) unsafe fn tkill(tid: Pid, signal: Signal) -> Result<(), Errno> {
    // SAFETY: the call takes two integers; the caller vouches for `tid`.
    unsafe { syscalls::syscall!(Sysno::tkill, tid.as_raw_nonzero().get(), signal.as_raw()) }
        .map(|_| ())
        .map_err(errno)
}

/// The kernel's `struct timeval` as `struct rusage` carries it: seconds and
/// microseconds, each a `long`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Timeval {
    sec: c_long,
    usec: c_long,
}

impl Timeval {
    /// The time in microseconds.
    ///
    /// Saturating rather than wrapping, and a negative field read as zero,
    /// which the kernel never reports: the supervisor calls this after a fork,
    /// where an overflow must not panic.
    pub(crate) fn micros(self) -> u64 {
        let sec = u64::try_from(self.sec).unwrap_or(0);
        let usec = u64::try_from(self.usec).unwrap_or(0);
        sec.saturating_mul(1_000_000).saturating_add(usec)
    }
}

/// The kernel's `struct rusage`, as `getrusage` writes it: two `timeval`s and
/// fourteen `long`s on every architecture.
///
/// Only the fields the crate reads are named. The rest are counters this crate
/// does not report, and several of them Linux leaves at zero.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct Rusage {
    /// The processor time spent in user mode.
    pub(crate) utime: Timeval,
    /// The processor time spent in the kernel.
    pub(crate) stime: Timeval,
    /// The peak resident set size, in kibibytes.
    pub(crate) maxrss: c_long,
    rest: [c_long; 13],
}

/// `getrusage`'s selector for the calling process's children.
const RUSAGE_CHILDREN: isize = -1;

/// What the calling process's children have used: every child that has exited
/// and been waited for, with each of the descendants that child waited for in
/// turn.
///
/// The times are sums over those processes. The peak resident set size is the
/// largest any one of them reached, not a sum.
pub(crate) fn children_usage() -> Result<Rusage, Errno> {
    let mut usage = Rusage::default();
    // SAFETY: `usage` is a live, writable `struct rusage` of the kernel's
    // layout for the duration of the call, and nothing else refers to it.
    unsafe { syscalls::syscall!(Sysno::getrusage, RUSAGE_CHILDREN, &raw mut usage as usize) }
        .map(|_| usage)
        .map_err(errno)
}

/// A `syscalls` errno as the rustix errno the rest of the crate speaks.
pub(crate) fn errno(err: syscalls::Errno) -> Errno {
    Errno::from_raw_os_error(err.into_raw())
}

/// Interrupting a call a thread is blocked in, for the unit tests of the calls
/// that retry one.
#[cfg(test)]
pub(crate) mod interruption {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Once, mpsc};
    use std::time::Duration;

    use ferroday_cage_testkit::wait;
    use rustix::process::Signal;
    use rustix::thread::gettid;

    /// How long the thread has to block in its call, and then to take the
    /// signal.
    const PATIENCE: Duration = Duration::from_secs(10);

    /// How many times the handler has run.
    static HANDLED: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn count(_signal: libc::c_int) {
        HANDLED.fetch_add(1, Ordering::SeqCst);
    }

    /// Handles `SIGUSR1` without `SA_RESTART`, so a call it interrupts answers
    /// `EINTR`. No other test of this binary signals itself with it.
    fn handle() {
        static INSTALLED: Once = Once::new();
        INSTALLED.call_once(|| {
            // SAFETY: zeroed is a valid `sigaction`: no flags, an empty mask.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = count as *const () as libc::sighandler_t;
            // SAFETY: the action is a live local, and its handler only adds to
            // an atomic, which a signal may interrupt anything to do.
            let set =
                unsafe { libc::sigaction(libc::SIGUSR1, &raw const action, std::ptr::null_mut()) };
            assert_eq!(set, 0, "the handler is installed");
        });
    }

    /// Runs `call` on a thread of its own, interrupts it with a signal once
    /// the thread sleeps in it, and then runs `release`, which is what lets the
    /// call finish. Answers what `call` did.
    pub(crate) fn interrupt<T: Send>(call: impl FnOnce() -> T + Send, release: impl FnOnce()) -> T {
        handle();
        let (announce, announced) = mpsc::channel();
        let (end, ended) = mpsc::channel::<()>();
        std::thread::scope(|scope| {
            let thread = scope.spawn(move || {
                announce.send(gettid()).expect("the test is waiting");
                let answer = call();
                // Still running when it is signalled, whatever `call` did.
                let _ = ended.recv();
                answer
            });
            let tid = announced.recv().expect("the thread starts");
            let stat = u32::try_from(tid.as_raw_nonzero().get()).expect("a thread id");
            wait::until(PATIENCE, "the thread did not block", || {
                ferroday_cage_testkit::process::process_state(stat) == Some('S')
            });
            let before = HANDLED.load(Ordering::SeqCst);
            // SAFETY: the thread waits for `end`, which is still held.
            unsafe { super::tkill(tid, Signal::USR1) }.expect("the thread is signalled");
            wait::until(PATIENCE, "the signal was not handled", || {
                HANDLED.load(Ordering::SeqCst) != before
            });
            release();
            drop(end);
            thread.join().expect("the call returns")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ignored_signal_reads_as_ignored() {
        // SIGURG, which nothing in a test binary handles, and whose default
        // action is to do nothing, so a process-wide change to it is inert.
        assert_eq!(is_ignored(Signal::URG), Ok(false));
        set_disposition(Signal::URG, Disposition::Ignore).expect("SIGURG can be ignored");
        assert_eq!(is_ignored(Signal::URG), Ok(true));
        set_disposition(Signal::URG, Disposition::Default).expect("and put back");
        assert_eq!(is_ignored(Signal::URG), Ok(false));
    }

    #[test]
    fn a_group_made_outside_the_pid_namespace_has_no_id_in_it() {
        assert_eq!(
            process_group(),
            Some(ferroday_cage_testkit::process::own_group()),
        );
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // The first process of a new PID namespace, forked by one that made the
        // namespace and stayed in this test's group.
        let in_a_namespace_of_its_own = || {
            let namespaces =
                rustix::thread::UnshareFlags::NEWUSER | rustix::thread::UnshareFlags::NEWPID;
            // SAFETY: the forked child holds one thread, so namespaces of its
            // own change what no other thread observes.
            if unsafe { rustix::thread::unshare_unsafe(namespaces) }.is_err() {
                return 2;
            }
            // SAFETY: the child makes one system call and answers.
            let answered = unsafe { probe(|| i32::from(process_group().is_some())) };
            match answered {
                Ok(Some(code)) => code,
                _ => 3,
            }
        };
        // SAFETY: the child unshares, forks and reaps, by system calls alone.
        let answered = unsafe { probe(in_a_namespace_of_its_own) };
        assert_eq!(answered, Ok(Some(0)));
    }

    #[test]
    fn a_signal_occupies_the_bit_below_its_number() {
        // The kernel's convention, which a set built here and read by the
        // kernel has to share: signal 1 is bit 0 of word 0.
        let mut set = SigSet::empty();
        set = set.with(Signal::HUP);
        let mut expected = [0 as c_ulong; SIGSET_WORDS];
        expected[0] = 1;
        assert_eq!(set.0, expected);

        // SIGRTMIN is 34 and SIGRTMAX 64 on every admitted architecture; the
        // highest number is the last bit of the last word.
        let mut high = SigSet::empty();
        // SAFETY: 64 is a signal number the kernel defines on every admitted
        // architecture.
        high = high.with(unsafe { Signal::from_raw_unchecked(64) });
        assert_eq!(high.0[SIGSET_WORDS - 1], 1 << (c_ulong::BITS - 1));
        assert!(!high.contains(Signal::HUP));
    }

    /// A set without some signals clears their bits and keeps every other,
    /// and a set without none is the set.
    #[test]
    fn a_set_without_signals_keeps_the_rest() {
        let set = SigSet::of(&[Signal::INT, Signal::TERM, Signal::CHILD]);
        let less = set.without(&[Signal::INT]);
        assert!(!less.contains(Signal::INT));
        assert!(less.contains(Signal::TERM));
        assert!(less.contains(Signal::CHILD));
        assert!(!less.contains(Signal::HUP));
        assert_eq!(less, SigSet::of(&[Signal::TERM, Signal::CHILD]));
        assert_eq!(set.without(&[]), set);
    }

    #[test]
    fn the_mask_the_kernel_reports_is_the_one_set() {
        // Through the kernel and back, on a thread of the test's own so the
        // runner's threads keep their masks.
        std::thread::spawn(|| {
            let mut set = SigSet::empty();
            set = set.with(Signal::USR1);
            set = set.with(Signal::WINCH);
            // SAFETY: blocking signals runs nothing.
            let before = unsafe { sigprocmask(How::Block, Some(&set)) }.expect("the mask blocks");
            assert!(!before.contains(Signal::USR1));
            // SAFETY: reading the mask changes nothing.
            let now = unsafe { sigprocmask(How::Block, None) }.expect("the mask reads");
            assert!(now.contains(Signal::USR1) && now.contains(Signal::WINCH));

            // SAFETY: SIGUSR1 is blocked, so it is made pending rather than
            // delivered, and the thread is this one.
            unsafe { tkill(rustix::thread::gettid(), Signal::USR1) }.expect("the signal is sent");
            let mut winch = SigSet::empty();
            winch = winch.with(Signal::WINCH);
            // SAFETY: SIGWINCH's default action is to ignore it, and the test
            // installs no handler, so unblocking it runs nothing.
            unsafe { sigprocmask(How::Unblock, Some(&winch)) }.expect("the mask unblocks");
            // SAFETY: reading the mask changes nothing.
            let now = unsafe { sigprocmask(How::Block, None) }.expect("the mask reads");
            assert!(now.contains(Signal::USR1) && !now.contains(Signal::WINCH));
        })
        .join()
        .expect("the mask thread ran");
    }

    #[test]
    fn the_kernel_acts_on_the_disposition_set() {
        // Proof that the kernel reads the handler where this module writes it:
        // an ignored SIGUSR2 is discarded and a defaulted one terminates. Each
        // case runs in a child of its own, so a misread layout ends that child
        // rather than the test binary.
        for (disposition, survives) in [(Disposition::Ignore, true), (Disposition::Default, false)]
        {
            // SAFETY: the child makes only raw system calls, and every path in
            // it ends in `exit_group` or in the signal it raises.
            match unsafe { fork() }.expect("the fork succeeds") {
                Fork::Child => in_child(|| {
                    // The opposite first, so the case does not pass on what
                    // the child happened to inherit.
                    let opposite = match disposition {
                        Disposition::Ignore => Disposition::Default,
                        Disposition::Default => Disposition::Ignore,
                    };
                    let set = set_disposition(Signal::USR2, opposite)
                        .and_then(|()| set_disposition(Signal::USR2, disposition));
                    // SAFETY: the child has no handler to run, and the thread
                    // is its only one.
                    let raised = unsafe { sigprocmask(How::SetMask, Some(&SigSet::empty())) }
                        .and_then(|_| unsafe { tkill(rustix::thread::gettid(), Signal::USR2) });
                    exit_group(if set.is_ok() && raised.is_ok() { 0 } else { 1 })
                }),
                Fork::ParentOf(child) => {
                    let status = rustix::process::waitpid(
                        Some(child),
                        rustix::process::WaitOptions::empty(),
                    )
                    .expect("the child is collected")
                    .expect("the child reported a status")
                    .1;
                    if survives {
                        assert_eq!(status.exit_status(), Some(0), "{disposition:?}");
                    } else {
                        assert_eq!(
                            status.terminating_signal(),
                            Some(Signal::USR2.as_raw()),
                            "{disposition:?}",
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_fork_blocks_every_signal_in_the_child_and_restores_the_parent() {
        // On a thread of the test's own, so the runner's threads keep their
        // masks, and with one signal blocked beforehand, so the parent
        // process's restoration is told from an emptied mask.
        std::thread::spawn(|| {
            let mut usr1 = SigSet::empty();
            usr1 = usr1.with(Signal::USR1);
            // SAFETY: blocking signals runs nothing.
            let before = unsafe { sigprocmask(How::Block, Some(&usr1)) }.expect("the mask blocks");
            // SAFETY: the child process reads its mask and calls `exit_group`,
            // raw system calls both.
            match unsafe { fork() }.expect("the fork succeeds") {
                Fork::Child => in_child(|| {
                    // SAFETY: reading the mask changes nothing.
                    let blocked = unsafe { sigprocmask(How::Block, None) };
                    let every = blocked.is_ok_and(|mask| {
                        // SAFETY: 64 is a signal number the kernel defines on
                        // every admitted architecture.
                        let last = unsafe { Signal::from_raw_unchecked(64) };
                        [
                            Signal::INT,
                            Signal::TERM,
                            Signal::CHILD,
                            Signal::WINCH,
                            last,
                        ]
                        .into_iter()
                        .all(|signal| mask.contains(signal))
                    });
                    exit_group(if every { 0 } else { 1 })
                }),
                Fork::ParentOf(child) => {
                    let status = rustix::process::waitpid(
                        Some(child),
                        rustix::process::WaitOptions::empty(),
                    )
                    .expect("the child is collected")
                    .expect("the child reported a status")
                    .1;
                    assert_eq!(status.exit_status(), Some(0), "the child ran unblocked");
                    // SAFETY: reading the mask changes nothing.
                    let after = unsafe { sigprocmask(How::Block, None) }.expect("the mask reads");
                    assert!(
                        after.contains(Signal::USR1),
                        "the parent's mask was emptied"
                    );
                    assert!(
                        !after.contains(Signal::INT),
                        "the parent's mask was left full"
                    );
                    // SAFETY: restoring the mask this thread started with.
                    unsafe { sigprocmask(How::SetMask, Some(&before)) }.expect("the mask restores");
                }
            }
        })
        .join()
        .expect("the fork thread ran");
    }

    #[test]
    fn a_disposition_is_refused_for_a_signal_that_cannot_have_one() {
        assert_eq!(
            set_disposition(Signal::KILL, Disposition::Ignore),
            Err(Errno::INVAL),
        );
    }

    #[test]
    fn a_reaped_child_s_processor_time_is_counted() {
        // The processor time the child is charged before it is killed, in the
        // clock ticks its `/proc` record counts in.
        const CHARGED_TICKS: u64 = 5;
        // A clock tick in microseconds: `USER_HZ` is 100 on every architecture
        // the crate builds for.
        const TICK_MICROS: u64 = 10_000;
        // How long the child may take to be charged that much, however loaded
        // the host or however small its share of a processor. It bounds a
        // broken accounting, and is not what the assertion measures.
        const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);

        // Other tests reap children of this process concurrently, so the
        // counters only grow past what this test adds; the assertion is a floor.
        let before = children_usage().expect("the usage is read");
        // SAFETY: the child spins, calling nothing, until it is killed.
        let child = match unsafe { fork_with_pidfd() }.expect("the fork succeeds") {
            PidfdFork::Child => in_child(|| {
                loop {
                    std::hint::spin_loop();
                }
            }),
            PidfdFork::ParentOf(child) => child,
        };
        // The work is measured in processor time, not wall time: a preempted
        // child, or one under a processor quota, is charged less than the time
        // it spends, however long that is. So the parent watches the child's
        // own account, and kills it once that holds the target.
        let pid = child.pid().as_raw_nonzero().get() as u32;
        let deadline = std::time::Instant::now() + PATIENCE;
        let charged = loop {
            let ticks = ferroday_cage_testkit::process::cpu_ticks(pid)
                .expect("the child is there until it is killed");
            if ticks >= CHARGED_TICKS {
                break ticks;
            }
            if std::time::Instant::now() >= deadline {
                child.kill();
                let _ = child.reap();
                panic!("the child was charged {ticks} ticks in {PATIENCE:?}");
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        child.kill();
        assert_eq!(child.reap(), Ok(None), "the child ends by its kill");
        let after = children_usage().expect("the usage is read");
        let used = (after.utime.micros() + after.stime.micros())
            .saturating_sub(before.utime.micros() + before.stime.micros());
        // The kernel's account of a process only grows, so what the reaped
        // child is counted at is at least what its record held before the kill.
        assert!(
            used >= charged * TICK_MICROS,
            "the child was charged {charged} ticks and counted {used} µs"
        );
        assert!(after.maxrss > 0, "a reaped child has a resident set");
    }

    #[test]
    fn a_forks_pidfd_names_the_child_after_another_wait_collects_it() {
        // SAFETY: the child calls only `exit_group`.
        match unsafe { fork_with_pidfd() }.expect("the fork succeeds") {
            PidfdFork::Child => in_child(|| exit_group(42)),
            PidfdFork::ParentOf(forked) => {
                // A wait elsewhere in the caller collects the child first, by
                // pid, as an application-wide reaper would.
                let status = rustix::process::waitpid(
                    Some(forked.pid()),
                    rustix::process::WaitOptions::empty(),
                )
                .expect("the child is collected")
                .expect("the child reported a status")
                .1;
                assert_eq!(status.exit_status(), Some(42));
                // The pidfd still names that child, exited and collected,
                // rather than whatever takes its pid next.
                assert!(super::super::process::has_exited(forked.pidfd()));
                assert_eq!(forked.reap(), Err(Errno::CHILD));
                // A kill reaches nothing: not that child, which is gone, nor a
                // process that has taken its pid since.
                // SAFETY: the bystander only sleeps, through one raw syscall,
                // and exits.
                let bystander = match unsafe { fork_with_pidfd() }.expect("the fork succeeds") {
                    PidfdFork::Child => in_child(|| {
                        let _ = rustix::thread::nanosleep(&rustix::thread::Timespec {
                            tv_sec: 5,
                            tv_nsec: 0,
                        });
                        exit_group(0)
                    }),
                    PidfdFork::ParentOf(bystander) => bystander,
                };
                forked.kill();
                assert!(
                    !super::super::process::has_exited(bystander.pidfd()),
                    "the kill reached a process that was not its target"
                );
                bystander.kill();
                assert_eq!(
                    bystander.reap(),
                    Ok(None),
                    "the bystander ends by its own kill"
                );
            }
        }
    }

    #[test]
    fn a_signal_descriptor_reads_a_blocked_signal() {
        // On a thread of the test's own, so the runner's threads keep their
        // masks.
        std::thread::spawn(|| {
            let usr1 = SigSet::of(&[Signal::USR1]);
            let read = with_blocked(&usr1, || {
                let signals = signalfd(&usr1).expect("the descriptor opens");
                let mut record = [0u8; SIGINFO_LEN];
                let empty = rustix::io::read(&signals, &mut record);
                // SAFETY: SIGUSR1 is blocked in this thread, so it is made
                // pending rather than delivered, and the thread is this one.
                unsafe { tkill(rustix::thread::gettid(), Signal::USR1) }
                    .expect("the signal is sent");
                let read = rustix::io::read(&signals, &mut record);
                let number = i32::from_ne_bytes(record[0..4].try_into().expect("four bytes"));
                (empty, read, number)
            })
            .expect("the mask blocks");
            assert_eq!(read.0, Err(Errno::AGAIN), "nothing was pending yet");
            assert_eq!(read.1, Ok(SIGINFO_LEN));
            assert_eq!(read.2, Signal::USR1.as_raw());
            // SAFETY: reading the mask changes nothing.
            let after = unsafe { sigprocmask(How::Block, None) }.expect("the mask reads");
            assert!(!after.contains(Signal::USR1), "the block outlived the call");
        })
        .join()
        .expect("the descriptor thread ran");
    }

    /// Set in the process [`a_forked_child_that_unwinds_exits_with_127`] starts.
    const UNWIND: &str = "FERRODAY_CAGE_TEST_SYS_UNWIND";

    #[test]
    fn a_forked_child_that_unwinds_exits_with_127() {
        // In a process of its own, on one thread: the panic hook the child
        // runs allocates, and must find no lock that another thread of the
        // harness held at the fork.
        let output = ferroday_cage_testkit::process::run_bounded(
            ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                probe_unwinding_child
            ))
            .env(UNWIND, "1"),
            std::time::Duration::from_secs(60),
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("the child exited with Ok(Some(127))"),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// The probe [`a_forked_child_that_unwinds_exits_with_127`] starts: forks
    /// a child whose path panics, and says how it ended. Without the guard the
    /// child would return into this test, and the harness in the child would
    /// report it and run on.
    #[test]
    fn probe_unwinding_child() {
        if std::env::var_os(UNWIND).is_none() {
            return;
        }
        // SAFETY: the child's path panics on purpose, in a process of this
        // probe's own, and `in_child` ends it.
        match unsafe { fork_with_pidfd() }.expect("the fork succeeds") {
            PidfdFork::Child => in_child(|| panic!("a forked child's path panics")),
            PidfdFork::ParentOf(child) => {
                println!("the child exited with {:?}", child.reap());
            }
        }
    }

    #[test]
    fn a_forked_child_exits_with_the_code_it_was_given() {
        // SAFETY: the child calls only `exit_group`.
        match unsafe { fork() }.expect("the fork succeeds") {
            Fork::Child => in_child(|| exit_group(42)),
            Fork::ParentOf(child) => {
                let status =
                    rustix::process::waitpid(Some(child), rustix::process::WaitOptions::empty())
                        .expect("the child is collected")
                        .expect("the child reported a status")
                        .1;
                assert_eq!(status.exit_status(), Some(42));
            }
        }
    }
}
