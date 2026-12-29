//! A forked child's descriptor table: what it inherited and must not keep.
//!
//! [`hold_closed_streams`] holds each standard stream number the caller left
//! closed, so that nothing a stage opens lands there, and [`sweep_fds`] closes
//! every descriptor the launch does not own. Every other forked child sweeps
//! too, through [`sweep_fds_keeping`], since an inherited copy of a live
//! sandbox's control socket would hold that socket open.

use std::ffi::CStr;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, IntoRawFd, RawFd};

use rustix::fs::{Mode, OFlags, RawDir};
use rustix::io::Errno;
use syscalls::Sysno;

use super::super::sys;
use super::Context;
use crate::mechanism::STDERR_FILENO;

/// Holds each standard stream number the caller left closed with a
/// close-on-exec copy of the null descriptor, so that nothing a stage creates
/// afterwards can land there.
///
/// A descriptor is created at the lowest number free. With a standard number
/// empty, the next one a stage opened would take it: the descriptor sweep's own
/// directory, the pseudoterminal of a terminal launch, the init's pidfd of the
/// command. The last is what the init sleeps on, and [`supervisor_hygiene`]
/// repoints all three standard numbers at the null descriptor, which would
/// replace it there and leave the init waiting on `/dev/null`.
///
/// A stream the plan wires replaces its copy through `wire_stdio`'s `dup2`,
/// as it replaces whatever the number holds, and a stream the plan leaves
/// inherited reaches the command closed, as the caller had it, since its copy
/// closes at the exec. A supervisor's repointing replaces its copies.
///
/// `F_DUPFD_CLOEXEC` from zero takes the lowest number free, so each call takes
/// the lowest closed standard number until none is left, and the first copy
/// above them is closed again at once. `EMFILE` means no number is free at all,
/// which leaves nothing to land on a closed standard number either.
///
/// The launch stage calls it before it creates a descriptor of its own, and
/// every later stage is forked from it. The caller's side of the same rule is
/// [`above_stdio`](crate::mechanism::above_stdio).
///
/// Post-fork safe: raw syscalls only.
///
/// [`supervisor_hygiene`]: crate::mechanism::postfork::child::supervisor::supervisor_hygiene
pub(super) fn hold_closed_streams(null: BorrowedFd<'_>) -> Result<(), Errno> {
    loop {
        match rustix::io::fcntl_dupfd_cloexec(null, 0) {
            Ok(copy) if copy.as_raw_fd() <= STDERR_FILENO => {
                // Held until the exec closes it or a `dup2` replaces it.
                let _ = copy.into_raw_fd();
            }
            // Above the standard numbers, so none is closed; the copy drops.
            Ok(_) | Err(Errno::MFILE) => return Ok(()),
            Err(errno) => return Err(errno),
        }
    }
}

/// Closes every descriptor the launch does not own.
///
/// Keeps the standard streams (the command may inherit them, and
/// [`hold_closed_streams`] holds the ones the caller closed) and the launch
/// channels; [`sweep_fds_keeping`] does the work.
pub(super) fn sweep_fds(context: &Context<'_>) -> Result<(), Errno> {
    // The kept set is the channel list mapped one for one, so it is exactly
    // as long as the list itself: adding a channel here cannot overrun a
    // separately sized buffer, which in this no-panic process would be a
    // fatal, unwinding, allocating way to fail. An absent channel becomes
    // `-1`, a number no `/proc/self/fd` entry can name, so it matches nothing.
    let keep = [
        Some(context.report_fd),
        Some(context.status_fd),
        Some(context.control_fd),
        Some(context.null_fd),
        context.capture_stdout_fd,
        context.capture_stderr_fd,
        context.proceed_fd,
        context.map_gate_fd,
        context.stdin_fd,
        context.stdout_fd,
        context.stderr_fd,
        context.terminal_channel_fd,
        context.listener_channel_fd,
        context.join.map(|join| join.holder),
        // A joining launch's command joins the cgroup after the sweep.
        context.cgroup_procs_fd.filter(|_| context.joins()),
    ]
    .map(|channel| channel.map_or(-1 as RawFd, |fd| fd.as_raw_fd()));
    sweep_fds_keeping(&keep)
}

/// Closes every descriptor this process does not own: the standard streams and
/// the entries of `keep` survive, everything else is closed.
///
/// [`close_between`] closes them a range at a time, which takes no more calls
/// however many descriptors the caller holds. [`close_listed`] closes them one
/// at a time where the kernel has no such call, or a filter this process runs
/// under refuses it.
///
/// Every forked child sweeps, not only the launch stage. A copied descriptor
/// table is not inert: an inherited copy of a live sandbox's control socket
/// holds that socket open, and the supervisor's hangup detection — the whole of
/// [`stop_with_caller`](crate::CageBuilder::stop_with_caller) — waits on the
/// last copy closing. A child that swept nothing would defer that for as long
/// as it runs.
///
/// Post-fork safe: no allocation, no locking, and raw syscalls only.
pub(in crate::mechanism::postfork) fn sweep_fds_keeping(keep: &[RawFd]) -> Result<(), Errno> {
    close_between(keep).or_else(|_| close_listed(keep))
}

/// Closes every descriptor above the standard streams that `keep` does not
/// list, by closing the range below each kept one in turn and then every number
/// past the last.
///
/// `keep` is in no order, and a number that names no descriptor, such as a
/// negative one, keeps nothing.
fn close_between(keep: &[RawFd]) -> Result<(), Errno> {
    let mut from = STDERR_FILENO + 1;
    while let Some(&kept) = keep.iter().filter(|fd| **fd >= from).min() {
        if let Some(last) = kept.checked_sub(1).filter(|last| *last >= from) {
            close_range(from, last)?;
        }
        let Some(next) = kept.checked_add(1) else {
            return Ok(());
        };
        from = next;
    }
    close_range(from, RawFd::MAX)
}

/// `close_range` over the descriptors `first` to `last`, both included.
fn close_range(first: RawFd, last: RawFd) -> Result<(), Errno> {
    // SAFETY: the call takes numbers alone. What it closes, nothing in this
    // freshly forked process references: the sweep is the first thing a child
    // does with its copy of the descriptor table, and what it goes on to use is
    // in the list the sweep keeps.
    unsafe { syscalls::syscall!(Sysno::close_range, first, last, 0usize) }
        .map(drop)
        .map_err(sys::errno)
}

/// Closes every descriptor `/proc/self/fd` lists above the standard streams that
/// `keep` does not.
///
/// Entries arrive in ascending numeric order and procfs positions are keyed by
/// descriptor number, so closing the entry just returned never perturbs the
/// iteration.
fn close_listed(keep: &[RawFd]) -> Result<(), Errno> {
    let dir = rustix::fs::open(
        c"/proc/self/fd",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut buf = [MaybeUninit::uninit(); 2048];
    let mut entries = RawDir::new(&dir, &mut buf);
    while let Some(entry) = entries.next() {
        let entry = entry?;
        let Some(fd) = parse_fd(entry.file_name()) else {
            continue;
        };
        if fd <= STDERR_FILENO || fd == dir.as_fd().as_raw_fd() || keep.contains(&fd) {
            continue;
        }
        // SAFETY: the descriptor was just listed, is not the directory
        // being iterated, not a kept channel, and not otherwise referenced
        // by this freshly forked process; it is closed exactly once.
        unsafe { rustix::io::close(fd) };
    }
    Ok(())
}

/// Parses a `/proc/self/fd` entry name into a descriptor number. Returns
/// `None` for `.` and `..`.
fn parse_fd(name: &CStr) -> Option<RawFd> {
    crate::number::digits(name.to_bytes())
}

#[cfg(test)]
mod tests {
    use rustix::fs;

    use super::*;

    #[test]
    fn a_descriptor_entry_is_a_number_of_digits_alone() {
        for (name, fd) in [
            (c"0", Some(0)),
            (c"42", Some(42)),
            (c"007", Some(7)),
            (c"2147483647", Some(RawFd::MAX)),
            // The directory's own entries, and names no descriptor has.
            (c".", None),
            (c"..", None),
            (c"", None),
            (c"+1", None),
            (c"-1", None),
            (c"1a", None),
            (c" 1", None),
            (c"2147483648", None),
        ] {
            assert_eq!(parse_fd(name), fd, "{name:?}");
        }
    }

    /// Both ways of sweeping close every descriptor but the standard streams
    /// and the kept ones, whatever order those are listed in, whether or not
    /// they are next to each other, and past an absent one.
    #[test]
    fn a_sweep_closes_everything_it_was_not_told_to_keep() {
        let null = fs::open(c"/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
            .expect("/dev/null opens");
        for (index, sweep) in [close_between, close_listed].into_iter().enumerate() {
            // SAFETY: the child makes raw syscalls only, and ends in
            // `exit_group`.
            match unsafe { sys::fork_with_pidfd() }.expect("the fork succeeds") {
                sys::PidfdFork::Child => sys::in_child(|| {
                    // A run of twelve descriptors far above what the test
                    // binary holds, and what is kept of it.
                    let opened = 500..512;
                    for _ in opened.clone() {
                        match rustix::io::fcntl_dupfd_cloexec(null.as_fd(), 500) {
                            Ok(copy) => drop(copy.into_raw_fd()),
                            Err(_) => sys::exit_group(1),
                        }
                    }
                    let keep = [505, -1, 510, 500, 504];
                    if sweep(&keep).is_err() {
                        sys::exit_group(2)
                    }
                    // Whether a number names a descriptor, asked of the raw
                    // number since most of them name none.
                    let open = |fd: RawFd| {
                        // SAFETY: `F_GETFD` takes numbers alone.
                        unsafe { syscalls::syscall!(Sysno::fcntl, fd, 1usize) }.is_ok()
                    };
                    for fd in 0..600 {
                        let kept = fd <= STDERR_FILENO || keep.contains(&fd);
                        if open(fd) != kept {
                            sys::exit_group(3)
                        }
                    }
                    sys::exit_group(0)
                }),
                sys::PidfdFork::ParentOf(child) => assert_eq!(
                    child.reap(),
                    Ok(Some(0)),
                    "sweep {index}. 1: no descriptor could be made; 2: the sweep failed; 3: it \
                     closed a kept one, or left another open",
                ),
            }
        }
    }

    #[test]
    fn a_closed_standard_number_is_held_until_the_exec() {
        // In a forked child of its own, since closing a standard stream is
        // process-wide. The child answers through its exit code, the only thing
        // it can report without allocating.
        let null = fs::open(c"/dev/null", OFlags::RDWR | OFlags::CLOEXEC, Mode::empty())
            .expect("/dev/null opens");
        // SAFETY: the child makes raw syscalls only, through rustix, and ends
        // in `exit_group`.
        match unsafe { sys::fork_with_pidfd() }.expect("the fork succeeds") {
            sys::PidfdFork::Child => sys::in_child(|| {
                // SAFETY: the numbers are this child's own copies of the
                // standard streams, which nothing in it holds or uses again.
                unsafe {
                    rustix::io::close(0);
                    rustix::io::close(2);
                }
                if hold_closed_streams(null.as_fd()).is_err() {
                    sys::exit_group(1)
                }
                let flags = |fd| rustix::io::fcntl_getfd(fd).ok();
                // The closed ones are held, close-on-exec, and the open one is
                // left as it was.
                let cloexec = Some(rustix::io::FdFlags::CLOEXEC);
                if flags(rustix::stdio::stdin()) != cloexec
                    || flags(rustix::stdio::stderr()) != cloexec
                    || flags(rustix::stdio::stdout()) == cloexec
                {
                    sys::exit_group(2)
                }
                // Nothing created afterwards lands on a standard number.
                match fs::open(
                    c"/dev/null",
                    OFlags::RDONLY | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) if fd.as_raw_fd() > STDERR_FILENO => sys::exit_group(0),
                    _ => sys::exit_group(3),
                }
            }),
            sys::PidfdFork::ParentOf(child) => {
                assert_eq!(
                    child.reap(),
                    Ok(Some(0)),
                    "1: the hold failed; 2: a number was not held close-on-exec, or the \
                     open one was touched; 3: a descriptor landed on a standard number",
                );
            }
        }
    }
}
