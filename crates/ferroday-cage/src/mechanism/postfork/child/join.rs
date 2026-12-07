//! What a launch joins rather than creates: the sandbox's leaf cgroup
//! ([`join_cgroup`]), and, for a further command run in a running sandbox, that
//! sandbox's namespaces ([`join_sandbox`]).
//!
//! The namespaces are entered through a pidfd of the process that holds them,
//! with one `setns`, and, on a kernel that joins nothing through a pidfd,
//! through the holder's `/proc/<pid>/ns` entries, each opened before the pidfd
//! is asked whether the holder has exited ([`SandboxEntry`]).

use std::ffi::CStr;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::{self, Mode, OFlags};
use rustix::io::Errno;
use rustix::thread;

use super::Failure;
use super::stack::StackPath;
use crate::error::SetupStep;
use crate::mechanism::JoinTarget;

/// Moves this process into the sandbox's leaf cgroup through its
/// `cgroup.procs`, where `0` names the writing process.
pub(super) fn join_cgroup(procs: BorrowedFd<'_>) -> Result<(), Failure> {
    rustix::io::write(procs, b"0")
        .map(drop)
        .map_err(|errno| (SetupStep::JoinCgroup, errno, 0))
}

/// Joins a running sandbox: enters every namespace the sandbox's own launch
/// created, `namespaces`, the plan's unshare flags.
///
/// Those flags are the running sandbox's, since a joining launch's plan is its
/// sandbox's with the command's own fields replaced. A flag the sandbox did not
/// unshare would name the holder's instance of that namespace, the caller's
/// own, over which the joined user namespace grants nothing, and the join would
/// fail.
///
/// The user namespace is entered first and the others with the capabilities
/// its root holds, which this process has as the namespace's owner. Joining the
/// mount namespace makes its root this process's root and working directory:
/// the sandbox's own, as its pivot left it. A PID namespace is the one this
/// process's children are created in, so the command is forked after this, and
/// this process stays in the caller's, outside the sandbox's.
///
/// Those of `deferred` are left out, for the command to enter once it has
/// moved into its cgroup, through the entry this returns.
///
/// A holder that has exited answers `ESRCH`: the sandbox has ended. One that
/// exits after this, before the fork, fails the fork with `ENOMEM` instead.
pub(super) fn join_sandbox<'a>(
    target: JoinTarget<'a>,
    namespaces: thread::UnshareFlags,
    deferred: thread::UnshareFlags,
) -> Result<SandboxEntry<'a>, Errno> {
    let mut entry = SandboxEntry::new(target, namespaces);
    entry.enter(namespaces.difference(deferred))?;
    Ok(entry)
}

/// The namespace a joining command that moves into a cgroup of its own enters
/// itself, once it has moved, rather than the launch stage before the fork.
///
/// A kernel without the fix for CVE-2021-4197, from Linux 5.16 and in the
/// stable kernels it reached, judges a write to `cgroup.procs` by the writer's
/// cgroup namespace rather than the opener's. Under `nsdelegate`, which systemd
/// mounts the hierarchy with, the source and the destination cgroup must both
/// lie beneath that namespace's root, and the command's source, the caller's
/// cgroup, does not lie beneath the sandbox's. Moved from the caller's cgroup
/// namespace, the command is judged by the caller's, as every kernel judges it
/// by the opener's.
pub(super) const CGROUP_NAMESPACE_AFTER_MOVE: thread::UnshareFlags =
    thread::UnshareFlags::NEWCGROUP;

/// The namespaces a launch unshares, each with the name of its
/// `/proc/<pid>/ns` entry, in the order a join enters them: the user namespace
/// first, for the capabilities joining each of the others takes.
const NAMESPACE_FILES: [(thread::UnshareFlags, &CStr); 7] = [
    (thread::UnshareFlags::NEWUSER, c"user"),
    (thread::UnshareFlags::NEWNS, c"mnt"),
    (thread::UnshareFlags::NEWUTS, c"uts"),
    (thread::UnshareFlags::NEWIPC, c"ipc"),
    (thread::UnshareFlags::NEWPID, c"pid"),
    (thread::UnshareFlags::NEWCGROUP, c"cgroup"),
    (thread::UnshareFlags::NEWNET, c"net"),
];

/// A running sandbox's namespaces, as a launch joining it enters them.
///
/// Through a pidfd of the holder, with one `setns` (Linux 5.8). A kernel that
/// joins nothing through a pidfd answers that `setns` with `EINVAL`, and the
/// namespaces are then opened through `/proc/<pid>/ns` under the holder's pid,
/// in the procfs of the caller's mount namespace, and entered one by one.
///
/// That is the read-then-check pattern
/// [`Namespaces::of`](crate::mechanism::netns::Namespaces::of) holds a pid to,
/// in a form a process after a fork can take, with every descriptor on the
/// stack: every file is opened before the pidfd is asked whether the holder has
/// exited, so a holder still running was running when they were opened, and
/// they are its. One that has exited is refused with `ESRCH`, as a pidfd's join
/// refuses it.
pub(super) struct SandboxEntry<'a> {
    /// The holder, by pidfd and by pid.
    target: JoinTarget<'a>,
    /// Every namespace the sandbox has.
    sandbox: thread::UnshareFlags,
    /// Each namespace of [`sandbox`](Self::sandbox), at its place in
    /// [`NAMESPACE_FILES`], once the pidfd's join was refused; empty until
    /// then.
    opened: [Option<OwnedFd>; NAMESPACE_FILES.len()],
}

impl<'a> SandboxEntry<'a> {
    /// The sandbox `target` holds, which has the namespaces of `sandbox`.
    fn new(target: JoinTarget<'a>, sandbox: thread::UnshareFlags) -> SandboxEntry<'a> {
        SandboxEntry {
            target,
            sandbox,
            opened: [const { None }; NAMESPACE_FILES.len()],
        }
    }

    /// Enters those of the sandbox's namespaces `namespaces` names.
    ///
    /// The first entry that falls back to the procfs opens every namespace of
    /// the sandbox's, before entering any, so a later entry still finds those
    /// it did not enter, by the procfs that indexed the holder: the command
    /// enters through its copy of the entry from a mount namespace in which
    /// that procfs is no longer the one at `/proc`.
    pub(super) fn enter(&mut self, namespaces: thread::UnshareFlags) -> Result<(), Errno> {
        if namespaces.is_empty() {
            return Ok(());
        }
        if self.opened.iter().all(Option::is_none) {
            match thread::move_into_thread_name_spaces(
                self.target.holder,
                thread::ThreadNameSpaceType::from_bits_retain(namespaces.bits()),
            ) {
                Err(Errno::INVAL) => self.open()?,
                joined => return joined,
            }
        }
        for ((namespace, _), opened) in NAMESPACE_FILES.iter().zip(&self.opened) {
            if let (true, Some(opened)) = (namespaces.contains(*namespace), opened) {
                thread::move_into_link_name_space(opened.as_fd(), None)?;
            }
        }
        Ok(())
    }

    /// Opens every namespace of the sandbox's through `/proc/<pid>/ns`, held
    /// to the holder's pidfd.
    ///
    /// The pidfd is asked once every open is done, failed or not: an exited
    /// holder's entries name nothing to enter, or by then another process's,
    /// and either way the sandbox has ended.
    fn open(&mut self) -> Result<(), Errno> {
        let opened = self.open_each();
        if crate::mechanism::has_exited(self.target.holder) {
            return Err(Errno::SRCH);
        }
        opened
    }

    /// Opens each namespace of the sandbox's under the holder's pid, stopping
    /// at the first that fails.
    fn open_each(&mut self) -> Result<(), Errno> {
        for ((namespace, name), slot) in NAMESPACE_FILES.iter().zip(&mut self.opened) {
            if self.sandbox.contains(*namespace) {
                let mut path = StackPath::new();
                path.push(b"/proc/");
                path.push_decimal(self.target.pid);
                path.push(b"/ns/");
                path.push(name.to_bytes());
                *slot = Some(fs::open(
                    path.as_cstr(),
                    OFlags::RDONLY | OFlags::CLOEXEC,
                    Mode::empty(),
                )?);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    use rustix::pipe::PipeFlags;
    use rustix::thread::UnshareFlags;

    use super::*;
    use crate::mechanism::postfork::child::userns::{HOST_PROCFS, MapDuty, enter_mapped_namespace};
    use crate::mechanism::sys;

    /// Enters `target`'s namespaces of `namespaces` through `/proc/<pid>/ns`,
    /// the route a kernel that joins nothing through a pidfd takes, in a forked
    /// child, and answers its exit code: `0` where its host name is then
    /// `holder`, `1` where the entries did not open, `2` where they were not
    /// entered, `3` where the namespace entered was another's, and `4` where
    /// the holder had exited.
    fn enter_through_procfs(target: JoinTarget<'_>, namespaces: UnshareFlags) -> Option<i32> {
        // SAFETY: the child makes raw syscalls only, through rustix, and ends
        // in `exit_group`.
        match unsafe { sys::fork_with_pidfd() }.expect("the fork succeeds") {
            sys::PidfdFork::Child => sys::in_child(|| {
                let mut entry = SandboxEntry::new(target, namespaces);
                match entry.open() {
                    Ok(()) => {}
                    Err(Errno::SRCH) => sys::exit_group(4),
                    Err(_) => sys::exit_group(1),
                }
                if entry.enter(namespaces).is_err() {
                    sys::exit_group(2)
                }
                let name = rustix::system::uname();
                sys::exit_group(if name.nodename().to_bytes() == b"holder" {
                    0
                } else {
                    3
                })
            }),
            sys::PidfdFork::ParentOf(joiner) => joiner.reap().expect("the joiner is reaped"),
        }
    }

    #[test]
    fn a_sandbox_is_entered_through_its_holders_procfs_entries() {
        // A holder in a user and UTS namespace of its own, named `holder`,
        // which signals once it is there and holds until its pipe closes.
        let (uid_line, gid_line) = crate::idmap::single_identity_lines();
        let (ready, ready_end) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        let (hold_end, hold) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
        // SAFETY: the holder makes raw syscalls only, through rustix and the
        // shared map sequence, and ends in `exit_group`.
        let holder = match unsafe { sys::fork_with_pidfd() }.expect("the fork succeeds") {
            sys::PidfdFork::Child => sys::in_child(|| {
                let duty = MapDuty::Write {
                    procfs: HOST_PROCFS,
                    uid_line: &uid_line,
                    gid_line: &gid_line,
                };
                let keep = [ready_end.as_raw_fd(), hold_end.as_raw_fd()];
                if enter_mapped_namespace(&keep, UnshareFlags::NEWUTS, duty, None).is_err()
                    || rustix::system::sethostname(b"holder").is_err()
                    || rustix::io::write(&ready_end, b"R").is_err()
                {
                    sys::exit_group(1)
                }
                let mut byte = [0u8; 1];
                let _ = rustix::io::read(&hold_end, &mut byte);
                sys::exit_group(0)
            }),
            sys::PidfdFork::ParentOf(holder) => holder,
        };
        drop((ready_end, hold_end));
        let mut byte = [0u8; 1];
        if rustix::io::read(&ready, &mut byte) != Ok(1) {
            let _ = holder.reap();
            ferroday_cage_testkit::require::USERNS
                .skip("a forked child could not enter a user namespace of its own");
            return;
        }
        let target = JoinTarget {
            holder: holder.pidfd(),
            pid: holder.pid().as_raw_nonzero().get() as u32,
        };
        let namespaces = UnshareFlags::NEWUSER | UnshareFlags::NEWUTS;

        assert_eq!(
            enter_through_procfs(target, namespaces),
            Some(0),
            "1: the entries did not open; 2: they were not entered; 3: the namespace \
             entered was not the holder's; 4: the holder was taken for exited",
        );

        // Exited and not yet collected, the holder still has its user
        // namespace's entry, and no other; the sandbox has ended all the same.
        drop(hold);
        assert!(
            crate::mechanism::exits_within(holder.pidfd(), Duration::from_secs(10)),
            "the holder exits once its pipe closes"
        );
        assert_eq!(enter_through_procfs(target, namespaces), Some(4));
        assert_eq!(holder.reap(), Ok(Some(0)));
    }
}
