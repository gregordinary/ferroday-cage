//! The caller's terminal, lent to a sandbox's process group for as long as the
//! sandbox runs.
//!
//! [`Foreground`] is the caller's half of the loan. It decides at the launch
//! whether the terminal is lent, since that is a property of the caller's
//! process at that moment, and hands the foreground back to the caller's
//! process group once the sandbox is gone or its handle is dropped. The
//! sandbox's init takes the foreground for the sandbox's group in between.

use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::process::{self, Pid, Signal};

use super::plan::{LaunchPlan, StdioPlan};
use super::sys;
use crate::error::Error;

/// The caller's terminal, lent to the sandbox's process group for as long as
/// the sandbox runs.
///
/// A sandbox that keeps the caller's session under a PID namespace runs in a
/// process group of its own (see
/// [`LaunchPlan::own_process_group`]). An interactive run, whose standard input
/// and standard output are both the caller's controlling terminal while the
/// caller's own process group holds that terminal's foreground, has the caller
/// lend the foreground to the sandbox: the init takes it for the sandbox's
/// group before the command exists. A `^C` typed at the terminal then reaches
/// the command, as it reached the caller's job before, and the caller's group
/// stays out of reach of what the command sends to its own. The caller's group
/// is a background job of the terminal meanwhile, so a process in it that
/// reads the terminal stops until its shell resumes it. [`lend`](Self::lend)
/// says why output that goes anywhere else lends nothing.
///
/// This is the caller's half: the decision, made at the launch rather than at
/// build because it is a property of the caller's process at that moment, and
/// the return of the foreground once the sandbox is gone. The terminal is held
/// as a duplicate of the caller's descriptor 0 taken at the launch, so what the
/// caller does with its own descriptor 0 afterwards changes nothing here.
///
/// [`hand_back`](Self::hand_back) returns the foreground, at most once, and
/// dropping a `Foreground` hands it back too. A handle hands it back once a
/// wait has observed the sandbox's outcome, and a launch that fails hands it
/// back once its processes have ended. A handle dropped while the sandbox runs
/// hands it back then: the terminal is the caller's, and a caller that kept
/// running in the background of its own terminal would be stopped by the
/// kernel at its first read of it. The sandbox runs on in the background from
/// then, where a read of the terminal fails or stops the reader, and a `^C` no
/// longer reaches it.
///
/// The hand-back moves the foreground once and holds nothing. The kernel lets
/// any process of the terminal's session that ignores `SIGTTOU` take the
/// foreground, and a shell with job control inside the sandbox does as it
/// starts a job and as one ends. A sandbox running such a shell on after its
/// handle is dropped takes the terminal again.
pub(crate) struct Foreground {
    /// The caller's terminal, until the foreground is handed back.
    terminal: Option<OwnedFd>,
    /// The caller's process group, which held the foreground at the launch.
    caller: Pid,
    /// The sandbox's process group: the init's host pid, once the launch has
    /// published it.
    sandbox: Option<Pid>,
    /// The sandbox's PID namespace, read once the launch has published the
    /// init, for a group a shell inside the sandbox made.
    namespace: Option<PidNamespace>,
}

impl Foreground {
    /// Decides whether a launch of `plan` lends the caller's terminal, and
    /// takes the terminal if it does. `observe` is whether the launch captures
    /// the output pair, and `terminal` whether it is a terminal launch.
    ///
    /// The caller lends it to an interactive run alone: the sandbox takes a
    /// process group of its own, its standard input and standard output are
    /// both inherited and both the caller's controlling terminal, and the
    /// caller's own process group is that terminal's foreground group.
    ///
    /// Output that goes anywhere else, piped, redirected, or captured, means
    /// the caller's job is more than the sandbox: a pipeline reads what the
    /// command writes, and a member of it may read the terminal, as a pager
    /// does. The caller's job keeps the terminal then, and so does a caller in
    /// the background of its terminal or whose standard input is no terminal.
    /// The sandbox's group is a background group of whatever terminal it has,
    /// orphaned once the launch stage exits, so its reads of the terminal fail,
    /// and a `^C` typed at the terminal reaches the caller's job.
    pub(super) fn lend(
        plan: &LaunchPlan,
        observe: bool,
        terminal: bool,
    ) -> Result<Option<Foreground>, Error> {
        if !plan.own_process_group(terminal)
            || observe
            || !matches!(plan.stdout, StdioPlan::Inherit)
        {
            return Ok(None);
        }
        let stdin = rustix::stdio::stdin();
        // A group with no id here holds no foreground this process can read, so
        // there is no terminal to hand back to it.
        let Some(caller) = sys::process_group() else {
            return Ok(None);
        };
        // A terminal that is not this process's controlling terminal answers
        // `ENOTTY`, and one whose foreground group is outside this process's
        // PID namespace answers zero, which rustix reports as an error too.
        match rustix::termios::tcgetpgrp(stdin) {
            Ok(holder) if holder == caller => {}
            _ => return Ok(None),
        }
        if !same_terminal(stdin, rustix::stdio::stdout()) {
            return Ok(None);
        }
        // Close-on-exec, and above the standard streams' numbers.
        let terminal = stdin
            .try_clone_to_owned()
            .map_err(|source| Error::Spawn { source })?;
        Ok(Some(Foreground {
            terminal: Some(terminal),
            caller,
            sandbox: None,
            namespace: None,
        }))
    }

    /// Records the sandbox's process group, the init's host pid, and its PID
    /// namespace, once the launch has published the init.
    pub(super) fn lent_to(&mut self, init: u32) {
        self.sandbox = i32::try_from(init).ok().and_then(Pid::from_raw);
        self.namespace = self.sandbox.and_then(PidNamespace::of);
    }

    /// Gives the terminal's foreground back to the caller's process group, the
    /// first time it is called.
    ///
    /// It takes the foreground back only from the sandbox: when the terminal's
    /// foreground group is the sandbox's own; a group of the sandbox's PID
    /// namespace, which a shell with job control inside the sandbox gives the
    /// terminal to for a job of its own; or a group with no process left in
    /// it, which is where such a shell can leave it once the sandbox is gone.
    /// Any other group holding it has been given it since, by the caller's
    /// shell after a stop of the caller for instance, and keeps it.
    ///
    /// A group is the sandbox's by a process of it: its leader, or another
    /// member where the leader has exited and the group lives on, as a
    /// pipeline's does once its first command ends. A group in a PID namespace
    /// a command made beneath the sandbox's is not told apart from one outside
    /// it, and keeps the terminal.
    ///
    /// The caller's group is in the background of its terminal until the call
    /// returns, and the kernel stops a background group that takes the
    /// foreground, with `SIGTTOU`, unless the calling thread blocks or ignores
    /// it. The signal is blocked in the calling thread for the call alone.
    /// Best-effort: a terminal the session no longer controls refuses the call,
    /// and there is nothing to give back.
    pub(crate) fn hand_back(&mut self) {
        let Some(terminal) = self.terminal.take() else {
            return;
        };
        let Ok(holder) = rustix::termios::tcgetpgrp(&terminal) else {
            return;
        };
        if holder == self.caller {
            return;
        }
        if self.lent_holds(holder) {
            let _ = sys::with_blocked(&sys::SigSet::of(&[Signal::TTOU]), || {
                rustix::termios::tcsetpgrp(&terminal, self.caller)
            });
        }
    }

    /// Whether `holder`, the terminal's foreground group, is one
    /// [`hand_back`](Self::hand_back) takes the terminal from: the sandbox's
    /// own group, one of its PID namespace, or one with no process left.
    ///
    /// A job inside the sandbox can end at any point here. One that ends after
    /// the first look for a process of the group leaves none to read the
    /// namespace of, which would pass for a group outside the sandbox, so the
    /// group is looked for again after the namespace is.
    fn lent_holds(&self, holder: Pid) -> bool {
        let ended = || process::test_kill_process_group(holder) == Err(Errno::SRCH);
        Some(holder) == self.sandbox
            || ended()
            || self
                .namespace
                .is_some_and(|namespace| PidNamespace::of_group(holder) == Some(namespace))
            || ended()
    }
}

impl Drop for Foreground {
    fn drop(&mut self) {
        self.hand_back();
    }
}

/// A PID namespace, by the device and inode of the `/proc` entry that names
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PidNamespace {
    device: u64,
    inode: u64,
}

impl PidNamespace {
    /// The PID namespace the process `pid` runs in: `None` where it has
    /// exited, or this process cannot read it.
    fn of(pid: Pid) -> Option<PidNamespace> {
        let stat = rustix::fs::stat(format!("/proc/{}/ns/pid", pid.as_raw_nonzero())).ok()?;
        Some(PidNamespace {
            device: stat.st_dev,
            inode: stat.st_ino,
        })
    }

    /// The PID namespace a process of the process group `group` runs in: its
    /// leader's, or, where the leader has exited while the group lives on, the
    /// first member's `/proc` lists.
    fn of_group(group: Pid) -> Option<PidNamespace> {
        PidNamespace::of(group).or_else(|| {
            std::fs::read_dir("/proc")
                .ok()?
                .flatten()
                .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
                .filter(|pid| process_group_of(*pid) == Some(group.as_raw_nonzero().get()))
                .filter_map(Pid::from_raw)
                .find_map(PidNamespace::of)
        })
    }
}

/// The process group of the process `pid`, as its `/proc` record gives it in
/// this process's PID namespace: `None` where it has exited.
///
/// Read from the record rather than asked with `getpgid`, which answers zero
/// for a process whose group has no id here, as a kernel thread's has none.
fn process_group_of(pid: i32) -> Option<i32> {
    let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
    // The command's name, in parentheses, can hold anything; the fields after
    // its last parenthesis are the state, the parent and the group.
    let after = stat.iter().rposition(|byte| *byte == b')')?;
    let fields = std::str::from_utf8(stat.get(after.saturating_add(1)..)?).ok()?;
    fields.split_ascii_whitespace().nth(2)?.parse().ok()
}

/// Whether `output` is the same terminal as `input`: two character devices of
/// one device number.
///
/// Asked of standard output once standard input is known to be the caller's
/// controlling terminal, so a yes means output goes to that terminal too. The
/// device is compared, rather than `tcgetpgrp` asked of the output as it is of
/// the input. A pseudoterminal's primary answers `tcgetpgrp` with its
/// replica's foreground group, controlling terminal or not, so a caller
/// writing into the primary of a terminal whose foreground group happened to be
/// its own would pass that test while its output reaches nobody's terminal.
/// The device numbers of a primary and its replica differ.
fn same_terminal(input: BorrowedFd<'_>, output: BorrowedFd<'_>) -> bool {
    let device = |fd| {
        rustix::fs::fstat(fd).ok().and_then(|stat| {
            (rustix::fs::FileType::from_raw_mode(stat.st_mode)
                == rustix::fs::FileType::CharacterDevice)
                .then_some(stat.st_rdev)
        })
    };
    matches!((device(input), device(output)), (Some(input), Some(output)) if input == output)
}
