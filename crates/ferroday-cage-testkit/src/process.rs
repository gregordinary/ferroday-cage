//! Host processes a test starts or watches: whether one still exists, waiting
//! for one to go, what its `stat` record says of it, how often a thread of it
//! has slept, running one with a bound
//! on how long it may take, and running one test of the test binary again as a
//! process of its own.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};

/// Whether a process with this pid exists on the host.
pub fn process_exists(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// The process group this test binary is in.
///
/// A library caller asks `mechanism::sys::process_group`, which answers `None`
/// for a group made outside the process's PID namespace. A test run is in a
/// group its harness's shell made, so here the group is always there.
#[expect(clippy::disallowed_methods)]
pub fn own_group() -> Pid {
    rustix::process::getpgrp()
}

/// Waits up to `within` for the process `pid` to be gone, and reports whether
/// it went.
///
/// Polled rather than slept for a fixed time, so a test waits only as long as
/// the process takes.
pub fn wait_gone(pid: u32, within: Duration) -> bool {
    crate::wait::within(within, || !process_exists(pid))
}

/// The processor time the process `pid` has used, in clock ticks, or `None`
/// once it is gone.
///
/// What a test holding a loop to blocking measures it by: a loop that blocks
/// uses next to none over a window it waits through, and one that spins uses
/// the whole window.
pub fn cpu_ticks(pid: u32) -> Option<u64> {
    ticks_of(&Stat::of(&format!("/proc/{pid}/stat"))?)
}

/// Watches the process `pid` for `window`, and fails the test where it uses
/// `ticks` of processor time or more over it: how a test holds a loop with
/// nothing to do to blocking rather than spinning.
///
/// The kernel counts a hundred ticks to the second. A loop that spins uses all
/// of them where the machine is idle and its share of them where it is not, and
/// one that blocks uses a handful, so `ticks` sits between the two.
///
/// # Panics
///
/// Where the process spun, or is gone before the window ends.
#[track_caller]
pub fn idle_over(pid: u32, window: Duration, ticks: u64) {
    let used = || cpu_ticks(pid).unwrap_or_else(|| panic!("the process {pid} is gone"));
    let before = used();
    std::thread::sleep(window);
    let spent = used() - before;
    assert!(
        spent < ticks,
        "the process {pid} spun: {spent} ticks of processor time over {window:?}, not under {ticks}",
    );
}

/// The processor time the thread `tid` of this process has used, in clock
/// ticks, as [`cpu_ticks`] reads a process's.
pub fn thread_ticks(tid: i32) -> u64 {
    let stat = Stat::of(&format!("/proc/self/task/{tid}/stat"))
        .expect("a thread's statistics are readable");
    ticks_of(&stat).expect("a thread's statistics hold its times")
}

/// The user and system times a `stat` record holds, fields 14 and 15, summed.
fn ticks_of(stat: &Stat) -> Option<u64> {
    Some(stat.number(14)? + stat.number(15)?)
}

/// The state the process `pid` is in, the letter `ps` shows for it: `R`
/// running, `S` sleeping, `T` stopped, `Z` exited and not yet collected, and
/// the rest proc(5) lists. `None` once it is gone.
pub fn process_state(pid: u32) -> Option<char> {
    Stat::of(&format!("/proc/{pid}/stat"))?
        .field(3)?
        .chars()
        .next()
}

/// The cgroup `pid` runs in, as a path beneath the cgroup v2 mount.
///
/// A sandbox launched into a cgroup runs in a leaf of it, so the sandbox's own
/// cgroup is the parent of its init's.
pub fn cgroup_of(pid: u32) -> PathBuf {
    let line =
        std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("the process's cgroup reads");
    let path = line
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("a cgroup v2 membership");
    PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/'))
}

/// How many processes beneath `cgroup` the kernel's OOM killer has ended, as
/// its `memory.events` counts them: zero where it has none to read.
pub fn oom_kills(cgroup: &Path) -> u64 {
    std::fs::read_to_string(cgroup.join("memory.events"))
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("oom_kill "))
        .map_or(0, |count| count.parse().expect("a count"))
}

/// The parent of the process `pid`, or `None` once it is gone.
pub fn process_parent(pid: u32) -> Option<u32> {
    Stat::of(&format!("/proc/{pid}/stat"))?
        .number(4)?
        .try_into()
        .ok()
}

/// The process group the process `pid` is in, or `None` once it is gone.
///
/// [`own_group`] asks it of this process.
pub fn process_group_of(pid: u32) -> Option<Pid> {
    let group = Stat::of(&format!("/proc/{pid}/stat"))?.number(5)?;
    Pid::from_raw(i32::try_from(group).ok()?)
}

/// The name of the program the process `pid` runs, as the kernel keeps it, cut
/// to 15 bytes, or `None` once it is gone.
pub fn process_name(pid: u32) -> Option<String> {
    let stat = Stat::of(&format!("/proc/{pid}/stat"))?;
    Some(stat.name()?.to_string())
}

/// The device number of the process `pid`'s controlling terminal, or `None`
/// where it has none or is gone.
pub fn controlling_terminal(pid: u32) -> Option<u64> {
    Stat::of(&format!("/proc/{pid}/stat"))?
        .number(7)
        .filter(|&tty| tty != 0)
}

/// How many times the thread named `name` of the process `pid` has gone to
/// sleep of its own accord, or `None` where the process has no thread of that
/// name, or is gone.
///
/// What a test holding a thread to waiting for what it serves measures it by.
/// A thread that waits in one call sleeps once, however long the wait, and one
/// that wakes at intervals to look sleeps again after each look.
///
/// The kernel keeps the first fifteen bytes of a thread's name, and `name` is
/// compared as far as that.
pub fn thread_sleeps(pid: u32, name: &str) -> Option<u64> {
    let kept = &name.as_bytes()[..name.len().min(15)];
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .ok()?
        .filter_map(Result::ok)
        .find_map(|thread| {
            let named = std::fs::read(thread.path().join("comm")).ok()?;
            if named.strip_suffix(b"\n").unwrap_or(&named) != kept {
                return None;
            }
            let status = std::fs::read_to_string(thread.path().join("status")).ok()?;
            status_field(&status, "voluntary_ctxt_switches")?
                .parse()
                .ok()
        })
}

/// The value of the field `name` in `status`, the text of a process's `status`
/// record, as a command inside a sandbox reads its own and prints it: what
/// follows `name:` on its line, trimmed.
pub fn status_field<'a>(status: &'a str, name: &str) -> Option<&'a str> {
    status.lines().find_map(|line| {
        let (field, value) = line.split_once(':')?;
        (field == name).then_some(value.trim())
    })
}

/// A process's or a thread's `stat` record.
struct Stat(String);

impl Stat {
    /// The record at `path`, or `None` where it cannot be read, as once its
    /// process is gone.
    fn of(path: &str) -> Option<Stat> {
        std::fs::read_to_string(path).ok().map(Stat)
    }

    /// The process's name, the second field, without its parentheses.
    fn name(&self) -> Option<&str> {
        self.0.get(self.0.find('(')? + 1..self.0.rfind(')')?)
    }

    /// Field `number` of the record, numbered from 1 as proc(5) numbers them.
    ///
    /// The second field is the process's name in parentheses, which may itself
    /// hold spaces and parentheses, so every field after it is counted from
    /// past the last `)`. The first two are not read.
    fn field(&self, number: usize) -> Option<&str> {
        let after_name = &self.0[self.0.rfind(')')? + 1..];
        after_name.split_whitespace().nth(number.checked_sub(3)?)
    }

    /// Field `number` of the record, read as a number.
    fn number(&self, number: usize) -> Option<u64> {
        self.field(number)?.parse().ok()
    }
}

/// The name the test harness lists a test by: `test_name!(probe_reach)` is
/// the function `probe_reach` of the module it is written in, as [`rerun`],
/// [`rerun_args`] and a helper that runs a test again take it.
///
/// The name is the module's path below its crate, then the test's own, so it
/// follows the test through a move between modules or into another test
/// binary, where a path written out by hand goes stale. The function must be
/// in scope where the macro is written, so a test renamed without its caller
/// fails to build: the harness runs no test for a name it does not list, and
/// a run of nothing passes.
#[macro_export]
macro_rules! test_name {
    ($test:ident) => {{
        let _ = $test;
        $crate::process::listed_name(module_path!(), stringify!($test))
    }};
}

/// The name the test harness lists test `test` of the module at `module_path`
/// by: the path without its first segment, the crate's own name, which the
/// harness leaves out, then `test`. What [`test_name!`] expands to.
pub fn listed_name(module_path: &str, test: &str) -> String {
    match module_path.split_once("::") {
        Some((_, below)) => format!("{below}::{test}"),
        None => test.to_string(),
    }
}

/// The arguments that run one test of a test binary alone: `test` by its exact
/// name, as the harness lists it ([`test_name!`]), on one thread, with what it
/// prints left uncaptured for the process that started it to read.
///
/// For a test binary started where [`rerun`] cannot start it, such as inside a
/// sandbox, as the command a launch executes.
pub fn rerun_args(test: &str) -> [&str; 4] {
    ["--exact", test, "--nocapture", "--test-threads=1"]
}

/// A command that runs this test binary again, for `test` alone, with
/// [`rerun_args`]: a test that changes what is process-wide, or that must stand
/// where a test process cannot, runs its part as a process of its own. `test`
/// is the name [`test_name!`] gives.
///
/// Its standard input is null and its output is piped, for [`run_bounded`], or
/// [`spawn_grouped`] then [`finish_bounded`], to collect. A test that wants
/// other streams sets them before starting it, and starts it through one of
/// those, or through the pseudoterminal harness's `spawn_controlled` with a
/// deadline of its own, so a run that never ends fails its test rather than
/// hanging the suite.
pub fn rerun(test: &str) -> Command {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let mut command = Command::new(exe);
    command.args(rerun_args(test));
    collected(command)
}

/// [`rerun`], started with `signal` ignored, for a test of what a process that
/// ignores one meets: a write past a file-size limit fails where `SIGXFSZ` is
/// ignored, and ends the process where it is not.
///
/// A disposition of ignore outlasts an `execve`, so a shell sets it and becomes
/// the test binary, and the test states none of its own, which would take
/// `unsafe`. Not for `SIGPIPE`, which Rust's runtime sets for itself as every
/// test binary starts.
pub fn rerun_ignoring(test: &str, signal: Signal) -> Command {
    let again = rerun(test);
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", r#"trap '' "$1" && shift && exec "$@""#, "sh"])
        .arg(signal.as_raw().to_string())
        .arg(again.get_program())
        .args(again.get_args());
    collected(command)
}

/// `command` with its standard input null and its output piped, as [`rerun`]
/// says.
fn collected(mut command: Command) -> Command {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

/// Runs `command` to its end and returns what it wrote to whichever of its
/// streams are piped, failing the test if the run outlasts `patience`.
///
/// libtest has no per-test deadline of its own, and a run that never finishes
/// is exactly the failure a relay's tests exist to catch, so it is killed and
/// reported rather than left to hang the suite. The command starts as the
/// leader of a process group of its own, through [`spawn_grouped`], so that
/// what it started dies with it.
#[track_caller]
pub fn run_bounded(command: &mut Command, patience: Duration) -> Output {
    finish_bounded(spawn_grouped(command), patience)
}

/// Starts `command` as the leader of a process group of its own, which is
/// what [`finish_bounded`] needs of the child it bounds.
///
/// A run that outlasts its patience is ended by its group, so whatever it
/// started goes with it, and a process the run left behind holding one of its
/// streams is killed rather than waited on.
#[track_caller]
pub fn spawn_grouped(command: &mut Command) -> Child {
    use std::os::unix::process::CommandExt as _;

    command
        .process_group(0)
        .spawn()
        .expect("the command starts")
}

/// Waits for `child` to end and returns what it wrote to its piped streams,
/// failing the test if the whole of that outlasts `patience`.
///
/// For a test that writes to the child's input first. Its input, where it is
/// piped and the test still holds it, is closed before the wait, so a child
/// reading its input to the end reaches it. `child` leads a process group of
/// its own, as [`spawn_grouped`] starts one. The piped streams are read on
/// threads of their own while the wait runs, so a child whose output fills its
/// pipe is collected rather than mistaken for a hang.
///
/// The patience covers the streams as well as the exit. A stream ends only when
/// every process holding it has gone, and a process the child left behind can
/// hold one open long after the child exited; past the patience, the child's
/// group is killed and the test fails, naming the stream. The child is not
/// reaped until then, so its pid, which names the group, cannot have been
/// reused by the time the group is signalled.
#[track_caller]
pub fn finish_bounded(mut child: Child, patience: Duration) -> Output {
    let pid = pid_of(&child);
    assert_eq!(
        rustix::process::getpgid(Some(pid)),
        Ok(pid),
        "a bounded run is ended by its process group, so the child must lead one; start it \
         with spawn_grouped",
    );
    drop(child.stdin.take());
    let stdout = child.stdout.take().map(collect);
    let stderr = child.stderr.take().map(collect);
    let deadline = Instant::now().checked_add(patience);

    if !exited_by(pid, deadline) {
        end_group(pid, &mut child);
        panic!("the run did not finish within {patience:?}");
    }
    let mut drained = |stream: Option<Receiver<Vec<u8>>>, name: &str| {
        let Some(stream) = stream else {
            return Vec::new();
        };
        let received = match deadline {
            Some(deadline) => {
                stream.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            }
            None => stream.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match received {
            Ok(bytes) => bytes,
            Err(RecvTimeoutError::Timeout) => {
                end_group(pid, &mut child);
                panic!(
                    "the run exited, but its {name} was still open {patience:?} after it \
                     began: a process the run left behind holds it"
                );
            }
            Err(RecvTimeoutError::Disconnected) => panic!("the reader of the run's {name} failed"),
        }
    };
    let stdout = drained(stdout, "standard output");
    let stderr = drained(stderr, "standard error");
    let status = child.wait().expect("the child can be reaped");
    Output {
        status,
        stdout,
        stderr,
    }
}

/// Waits until the process `pid`, a child of this one, has exited, and reports
/// whether it did before `deadline`, or waits for as long as it takes where
/// there is none. The child is not reaped: its pid stays its own, and the group
/// it names stays signallable.
///
/// A pidfd is readable once its process has exited, so the wait ends with the
/// process rather than at the next of a series of looks.
fn exited_by(pid: Pid, deadline: Option<Instant>) -> bool {
    use rustix::process::{PidfdFlags, WaitId, WaitIdOptions};

    let Some(deadline) = deadline else {
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT;
        rustix::io::retry_on_intr(|| rustix::process::waitid(WaitId::Pid(pid), options))
            .expect("the child can be waited for");
        return true;
    };
    let process = rustix::process::pidfd_open(pid, PidfdFlags::empty())
        .expect("an unreaped child has a pidfd");
    crate::fd::readable_by(&process, deadline)
}

/// Kills the process group `pid` leads, and reaps its leader, `child`.
fn end_group(pid: Pid, child: &mut Child) {
    // The group may already be empty but for its unreaped leader.
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    let _ = child.wait();
}

/// The pid of a child process, as rustix names one, for a test that signals it
/// or waits on it by hand.
pub fn pid_of(child: &Child) -> Pid {
    let raw = i32::try_from(child.id()).expect("a pid fits an i32");
    Pid::from_raw(raw).expect("a child's pid is positive")
}

/// Reads `stream` to its end on a thread of its own, and hands over what it
/// read.
fn collect(mut stream: impl Read + Send + 'static) -> Receiver<Vec<u8>> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stream
            .read_to_end(&mut bytes)
            .expect("the stream is readable");
        // The receiver is gone only when the test already failed.
        let _ = sender.send(bytes);
    });
    receiver
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shell running `script`, with both output streams piped.
    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command
    }

    /// Set in the rerun of the test below, which reads its own dispositions.
    const IGNORING: &str = "FERRODAY_CAGE_TEST_KIT_IGNORING";

    #[test]
    fn a_rerun_starts_with_the_signal_ignored() {
        let ignored = || {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let mask = status_field(&status, "SigIgn").expect("the ignored signals are listed");
            let mask = u64::from_str_radix(mask, 16).expect("the mask is hexadecimal");
            mask & 1 << (Signal::XFSZ.as_raw() - 1) != 0
        };
        if std::env::var_os(IGNORING).is_some() {
            assert!(ignored(), "SIGXFSZ is not ignored");
            return;
        }
        assert!(!ignored(), "the test process ignores SIGXFSZ already");
        let output = run_bounded(
            rerun_ignoring(
                &crate::test_name!(a_rerun_starts_with_the_signal_ignored),
                Signal::XFSZ,
            )
            .env(IGNORING, "1"),
            Duration::from_secs(60),
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{}\n{stdout}", output.status);
        assert!(
            stdout.contains("1 passed"),
            "the rerun ran the test: {stdout}"
        );
    }

    /// The pid a script recorded in `file`.
    fn recorded_pid(file: &Path) -> u32 {
        std::fs::read_to_string(file)
            .expect("the script recorded a pid")
            .trim()
            .parse()
            .expect("a pid")
    }

    #[test]
    fn a_process_that_sleeps_is_idle_and_one_that_loops_is_not() {
        let watched = |script: &str| {
            let mut child = spawn_grouped(Command::new("sh").args(["-c", script]));
            let window = Duration::from_millis(500);
            let held = std::panic::catch_unwind(|| idle_over(child.id(), window, 10));
            end_group(pid_of(&child), &mut child);
            held.is_ok()
        };
        assert!(watched("exec sleep 30"), "a sleep was taken for a spin");
        assert!(!watched("while :; do :; done"), "a spin was taken for idle");
    }

    #[test]
    fn a_childs_stat_record_names_its_parent_its_group_and_its_end() {
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("the child starts");
        assert_eq!(process_parent(child.id()), Some(std::process::id()));
        assert_eq!(process_group_of(child.id()), Some(own_group()));
        assert_eq!(process_name(child.id()).as_deref(), Some("sleep"));
        child.kill().expect("the child is killed");
        let pid = pid_of(&child);
        assert!(
            exited_by(pid, Instant::now().checked_add(Duration::from_secs(30))),
            "the child outlived its kill",
        );
        // Exited and not yet collected, its record is still there to read.
        assert_eq!(process_state(child.id()), Some('Z'));
        child.wait().expect("the child is collected");
        assert_eq!(process_state(child.id()), None);
        assert_eq!(process_name(child.id()), None);
    }

    #[test]
    fn a_bounded_run_returns_its_status_and_its_streams() {
        let output = run_bounded(
            &mut shell("echo out; echo err >&2; exit 3"),
            Duration::from_secs(30),
        );
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(output.stdout, b"out\n");
        assert_eq!(output.stderr, b"err\n");

        // A patience the clock cannot count to the end of is no bound at all.
        let output = run_bounded(&mut shell("exit 3"), Duration::MAX);
        assert_eq!(output.status.code(), Some(3));
    }

    #[test]
    fn a_child_reading_its_input_to_the_end_is_handed_the_end() {
        // The input is piped and still held here: a child that reads it to the
        // end would wait forever on a test that forgot to close it.
        let mut command = shell("cat; echo read");
        command.stdin(std::process::Stdio::piped());
        let mut child = spawn_grouped(&mut command);
        std::io::Write::write_all(
            child.stdin.as_mut().expect("the input is piped"),
            b"typed\n",
        )
        .expect("the input takes a line");
        let output = finish_bounded(child, Duration::from_secs(30));
        assert!(output.status.success(), "{:?}", output.status);
        assert_eq!(output.stdout, b"typed\nread\n");
    }

    #[test]
    fn a_stream_a_leftover_process_holds_open_fails_the_run_in_time() {
        // The shell exits at once, and the `sleep` it leaves behind holds its
        // standard output for half a minute. Reading that stream to its end
        // would wait the half minute out; the run's patience bounds it instead.
        let dir = crate::scratch::scratch_dir("testkit-leftover-stream");
        let pid_file = dir.join("pid");
        let script = format!(
            "sleep 30 & echo $! > '{}'; echo started",
            pid_file.display()
        );
        let started = Instant::now();
        let ended =
            std::panic::catch_unwind(|| run_bounded(&mut shell(&script), Duration::from_secs(2)));
        let message = *ended
            .expect_err("a held stream fails the run")
            .downcast::<String>()
            .expect("a formatted message");
        assert!(message.contains("standard output"), "{message}");
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
        // The leftover was in the run's process group, and went with it.
        assert!(wait_gone(recorded_pid(&pid_file), Duration::from_secs(10)));
    }

    #[test]
    fn a_run_past_its_patience_is_ended_with_its_process_group() {
        let dir = crate::scratch::scratch_dir("testkit-group-timeout");
        let pid_file = dir.join("pid");
        let script = format!("sleep 30 & echo $! > '{}'; sleep 30", pid_file.display());
        let ended =
            std::panic::catch_unwind(|| run_bounded(&mut shell(&script), Duration::from_secs(2)));
        let message = *ended
            .expect_err("a run past its patience fails")
            .downcast::<String>()
            .expect("a formatted message");
        assert!(message.contains("did not finish"), "{message}");
        assert!(wait_gone(recorded_pid(&pid_file), Duration::from_secs(10)));
    }

    #[test]
    fn a_child_outside_a_group_of_its_own_is_refused() {
        // Ending such a child's group would signal the group of the test
        // itself, so the runner asks for one it can end instead.
        let child = shell("exit 0").spawn().expect("the shell starts");
        let ended = std::panic::catch_unwind(|| finish_bounded(child, Duration::from_secs(30)));
        let message = *ended
            .expect_err("a child sharing the test's group is refused")
            .downcast::<String>()
            .expect("a formatted message");
        assert!(message.contains("spawn_grouped"), "{message}");
    }

    #[test]
    fn a_test_is_named_as_the_harness_lists_it() {
        let name = crate::test_name!(a_test_is_named_as_the_harness_lists_it);
        assert_eq!(
            name,
            "process::tests::a_test_is_named_as_the_harness_lists_it"
        );
        let mut listing =
            Command::new(std::env::current_exe().expect("the test binary has a path"));
        listing
            .args(["--list", "--exact", &name])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let output = run_bounded(&mut listing, Duration::from_secs(30));
        let listed = String::from_utf8_lossy(&output.stdout);
        assert!(listed.contains(&format!("{name}: test")), "{listed}");
    }

    #[test]
    fn a_test_at_a_crate_root_is_named_by_itself() {
        assert_eq!(listed_name("cgroup", "probe_reach"), "probe_reach");
        assert_eq!(
            listed_name("fcage::session", "probe_session_peer"),
            "session::probe_session_peer"
        );
    }
}
