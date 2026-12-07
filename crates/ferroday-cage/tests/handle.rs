//! Integration tests for the running-sandbox handle: deadlines, kill,
//! terminate, cross-thread signaling, and the stop-with-caller tie.

mod common;

use common::{Collect, process_exists, wait_gone};

use std::time::{Duration, Instant};

use ferroday_cage::{Cage, Error, Exec, Running, Stdio, Terminal};
use rustix::io::Errno;
use rustix::pipe::{PipeFlags, pipe_with};
use rustix::process::Signal;

#[test]
fn a_deadline_expires_and_a_kill_ends_the_sandbox() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let mut running = common::shell(rootfs, "sleep 30")
        .spawn()
        .expect("the sandbox launches");
    assert!(running.pid() > 0);
    // An already-expired deadline pumps nothing and reports expiry.
    let expired = running
        .wait_timeout(Duration::ZERO)
        .expect("the wait survives an expired deadline");
    assert_eq!(expired, None);
    assert_eq!(running.usage(), None, "no usage before the outcome");
    let outcome = running
        .wait_timeout(Duration::from_millis(200))
        .expect("the deadline wait completes");
    assert_eq!(outcome, None, "the command must still be running");
    running.kill().expect("the kill is delivered");
    let status = running.wait().expect("the wait completes after a kill");
    assert_eq!(status.signal(), Some(9), "expected termination by SIGKILL");
    // The kill ended the init, which would have reported it.
    assert_eq!(running.usage(), None, "a killed namespace reports no usage");
}

#[test]
fn a_supervisor_that_ended_before_a_kill_is_lost_rather_than_killed() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let mut running = common::shell(rootfs, "sleep 30")
        .spawn()
        .expect("the sandbox launches");
    // The init ends by a signal the handle did not send, as the kernel's
    // out-of-memory killer would end it: exited, whether or not whatever it
    // was reparented to has collected it yet.
    let pid = running.pid();
    let init = rustix::process::Pid::from_raw(i32::try_from(pid).expect("a pid fits"))
        .expect("a pid is not zero");
    rustix::process::kill_process(init, Signal::KILL).expect("the init is signaled");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !matches!(common::process_state(pid), None | Some('Z')) {
        assert!(Instant::now() < deadline, "the init outlived its kill");
        std::thread::sleep(Duration::from_millis(10));
    }
    running
        .kill()
        .expect("a kill of an ended sandbox is no failure");
    assert!(
        matches!(running.wait(), Err(Error::SupervisorLost)),
        "a kill that reached nothing is not the outcome"
    );
}

#[test]
fn a_kill_without_a_pid_namespace_reports_the_observed_status() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let mut running = Cage::builder()
        .rootfs(rootfs)
        .pid_namespace(false)
        .command("/bin/sh")
        .args(["-c", "sleep 30"])
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    running.kill().expect("the kill is delivered");
    let status = running.wait().expect("the wait completes after a kill");
    assert_eq!(status.signal(), Some(9), "expected termination by SIGKILL");
    // The kill ended only the command; the launch stage collected it.
    assert!(running.usage().is_some(), "the observed kill carries usage");
}

#[test]
fn a_kill_ends_a_wait_whose_launch_stage_the_command_stopped() {
    // Without a PID namespace the command runs as the launch stage's own user,
    // and the stage supervises it from outside: stopped, it would collect and
    // report nothing, and the wait after a kill would never end.
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    for script in ["kill -STOP $PPID; sleep 30", "kill -STOP $PPID; exit 7"] {
        let mut running = Cage::builder()
            .rootfs(rootfs)
            .pid_namespace(false)
            .command("/bin/sh")
            .args(["-c", script])
            .build()
            .expect("a valid sandbox configuration")
            .spawn()
            .expect("the sandbox launches");
        let stopped = running
            .wait_timeout(Duration::from_millis(500))
            .expect("the deadline wait completes");
        assert_eq!(stopped, None, "{script}: the stage reports nothing stopped");
        running.kill().expect("the kill is delivered");
        let status = running
            .wait_timeout(Duration::from_secs(10))
            .expect("the wait completes")
            .unwrap_or_else(|| panic!("{script}: the wait outlasted the kill"));
        assert!(
            status.signal() == Some(9) || status.code() == Some(7),
            "{script}: {status:?}"
        );
        assert!(running.usage().is_some(), "{script}: the stage reported");
    }
}

/// A busybox shell loop costing a third of a second of processor time on an
/// ordinary host, and never less than [`LOOP_FLOOR`].
const CPU_LOOP: &str = "i=0; while [ $i -lt 300000 ]; do i=$((i+1)); done";

/// The processor time [`CPU_LOOP`] is held to: well under what it costs, so a
/// loaded host still passes, and well over what the rest of a script costs.
const LOOP_FLOOR: Duration = Duration::from_millis(150);

/// The processor time a process's usage reports, user and system together.
/// Drives `running` to its outcome through the readiness descriptor and
/// `try_wait` alone, as an event loop would, and reports how many calls it
/// took.
fn drive(running: &mut ferroday_cage::Running<'_>) -> (ferroday_cage::ExitStatus, usize) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut calls = 0;
    loop {
        calls += 1;
        if let Some(status) = running.try_wait().expect("the channels are served") {
            return (status, calls);
        }
        assert!(
            common::readable_by(&*running, deadline),
            "the descriptor became readable while the sandbox had work",
        );
    }
}

#[test]
fn the_readiness_descriptor_drives_a_capturing_launch_to_its_outcome() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let cage = common::shell(rootfs, "echo out; sleep 0.3; echo done");
    let mut observer = Collect::default();
    let (status, calls) = {
        let mut running = cage
            .spawn_with(&mut observer)
            .expect("the sandbox launches");
        let (status, calls) = drive(&mut running);
        // Fused, as a wait is, and quiet: an event loop that went on waiting
        // on the descriptor would not be woken again.
        assert_eq!(running.try_wait().expect("fused"), Some(status));
        assert!(
            !common::readable_by(&running, Instant::now() + Duration::from_millis(200)),
            "the descriptor is quiet once the outcome is known",
        );
        assert!(
            running.usage().is_some(),
            "the usage arrives with the outcome"
        );
        (status, calls)
    };
    assert!(status.success(), "{status}");
    assert_eq!(observer.stdout, b"out\ndone\n");
    // A loop that spun on a descriptor readable for nothing would call
    // thousands of times in the command's 300 ms.
    assert!(calls < 50, "{calls} calls");
}

#[test]
fn the_readiness_descriptor_reports_work_before_any_wait_asks_for_it() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    // However the handle is made, its descriptor is readable once the command
    // it runs has ended, with nothing asked of the handle first.
    fn ends(running: &mut Running<'_>, made: &str) {
        let deadline = Instant::now() + Duration::from_secs(30);
        assert!(
            common::readable_by(&*running, deadline),
            "{made}: the descriptor never became readable",
        );
        let (status, _) = drive(running);
        assert!(status.success(), "{made}: {status}");
    }
    let brief = common::shell(rootfs, "exit 0");
    ends(&mut brief.spawn().expect("the sandbox launches"), "spawn");
    let pending = brief.spawn_pending().expect("the launch is held");
    ends(&mut pending.proceed().expect("the command runs"), "proceed");
    let (mut running, pty) = brief
        .spawn_terminal(&Terminal::new())
        .expect("the sandbox launches");
    ends(&mut running, "spawn_terminal");
    drop(pty);

    let mut sandbox = common::shell(rootfs, "sleep 30")
        .spawn()
        .expect("the sandbox launches");
    let exec = Exec::new("/bin/true");
    ends(&mut sandbox.exec(&exec).expect("the command runs"), "exec");
    let (mut running, pty) = sandbox
        .exec_terminal(&exec, &Terminal::new())
        .expect("the command runs");
    ends(&mut running, "exec_terminal");
    drop(pty);
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");

    // A captured stream is reported as well, while the command runs on.
    let speaking = common::shell(rootfs, "echo out; sleep 30");
    let mut observer = Collect::default();
    let mut running = speaking
        .spawn_with(&mut observer)
        .expect("the sandbox launches");
    assert!(
        common::readable_by(&running, Instant::now() + Duration::from_secs(30)),
        "the descriptor reports the output",
    );
    assert_eq!(running.try_wait().expect("the output is served"), None);
    running.kill().expect("the kill is delivered");
    running.wait().expect("the outcome is collected");
    drop(running);
    assert_eq!(observer.stdout, b"out\n");
}

#[test]
fn the_readiness_descriptor_reports_a_kill() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let mut running = common::shell(rootfs, "sleep 30")
        .spawn()
        .expect("the sandbox launches");
    assert!(
        !common::readable_by(&running, Instant::now() + Duration::from_millis(100)),
        "nothing is ready while the command sleeps",
    );
    running.kill().expect("the kill is delivered");
    let (status, calls) = drive(&mut running);
    assert_eq!(status.signal(), Some(9), "{status}");
    assert!(calls < 50, "{calls} calls");
}

#[test]
fn a_core_dump_is_reported_as_the_kernel_reported_it() {
    use std::os::unix::process::ExitStatusExt;

    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    // Whether the kernel dumps a core is the host's to decide, through its
    // `core_pattern`, so the reference is the same crash outside a sandbox.
    let crash = "kill -SEGV $$";
    let reference = std::process::Command::new("/bin/sh")
        .args(["-c", crash])
        .status()
        .expect("the reference runs");
    assert_eq!(reference.signal(), Some(11), "{reference:?}");
    let status = common::shell(rootfs, crash)
        .run()
        .expect("the sandbox runs to completion");
    assert_eq!(status.signal(), Some(11), "{status}");
    assert_eq!(
        status.core_dumped(),
        reference.core_dumped(),
        "the sandbox reports what the kernel did: {status}",
    );
    assert_eq!(status.shell_code(), 139, "the flag changes no shell code");

    // A signal whose default action dumps nothing reports no dump.
    let killed = common::shell(rootfs, "kill -KILL $$")
        .run()
        .expect("the sandbox runs");
    assert_eq!(killed.signal(), Some(9));
    assert!(!killed.core_dumped(), "{killed}");
}

/// The collected processes' processor time, user and system together.
fn cpu(usage: ferroday_cage::ResourceUsage) -> Duration {
    let reported = |time: Option<Duration>| time.expect("the init reports the processor time");
    reported(usage.user_time) + reported(usage.system_time)
}

/// The collected processes' peak resident set.
fn peak(usage: ferroday_cage::ResourceUsage) -> u64 {
    usage
        .peak_rss_bytes
        .expect("the init reports the peak resident set")
}

#[test]
fn the_usage_reports_processor_time_and_peak_memory() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    // The peak cannot fall below the floor the launching process sets, this
    // test process's own resident set (see `ResourceUsage::peak_rss_bytes`),
    // so a buffer below the floor would pass unseen. A run that allocates
    // nothing measures the floor, and the buffer is placed above it.
    let floor = common::shell(rootfs, "true")
        .output()
        .expect("the sandbox runs to completion")
        .usage
        .expect("the init reports the usage");
    let floor = peak(floor);
    let buffer_mib = (floor >> 20) + 64;
    // `dd` reads into a buffer of its block size, so the whole buffer is
    // resident; it runs as a child the shell waits for.
    let script =
        format!("{CPU_LOOP}; dd if=/dev/zero of=/dev/null bs={buffer_mib}M count=1 2>/dev/null");
    let output = common::shell(rootfs, &script)
        .output()
        .expect("the sandbox runs to completion");
    assert!(output.status.success(), "{output:?}");
    let usage = output.usage.expect("the init reports the usage");
    assert!(cpu(usage) >= LOOP_FLOOR, "{usage:?}");
    assert!(
        peak(usage) >= buffer_mib << 20,
        "a {buffer_mib} MiB buffer over a floor of {floor} bytes: {usage:?}"
    );
    assert_eq!(peak(usage) % 1024, 0, "{usage:?}");

    // The handle reports the same figure once its wait has returned.
    let mut running = common::shell(rootfs, CPU_LOOP)
        .spawn()
        .expect("the sandbox launches");
    let status = running.wait().expect("the wait completes");
    assert!(status.success());
    let usage = running.usage().expect("the init reports the usage");
    assert!(cpu(usage) >= LOOP_FLOOR, "{usage:?}");
}

/// A script whose processor time is spent in an orphan: the loop runs in a
/// process whose parent exits at once, and the command waits for the loop's
/// marker without waiting for the process.
const ORPHAN: &str = "(sh -c 'LOOP; touch /tmp/done' &); \
     while [ ! -e /tmp/done ]; do sleep 0.1; done; sleep 0.2";

#[test]
fn an_orphan_counts_under_a_pid_namespace_and_not_without_one() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let script = ORPHAN.replace("LOOP", CPU_LOOP);

    // The orphan reparents to the init, which collects it.
    let output = common::shell(rootfs, &script)
        .output()
        .expect("the sandbox runs to completion");
    assert!(output.status.success(), "{output:?}");
    let usage = output.usage.expect("the init reports the usage");
    assert!(
        cpu(usage) >= LOOP_FLOOR,
        "the orphan was not counted: {usage:?}"
    );

    // Without a PID namespace the orphan reparents outside the sandbox, so
    // only the command's own polling counts.
    let output = Cage::builder()
        .rootfs(rootfs)
        .pid_namespace(false)
        .command("/bin/sh")
        .args(["-c", &script])
        .build()
        .expect("a valid sandbox configuration")
        .output()
        .expect("the sandbox runs to completion");
    assert!(output.status.success(), "{output:?}");
    let usage = output.usage.expect("the launch stage reports the usage");
    assert!(cpu(usage) < LOOP_FLOOR, "the orphan was counted: {usage:?}");
}

#[test]
fn terminate_is_trappable_for_a_graceful_exit() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    // The trap can only fire while the shell is interruptible, hence
    // sleep-in-background plus `wait`.
    let mut running = common::shell(rootfs, "trap 'exit 7' TERM; sleep 30 & wait $!")
        .spawn()
        .expect("the sandbox launches");
    let outcome = running
        .wait_timeout(Duration::from_millis(200))
        .expect("the deadline wait completes");
    assert_eq!(outcome, None, "the command must still be running");
    running
        .terminate()
        .expect("the termination request is sent");
    let status = running.wait().expect("the wait completes");
    assert_eq!(status.code(), Some(7), "expected the TERM trap's exit code");
}

#[test]
fn waits_are_fused_and_late_signals_are_not_errors() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let mut running = common::shell(rootfs, "exit 5")
        .spawn()
        .expect("the sandbox launches");
    let first = running.wait().expect("the first wait completes");
    assert_eq!(first.code(), Some(5));
    let second = running.wait().expect("a repeated wait returns the fuse");
    assert_eq!(second.code(), Some(5));
    let deadline = running
        .wait_deadline(Instant::now())
        .expect("a fused deadline wait succeeds");
    assert_eq!(deadline, Some(first));
    running
        .kill()
        .expect("killing an exited sandbox is a no-op");
    running
        .terminate()
        .expect("terminating an exited sandbox is a no-op");
    running
        .signal(Signal::INT.as_raw())
        .expect("signaling an exited sandbox is a no-op");
}

/// How long a test waits for an outcome it expects promptly.
const PATIENCE: Duration = Duration::from_secs(30);

/// Launches `script` under the fixture's shell, with a PID namespace or
/// without, and returns once the script has written to its standard output, a
/// pipe: a command whose traps are set, for a signal to find.
fn ready_shell(rootfs: &std::path::Path, pid_namespace: bool, script: &str) -> Running<'static> {
    let (ready, said) = pipe_with(PipeFlags::CLOEXEC).expect("a pipe");
    let running = Cage::builder()
        .rootfs(rootfs)
        .pid_namespace(pid_namespace)
        .stop_with_caller(true)
        .stdout(Stdio::from_fd(said))
        .command("/bin/sh")
        .args(["-c", script])
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    assert!(
        common::readable_by(&ready, Instant::now() + PATIENCE),
        "the script never said it was ready"
    );
    running
}

#[test]
fn a_signal_reaches_the_command_through_its_supervisor() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    // With a PID namespace the supervisor is the command's init, which takes
    // from outside only the signals it handles; without one it is the launch
    // stage. Either forwards the signal to the command.
    let script = "trap 'kill $!; exit 3' INT; trap 'kill $!; exit 4' HUP; echo ready; \
                  sleep 30 & wait $!";
    for pid_namespace in [true, false] {
        let mut running = ready_shell(rootfs, pid_namespace, script);
        running
            .signal(Signal::INT.as_raw())
            .expect("the signal is sent");
        let status = common::outcome_within(&mut running, PATIENCE);
        assert_eq!(status.code(), Some(3), "PID namespace {pid_namespace}");

        // A kill handle signals from wherever it is held.
        let mut running = ready_shell(rootfs, pid_namespace, script);
        let handle = running.kill_handle().expect("a kill handle is available");
        std::thread::spawn(move || handle.signal(Signal::HUP.as_raw()))
            .join()
            .expect("the signaling thread finishes")
            .expect("the signal is sent");
        let status = common::outcome_within(&mut running, PATIENCE);
        assert_eq!(status.code(), Some(4), "PID namespace {pid_namespace}");
    }
}

#[test]
fn a_signal_the_kernel_does_not_name_is_refused() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let mut running = common::sleeper(rootfs)
        .spawn()
        .expect("the sandbox launches");
    let handle = running.kill_handle().expect("a kill handle is available");
    // Zero asks after a process rather than signaling it, the real-time
    // signals are a libc's as much as the command's, and the rest name none.
    for number in [0, -1, 34, 64, 65, 256] {
        for refused in [running.signal(number), handle.signal(number)] {
            match refused {
                Err(Error::Signal { source, .. }) => assert_eq!(
                    source.raw_os_error(),
                    Some(Errno::INVAL.raw_os_error()),
                    "{number}"
                ),
                other => panic!("{number}: {other:?}"),
            }
        }
    }
    assert_eq!(
        running
            .wait_timeout(Duration::from_millis(100))
            .expect("the wait completes"),
        None,
        "nothing reached the command"
    );
    running.kill().expect("the kill is delivered");
    running.wait().expect("the outcome is collected");
}

#[test]
fn a_kill_handle_unblocks_a_waiting_thread() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let mut running = common::shell(rootfs, "sleep 30")
        .spawn()
        .expect("the sandbox launches");
    let handle = running.kill_handle().expect("a kill handle is available");
    let killer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        handle.kill().expect("the kill is delivered");
    });
    let status = running.wait().expect("the wait completes after the kill");
    assert_eq!(status.signal(), Some(9));
    killer.join().expect("the killer thread completes");
}

#[test]
fn output_produced_before_a_kill_is_drained_by_the_wait_after_it() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let mut observer = Collect::default();
    let cage = common::shell(rootfs, "echo before-kill; sleep 30");
    let mut running = cage
        .spawn_with(&mut observer)
        .expect("the sandbox launches");
    let outcome = running
        .wait_timeout(Duration::from_millis(500))
        .expect("the deadline wait completes");
    assert_eq!(outcome, None, "the command must still be running");
    running.kill().expect("the kill is delivered");
    let status = running.wait().expect("the wait completes");
    assert_eq!(status.signal(), Some(9));
    assert_eq!(observer.stdout, b"before-kill\n");
}

/// How much memory the floor test's caller holds resident when it launches,
/// in MiB.
const FLOOR_MIB: usize = 128;

/// Not a test of its own: when `FERRODAY_CAGE_TEST_PEAK_FLOOR` is set, this
/// holds [`FLOOR_MIB`] of memory resident, runs a sandbox whose command
/// allocates nothing, and prints the peak its usage reports.
#[test]
fn helper_report_peak() {
    if std::env::var_os("FERRODAY_CAGE_TEST_PEAK_FLOOR").is_none() {
        return;
    }
    let rootfs = common::fixture_rootfs().expect("the fixture root is provisioned");
    // Written to, page by page, so every page is resident rather than mapped.
    let held = vec![1u8; FLOOR_MIB << 20];
    let output = common::shell(rootfs, "true")
        .output()
        .expect("the sandbox runs to completion");
    let usage = output.usage.expect("the init reports the usage");
    println!("peak={}", peak(usage));
    std::hint::black_box(&held);
}

#[test]
fn the_peak_is_at_least_the_launching_process_resident_set() {
    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    // The launch forks copies of its caller down to the command, and the
    // kernel counts the resident set of the image an `execve` replaces toward
    // the process that executes it. A caller holding much more than the
    // command ever does sets the figure, as `ResourceUsage::peak_rss_bytes`
    // states.
    let output = common::run_bounded(
        common::rerun("helper_report_peak").env("FERRODAY_CAGE_TEST_PEAK_FLOOR", "1"),
        Duration::from_secs(60),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{stdout}");
    // The harness names the test before running it on its one thread, and
    // ends that line only once it has run, so the report lands on it.
    let peak: u64 = stdout
        .lines()
        .find_map(|line| Some(line.split_once("peak=")?.1))
        .expect("the helper reports the peak")
        .trim()
        .parse()
        .expect("a number");
    assert!(peak >= (FLOOR_MIB as u64) << 20, "{peak} bytes");
}

/// Not a test of its own: when `FERRODAY_CAGE_TEST_HELPER` is set, this
/// spawns a long-running sandbox, writes its supervisor pid to the file
/// named by `FERRODAY_CAGE_TEST_PIDFILE`, and exits without waiting — the
/// subject of the stop-with-caller tests, which run this test binary as a
/// child process. Without the variable it does nothing.
#[test]
fn helper_spawn_and_abandon() {
    let Ok(mode) = std::env::var("FERRODAY_CAGE_TEST_HELPER") else {
        return;
    };
    let pidfile =
        std::env::var("FERRODAY_CAGE_TEST_PIDFILE").expect("the helper is given a pid file path");
    let Some(rootfs) = common::fixture_rootfs() else {
        panic!("the helper requires user namespaces");
    };
    let running = Cage::builder()
        .rootfs(rootfs)
        .stop_with_caller(mode == "stop")
        .stdin(Stdio::Null)
        .command("/bin/sleep")
        .arg("86399")
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    std::fs::write(pidfile, running.pid().to_string()).expect("the pid file is writable");
    // Exiting with the handle intact: the process exit severs the tie the
    // way a crashed caller would.
    std::mem::forget(running);
}

/// Runs this test binary as a child executing only the helper above, and
/// returns the supervisor pid it recorded.
///
/// The helper runs with null standard streams: the abandoned sandbox
/// inherits the helper's stdio, so a pipe there would be held open by the
/// sandboxed command — for the surviving-sandbox case, forever. The pid
/// travels through a file instead.
fn spawn_abandoning_caller(mode: &str) -> u32 {
    let pidfile = common::scratch_dir(&format!("stop-with-caller-{mode}")).join("supervisor.pid");
    let helper = common::run_bounded(
        common::rerun("helper_spawn_and_abandon")
            .env("FERRODAY_CAGE_TEST_HELPER", mode)
            .env("FERRODAY_CAGE_TEST_PIDFILE", &pidfile)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null()),
        Duration::from_secs(60),
    );
    assert!(helper.status.success(), "the helper process failed");
    std::fs::read_to_string(&pidfile)
        .expect("the helper recorded the supervisor pid")
        .trim()
        .parse()
        .expect("the supervisor pid parses")
}

#[test]
fn stop_with_caller_ends_the_sandbox_when_the_caller_exits() {
    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    let supervisor = spawn_abandoning_caller("stop");
    // The tie is a socket hangup; give the supervisor a moment to observe
    // it, polling rather than sleeping a fixed eternity.
    assert!(
        wait_gone(supervisor, Duration::from_secs(5)),
        "the sandbox outlived its caller despite stop_with_caller",
    );
}

#[test]
fn without_stop_with_caller_the_sandbox_survives_the_caller() {
    let Some(_) = common::fixture_rootfs() else {
        return;
    };
    let supervisor = spawn_abandoning_caller("keep");
    // The caller is gone; the sandbox must still be running well past any
    // teardown latency.
    std::thread::sleep(Duration::from_millis(600));
    assert!(
        process_exists(supervisor),
        "the sandbox stopped with its caller despite stop_with_caller being off"
    );
    // Clean up: killing the init tears the namespace down.
    let killed = std::process::Command::new("kill")
        .args(["-9", &supervisor.to_string()])
        .status()
        .expect("kill runs");
    assert!(killed.success(), "the cleanup kill failed");
}
