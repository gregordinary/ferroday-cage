//! Integration tests for a sandbox placed in a cgroup of its own.
//!
//! A launch creates its cgroup beneath a directory the caller may create
//! cgroups in, which only a delegated subtree is. These tests use the cgroup
//! the test binary runs in: run under `systemd-run --user --scope -p
//! Delegate=yes`, that is a scope of the test's own. The first test to need it
//! moves the whole test process into a leaf beside the sandboxes' cgroups, as
//! a caller does. A run started anywhere else skips them, and
//! `FERRODAY_CAGE_REQUIRE_CGROUP` turns that skip into a failure.

mod common;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use ferroday_cage::{CgroupLimit, CgroupRefusal, ConfigError, Error, Exec, Stdio, host};

/// Limits whose controllers the tests' sandboxes need the parent to offer.
const LIMITS: [CgroupLimit; 2] = [CgroupLimit::PidsMax(8), CgroupLimit::MemoryMax(64 << 20)];

/// The delegated directory the sandboxes' cgroups are created beneath, with
/// the test process already moved into a leaf of it, or `None` where the run
/// has none.
fn delegated() -> Option<&'static Path> {
    static PARENT: OnceLock<Result<PathBuf, String>> = OnceLock::new();
    let parent = PARENT.get_or_init(|| {
        let parent = host::own_cgroup().ok_or("the tests run in no cgroup v2 hierarchy")?;
        // A cgroup holding processes of its own cannot enable a controller
        // for its children, so a cgroup the tests share is not one to divide.
        let members = std::fs::read_to_string(parent.join("cgroup.procs"))
            .map_err(|err| format!("{} lists no processes: {err}", parent.display()))?;
        let me = std::process::id().to_string();
        if members.lines().any(|pid| pid != me) {
            return Err(format!(
                "{} holds processes besides the tests'",
                parent.display()
            ));
        }
        let leaf = parent.join(format!("fcage-test-caller-{me}"));
        std::fs::create_dir(&leaf)
            .and_then(|()| std::fs::write(leaf.join("cgroup.procs"), "0"))
            .map_err(|err| {
                format!(
                    "the tests cannot move into a leaf of {}: {err}",
                    parent.display()
                )
            })?;
        wait_vacated(&parent, Duration::from_secs(10))?;
        // The probe leaves the controllers the limits need enabled, as a
        // launch does, so the leaf offers pids to the refusal test below.
        match host::cgroup_blocker(&parent, &LIMITS) {
            None => Ok(parent),
            Some(refusal) => Err(format!(
                "{} cannot hold the sandboxes' cgroups: {refusal}",
                parent.display()
            )),
        }
    });
    match parent {
        Ok(parent) => Some(parent.as_path()),
        Err(reason) => {
            common::require::CGROUP.skip(format!(
                "{reason}; run the tests under systemd-run --user --scope -p Delegate=yes"
            ));
            None
        }
    }
}

/// Waits up to `within` for `cgroup` to hold no thread once the process has
/// moved out of it, and names the threads still there if it does not.
///
/// A process that moves takes its threads with it, except one already
/// exiting, which the kernel leaves where it was until its exit completes.
/// The test harness ends a test's thread as the test ends, so a test here that
/// needs no delegated cgroup can be ending as the process moves. Until its
/// thread has gone, the cgroup holds a task of its own, and refuses to enable
/// a controller for its children, which the probe reports as
/// [`CgroupRefusal::ParentHoldsProcesses`]. The thread does not appear in
/// `cgroup.procs`, which lists only a thread group's leader.
fn wait_vacated(cgroup: &Path, within: Duration) -> Result<(), String> {
    let deadline = Instant::now() + within;
    loop {
        let threads = std::fs::read_to_string(cgroup.join("cgroup.threads"))
            .map_err(|err| format!("{} lists no threads: {err}", cgroup.display()))?;
        if threads.trim().is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{} still holds the threads {} the tests' move left behind",
                cgroup.display(),
                threads.split_whitespace().collect::<Vec<_>>().join(", "),
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A builder running `script` under `/bin/sh` on the host's userland, in a
/// cgroup beneath `parent`.
fn sh_in(parent: &Path, script: &str) -> ferroday_cage::CageBuilder {
    common::host_userland()
        .command("/bin/sh")
        .args(["-c", script])
        .cgroup_parent(parent)
}

/// A builder whose command starts a sleeper and exits at once, without a PID
/// namespace, so the sleeper outlives it in the sandbox's cgroup. Its streams
/// are null, so the sleeper holds none of the sandbox's channels open and the
/// wait returns with the command.
fn leaving_a_sleeper(parent: &Path) -> ferroday_cage::CageBuilder {
    sh_in(parent, "sleep 60 & exit 0")
        .pid_namespace(false)
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
}

/// A parent of the test's own beneath the delegated one, for a test that
/// counts the cgroups beneath its parent: the tests beside it create cgroups
/// beneath the shared one at the same time. It holds no process and needs no
/// controller.
fn own_parent(parent: &Path, test: &str) -> PathBuf {
    let own = parent.join(format!("fcage-test-{test}"));
    std::fs::create_dir_all(&own).expect("a cgroup of the test's own");
    own
}

/// The sandbox cgroups beneath `parent`, by name.
fn sandbox_cgroups(parent: &Path) -> Vec<String> {
    std::fs::read_dir(parent)
        .expect("the parent lists")
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.starts_with("fcage-") && !name.starts_with("fcage-test-"))
        .collect()
}

/// The leaf beneath a sandbox's cgroup that the sandbox runs in.
const LEAF: &str = "sandbox";

/// The one sandbox cgroup beneath `parent`, and the processes its leaf holds.
fn sole_sandbox_cgroup(parent: &Path) -> (PathBuf, Vec<u32>) {
    let names = sandbox_cgroups(parent);
    assert_eq!(names.len(), 1, "one sandbox cgroup: {names:?}");
    let cgroup = parent.join(&names[0]);
    let members = std::fs::read_to_string(cgroup.join(LEAF).join("cgroup.procs"))
        .expect("the cgroup lists its processes")
        .lines()
        .map(|pid| pid.parse().expect("a process id"))
        .collect();
    (cgroup, members)
}

/// Asserts that every process of `members` is gone, as a kill of the tree
/// they were in leaves them.
#[track_caller]
fn assert_gone(members: &[u32]) {
    for &pid in members {
        assert!(
            common::wait_gone(pid, Duration::from_secs(5)),
            "the process {pid} the command left outlived the kill",
        );
    }
}

#[test]
fn a_tree_is_held_to_its_process_limit_and_accounted_whole() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    // Twenty sleepers against a limit of eight: the shell and seven of them.
    let script = "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do \
                  sleep 1 2>/dev/null & done; wait";
    let output = sh_in(parent, script)
        .cgroup_limit(CgroupLimit::PidsMax(8))
        .build()
        .expect("a valid sandbox configuration")
        .output()
        .expect("the sandbox runs");
    let usage = output.usage.expect("the init reports the usage");
    let peak = usage
        .cgroup_peak_processes
        .expect("the pids controller is offered");
    assert!(peak <= 8, "the tree held {peak} processes: {usage:?}");
    // Twenty-one wanted against eight allowed; how many were refused depends
    // on how many sleepers ended before the loop did, so the count is held to
    // being one at all.
    assert!(
        usage
            .cgroup_refused_processes
            .is_some_and(|refused| refused >= 1),
        "the limit refused forks and counted them: {output:?}",
    );
    assert!(usage.cgroup_user_time.is_some(), "{usage:?}");
    assert!(
        usage.cgroup_peak_memory_bytes.is_some(),
        "the memory controller is accounted where offered: {usage:?}",
    );
}

#[test]
fn a_memory_limit_ends_the_tree_and_is_reported_as_an_oom_kill() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    // No swap, so the limit is reached rather than swapped past.
    let cage = sh_in(parent, "exec dd if=/dev/zero of=/dev/null bs=256M count=1")
        .cgroup_limit(CgroupLimit::MemoryMax(64 << 20))
        .cgroup_limit(CgroupLimit::MemorySwapMax(0))
        .build()
        .expect("a valid sandbox configuration");
    let output = match cage.output() {
        Err(Error::CgroupRefused {
            reason: CgroupRefusal::LimitUnsupported { file, .. },
            ..
        }) => {
            common::require::CGROUP.skip(format!("this kernel offers no {file}"));
            return;
        }
        other => other.expect("the sandbox runs"),
    };
    assert_eq!(output.status.signal(), Some(9), "{output:?}");
    let usage = output
        .usage
        .expect("the init survives and reports the usage");
    assert!(
        usage.cgroup_oom_kills.is_some_and(|kills| kills >= 1),
        "{usage:?}"
    );
}

#[test]
fn a_killed_sandbox_reports_what_its_cgroup_read() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let mut running = sh_in(parent, "exec sleep 30")
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    running.kill().expect("the kill is delivered");
    let status = running.wait().expect("the outcome is collected");
    assert_eq!(status.signal(), Some(9));
    // The kill ended the init before it reported, so only the cgroup's account
    // of the tree remains.
    let usage = running
        .usage()
        .expect("the cgroup reports the tree's usage");
    assert_eq!(usage.user_time, None, "{usage:?}");
    assert_eq!(usage.peak_rss_bytes, None, "{usage:?}");
    assert!(usage.cgroup_user_time.is_some(), "{usage:?}");
    assert!(usage.cgroup_peak_processes.is_some(), "{usage:?}");
}

#[test]
fn a_kill_reaches_a_descendant_that_left_the_command_without_a_pid_namespace() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "kill-before-outcome");
    // The orphan outlives the command's own process tree: setsid gives it a
    // session of its own, and the command waits on something else. It holds
    // none of the sandbox's streams, which would hold the wait open until it
    // ended by itself.
    let mut observer = common::Collect::default();
    let cage = sh_in(
        &own,
        "setsid sleep 30 </dev/null >/dev/null 2>&1 & echo $!; exec sleep 30",
    )
    .pid_namespace(false)
    .build()
    .expect("a valid sandbox configuration");
    let mut running = cage
        .spawn_with(&mut observer)
        .expect("the sandbox launches");
    // Long enough for the shell to print the orphan's pid, which each call
    // delivers to the observer as it arrives.
    let until = Instant::now() + Duration::from_millis(500);
    while Instant::now() < until {
        let outcome = running.try_wait().expect("the channels are served");
        assert!(outcome.is_none(), "the command ended before it was killed");
        common::readable_by(&running, until);
    }
    running.kill().expect("the kill is delivered");
    let status = running.wait().expect("the outcome is collected");
    drop(running);
    assert_eq!(status.signal(), Some(9));
    // The kill can leave the orphan still exiting as the outcome arrives; the
    // handle's drop waits for the tree to empty and removes the cgroup.
    assert_eq!(sandbox_cgroups(&own), Vec::<String>::new());
    let orphan: u32 = String::from_utf8_lossy(&observer.stdout)
        .trim()
        .parse()
        .expect("the orphan's pid was printed");
    assert!(
        common::wait_gone(orphan, Duration::from_secs(5)),
        "the kill reached the orphan {orphan} through the cgroup",
    );
}

#[test]
fn a_kill_after_the_outcome_ends_what_the_command_left_and_removes_its_cgroup() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "kill-after-outcome");
    let mut running = leaving_a_sleeper(&own)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let status = running.wait().expect("the outcome is collected");
    assert!(status.success(), "{status:?}");
    let (_, members) = sole_sandbox_cgroup(&own);
    assert!(!members.is_empty(), "the sleeper outlived the command");
    running.kill().expect("the kill is delivered");
    drop(running);
    assert_eq!(
        sandbox_cgroups(&own),
        Vec::<String>::new(),
        "the cgroup is removed once the kill has emptied it",
    );
    assert_gone(&members);
}

#[test]
fn a_kill_handle_s_kill_after_the_outcome_removes_the_cgroup_whichever_handle_drops_last() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "kill-handle-after-outcome");
    for running_drops_first in [true, false] {
        let mut running = leaving_a_sleeper(&own)
            .build()
            .expect("a valid sandbox configuration")
            .spawn()
            .expect("the sandbox launches");
        let killer = running.kill_handle().expect("a kill handle");
        let status = running.wait().expect("the outcome is collected");
        assert!(status.success(), "{status:?}");
        let (_, members) = sole_sandbox_cgroup(&own);
        assert!(!members.is_empty(), "the sleeper outlived the command");
        if running_drops_first {
            drop(running);
            std::thread::spawn(move || killer.kill())
                .join()
                .expect("the killing thread ends")
                .expect("the kill is delivered");
        } else {
            std::thread::spawn(move || killer.kill())
                .join()
                .expect("the killing thread ends")
                .expect("the kill is delivered");
            drop(running);
        }
        assert_eq!(
            sandbox_cgroups(&own),
            Vec::<String>::new(),
            "the cgroup is removed once the last handle drops, running_drops_first \
             {running_drops_first}",
        );
        assert_gone(&members);
    }
}

#[test]
fn dropping_a_tied_handle_ends_the_tree_and_removes_its_cgroup() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "tied-drop");
    for pid_namespace in [true, false] {
        let running = sh_in(&own, "sleep 60 & exec sleep 60")
            .pid_namespace(pid_namespace)
            .stop_with_caller(true)
            .stdin(Stdio::Null)
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .build()
            .expect("a valid sandbox configuration")
            .spawn()
            .expect("the sandbox launches");
        // The drop waits for the tree it ended to empty, a bounded wait, and
        // removes the cgroup before it returns.
        let started = Instant::now();
        drop(running);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the drop waited {:?}",
            started.elapsed()
        );
        assert_eq!(
            sandbox_cgroups(&own),
            Vec::<String>::new(),
            "the cgroup is removed as the tied handle drops, pid_namespace({pid_namespace})",
        );
    }
}

#[test]
fn a_cgroup_still_holding_what_the_command_left_stays_beneath_the_parent() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "left-populated");
    let mut running = leaving_a_sleeper(&own)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let status = running.wait().expect("the outcome is collected");
    assert!(status.success(), "{status:?}");
    drop(running);
    let (cgroup, members) = sole_sandbox_cgroup(&own);
    assert!(
        !members.is_empty(),
        "the sleeper outlived the command and the handle"
    );
    // What ends it now is the caller's own: the cgroup's kill, and then the
    // removal of its leaf and of it once the tree has emptied.
    std::fs::write(cgroup.join("cgroup.kill"), "1").expect("the tree is killed");
    assert_gone(&members);
    remove_once_empty(&cgroup.join(LEAF), Duration::from_secs(10));
    remove_once_empty(&cgroup, Duration::from_secs(10));
}

/// Removes `cgroup` once its tree has emptied, failing past `within`.
///
/// The kernel refuses the removal with `EBUSY` while it counts a process in
/// the cgroup, which a killed process leaves only as its exit completes.
fn remove_once_empty(cgroup: &Path, within: Duration) {
    let removed = || match std::fs::remove_dir(cgroup) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::ResourceBusy => false,
        Err(err) => panic!("{} is not removed: {err}", cgroup.display()),
    };
    common::wait::until(
        within,
        format_args!("{} still holds a process", cgroup.display()),
        removed,
    );
}

/// The cgroup `pid` runs in, as a path beneath the cgroup v2 mount.
fn cgroup_of(pid: u32) -> PathBuf {
    let line =
        std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("the process's cgroup reads");
    let path = line
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("a cgroup v2 membership");
    PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/'))
}

/// The further commands' cgroups beneath the sandbox cgroup `cgroup`'s leaf.
fn further_cgroups(cgroup: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(cgroup.join(LEAF))
        .expect("the leaf lists")
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("exec-"))
        .map(|entry| entry.path())
        .collect()
}

/// Runs `script` as a further command of `sandbox`, its output discarded, and
/// returns its outcome.
fn exec_quietly(sandbox: &ferroday_cage::Running<'_>, script: &str) -> ferroday_cage::ExitStatus {
    let mut further = sandbox
        .exec(
            &Exec::new("/bin/sh")
                .args(["-c", script])
                .stop_with_caller(true)
                .stdout(Stdio::Null)
                .stderr(Stdio::Null),
        )
        .expect("the further command launches");
    further
        .wait_timeout(Duration::from_secs(30))
        .expect("the wait completes")
        .expect("the further command ends")
}

#[test]
fn a_further_command_runs_in_a_cgroup_of_its_own_beneath_the_sandboxs() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    // The further command is charged to the sandbox's cgroup, in a cgroup of
    // its own beneath the leaf, and its stage, which supervises it from
    // outside, is not: a kill of the sandbox's tree ends the command and leaves
    // the stage to report it, as `SIGKILL`.
    for pid_namespace in [true, false] {
        let own = own_parent(parent, &format!("exec-{pid_namespace}"));
        let mut sandbox = sh_in(&own, "exec sleep 30")
            .pid_namespace(pid_namespace)
            .stop_with_caller(true)
            .build()
            .expect("a valid sandbox configuration")
            .spawn()
            .expect("the sandbox launches");
        let mut further = sandbox
            .exec(
                &Exec::new("/bin/sleep")
                    .arg("30")
                    .stop_with_caller(true)
                    .stdout(Stdio::Null),
            )
            .expect("the further command launches");
        let (cgroup, _) = sole_sandbox_cgroup(&own);
        let theirs = further_cgroups(&cgroup);
        assert_eq!(theirs.len(), 1, "{theirs:?}");
        assert_eq!(
            cgroup_of(further.pid()),
            theirs[0],
            "pid namespace {pid_namespace}"
        );
        // It moved into that cgroup before it entered the sandbox's cgroup
        // namespace, and entered it all the same.
        let namespace = |pid: u32| {
            std::fs::read_link(format!("/proc/{pid}/ns/cgroup"))
                .expect("the cgroup namespace reads")
        };
        assert_eq!(
            namespace(further.pid()),
            namespace(sandbox.pid()),
            "pid namespace {pid_namespace}: the further command is in the sandbox's cgroup \
             namespace"
        );
        let stage = common::process_parent(further.pid()).expect("the command has a parent");
        assert!(
            !cgroup_of(stage).starts_with(&cgroup),
            "pid namespace {pid_namespace}: its stage is outside the sandbox's cgroup"
        );
        sandbox.kill().expect("the kill is delivered");
        sandbox.wait().expect("the outcome is collected");
        let status = further
            .wait()
            .expect("the further command's outcome is collected");
        assert_eq!(status.signal(), Some(9), "pid namespace {pid_namespace}");
        drop(further);
        drop(sandbox);
        remove_once_empty(&own, Duration::from_secs(10));
    }
}

#[test]
fn a_further_command_held_before_its_exec_fails_within_the_bound() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    // Another command can stop a further command before its exec, which would
    // hold the call that launches it for as long as it stayed stopped, so the
    // call is bounded. A frozen cgroup holds the further command there with no
    // race to win: it moves into a cgroup beneath the sandbox's before its
    // exec, a cgroup beneath a frozen one is frozen, and its stage, which keeps
    // the bound, is outside.
    let own = own_parent(parent, "exec-held");
    let mut sandbox = sh_in(&own, "exec sleep 60")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let (cgroup, _) = sole_sandbox_cgroup(&own);
    std::fs::write(cgroup.join("cgroup.freeze"), "1").expect("the sandbox's cgroup freezes");
    let started = Instant::now();
    let held = sandbox.exec(&Exec::new("/bin/true").stdout(Stdio::Null));
    let waited = started.elapsed();
    std::fs::write(cgroup.join("cgroup.freeze"), "0").expect("the sandbox's cgroup thaws");
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    drop(sandbox);
    match held {
        Err(Error::Setup { step, source, .. }) => {
            assert_eq!(step, ferroday_cage::SetupStep::JoinSandbox);
            assert_eq!(source.raw_os_error(), Some(libc::ETIMEDOUT));
        }
        other => panic!("the held command was not refused: {:?}", other.map(|_| ())),
    }
    // The bound is ten seconds from the further command's fork.
    assert!(
        (Duration::from_secs(10)..Duration::from_secs(20)).contains(&waited),
        "{waited:?}"
    );
    remove_once_empty(&own, Duration::from_secs(10));
}

#[test]
fn a_further_commands_kill_ends_what_it_started_and_nothing_else() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "exec-kill");
    let mut sandbox = sh_in(&own, "exec sleep 30")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    // A background sleep the further command starts outlives the command's own
    // process, and leaves its process group; its cgroup is what reaches it.
    let mut further = sandbox
        .exec(
            &Exec::new("/bin/sh")
                .args(["-c", "setsid sleep 30 & echo $! > /tmp/left; exec sleep 30"])
                .stop_with_caller(true)
                .stdout(Stdio::Null),
        )
        .expect("the further command launches");
    let status = exec_quietly(&sandbox, "while [ ! -s /tmp/left ]; do sleep 0.01; done");
    assert!(status.success());
    further.kill().expect("the kill is delivered");
    let status = further.wait().expect("the outcome is collected");
    assert_eq!(status.signal(), Some(9));
    // The wait is the command's own. What it left behind is killed with it, and
    // answers a signal until it has exited and the sandbox's init has reaped it.
    let gone = common::wait::within(Duration::from_secs(10), || {
        exec_quietly(&sandbox, "! kill -0 $(cat /tmp/left) 2>/dev/null").success()
    });
    assert!(gone, "what the further command started is gone");
    assert_eq!(
        sandbox.try_wait().expect("the handle polls"),
        None,
        "the sandbox runs on"
    );
    drop(further);
    let (cgroup, _) = sole_sandbox_cgroup(&own);
    assert_eq!(
        further_cgroups(&cgroup),
        Vec::<PathBuf>::new(),
        "removed with its handle"
    );
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    drop(sandbox);
    remove_once_empty(&own, Duration::from_secs(10));
}

#[test]
fn a_cgroup_beneath_a_further_commands_is_the_commands_to_keep() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "exec-nested");
    let mut sandbox = sh_in(&own, "exec sleep 30")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let mut further = sandbox
        .exec(&Exec::new("/bin/sleep").arg("30").stop_with_caller(true))
        .expect("the further command launches");
    // A cgroup the command could have made beneath its own, with the name the
    // sandbox's leaf has beneath the sandbox's.
    let (cgroup, _) = sole_sandbox_cgroup(&own);
    let beneath = further_cgroups(&cgroup);
    let [command] = beneath.as_slice() else {
        panic!("one further command's cgroup: {beneath:?}");
    };
    let nested = command.join(LEAF);
    std::fs::create_dir(&nested).expect("a cgroup beneath the command's");
    further.kill().expect("the kill is delivered");
    further.wait().expect("the outcome is collected");
    drop(further);
    assert!(nested.is_dir(), "the cgroup the command made is gone");
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    std::fs::remove_dir(&nested).expect("nothing is in the cgroup");
    std::fs::remove_dir(command).expect("nothing is in the command's cgroup");
    drop(sandbox);
    remove_once_empty(&own, Duration::from_secs(10));
}

#[test]
fn a_further_command_left_running_goes_with_the_sandboxs_cgroup() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "exec-left");
    let mut sandbox = sh_in(&own, "exec sleep 30")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    // Dropped while its command runs, so its cgroup is occupied then and no
    // handle of its own is left to remove it.
    drop(
        sandbox
            .exec(
                &Exec::new("/bin/sleep")
                    .arg("30")
                    .stop_with_caller(false)
                    .stdout(Stdio::Null),
            )
            .expect("the further command launches"),
    );
    let (cgroup, _) = sole_sandbox_cgroup(&own);
    assert_eq!(further_cgroups(&cgroup).len(), 1, "the command runs on");
    // The PID namespace ends the further command with the sandbox.
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    drop(sandbox);
    assert_eq!(sandbox_cgroups(&own), Vec::<String>::new());
    remove_once_empty(&own, Duration::from_secs(10));
}

#[test]
fn a_further_command_s_kill_handle_holds_the_sandboxs_cgroup_until_it_drops() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "exec-kill-handle");
    let mut sandbox = sh_in(&own, "exec sleep 30")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let further = sandbox
        .exec(
            &Exec::new("/bin/sleep")
                .arg("30")
                .stop_with_caller(false)
                .stdout(Stdio::Null),
        )
        .expect("the further command launches");
    let handle = further.kill_handle().expect("a kill handle");
    drop(further);
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    drop(sandbox);
    drop(handle);
    assert_eq!(sandbox_cgroups(&own), Vec::<String>::new());
    remove_once_empty(&own, Duration::from_secs(10));
}

#[test]
fn a_further_command_is_held_to_the_sandboxs_limits_and_accounted() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "exec-limits");
    let mut sandbox = sh_in(&own, "exec sleep 30")
        .cgroup_limit(CgroupLimit::PidsMax(8))
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    // The shell starts more sleeps than the sandbox's limit allows; the forks
    // past it are refused, which is how the shell ends.
    let mut further = sandbox
        .exec(
            &Exec::new("/bin/sh")
                .args([
                    "-c",
                    "i=0; while [ $i -lt 20 ]; do sleep 5 & i=$((i+1)); done",
                ])
                .stop_with_caller(true)
                .stdout(Stdio::Null)
                .stderr(Stdio::Null),
        )
        .expect("the further command launches");
    further
        .wait_timeout(Duration::from_secs(60))
        .expect("the wait completes")
        .expect("the further command ends");
    let (cgroup, _) = sole_sandbox_cgroup(&own);
    let events = std::fs::read_to_string(cgroup.join("pids.events")).expect("pids.events reads");
    let refused: u64 = events
        .lines()
        .find_map(|line| line.strip_prefix("max "))
        .and_then(|count| count.parse().ok())
        .expect("a max count");
    assert!(refused > 0, "the sandbox's process limit held it: {events}");
    let usage = further.usage().expect("the further command reports usage");
    assert!(usage.cgroup_user_time.is_some(), "{usage:?}");
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    drop(further);
    drop(sandbox);
    remove_once_empty(&own, Duration::from_secs(10));
}

/// The processor time the tree of `cgroup` has used, in microseconds.
fn processor_time(cgroup: &Path) -> u64 {
    std::fs::read_to_string(cgroup.join("cpu.stat"))
        .expect("the cgroup's processor time reads")
        .lines()
        .find_map(|line| line.strip_prefix("usage_usec ")?.parse().ok())
        .expect("a usage_usec line")
}

/// Asserts that the tree of `cgroup` runs, or that it does not, by the
/// processor time a tree that never sleeps uses.
#[track_caller]
fn assert_running(cgroup: &Path, running: bool, what: &str) {
    let before = processor_time(cgroup);
    if running {
        common::wait::until(
            Duration::from_secs(10),
            format_args!("{what}: the tree used no processor time"),
            || processor_time(cgroup) > before,
        );
    } else {
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(processor_time(cgroup), before, "{what}: the tree ran");
    }
}

/// A command that never sleeps, with a second process beside it that never does.
const BUSY: &str = "while :; do :; done & while :; do :; done";

#[test]
fn a_paused_sandbox_runs_nothing_until_it_is_resumed() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    for pid_namespace in [true, false] {
        let own = own_parent(parent, &format!("pause-{pid_namespace}"));
        let what = format!("pid namespace {pid_namespace}");
        let mut sandbox = sh_in(&own, BUSY)
            .pid_namespace(pid_namespace)
            .stop_with_caller(true)
            .build()
            .expect("a valid sandbox configuration")
            .spawn()
            .expect("the sandbox launches");
        let (cgroup, _) = sole_sandbox_cgroup(&own);
        assert_running(&cgroup, true, &what);
        // Every process has stopped by the time the pause returns.
        sandbox.pause().expect("the sandbox pauses");
        assert_running(&cgroup, false, &what);
        // A second pause changes nothing, and one resume undoes both.
        sandbox.pause().expect("a paused sandbox pauses again");
        assert!(
            matches!(
                sandbox.exec(&Exec::new("/bin/true")),
                Err(Error::SandboxPaused)
            ),
            "{what}: a further command is refused"
        );
        // A kill handle shares the pause with the handle it came from.
        let handle = sandbox.kill_handle().expect("a kill handle");
        handle.resume().expect("the sandbox resumes");
        assert_running(&cgroup, true, &what);
        assert!(exec_quietly(&sandbox, "exit 0").success(), "{what}");
        sandbox.resume().expect("a running sandbox resumes");
        handle.pause().expect("the sandbox pauses");
        assert_running(&cgroup, false, &what);
        // A kill does not wait for a resume.
        let started = Instant::now();
        sandbox.kill().expect("the kill is delivered");
        let status = sandbox.wait().expect("the outcome is collected");
        assert_eq!(status.signal(), Some(9), "{what}");
        assert!(started.elapsed() < Duration::from_secs(5), "{what}");
        // One that has ended has nothing left to stop.
        sandbox.pause().expect("an ended sandbox pauses");
        sandbox.resume().expect("an ended sandbox resumes");
        drop((handle, sandbox));
        remove_once_empty(&own, Duration::from_secs(10));
    }
}

/// A process waiting on a filesystem that never answers cannot stop, so the
/// pause gives up, and the sandbox it had half stopped runs on.
#[test]
fn a_pause_a_process_cannot_stop_for_is_undone() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    if let Err(err) = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/fuse")
    {
        common::require::premise_unmet(format!("/dev/fuse does not open: {err}"));
        return;
    }
    let own = own_parent(parent, "pause-timeout");
    // A FUSE filesystem whose server is the process that looks it up, which
    // therefore reads no request. Its wait for the answer ends only at a kill.
    // The kernel takes the device from the user namespace that mounts alone,
    // so it is opened in there.
    let script = format!(
        "unshare -rm sh -c 'exec 3<>/dev/fuse; \
         mount -i -t fuse -o fd=3,rootmode=40000,user_id=0,group_id=0 none /tmp && exec stat /tmp' & \
         {BUSY}"
    );
    let mut sandbox = sh_in(&own, &script)
        .bind("/dev/fuse", "/dev/fuse")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let mut waiting = None;
    common::wait::until(
        Duration::from_secs(10),
        "no process waits on the filesystem",
        || {
            waiting = sole_sandbox_cgroup(&own)
                .1
                .into_iter()
                .find(|&pid| common::process_state(pid) == Some('D'));
            waiting.is_some()
        },
    );
    let waiting = waiting.expect("the process that waits");
    let (cgroup, _) = sole_sandbox_cgroup(&own);

    let started = Instant::now();
    match sandbox.pause() {
        Err(Error::Pause { source, .. }) => {
            assert_eq!(source.raw_os_error(), Some(libc::ETIMEDOUT));
        }
        other => panic!("the pause answered {other:?}"),
    }
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(5), "it gave up after {took:?}");
    assert_running(&cgroup, true, "the pause was undone");
    assert!(
        exec_quietly(&sandbox, "exit 0").success(),
        "the sandbox is not taken for a paused one"
    );

    // With that process gone, the same sandbox pauses.
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(waiting.cast_signed()).expect("a process id"),
        rustix::process::Signal::KILL,
    )
    .expect("the process is signaled");
    assert_gone(&[waiting]);
    sandbox.pause().expect("the sandbox pauses");
    assert_running(&cgroup, false, "nothing holds the pause up");
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    drop(sandbox);
    remove_once_empty(&own, Duration::from_secs(10));
}

#[test]
fn a_termination_waits_for_a_paused_sandbox_to_resume() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "pause-terminate");
    let mut sandbox = sh_in(&own, "exec sleep 60")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    sandbox.pause().expect("the sandbox pauses");
    sandbox.terminate().expect("the request is sent");
    assert_eq!(
        sandbox
            .wait_timeout(Duration::from_millis(200))
            .expect("the wait completes"),
        None,
        "nothing in the sandbox runs to act on it"
    );
    sandbox.resume().expect("the sandbox resumes");
    let status = sandbox
        .wait_timeout(Duration::from_secs(10))
        .expect("the wait completes")
        .expect("the command ends");
    assert_eq!(status.signal(), Some(15));
    drop(sandbox);
    remove_once_empty(&own, Duration::from_secs(10));
}

/// A further command's supervisor is outside the sandbox's cgroup and runs on
/// through a pause, so a signal reaches the command while it is paused.
#[test]
fn a_termination_ends_a_paused_further_command_at_once() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "pause-terminate-exec");
    let mut sandbox = sh_in(&own, "exec sleep 60")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let mut further = sandbox
        .exec(
            &Exec::new("/bin/sh")
                .args(["-c", "exec sleep 60"])
                .stop_with_caller(true),
        )
        .expect("the further command launches");
    sandbox.pause().expect("the sandbox pauses");
    further.terminate().expect("the request is sent");
    let status = further
        .wait_timeout(Duration::from_secs(10))
        .expect("the wait completes")
        .expect("the command ends without a resume");
    assert_eq!(status.signal(), Some(15));
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    drop((further, sandbox));
    remove_once_empty(&own, Duration::from_secs(10));
}

#[test]
fn a_further_commands_handle_pauses_that_command_alone() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "pause-exec");
    let mut sandbox = sh_in(&own, "exec sleep 60")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let mut further = sandbox
        .exec(
            &Exec::new("/bin/sh")
                .args(["-c", BUSY])
                .stop_with_caller(true),
        )
        .expect("the further command launches");
    let theirs = cgroup_of(further.pid());
    further.pause().expect("the further command pauses");
    assert_running(&theirs, false, "paused by its own handle");
    // The sandbox runs on, and takes another command, through either handle.
    assert!(exec_quietly(&sandbox, "exit 0").success());
    assert!(exec_quietly(&further, "exit 0").success());
    // Paused twice over, it runs once neither pause is left.
    sandbox.pause().expect("the sandbox pauses");
    further.resume().expect("the further command resumes");
    assert_running(&theirs, false, "paused with the sandbox");
    assert!(
        matches!(
            further.exec(&Exec::new("/bin/true")),
            Err(Error::SandboxPaused)
        ),
        "the sandbox it would join is paused"
    );
    sandbox.resume().expect("the sandbox resumes");
    assert_running(&theirs, true, "both resumed");
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    further.wait().expect("the outcome is collected");
    drop((further, sandbox));
    remove_once_empty(&own, Duration::from_secs(10));
}

/// A pause that comes while a further command joins stops it before its exec, and
/// the join is then refused as it would have been a moment later.
#[test]
fn a_pause_that_stops_a_join_is_what_the_join_reports() {
    /// Pauses the sandbox once a further command's launch is supervised, which
    /// is before the command's exec.
    struct Pauses(ferroday_cage::KillHandle);

    impl ferroday_cage::Observer for Pauses {
        fn progress(&mut self, event: ferroday_cage::Progress) {
            if event == ferroday_cage::Progress::Supervised {
                self.0.pause().expect("the sandbox pauses");
            }
        }
    }

    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "pause-join");
    let mut sandbox = sh_in(&own, "exec sleep 60")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let mut pauses = Pauses(sandbox.kill_handle().expect("a kill handle"));
    // Whether the pause lands before the exec is the scheduler's to decide, so
    // commands are run until it does. One that got through started.
    let refused = (0..200).find_map(|_| {
        let joined = sandbox.exec_with(&Exec::new("/bin/true"), &mut pauses);
        let refused = joined.map(|mut further| further.kill()).err();
        sandbox.resume().expect("the sandbox resumes");
        refused
    });
    let refused = refused.expect("a pause lands before an exec");
    assert!(matches!(refused, Error::SandboxPaused), "{refused:?}");
    assert!(exec_quietly(&sandbox, "exit 0").success());
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
    drop((pauses, sandbox));
    remove_once_empty(&own, Duration::from_secs(10));
}

#[test]
fn the_last_handle_to_drop_resumes_a_sandbox_it_leaves_running() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "pause-drop");
    let mut sandbox = sh_in(&own, BUSY)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let handle = sandbox.kill_handle().expect("a kill handle");
    sandbox.pause().expect("the sandbox pauses");
    let (cgroup, members) = sole_sandbox_cgroup(&own);
    drop(sandbox);
    assert_running(&cgroup, false, "the kill handle can still resume it");
    drop(handle);
    assert_running(&cgroup, true, "no handle is left");
    std::fs::write(cgroup.join("cgroup.kill"), "1").expect("the tree is killed");
    assert_gone(&members);
    remove_once_empty(&cgroup.join(LEAF), Duration::from_secs(10));
    remove_once_empty(&cgroup, Duration::from_secs(10));
    remove_once_empty(&own, Duration::from_secs(10));
}

#[test]
fn a_sandbox_without_a_cgroup_is_not_paused() {
    if !common::require::userns() {
        return;
    }
    let mut sandbox = common::host_userland()
        .command("/bin/sleep")
        .arg("60")
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration")
        .spawn()
        .expect("the sandbox launches");
    let refused = |outcome: Result<(), Error>| {
        assert!(
            matches!(outcome, Err(Error::Config(ConfigError::PauseWithoutCgroup))),
            "{outcome:?}"
        );
    };
    refused(sandbox.pause());
    refused(sandbox.resume());
    let handle = sandbox.kill_handle().expect("a kill handle");
    refused(handle.pause());
    refused(handle.resume());
    sandbox.kill().expect("the kill is delivered");
    sandbox.wait().expect("the outcome is collected");
}

#[test]
fn a_cgroup_is_removed_once_its_sandbox_is_done() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "removal");
    for pid_namespace in [true, false] {
        let output = sh_in(&own, "cat /proc/self/cgroup")
            .pid_namespace(pid_namespace)
            .build()
            .expect("a valid sandbox configuration")
            .output()
            .expect("the sandbox runs");
        assert!(output.status.success(), "{output:?}");
        // The cgroup namespace the sandbox creates is rooted at its cgroup.
        assert_eq!(String::from_utf8_lossy(&output.stdout), "0::/\n");
        assert_eq!(
            sandbox_cgroups(&own),
            Vec::<String>::new(),
            "nothing is left once the wait returns, pid_namespace({pid_namespace})",
        );
    }
}

#[test]
fn a_parent_holding_processes_is_refused_and_creates_nothing() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let leaf = parent.join(format!("fcage-test-caller-{}", std::process::id()));
    assert_eq!(
        host::cgroup_blocker(&leaf, &[CgroupLimit::PidsMax(8)]),
        Some(CgroupRefusal::ParentHoldsProcesses),
    );
    let err = sh_in(&leaf, "true")
        .cgroup_limit(CgroupLimit::PidsMax(8))
        .build()
        .expect("a valid sandbox configuration")
        .run()
        .expect_err("the leaf holds this test's process");
    assert!(
        matches!(
            &err,
            Error::CgroupRefused {
                reason: CgroupRefusal::ParentHoldsProcesses,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(sandbox_cgroups(&leaf).is_empty(), "nothing was created");
}

#[test]
fn a_parent_outside_a_cgroup_v2_hierarchy_is_refused() {
    if !common::require::userns() {
        return;
    }
    let scratch = common::scratch_dir("cgroup-not-a-cgroup");
    assert_eq!(
        host::cgroup_blocker(&scratch, &[]),
        Some(CgroupRefusal::NotCgroup2)
    );
    let err = common::host_userland()
        .command("/bin/true")
        .cgroup_parent(&scratch)
        .build()
        .expect("a valid sandbox configuration")
        .run()
        .expect_err("a plain directory is no cgroup");
    assert!(
        matches!(
            &err,
            Error::CgroupRefused {
                reason: CgroupRefusal::NotCgroup2,
                ..
            }
        ),
        "{err:?}"
    );
    let rendered = ferroday_cage::ErrorChain::new(&err).to_string();
    assert!(rendered.contains("cgroup v2"), "{rendered}");
}

#[test]
fn a_missing_parent_is_refused_alike_by_the_probe_and_the_launch() {
    if !common::require::userns() {
        return;
    }
    let missing = common::scratch_dir("cgroup-missing").join("absent");
    assert_eq!(
        host::cgroup_blocker(&missing, &[]),
        Some(CgroupRefusal::Missing)
    );
    let err = common::host_userland()
        .command("/bin/true")
        .cgroup_parent(&missing)
        .build()
        .expect("a valid sandbox configuration")
        .run()
        .expect_err("nothing is at the parent's path");
    assert!(
        matches!(
            &err,
            Error::CgroupRefused {
                reason: CgroupRefusal::Missing,
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn a_parent_not_delegated_to_the_caller_is_refused_alike_by_the_probe_and_the_launch() {
    if !common::require::userns() {
        return;
    }
    // A cgroup of the service manager's, which an unprivileged caller may read
    // and not divide.
    let Some(hierarchy) = host::own_cgroup().and_then(|own| {
        own.ancestors()
            .find(|dir| dir.join("system.slice").is_dir())
            .map(Path::to_path_buf)
    }) else {
        common::require::premise_unmet("the host's cgroup hierarchy has no system.slice");
        return;
    };
    if !common::require::not_root("root may divide any cgroup") {
        return;
    }
    let parent = hierarchy.join("system.slice");
    assert_eq!(
        host::cgroup_blocker(&parent, &[]),
        Some(CgroupRefusal::NotDelegated)
    );
    let err = common::host_userland()
        .command("/bin/true")
        .cgroup_parent(&parent)
        .build()
        .expect("a valid sandbox configuration")
        .run()
        .expect_err("the service manager's cgroup is not the caller's");
    assert!(
        matches!(
            &err,
            Error::CgroupRefused {
                reason: CgroupRefusal::NotDelegated,
                ..
            }
        ),
        "{err:?}"
    );
}

#[test]
fn a_parent_that_can_hold_a_sandbox_s_cgroup_is_answered_so_and_left_as_found() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let own = own_parent(parent, "probe");
    assert_eq!(host::cgroup_blocker(&own, &LIMITS), None);
    assert_eq!(
        sandbox_cgroups(&own),
        Vec::<String>::new(),
        "the probe's cgroup is removed"
    );
    // The answer is the launch's: one is given its cgroup there.
    let output = sh_in(&own, "true")
        .cgroup_limit(LIMITS[0])
        .cgroup_limit(LIMITS[1])
        .build()
        .expect("a valid sandbox configuration")
        .output()
        .expect("the sandbox runs");
    assert!(output.status.success(), "{output:?}");
}

/// Set in the copy of this test binary that a reach test runs in a sandbox, to
/// `cage` or `restriction`, the kind of sandbox it runs in.
const REACH_PROBE: &str = "FERRODAY_CAGE_TEST_CGROUP_REACH";

/// Set beside [`REACH_PROBE`] for a restriction, naming a cgroup outside the
/// sandbox's tree for the probe to try to move into.
const REACH_OUTSIDE: &str = "FERRODAY_CAGE_TEST_CGROUP_REACH_OUTSIDE";

/// Where the reach probe is bound in a sandbox.
const REACH_PROBE_PATH: &str = "/probe";

/// How many threads the reach probe tries to start, twice the limit its
/// sandbox is held to.
const REACH_THREADS: usize = 16;

/// What the reach probe reported: each step's name and its outcome, one
/// `step outcome` line each.
fn reach_report(output: &ferroday_cage::Output) -> std::collections::BTreeMap<String, String> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("probe done"),
        "the probe failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
    );
    stdout
        .lines()
        .filter_map(|line| line.strip_prefix("reach "))
        .filter_map(|line| line.split_once(' '))
        .map(|(step, outcome)| (step.to_string(), outcome.to_string()))
        .collect()
}

/// Asserts what a reach probe held to `PidsMax(8)` reported, and what its
/// cgroup counted, of the threads it tried to start past the limit.
#[track_caller]
fn assert_held_to_the_limit(
    output: &ferroday_cage::Output,
    report: &std::collections::BTreeMap<String, String>,
) {
    let started: usize = report
        .get("threads")
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("the probe reported no thread count: {report:?}"));
    assert!(
        started < REACH_THREADS,
        "the probe started every thread past its limit: {report:?}"
    );
    let peak = output
        .usage
        .and_then(|usage| usage.cgroup_peak_processes)
        .expect("the pids controller is offered");
    assert!(peak <= 8, "the tree held {peak} tasks: {report:?}");
}

#[cfg(feature = "hardening")]
#[test]
fn a_restricted_command_can_neither_lift_its_limit_nor_leave_its_tree() {
    use ferroday_cage::{FsAccess, Restriction, SeccompPolicy, SeccompRules};

    // A restriction with a cgroup builds only where its unix-socket
    // restriction keeps the user's service manager out of reach.
    if !(common::landlock() && common::require::seccomp() && common::landlock_resolve_unix()) {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let exe = std::env::current_exe().expect("the test binary has a path");
    let outside = parent.join(format!("fcage-test-caller-{}", std::process::id()));
    // What the build requires of a restriction with a cgroup: no write granted
    // on the cgroup hierarchy, clone3 answered with an errno, and no unix
    // socket a process outside it created in reach, which it has by default.
    let output = common::grant_system_trees(Restriction::builder())
        .command(&exe)
        .args(common::rerun_args(&common::test_name!(probe_reach)))
        .env(REACH_PROBE, "restriction")
        .env(REACH_OUTSIDE, &outside)
        .landlock_fs(
            FsAccess::READ | FsAccess::EXECUTE,
            exe.parent().expect("the test binary is in a directory"),
        )
        .landlock_fs(FsAccess::READ, "/proc")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .cgroup_parent(parent)
        .cgroup_limit(CgroupLimit::PidsMax(8))
        .build()
        .expect("a restriction held from its cgroup's files and from clone3")
        .output()
        .expect("the restriction runs");
    let report = reach_report(&output);
    assert!(
        report
            .get("own")
            .is_some_and(|own| own.ends_with("/sandbox")),
        "{report:?}"
    );
    let refused = Some(format!("errno {}", libc::EACCES));
    assert_eq!(report.get("leaf").map(String::as_str), Some("absent"));
    for step in ["limits", "parent", "leave"] {
        assert_eq!(report.get(step), refused.as_ref(), "{step}: {report:?}");
    }
    assert_eq!(
        report.get("clone3"),
        Some(&format!("errno {}", libc::ENOSYS)),
        "{report:?}"
    );
    assert_held_to_the_limit(&output, &report);
}

/// A seccomp policy that kills whatever calls `clone3` lets no call of it run,
/// so a restriction holds its cgroup under it as under an errno: the build
/// accepts it, the launch reaches the command, and the command ends at its
/// first `clone3`.
///
/// The command is a shell that reports its cgroup through `cat`, which the
/// shell starts with `fork`, and then runs this test binary, whose harness
/// starts each test on a thread of its own through `clone3`.
#[cfg(feature = "hardening")]
#[test]
fn a_restricted_command_killed_at_clone3_ends_in_its_cgroup() {
    use ferroday_cage::{FsAccess, Restriction, SeccompAction, SeccompPolicy, SeccompRules};

    // A restriction with a cgroup builds only where its unix-socket
    // restriction keeps the user's service manager out of reach.
    if !(common::landlock() && common::require::seccomp() && common::landlock_resolve_unix()) {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let exe = std::env::current_exe().expect("the test binary has a path");
    let clone3 = SeccompRules::syscall("clone3").expect("the host has clone3");
    for action in [SeccompAction::KillThread, SeccompAction::KillProcess] {
        let output = common::grant_system_trees(Restriction::builder())
            .command("/bin/sh")
            .args([
                "-c",
                "cat /proc/self/cgroup && exec \"$0\" --exact probe_reach",
                exe.to_str().expect("the test binary's path is UTF-8"),
            ])
            .landlock_fs(
                FsAccess::READ | FsAccess::EXECUTE,
                exe.parent().expect("the test binary is in a directory"),
            )
            .landlock_fs(FsAccess::READ, "/proc")
            .seccomp(SeccompPolicy::Rules(
                SeccompRules::denying([clone3]).listed_action(action),
            ))
            .cgroup_parent(parent)
            .cgroup_limit(CgroupLimit::PidsMax(8))
            .build()
            .expect("a restriction whose policy kills at clone3 holds its cgroup")
            .output()
            .expect("the restriction runs");
        // The cgroup line, and then the harness's own, which it prints
        // before it starts the test's thread.
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut lines = stdout.lines().filter(|line| !line.is_empty());
        assert!(
            lines.next().is_some_and(|own| own.ends_with("/sandbox")),
            "{action:?}: {stdout}"
        );
        assert_eq!(lines.next(), Some("running 1 test"), "{action:?}: {stdout}");
        assert_eq!(
            output.status.signal(),
            Some(libc::SIGSYS),
            "{action:?}: {output:?}"
        );
    }
}

#[test]
fn a_caged_command_mounting_its_cgroup_namespace_sees_no_limit_to_lift() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let exe = std::env::current_exe().expect("the test binary has a path");
    let output = common::host_userland()
        .command(REACH_PROBE_PATH)
        .args(common::rerun_args(&common::test_name!(probe_reach)))
        .env(REACH_PROBE, "cage")
        .resolv_conf(false)
        .bind_ro(&exe, REACH_PROBE_PATH)
        .cgroup_parent(parent)
        .cgroup_limit(CgroupLimit::PidsMax(8))
        .build()
        .expect("a valid sandbox configuration")
        .output()
        .expect("the sandbox runs");
    let report = reach_report(&output);
    // The cgroup namespace is rooted at the leaf, which holds no limit: the
    // limits are written to the cgroup above it, outside the namespace,
    // whatever the hierarchy's mount options.
    assert_eq!(
        report.get("own").map(String::as_str),
        Some("/"),
        "{report:?}"
    );
    assert_eq!(
        report.get("mount").map(String::as_str),
        Some("ok"),
        "{report:?}"
    );
    for file in ["pids.max", "memory.max"] {
        assert_eq!(
            report.get(file).map(String::as_str),
            Some("absent"),
            "{report:?}"
        );
    }
    assert_held_to_the_limit(&output, &report);
}

/// A sandbox's root can create cgroups beneath its leaf, and its cgroup holds
/// them to a bound: 512 beneath it, the leaf among them, 16 levels deep, the
/// leaf the first. Past either the kernel answers `EAGAIN`.
#[test]
fn a_caged_command_creates_a_bounded_tree_of_cgroups() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    let exe = std::env::current_exe().expect("the test binary has a path");
    let output = common::host_userland()
        .command(REACH_PROBE_PATH)
        .args(common::rerun_args(&common::test_name!(probe_reach)))
        .env(REACH_PROBE, "nest")
        .resolv_conf(false)
        .bind_ro(&exe, REACH_PROBE_PATH)
        .cgroup_parent(parent)
        .build()
        .expect("a valid sandbox configuration")
        .output()
        .expect("the sandbox runs");
    let report = reach_report(&output);
    let eagain = format!("errno {}", libc::EAGAIN);
    let read = |step: &str| report.get(step).map(String::as_str);
    assert_eq!(read("mount"), Some("ok"), "{report:?}");
    assert_eq!(read("deep"), Some("15"), "{report:?}");
    assert_eq!(read("deep-ended"), Some(eagain.as_str()), "{report:?}");
    assert_eq!(read("wide"), Some("511"), "{report:?}");
    assert_eq!(read("wide-ended"), Some(eagain.as_str()), "{report:?}");
}

/// Starts a child that exits at once in the cgroup at `cgroup`, through
/// `clone3` with `CLONE_INTO_CGROUP` and a descriptor of the cgroup opened with
/// `O_PATH`, which no Landlock right governs.
#[expect(unsafe_code)]
fn clone_into(cgroup: &Path) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    /// `struct clone_args` as far as `cgroup`, every field 64 bits wide.
    #[repr(C)]
    #[derive(Default)]
    struct CloneArgs {
        flags: u64,
        pidfd: u64,
        child_tid: u64,
        parent_tid: u64,
        exit_signal: u64,
        stack: u64,
        stack_size: u64,
        tls: u64,
        set_tid: u64,
        set_tid_size: u64,
        cgroup: u64,
    }
    const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

    let dir = rustix::fs::open(
        cgroup,
        rustix::fs::OFlags::PATH | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    let args = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        exit_signal: u64::try_from(libc::SIGCHLD).expect("a signal number"),
        cgroup: u64::try_from(dir.as_raw_fd()).expect("a descriptor"),
        ..CloneArgs::default()
    };
    // SAFETY: `args` is a valid `struct clone_args` of the size passed, and
    // with no `CLONE_VM` the child gets a copy of this process's memory. The
    // child makes one async-signal-safe call, `_exit`, so the locks other
    // threads held at the clone do not matter to it.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &raw const args,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    match pid {
        -1 => Err(std::io::Error::last_os_error()),
        0 => {
            // SAFETY: `_exit` ends the child without running anything of the
            // parent's.
            unsafe { libc::_exit(0) }
        }
        // The probe has no other child, so the one to wait for is this one.
        _ => {
            rustix::process::wait(rustix::process::WaitOptions::empty())?;
            Ok(())
        }
    }
}

/// Writes `max` to the limit file `file`, which the write does not create.
fn lift(file: &Path) -> std::io::Result<()> {
    use std::io::Write;

    std::fs::OpenOptions::new()
        .write(true)
        .open(file)?
        .write_all(b"max")
}

/// The probe the reach tests start in a sandbox: it tries to lift the limits
/// it can find and to leave its cgroup, and then starts threads past its
/// limit, reporting each step.
///
/// In a cage it creates a mount and a cgroup namespace of its own, which its
/// user namespace owns, and mounts cgroup2 there, the hierarchy's root then
/// being the root of the sandbox's cgroup namespace. Where it is asked to
/// nest, it then creates cgroups beneath that root, first each inside the
/// last and then each beside the last, until the kernel refuses one, reporting
/// how many it made each way, and removes them again. In a restriction it uses
/// the host's hierarchy: it writes `max` to each `pids.max` from its own
/// cgroup up to the parent, writes its process id to the `cgroup.procs` of the
/// cgroup [`REACH_OUTSIDE`] names, and starts a child there with `clone3`.
#[test]
#[expect(unsafe_code)]
fn probe_reach() {
    let Some(kind) = std::env::var_os(REACH_PROBE) else {
        return;
    };
    let report = |step: &str, outcome: &dyn std::fmt::Display| println!("reach {step} {outcome}");
    // The harness has begun a line of its own naming the test.
    println!();
    let attempt = |result: std::io::Result<()>| match result {
        Ok(()) => "ok".to_string(),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => "absent".to_string(),
        Err(err) => format!("errno {}", err.raw_os_error().unwrap_or(0)),
    };
    let own = std::fs::read_to_string("/proc/self/cgroup").expect("the probe names its cgroup");
    report("own", &own.trim().trim_start_matches("0::"));
    if kind == "cage" || kind == "nest" {
        let mount = Path::new("/tmp/cgroup");
        std::fs::create_dir(mount).expect("the sandbox's /tmp is writable");
        // SAFETY: `unshare_unsafe` is unsafe only because
        // `UnshareFlags::FILES` can invalidate descriptors other threads
        // observe, and these flags do not include it.
        let unshared = unsafe {
            rustix::thread::unshare_unsafe(
                rustix::thread::UnshareFlags::NEWNS | rustix::thread::UnshareFlags::NEWCGROUP,
            )
        };
        let mounted = unshared.and_then(|()| {
            rustix::mount::mount(
                "cgroup2",
                mount,
                "cgroup2",
                rustix::mount::MountFlags::empty(),
                None,
            )
        });
        report("mount", &attempt(mounted.map_err(Into::into)));
        for file in ["pids.max", "memory.max"] {
            report(file, &attempt(lift(&mount.join(file))));
        }
        if kind == "nest" {
            nest(mount, &report);
        }
    }
    if kind == "restriction" {
        // The host's hierarchy: the leaf, the cgroup holding the limits above
        // it, and the parent above that.
        let own = host::own_cgroup().expect("the probe finds its cgroup");
        for (step, cgroup) in ["leaf", "limits", "parent"]
            .into_iter()
            .zip(own.ancestors())
        {
            report(step, &attempt(lift(&cgroup.join("pids.max"))));
        }
        let outside = PathBuf::from(
            std::env::var_os(REACH_OUTSIDE).expect("the test names a cgroup outside the tree"),
        );
        let leave = || {
            use std::io::Write;

            std::fs::OpenOptions::new()
                .write(true)
                .open(outside.join("cgroup.procs"))?
                .write_all(std::process::id().to_string().as_bytes())
        };
        report("leave", &attempt(leave()));
        report("clone3", &attempt(clone_into(&outside)));
    }
    // Each thread waits until `hold` drops, the first on the channel and the
    // rest on the lock, so all are alive at once.
    let (hold, held) = std::sync::mpsc::channel::<()>();
    let held = std::sync::Arc::new(std::sync::Mutex::new(held));
    let mut threads = Vec::new();
    for _ in 0..REACH_THREADS {
        let held = std::sync::Arc::clone(&held);
        match std::thread::Builder::new().spawn(move || {
            let _ = held.lock().map(|held| held.recv());
        }) {
            Ok(thread) => threads.push(thread),
            Err(_) => break,
        }
    }
    report("threads", &threads.len());
    drop(hold);
    for thread in threads {
        let _ = thread.join();
    }
    println!("probe done");
}

/// The most cgroups [`nest`] makes in a line before it gives up waiting for the
/// kernel to refuse one.
const NEST_CEILING: usize = 4096;

/// Creates cgroups beneath the hierarchy mounted at `mount`, first each inside
/// the last and then each beside the last, reporting how many the kernel
/// allowed each way and the errno that ended each line, and removes them.
fn nest(mount: &Path, report: &dyn Fn(&str, &dyn std::fmt::Display)) {
    let attempt = |result: std::io::Result<()>| match result {
        Ok(()) => "ok".to_string(),
        Err(err) => format!("errno {}", err.raw_os_error().unwrap_or(0)),
    };
    let mut deep = vec![mount.join("nest")];
    let ended = loop {
        let next = deep.last().expect("the line starts").clone();
        if deep.len() > NEST_CEILING {
            break Ok(());
        }
        match std::fs::create_dir(&next) {
            Ok(()) => deep.push(next.join("nest")),
            Err(err) => break Err(err),
        }
    };
    deep.pop();
    report("deep", &deep.len());
    report("deep-ended", &attempt(ended));
    for cgroup in deep.iter().rev() {
        std::fs::remove_dir(cgroup).expect("an empty cgroup is removed");
    }
    let mut wide = Vec::new();
    let ended = loop {
        let next = mount.join(format!("wide-{}", wide.len()));
        if wide.len() > NEST_CEILING {
            break Ok(());
        }
        match std::fs::create_dir(&next) {
            Ok(()) => wide.push(next),
            Err(err) => break Err(err),
        }
    };
    report("wide", &wide.len());
    report("wide-ended", &attempt(ended));
    for cgroup in &wide {
        std::fs::remove_dir(cgroup).expect("an empty cgroup is removed");
    }
}

/// Set in the copy of this test binary that
/// [`a_launch_in_a_cgroup_leaves_the_callers_closed_streams_closed`] starts,
/// naming the delegated parent its probe places its sandboxes beneath.
const CLOSED_STREAMS_PROBE: &str = "FERRODAY_CAGE_TEST_CGROUP_CLOSED_STREAMS";

#[test]
fn a_launch_in_a_cgroup_leaves_the_callers_closed_streams_closed() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    // The probe is a copy of this test binary, since closing a standard
    // descriptor is process-wide. It starts in this process's leaf, so its
    // sandboxes' cgroups are made beneath the parent as this process's are.
    let output = common::run_bounded(
        common::rerun(&common::test_name!(probe_closed_streams)).env(CLOSED_STREAMS_PROBE, parent),
        Duration::from_secs(120),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("probe done"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

/// The probe [`a_launch_in_a_cgroup_leaves_the_callers_closed_streams_closed`]
/// starts: closes all three standard descriptors, and launches in a cgroup
/// beneath the parent [`CLOSED_STREAMS_PROBE`] names, directly and held at the
/// gate.
///
/// A launch opens its cgroup's descriptors before anything else of its own, so
/// they are the first that could take a closed number: a directory of the
/// cgroup's on standard input's, where the launch would refuse it as a
/// directory handed to the command, and the caller's closed number held for as
/// long as the sandbox runs.
#[test]
fn probe_closed_streams() {
    let Some(parent) = std::env::var_os(CLOSED_STREAMS_PROBE) else {
        return;
    };
    let cage = sh_in(Path::new(&parent), "exit 0")
        .cgroup_limit(CgroupLimit::PidsMax(8))
        .stop_with_caller(true)
        .build()
        .expect("a valid sandbox configuration");
    let closed = [0, 1, 2];
    let findings = common::with_standard_streams_closed(&closed, || {
        let mut findings = Vec::new();
        let still_closed = |when: &str, findings: &mut Vec<String>| {
            for fd in closed {
                if common::is_open(fd) {
                    findings.push(format!("{when}, the caller's descriptor {fd} is open"));
                }
            }
        };
        // The command's outcome, or what kept it from one. Not
        // `common::outcome_within`, which fails the test where it stands: this
        // runs with the standard descriptors closed, where a failure could not
        // be reported, so what went wrong is kept and asserted once they are
        // back.
        let outcome = |launched: Result<ferroday_cage::Running<'_>, Error>| match launched {
            Ok(mut running) => match running.wait_timeout(Duration::from_secs(30)) {
                Ok(Some(status)) if status.success() => None,
                other => {
                    let _ = running.kill();
                    Some(format!("the sandbox ended {other:?}"))
                }
            },
            Err(err) => Some(format!("the launch failed: {err:?}")),
        };

        let launched = cage.spawn();
        still_closed("while a launch runs", &mut findings);
        findings.extend(outcome(launched));

        let launched = match cage.spawn_pending() {
            Ok(pending) => {
                still_closed("while a launch is held", &mut findings);
                pending.proceed()
            }
            Err(err) => Err(err),
        };
        findings.extend(outcome(launched));
        findings
    });
    assert!(findings.is_empty(), "{}", findings.join("\n"));
    println!("probe done");
}

/// Set, in a rerun of [`probe_mount_table`], to the path the probe mounts a
/// tmpfs at before it reads its mount table, or empty for no mount.
const MOUNT_TABLE_PROBE: &str = "FERRODAY_CAGE_TEST_MOUNT_TABLE";

/// What this process's mount table answers does not change with a mount at a
/// path that is not UTF-8, which the kernel writes into the table as it is:
/// it escapes only a space, a tab, a newline and a backslash, and root, or a
/// user through a setuid `fusermount`, can make such a mount.
///
/// The probe runs in a user and a mount namespace of its own, as the host's
/// `unshare` makes them, once with no mount of its own and once with a tmpfs
/// at such a path, and reports the cgroup [`host::own_cgroup`] places it in
/// and how a restriction with a cgroup builds. The two reports are equal.
#[test]
fn a_mount_at_a_path_that_is_not_utf8_changes_nothing_the_mount_table_answers() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::process::{Command, Stdio};

    if host::own_cgroup().is_none() {
        common::require::premise_unmet("the tests run in no cgroup v2 hierarchy");
        return;
    }
    if !common::require::userns() {
        return;
    }
    let scratch = common::scratch_dir("cgroup-mount-table");
    let target = scratch.join(OsStr::from_bytes(b"not-utf8-\xff"));
    std::fs::create_dir(&target).expect("the scratch directory takes the mount point");
    let exe = std::env::current_exe().expect("the test binary has a path");
    let run = |mount_at: &OsStr| {
        let mut command = Command::new("unshare");
        command
            .args(["--user", "--map-root-user", "--mount", "--"])
            .arg(&exe)
            .args(common::rerun_args(&common::test_name!(probe_mount_table)))
            .env(MOUNT_TABLE_PROBE, mount_at)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = common::run_bounded(&mut command, Duration::from_secs(60));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("table done"),
            "the probe failed: {:?}\n{stdout}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
        );
        stdout
            .lines()
            .filter_map(|line| line.strip_prefix("table "))
            .filter_map(|line| line.split_once(' '))
            .map(|(step, outcome)| (step.to_string(), outcome.to_string()))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let plain = run(OsStr::new(""));
    let mut unreadable = run(target.as_os_str());
    match unreadable.remove("mounted").as_deref() {
        Some("ok") => {}
        refused => {
            common::require::USERNS.skip(format!(
                "a user namespace's root cannot mount a tmpfs here: {refused:?}"
            ));
            return;
        }
    }
    assert!(plain.contains_key("own"), "{plain:?}");
    assert_eq!(plain, unreadable, "the first without the mount");
}

/// The probe [`a_mount_at_a_path_that_is_not_utf8_changes_nothing_the_mount_table_answers`]
/// reruns: mounts a tmpfs where [`MOUNT_TABLE_PROBE`] names, then reports what
/// its mount table answers.
#[test]
fn probe_mount_table() {
    let Some(mount_at) = std::env::var_os(MOUNT_TABLE_PROBE) else {
        return;
    };
    // The harness has begun a line of its own naming the test.
    println!();
    if !mount_at.is_empty() {
        let mounted = rustix::mount::mount(
            "none",
            Path::new(&mount_at),
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None,
        );
        match mounted {
            Ok(()) => println!("table mounted ok"),
            Err(errno) => println!("table mounted errno {}", errno.raw_os_error()),
        }
    }
    match host::own_cgroup() {
        Some(own) => println!("table own {}", own.display()),
        None => println!("table own none"),
    }
    #[cfg(feature = "hardening")]
    {
        use ferroday_cage::{FsAccess, Restriction};

        let built = Restriction::builder()
            .command("/bin/true")
            .landlock_fs(FsAccess::READ, "/")
            .cgroup_parent("/sys/fs/cgroup")
            .build();
        match built {
            Ok(_) => println!("table restriction builds"),
            Err(err) => println!("table restriction {err:?}"),
        }
    }
    println!("table done");
}

/// Set, in a rerun of [`probe_grant_alias`], to the scratch directory the
/// probe lays its mounts out in.
#[cfg(feature = "hardening")]
const GRANT_ALIAS_PROBE: &str = "FERRODAY_CAGE_TEST_GRANT_ALIAS";

/// A restriction's write grant is judged by the inode its path opens, since
/// that is what Landlock binds a rule to, and it allows an access wherever a
/// directory on a file's own walk up to the root carries a rule. A grant on a
/// second name for the directory a mount of the cgroup v2 hierarchy stands in,
/// or for the directory the mount covers, reaches the cgroup's files as the
/// first name does, and is refused alike. A directory beside them is not.
///
/// The probe runs in a user, a mount and a cgroup namespace of its own, as the
/// host's `unshare` makes them. It mounts a tmpfs, the hierarchy on a directory
/// in it, and the directory holding that mount a second time elsewhere, without
/// the mount, then reports how a restriction with a cgroup builds under a write
/// grant on each name.
#[cfg(feature = "hardening")]
#[test]
fn a_write_grant_on_a_second_name_for_the_hierarchy_s_place_is_refused() {
    use std::process::{Command, Stdio};

    if !common::require::userns() {
        return;
    }
    let scratch = common::scratch_dir("cgroup-grant-alias");
    let exe = std::env::current_exe().expect("the test binary has a path");
    let mut command = Command::new("unshare");
    command
        .args(["--user", "--map-root-user", "--mount", "--cgroup", "--"])
        .arg(&exe)
        .args(common::rerun_args(&common::test_name!(probe_grant_alias)))
        .env(GRANT_ALIAS_PROBE, &scratch)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let output = common::run_bounded(&mut command, Duration::from_secs(60));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("alias done"),
        "the probe failed: {:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
    );
    let mut steps = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("alias "))
        .filter_map(|line| line.split_once(' '))
        .map(|(step, outcome)| (step.to_string(), outcome.to_string()))
        .collect::<std::collections::BTreeMap<_, _>>();
    match steps.remove("mounted").as_deref() {
        Some("ok") => {}
        refused => {
            common::require::USERNS.skip(format!(
                "a user namespace's root cannot lay the probe's mounts out here: {refused:?}"
            ));
            return;
        }
    }
    for step in ["named", "second-name", "covered"] {
        assert_eq!(
            steps.get(step).map(String::as_str),
            Some("granted"),
            "{step}: {steps:?}"
        );
    }
    assert_ne!(
        steps.get("beside").map(String::as_str),
        Some("granted"),
        "{steps:?}"
    );
}

/// The probe [`a_write_grant_on_a_second_name_for_the_hierarchy_s_place_is_refused`]
/// reruns: lays out its mounts beneath the directory [`GRANT_ALIAS_PROBE`]
/// names, then reports how a restriction builds under a write grant on each
/// name: `granted` where the build refuses it for the grant.
#[cfg(feature = "hardening")]
#[test]
fn probe_grant_alias() {
    use ferroday_cage::{
        CgroupReach, ConfigError, FsAccess, Restriction, SeccompPolicy, SeccompRules,
    };
    use rustix::mount::{MountFlags, mount, mount_bind};

    let Some(scratch) = std::env::var_os(GRANT_ALIAS_PROBE).map(PathBuf::from) else {
        return;
    };
    // The harness has begun a line of its own naming the test.
    println!();
    let tmpfs = scratch.join("tmpfs");
    let place = tmpfs.join("place");
    let second = scratch.join("second");
    let laid_out = (|| -> std::io::Result<()> {
        std::fs::create_dir(&tmpfs)?;
        std::fs::create_dir(&second)?;
        mount("none", &tmpfs, "tmpfs", MountFlags::empty(), None)?;
        for dir in ["hierarchy", "beside"] {
            std::fs::create_dir_all(place.join(dir))?;
        }
        mount(
            "cgroup2",
            place.join("hierarchy"),
            "cgroup2",
            MountFlags::empty(),
            None,
        )?;
        // Not recursive: the second name shows the directory without the mount.
        mount_bind(&place, &second)?;
        Ok(())
    })();
    match laid_out {
        Ok(()) => println!("alias mounted ok"),
        Err(err) => {
            println!("alias mounted {err}");
            println!("alias done");
            return;
        }
    }
    for (step, grant) in [
        ("named", place.clone()),
        ("second-name", second.clone()),
        ("covered", second.join("hierarchy")),
        ("beside", second.join("beside")),
    ] {
        let built = Restriction::builder()
            .command("/bin/true")
            .landlock_fs(FsAccess::READ | FsAccess::EXECUTE, "/")
            .landlock_fs(FsAccess::WRITE, &grant)
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
            .cgroup_parent(place.join("hierarchy"))
            .build();
        let outcome = match built {
            Err(Error::Config(ConfigError::RestrictionCgroupReachable {
                reach: CgroupReach::WriteGranted { .. },
                ..
            })) => "granted".to_string(),
            Err(err) => format!("{err:?}").replace(' ', "_"),
            Ok(_) => "builds".to_string(),
        };
        println!("alias {step} {outcome}");
    }
    println!("alias done");
}

/// Set, in a rerun of [`probe_own_cgroup`], to the cgroup the probe moves
/// itself into before it asks [`host::own_cgroup`] where it runs.
const OWN_CGROUP_PROBE: &str = "FERRODAY_CAGE_TEST_OWN_CGROUP";

/// [`host::own_cgroup`] finds a cgroup whose name is not UTF-8, which
/// `/proc/self/cgroup` writes as it stands. A cgroup is named by whoever
/// creates it, so a delegated cgroup's owner can name one so.
#[test]
fn a_cgroup_whose_name_is_not_utf8_is_found() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    let Some(parent) = delegated() else {
        return;
    };
    let cgroup = parent.join(OsStr::from_bytes(b"fcage-test-not-utf8-\xff"));
    std::fs::create_dir(&cgroup).expect("the delegated cgroup takes a child");
    let output = common::run_bounded(
        common::rerun(&common::test_name!(probe_own_cgroup)).env(OWN_CGROUP_PROBE, &cgroup),
        Duration::from_secs(30),
    );
    remove_once_empty(&cgroup, Duration::from_secs(10));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("own found"),
        "{:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
    );
}

/// The probe [`a_cgroup_whose_name_is_not_utf8_is_found`] reruns: moves into
/// the cgroup [`OWN_CGROUP_PROBE`] names, then reports whether
/// [`host::own_cgroup`] names it.
#[test]
fn probe_own_cgroup() {
    let Some(cgroup) = std::env::var_os(OWN_CGROUP_PROBE).map(PathBuf::from) else {
        return;
    };
    // The harness has begun a line of its own naming the test.
    println!();
    std::fs::write(cgroup.join("cgroup.procs"), "0").expect("the probe moves into the cgroup");
    match host::own_cgroup() {
        Some(own) if own == cgroup => println!("own found"),
        other => println!("own {other:?}"),
    }
}

/// Set in the copy of this test binary that
/// [`a_cgroup_step_that_fails_is_named_and_leaves_nothing_behind`] starts,
/// naming the delegated parent its probe makes a parent of its own beneath.
const STEPS_PROBE: &str = "FERRODAY_CAGE_TEST_CGROUP_STEPS";

#[test]
fn a_cgroup_step_that_fails_is_named_and_leaves_nothing_behind() {
    if !common::require::userns() {
        return;
    }
    let Some(parent) = delegated() else {
        return;
    };
    // The probe is a copy of this test binary, since a descriptor limit is
    // process-wide.
    let output = common::run_bounded(
        common::rerun(&common::test_name!(probe_cgroup_steps)).env(STEPS_PROBE, parent),
        Duration::from_secs(120),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("probe done"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr),
    );
}

/// Runs `attempt` with this process's descriptor limit lowered so that `held`
/// more descriptors fit beneath it and the next one is refused, and puts the
/// limit back.
///
/// A new descriptor takes the lowest number free, so the limit is the number
/// the descriptor after `held` more would take.
fn with_descriptors<T>(held: usize, attempt: impl FnOnce() -> T) -> T {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    let limit = getrlimit(Resource::Nofile);
    let at = (0..)
        .filter(|&fd| !common::is_open(fd))
        .nth(held)
        .expect("a number is free");
    let lowered = Rlimit {
        current: Some(u64::try_from(at).expect("a descriptor number is positive")),
        maximum: limit.maximum,
    };
    setrlimit(Resource::Nofile, lowered).expect("the soft limit comes down");
    let outcome = attempt();
    setrlimit(Resource::Nofile, limit).expect("the soft limit goes back up");
    outcome
}

/// What an attempt that may make a cgroup beneath `parent` came to, a failure
/// of a cgroup step as its operation and its path relative to `parent`. A name
/// a launch makes unique, `fcage-<hex>` or `exec-<hex>`, is written with `*`
/// for its hex.
fn cgroup_outcome<T>(parent: &Path, outcome: &Result<T, Error>) -> Option<String> {
    let Err(Error::Cgroup { op, path, .. }) = outcome else {
        return None;
    };
    let relative: Vec<String> = path
        .strip_prefix(parent)
        .expect("a path beneath the parent")
        .iter()
        .map(|part| {
            let part = part.to_string_lossy();
            match part.split_once('-') {
                Some((prefix @ ("fcage" | "exec"), _)) => format!("{prefix}-*"),
                _ => part.into_owned(),
            }
        })
        .collect();
    let relative = match relative.is_empty() {
        true => String::from("."),
        false => relative.join("/"),
    };
    Some(format!("{op}: {relative}"))
}

/// The probe [`a_cgroup_step_that_fails_is_named_and_leaves_nothing_behind`]
/// starts: launches a sandbox in a cgroup, and then a further command in one
/// beneath it, each again and again with one descriptor more to hold, until
/// it gets past its cgroup.
///
/// Each descriptor a cgroup's making holds open is the first refused in one of
/// the attempts, so every step whose failure the kernel can produce that way
/// fails once, in the order the steps run. What a step that fails names is
/// held to the step, and every attempt is held to leaving no cgroup behind.
#[test]
fn probe_cgroup_steps() {
    let Some(delegated) = std::env::var_os(STEPS_PROBE) else {
        return;
    };
    let parent = own_parent(Path::new(&delegated), "cgroup-steps");
    let quiet = |builder: ferroday_cage::CageBuilder| {
        builder
            .cgroup_limit(CgroupLimit::PidsMax(8))
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .build()
            .expect("a valid sandbox configuration")
    };

    let cage = quiet(sh_in(&parent, "exit 0"));
    let mut failed = Vec::new();
    for held in 0..64 {
        let outcome = with_descriptors(held, || cage.spawn());
        let step = cgroup_outcome(&parent, &outcome);
        if let Ok(mut running) = outcome {
            running.wait().expect("the command is waited for");
        }
        assert_eq!(
            sandbox_cgroups(&parent),
            Vec::<String>::new(),
            "with {held} descriptors to hold, the launch left its cgroup",
        );
        match step {
            Some(step) => failed.push(step),
            None if failed.is_empty() => {}
            None => break,
        }
    }
    assert_eq!(
        failed,
        [
            "opening the cgroup parent: .",
            "reading the parent's cgroup.controllers: .",
            "opening a limit of the sandbox's cgroup: fcage-*/pids.max",
            "opening the leaf cgroup's cgroup.procs: fcage-*/sandbox",
            "opening the sandbox's cgroup.kill: fcage-*",
        ],
    );

    let mut sandbox = quiet(sh_in(&parent, "sleep 60").stop_with_caller(true))
        .spawn()
        .expect("the sandbox launches");
    let (cgroup, _) = sole_sandbox_cgroup(&parent);
    let further = Exec::new("/bin/true")
        .stdout(Stdio::Null)
        .stderr(Stdio::Null);
    let mut failed = Vec::new();
    for held in 0..64 {
        let outcome = with_descriptors(held, || sandbox.exec(&further));
        let step = cgroup_outcome(&parent, &outcome);
        if let Ok(mut running) = outcome {
            running.wait().expect("the further command is waited for");
        }
        assert_eq!(
            further_cgroups(&cgroup),
            Vec::<PathBuf>::new(),
            "with {held} descriptors to hold, the further command left its cgroup",
        );
        match step {
            Some(step) => failed.push(step),
            None if failed.is_empty() => {}
            None => break,
        }
    }
    assert_eq!(
        failed,
        [
            "opening the sandbox's leaf cgroup: fcage-*/sandbox",
            "opening a further command's cgroup: fcage-*/sandbox/exec-*",
            "opening a further command's cgroup.procs: fcage-*/sandbox/exec-*",
            "opening a further command's cgroup.kill: fcage-*/sandbox/exec-*",
        ],
    );
    sandbox.kill().expect("the sandbox is killed");
    let _ = sandbox.wait();
    drop(sandbox);

    // A sandbox already running in its cgroup when the launch fails: its
    // supervisor's pidfd finds no number free here. The supervisor is asked to
    // end, and its exit cannot be awaited.
    let (uid, gid) = common::delegate::caller_ids();
    let map = |outside| {
        vec![ferroday_cage::IdRange {
            inside: 0,
            outside,
            count: 1,
        }]
    };
    let taken = std::sync::Arc::default();
    let cage = quiet(
        sh_in(&parent, "sleep 60")
            .identity_map(ferroday_cage::IdentityMap::ranges(map(uid), map(gid)))
            .id_mapper(common::delegate::TakesEveryNumber {
                taken: std::sync::Arc::clone(&taken),
            }),
    );
    let outcome = with_descriptors(64, || {
        let outcome = cage.spawn();
        taken.lock().expect("the taken numbers").clear();
        outcome
    });
    assert!(
        matches!(outcome, Err(Error::SupervisorUnreceived)),
        "{outcome:?}"
    );
    assert_eq!(
        sandbox_cgroups(&parent),
        Vec::<String>::new(),
        "the launch left its cgroup",
    );
    println!("probe done");
}
