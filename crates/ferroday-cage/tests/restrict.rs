//! Integration tests for the restriction fallback: Landlock and seccomp
//! confinement of a plain spawned command, without user namespaces.
//!
//! Unlike the sandbox tests, these need neither unprivileged user namespaces
//! nor the rootfs fixture — a restriction runs host binaries — so they
//! exercise on hosts where every cage test skips. Tests skip explicitly when
//! the kernel lacks the facility they use, Landlock or seccomp, rather than
//! passing silently.
//!
//! A test that names a syscall by libc's number builds for a 64-bit target
//! alone. libc's numbers are the `i64` a rule takes only there, and a seccomp
//! policy compiles for a 64-bit host alone.

use std::path::Path;
use std::time::Duration;

mod common;

use common::{grant_system_trees, scratch_dir as scratch};
use ferroday_cage::{
    Error, FsAccess, LandlockScope, NetAccess, Restriction, SeccompPolicy, SeccompRules, SetupStep,
    Stdio, Terminal,
};
#[cfg(target_pointer_width = "64")]
use ferroday_cage::{SeccompAction, SeccompArg};

#[test]
fn a_directory_on_a_standard_stream_is_refused() {
    if !common::require::seccomp() {
        return;
    }
    // A restriction swaps no root, but a directory descriptor still hands the
    // command a directory it could list whatever Landlock grants, so every
    // launch refuses one, as a sandbox's does.
    let dir = scratch("restrict-stream-directory");
    let directory = std::fs::File::open(&dir).expect("the scratch directory opens");
    let restriction = Restriction::builder()
        .command("/bin/true")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .stdin(Stdio::from_fd(directory.into()))
        .build()
        .expect("a stream is judged at the launch, not at build");
    match restriction.run() {
        Err(Error::StreamIsDirectory { stream, .. }) => assert_eq!(stream, "standard input"),
        other => panic!("a directory on standard input was not refused: {other:?}"),
    }
}

#[test]
fn landlock_allows_a_granted_path_and_denies_the_rest() {
    if !common::landlock() {
        return;
    }
    let granted = scratch("restrict-granted");
    let denied = scratch("restrict-denied");
    std::fs::write(granted.join("file"), "granted contents\n").unwrap();
    std::fs::write(denied.join("file"), "denied contents\n").unwrap();

    // The command may run from the system trees and read the granted
    // directory; reading beneath it succeeds and delivers the contents.
    let output = grant_system_trees(Restriction::builder())
        .command("/bin/cat")
        .arg(granted.join("file"))
        .landlock_fs(FsAccess::READ, &granted)
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the restriction launches");
    assert!(
        output.status.success(),
        "reading a granted path must succeed"
    );
    assert_eq!(output.stdout, b"granted contents\n");
    assert!(
        output.usage.is_some(),
        "the supervisor outside a restriction reports the usage"
    );

    // The same command against the ungranted directory is denied by the
    // ruleset, so cat exits non-zero.
    let status = grant_system_trees(Restriction::builder())
        .command("/bin/cat")
        .arg(denied.join("file"))
        .landlock_fs(FsAccess::READ, &granted)
        .build()
        .expect("a valid restriction configuration")
        .run()
        .expect("the restriction launches");
    assert!(
        !status.success(),
        "reading an ungranted path must be denied"
    );
}

#[test]
fn a_restriction_grant_follows_a_host_link() {
    if !common::landlock() {
        return;
    }
    // A restriction's grants are host paths, resolved as the host resolves
    // them when it is built: a grant naming a link covers what the link points
    // at, as a grant on a merged-/usr host's `/lib` covers `/usr/lib`.
    let tree = scratch("restrict-link");
    std::fs::create_dir(tree.join("real")).unwrap();
    std::fs::write(tree.join("real/file"), "through the link\n").unwrap();
    std::os::unix::fs::symlink("real", tree.join("link")).unwrap();
    let output = grant_system_trees(Restriction::builder())
        .command("/bin/cat")
        .arg(tree.join("real/file"))
        .landlock_fs(FsAccess::READ, tree.join("link"))
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the restriction launches");
    assert!(
        output.status.success(),
        "a grant through a host link must cover its target: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"through the link\n");
}

#[test]
fn landlock_net_gates_a_tcp_connection() {
    if !common::landlock_net() {
        return;
    }
    // A host listener the command is asked to reach. The port is granted in
    // one run and not in the other; nothing else differs.
    let listener =
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("a listener binds");
    let port = listener.local_addr().expect("an address").port();
    std::thread::spawn(move || {
        // Accept whatever arrives for the duration of the test.
        while listener.accept().is_ok() {}
    });

    let Some(nc) = ["/usr/bin/nc", "/bin/nc", "/usr/bin/ncat"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        common::require::LANDLOCK.skip("no nc on this host to make the connection with");
        return;
    };

    let connect = |granted: u16| {
        grant_system_trees(Restriction::builder())
            .command(nc)
            .args(["-w", "2", "127.0.0.1", &port.to_string()])
            .landlock_net(NetAccess::CONNECT, granted)
            .stdin(Stdio::Null)
            .build()
            .expect("a valid restriction configuration")
            .run()
            .expect("the restriction launches")
    };

    assert!(
        connect(port).success(),
        "a granted port must remain connectable",
    );
    // A network grant denies every port it does not name, so granting a
    // different port denies this one. The grant is what is being tested, so the
    // run is otherwise identical.
    assert!(
        !connect(port.wrapping_add(1).max(1)).success(),
        "an ungranted port must be denied",
    );
}

#[test]
fn an_empty_landlock_grant_is_refused() {
    // An empty access set reads as "grant nothing here" and behaves as "deny
    // the whole class": a grant denies everything of its kind ungranted, and
    // the kernel skips a rule that permits nothing. A restriction built that
    // way fails at `execve` with nothing pointing at the cause, so the build
    // refuses it instead. No kernel support is needed to decide this.
    let err = Restriction::builder()
        .command("/bin/true")
        .landlock_fs(FsAccess::empty(), "/usr")
        .build()
        .expect_err("an empty filesystem grant is refused");
    assert!(
        matches!(
            err,
            Error::Config(ferroday_cage::ConfigError::LandlockGrantEmpty { .. })
        ),
        "{err}"
    );

    let err = Restriction::builder()
        .command("/bin/true")
        .landlock_net(NetAccess::empty(), 443)
        .build()
        .expect_err("an empty network grant is refused");
    assert!(
        matches!(
            err,
            Error::Config(ferroday_cage::ConfigError::LandlockGrantEmpty { .. })
        ),
        "{err}"
    );
}

#[test]
fn landlock_write_grant_gates_file_creation() {
    if !common::landlock() {
        return;
    }
    let writable = scratch("restrict-writable");
    let read_only = scratch("restrict-read-only");

    // touch(1) creates a file where the grant allows writing...
    let status = grant_system_trees(Restriction::builder())
        .command("/bin/touch")
        .arg(writable.join("created"))
        .landlock_fs(FsAccess::READ | FsAccess::WRITE, &writable)
        .landlock_fs(FsAccess::READ, &read_only)
        .build()
        .expect("a valid restriction configuration")
        .run()
        .expect("the restriction launches");
    assert!(
        status.success(),
        "creating in a writable grant must succeed"
    );
    assert!(writable.join("created").exists());

    // ...and fails where the grant is read-only.
    let status = grant_system_trees(Restriction::builder())
        .command("/bin/touch")
        .arg(read_only.join("created"))
        .landlock_fs(FsAccess::READ | FsAccess::WRITE, &writable)
        .landlock_fs(FsAccess::READ, &read_only)
        .build()
        .expect("a valid restriction configuration")
        .run()
        .expect("the restriction launches");
    assert!(
        !status.success(),
        "creating under a read-only grant must be denied"
    );
    assert!(!read_only.join("created").exists());
}

#[test]
fn curated_seccomp_allows_an_ordinary_command() {
    if !common::require::seccomp() {
        return;
    }
    let status = Restriction::builder()
        .command("/bin/true")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid restriction configuration")
        .run()
        .expect("the restriction launches");
    assert!(
        status.success(),
        "the curated profile must not break an ordinary command"
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_denied_syscall_kills_the_command() {
    if !common::require::seccomp() {
        return;
    }
    // Denying write with a process kill: the command dies with SIGSYS the
    // moment it writes, proving the filter binds the host process.
    let policy = SeccompRules::denying([libc::SYS_write]).listed_action(SeccompAction::KillProcess);
    let status = Restriction::builder()
        .command("/bin/echo")
        .arg("hello")
        .seccomp(SeccompPolicy::Rules(policy))
        .build()
        .expect("a valid restriction configuration")
        .run()
        .expect("the restriction launches");
    assert_eq!(
        status.signal(),
        Some(libc::SIGSYS),
        "a killed command reports termination by SIGSYS"
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn an_argument_condition_kills_only_a_matching_call() {
    if !common::require::seccomp() {
        return;
    }
    // Kill write only when its first argument, the file descriptor, is 1.
    // echo writes its output to descriptor 1, so it triggers the kill.
    let policy = SeccompRules::denying([])
        .rule(libc::SYS_write, [SeccompArg::eq_dword(0, 1)])
        .listed_action(SeccompAction::KillProcess);
    let status = Restriction::builder()
        .command("/bin/echo")
        .arg("hello")
        .seccomp(SeccompPolicy::Rules(policy))
        .build()
        .expect("a valid restriction configuration")
        .run()
        .expect("the restriction launches");
    assert_eq!(
        status.signal(),
        Some(libc::SIGSYS),
        "writing to the matched descriptor is killed"
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn an_argument_condition_spares_a_nonmatching_call() {
    if !common::require::seccomp() {
        return;
    }
    // The same policy, but conditioned on descriptor 2. echo writes to
    // descriptor 1, which does not match, so the command runs to completion.
    let policy = SeccompRules::denying([])
        .rule(libc::SYS_write, [SeccompArg::eq_dword(0, 2)])
        .listed_action(SeccompAction::KillProcess);
    let status = Restriction::builder()
        .command("/bin/echo")
        .arg("hello")
        .seccomp(SeccompPolicy::Rules(policy))
        .build()
        .expect("a valid restriction configuration")
        .run()
        .expect("the restriction launches");
    assert!(
        status.success(),
        "writing to an unmatched descriptor is allowed"
    );
}

/// The provenance record's no-new-privileges flag is the flag a restricted
/// command runs with.
#[test]
fn the_record_s_no_new_privileges_is_the_command_s() {
    if !common::require::seccomp() {
        return;
    }
    let restriction = Restriction::builder()
        .command("/bin/cat")
        .arg("/proc/self/status")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid restriction configuration");
    let output = restriction.output().expect("the restriction launches");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    let set = common::status_field(&text, "NoNewPrivs")
        .expect("the status reports the no-new-privileges flag")
        == "1";
    assert_eq!(restriction.resolved_inputs().no_new_privileges, set);
}

#[test]
fn no_new_privileges_is_always_set() {
    if !common::require::seccomp() {
        return;
    }
    // A seccomp-only restriction leaves the filesystem unrestricted, so the
    // command can read its own status and show the flag the restriction
    // always sets.
    let output = Restriction::builder()
        .command("/bin/cat")
        .arg("/proc/self/status")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the restriction launches");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    let no_new_privs = common::status_field(&text, "NoNewPrivs")
        .expect("the status reports the no-new-privileges flag");
    assert_eq!(no_new_privs, "1");
}

#[test]
fn capabilities_are_dropped() {
    if !common::require::seccomp() {
        return;
    }
    // A restriction always drops to the empty capability set. The command
    // reads its own status: the effective and permitted sets must be empty,
    // so a privileged caller's capabilities are not carried into the command.
    // (An unprivileged runner already starts empty, which still exercises the
    // drop path and proves it neither errors nor leaves a stray capability.)
    let output = Restriction::builder()
        .command("/bin/cat")
        .arg("/proc/self/status")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the restriction launches");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    let field = |name: &str| {
        common::status_field(&text, name)
            .unwrap_or_else(|| panic!("the status reports {name}"))
            .to_string()
    };
    assert_eq!(
        field("CapEff"),
        "0000000000000000",
        "no effective capability"
    );
    assert_eq!(
        field("CapPrm"),
        "0000000000000000",
        "no permitted capability"
    );
}

#[test]
fn the_environment_is_the_base_plus_overrides() {
    if !common::require::seccomp() {
        return;
    }
    let output = Restriction::builder()
        .command("/usr/bin/env")
        .env("PROBE", "value")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the restriction launches");
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    let mut lines: Vec<&str> = text.lines().collect();
    lines.sort_unstable();
    // Exactly the deterministic base plus the override: nothing leaks in
    // from the host environment, and no HOME is invented.
    assert_eq!(
        lines,
        [
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "PROBE=value",
        ]
    );
}

#[test]
fn the_working_directory_applies() {
    if !common::require::seccomp() {
        return;
    }
    let output = Restriction::builder()
        .command("/bin/pwd")
        .current_dir("/usr")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the restriction launches");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"/usr\n");
}

#[test]
fn the_working_directory_defaults_to_the_root() {
    if !common::require::seccomp() {
        return;
    }
    // The default is `/`, not whatever directory the caller happened to be in:
    // a restriction that inherited one would run the same command differently
    // depending on where it was launched from, and a relative path the command
    // resolves would name a different file each time.
    let output = Restriction::builder()
        .command("/bin/pwd")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the restriction launches");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"/\n");
}

#[test]
fn the_handle_kills_a_running_command() {
    if !common::require::seccomp() {
        return;
    }
    let restriction = Restriction::builder()
        .command("/bin/sleep")
        .arg("30")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid restriction configuration");
    let mut running = restriction.spawn().expect("the restriction launches");
    assert!(
        running
            .wait_timeout(Duration::from_millis(200))
            .expect("the deadline wait works")
            .is_none(),
        "the command outlives the deadline"
    );
    running.kill().expect("the kill is delivered");
    let status = running.wait().expect("the outcome is collected");
    assert_eq!(status.signal(), Some(libc::SIGKILL));
}

#[test]
fn the_restrictions_supervisor_outlives_the_signals_sent_to_its_group() {
    if !common::require::seccomp() {
        return;
    }
    // A restriction's command is supervised from outside by the launch stage,
    // an ordinary member of the caller's process group, where a terminal's
    // interrupt and a shell's `kill %1` reach it alike. None of them may end
    // it: the outcome would be lost, and a command in a session of its own
    // would run on unsupervised.
    let mut running = Restriction::builder()
        .command("/bin/sh")
        .args(["-c", "sleep 1; exit 7"])
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .stdin(Stdio::Null)
        .build()
        .expect("a valid restriction configuration")
        .spawn()
        .expect("the restriction launches");
    let launch_stage = common::process_parent(running.pid())
        .and_then(|parent| i32::try_from(parent).ok())
        .and_then(rustix::process::Pid::from_raw)
        .expect("the command has a parent");
    for signal in common::GROUP_SIGNALS {
        rustix::process::kill_process(launch_stage, signal)
            .expect("the launch stage is alive to be signalled");
    }
    let status = common::outcome_within(&mut running, Duration::from_secs(30));
    assert_eq!(status.code(), Some(7));
}

#[test]
fn the_restrictions_supervisor_is_not_dumpable() {
    if !common::require::seccomp() {
        return;
    }
    if !common::require::not_root("root owns its processes' /proc files dumpable or not") {
        return;
    }
    // The launch stage is a copy of the caller's address space, and the command
    // runs beside it as the same user. Once the command is forked the stage is
    // not dumpable, so its `/proc` files are root's, and the command reads
    // nothing of it there.
    let mut running = Restriction::builder()
        .command("/bin/sh")
        .args([
            "-c",
            "i=0; while [ $i -lt 200 ]; do \
             [ \"$(stat -c %u /proc/$PPID/environ)\" = 0 ] && exit 7; \
             sleep 0.05; i=$((i+1)); done; exit 1",
        ])
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .stdin(Stdio::Null)
        .build()
        .expect("a valid restriction configuration")
        .spawn()
        .expect("the restriction launches");
    let status = common::outcome_within(&mut running, Duration::from_secs(30));
    assert_eq!(status.code(), Some(7));
}

#[test]
fn landlock_grants_a_single_file_and_a_device_node() {
    if !common::landlock() {
        return;
    }
    // A grant on a file and a grant on a device node, rather than on the
    // directories that hold them: `--landlock-ro` on one file and
    // `--landlock-rw /dev/null`. Each lowers to rights that act on a
    // directory's entries as well, which the kernel refuses on anything else,
    // so the grant narrows to the rights a file accepts.
    let dir = scratch("restrict-file-grant");
    let (granted, neighbour) = (dir.join("granted"), dir.join("neighbour"));
    std::fs::write(&granted, "granted contents\n").unwrap();
    std::fs::write(&neighbour, "neighbour contents\n").unwrap();
    let output = grant_system_trees(Restriction::builder())
        .command("/bin/sh")
        .args([
            "-c",
            r#"cat "$1" && echo written >/dev/null && ! cat "$2" 2>/dev/null"#,
            "sh",
        ])
        .arg(&granted)
        .arg(&neighbour)
        .landlock_fs(FsAccess::READ, &granted)
        .landlock_fs(FsAccess::READ | FsAccess::WRITE, "/dev/null")
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the restriction launches");
    assert!(
        output.status.success(),
        "the granted file and device are reachable and nothing beside them is: {}",
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(output.stdout, b"granted contents\n");
}

#[test]
fn a_grant_on_nothing_is_refused_at_build() {
    // A grant is resolved once, at build, so a path with nothing at it has
    // nothing for a launch to grant.
    let result = grant_system_trees(Restriction::builder())
        .command("/bin/true")
        .landlock_fs(
            FsAccess::READ | FsAccess::WRITE,
            "/ferroday-cage/no/such/grant",
        )
        .build();
    match result {
        Err(Error::Config(ferroday_cage::ConfigError::LandlockGrantUnresolved {
            path,
            source,
            ..
        })) => {
            assert_eq!(path, Path::new("/ferroday-cage/no/such/grant"));
            assert_eq!(source.kind(), std::io::ErrorKind::NotFound, "{source}");
        }
        other => panic!("a grant on nothing: {other:?}"),
    }
}

#[test]
fn a_link_an_earlier_run_planted_on_a_grant_fails_the_next_launch() {
    if !common::landlock() {
        return;
    }
    // One restriction launched twice. The first run may write the tree, so it
    // replaces a granted directory with a link to one it was not granted. The
    // second launch grants what the build resolved, follows no link to reach
    // it, and fails at the grant, naming it, rather than carrying the grant to
    // whatever the link names.
    let tree = scratch("restrict-planted-link");
    let outside = scratch("restrict-planted-link-outside");
    std::fs::create_dir(tree.join("cache")).unwrap();
    let cache = tree.join("cache");
    let restriction = grant_system_trees(Restriction::builder())
        .command("/bin/sh")
        .args([
            "-c",
            &format!(
                "[ -L {cache} ] || {{ rmdir {cache} && ln -s {outside} {cache}; }}",
                cache = cache.display(),
                outside = outside.display(),
            ),
        ])
        .landlock_fs(FsAccess::READ | FsAccess::WRITE, &tree)
        .landlock_fs(FsAccess::READ | FsAccess::WRITE, &cache)
        .build()
        .expect("a valid restriction configuration");
    let first = restriction.run().expect("the first launch runs");
    assert!(first.success(), "the first run plants its link");
    assert!(cache.symlink_metadata().unwrap().file_type().is_symlink());
    match restriction.run() {
        Err(Error::Setup {
            step: SetupStep::LandlockAddRule,
            detail,
            source,
            ..
        }) => {
            assert_eq!(
                detail.as_deref(),
                Some(format!("rw on {}", cache.display()).as_str())
            );
            assert_eq!(source.raw_os_error(), Some(libc::ELOOP), "{source}");
        }
        other => panic!("the planted link was followed: {other:?}"),
    }
}

/// Runs `script` under `/bin/sh` in a restriction confined by the curated
/// seccomp policy alone, with `scopes` in place of the default, and reports
/// whether it succeeded.
///
/// No Landlock grant is made, and the unix-socket restriction is turned off,
/// so any Landlock domain the command runs in is the one its scopes alone
/// create.
fn run_scoped(script: &str, scopes: Option<&[LandlockScope]>) -> bool {
    let builder = Restriction::builder()
        .command("/bin/sh")
        .args(["-c", script])
        .landlock_resolve_unix(false)
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()));
    let builder = match scopes {
        Some(scopes) => builder.landlock_scope(scopes.iter().copied()),
        None => builder,
    };
    builder
        .build()
        .expect("a valid restriction configuration")
        .run()
        .expect("the restriction launches")
        .success()
}

#[test]
fn a_restriction_cannot_signal_a_process_outside_it() {
    if !common::require::seccomp() || !common::landlock_scope() {
        return;
    }
    // A restriction shares the host's PID space and runs as the calling user,
    // so without the signal scope it may signal every process that user owns.
    // The probe is signal 0, which asks the kernel for the permission check
    // alone.
    let mut victim = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a process to signal");
    let probe = format!("kill -0 {}", victim.id());
    let by_default = run_scoped(&probe, None);
    let unscoped = run_scoped(&probe, Some(&[]));
    let _ = victim.kill();
    let _ = victim.wait();
    assert!(
        !by_default,
        "the default scopes deny signalling the caller's process"
    );
    assert!(unscoped, "without the scope the same probe reaches it");
}

#[test]
fn a_restriction_cannot_reach_an_abstract_socket_outside_it() {
    if !common::require::seccomp() || !common::landlock_scope() {
        return;
    }
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        common::require::LANDLOCK_SCOPE.skip("no python3 on this host to make the connection with");
        return;
    };
    // An abstract socket belongs to the network namespace, not the filesystem,
    // and a restriction shares the caller's. The listener is this test's, so it
    // is outside the restriction's domain.
    use std::os::linux::net::SocketAddrExt;
    let name = format!("ferroday-cage-scope-{}", std::process::id());
    let address = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
        .expect("an abstract address");
    let _listener =
        std::os::unix::net::UnixListener::bind_addr(&address).expect("an abstract listener");
    let probe = format!(
        "{python} -c 'import socket; socket.socket(socket.AF_UNIX).connect(\"\\0{name}\")'"
    );
    assert!(
        !run_scoped(&probe, None),
        "the default scopes deny connecting to the caller's abstract socket"
    );
    assert!(
        run_scoped(&probe, Some(&[])),
        "without the scope the same connect reaches it"
    );
}

#[test]
fn a_restriction_refuses_a_pathname_socket_outside_it_by_default() {
    use std::os::fd::AsRawFd;

    if !common::require::seccomp() || !common::landlock_resolve_unix() {
        return;
    }
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        common::require::LANDLOCK_RESOLVE_UNIX
            .skip("no python3 on this host to make the connection with");
        return;
    };
    // A socket of this test's, outside the restriction, as the session bus's
    // and the user's service manager's are. It is bound through the
    // directory's descriptor, and reached from the directory, since its full
    // path may be longer than a socket address holds.
    let dir = scratch("restrict-pathname-socket");
    let handle = std::fs::File::open(&dir).expect("the scratch directory opens");
    let _listener = std::os::unix::net::UnixListener::bind(format!(
        "/proc/self/fd/{}/sock",
        handle.as_raw_fd()
    ))
    .expect("the socket binds");
    let connects = |builder: ferroday_cage::RestrictionBuilder| {
        builder
            .command(python)
            .args([
                "-c",
                "import socket; socket.socket(socket.AF_UNIX).connect('sock')",
            ])
            .current_dir(&dir)
            .stderr(Stdio::Null)
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
            .build()
            .expect("a valid restriction configuration")
            .run()
            .expect("the restriction launches")
            .success()
    };
    assert!(
        !connects(Restriction::builder()),
        "the default refuses the caller's socket"
    );
    assert!(
        connects(Restriction::builder().landlock_fs(FsAccess::RESOLVE_UNIX, &dir)),
        "a grant admits the sockets beneath it"
    );
    assert!(
        connects(Restriction::builder().landlock_resolve_unix(false)),
        "turned off, the restriction leaves the socket in reach"
    );
}

/// Runs `script` under `builder` with python, in `dir`, and says whether it
/// ended well; `None` where the host has no python to run it with, which is the
/// unix-socket restriction's skip, since every caller tests that restriction.
fn runs_python(
    builder: ferroday_cage::RestrictionBuilder,
    dir: &Path,
    script: &str,
) -> Option<bool> {
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        common::require::LANDLOCK_RESOLVE_UNIX
            .skip("no python3 on this host to make the calls with");
        return None;
    };
    Some(
        builder
            .command(python)
            .args(["-c", script])
            .current_dir(dir)
            .stderr(Stdio::Null)
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
            .build()
            .expect("a valid restriction configuration")
            .run()
            .expect("the restriction launches")
            .success(),
    )
}

#[test]
fn a_restriction_without_a_file_grant_renames_and_links_across_directories() {
    if !common::require::seccomp() || !common::landlock_resolve_unix() {
        return;
    }
    // The unix-socket restriction is a filesystem right, and a domain that
    // handles one refuses a rename or a link from one directory into another
    // unless a rule grants it. A restriction that grants no file access is to
    // change which sockets its command reaches and nothing else of the
    // filesystem, so each of the three goes through as it does unrestricted.
    let dir = scratch("restrict-reparent");
    for made in ["from", "into", "from/moved"] {
        std::fs::create_dir(dir.join(made)).expect("a directory of the test's");
    }
    std::fs::write(dir.join("from/file"), b"").expect("a file of the test's");
    let script = "import os\n\
                  os.rename('from/file', 'into/file')\n\
                  os.link('into/file', 'from/link')\n\
                  os.rename('from/moved', 'into/moved')\n";
    let Some(moved) = runs_python(Restriction::builder(), &dir, script) else {
        return;
    };
    assert!(
        moved,
        "the default restriction renames and links across directories"
    );
    for now in ["into/file", "from/link", "into/moved"] {
        assert!(dir.join(now).exists(), "{now} is where the command put it");
    }
}

#[test]
fn a_restriction_does_not_carry_an_outside_socket_into_a_grant() {
    use std::os::fd::AsRawFd;

    if !common::require::seccomp() || !common::landlock_resolve_unix() {
        return;
    }
    // What lets a restriction leave renames alone: the kernel refuses to move
    // or link an entry to where the domain would allow more of it than where it
    // was. So a socket outside a grant of `RESOLVE_UNIX` cannot be brought
    // beneath one and connected to there, by its own name, by a link to it, or
    // by its directory.
    let dir = scratch("restrict-carry-socket");
    for made in ["outside", "outside/held", "granted"] {
        std::fs::create_dir(dir.join(made)).expect("a directory of the test's");
    }
    let _listeners: Vec<_> = ["outside", "outside/held"]
        .into_iter()
        .map(|beside| {
            let handle = std::fs::File::open(dir.join(beside)).expect("the directory opens");
            std::os::unix::net::UnixListener::bind(format!(
                "/proc/self/fd/{}/sock",
                handle.as_raw_fd()
            ))
            .expect("the socket binds")
        })
        .collect();
    let script = "import os, socket, sys\n\
                  def reached(path):\n\
                  \x20   try:\n\
                  \x20       socket.socket(socket.AF_UNIX).connect(path)\n\
                  \x20       return True\n\
                  \x20   except OSError:\n\
                  \x20       return False\n\
                  def carried(call):\n\
                  \x20   try:\n\
                  \x20       call()\n\
                  \x20       return True\n\
                  \x20   except OSError:\n\
                  \x20       return False\n\
                  carried(lambda: os.rename('outside/sock', 'granted/sock'))\n\
                  carried(lambda: os.link('outside/sock', 'granted/link'))\n\
                  carried(lambda: os.rename('outside/held', 'granted/held'))\n\
                  carried(lambda: os.symlink('../outside/sock', 'granted/pointer'))\n\
                  names = ['outside/sock', 'granted/sock', 'granted/link',\n\
                  \x20        'granted/held/sock', 'granted/pointer']\n\
                  sys.exit(1 if any(reached(name) for name in names) else 0)\n";
    let granted = Restriction::builder().landlock_fs(FsAccess::RESOLVE_UNIX, dir.join("granted"));
    let Some(kept_out) = runs_python(granted, &dir, script) else {
        return;
    };
    assert!(
        kept_out,
        "no socket outside the grant is reached, where it is or beneath the grant"
    );
}

#[test]
fn a_scoped_restriction_cannot_read_an_outside_process_environment() {
    if !common::require::seccomp() || !common::landlock_scope() {
        return;
    }
    // Any Landlock domain refuses the ptrace access checks on a process outside
    // it, and reading another process's environment is one. On a kernel with
    // scopes, a restriction always has a domain, even when it makes no grant.
    let probe = format!("cat /proc/{}/environ >/dev/null", std::process::id());
    assert!(
        !run_scoped(&probe, None),
        "the scoped restriction is refused the caller's environment"
    );
    assert!(
        run_scoped(&probe, Some(&[])),
        "a restriction with no Landlock domain reads it"
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_syscall_answered_with_its_own_errno_reports_it() {
    if !common::require::seccomp() {
        return;
    }
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        common::require::SECCOMP.skip("no python3 on this host to make the calls with");
        return;
    };
    // `clone3` answered `ENOSYS` beside a denylist whose listed action is
    // `EPERM`. Each call is made raw and reports the errno it got: `clone3`
    // with no arguments would be `EINVAL` from the kernel itself, so `ENOSYS`
    // can only be the filter's. A thread then starts all the same, because the
    // C library reads `ENOSYS` from `clone3` as an older kernel and falls back
    // to `clone`.
    let script = format!(
        "import ctypes, threading; libc = ctypes.CDLL(None, use_errno=True); \
         libc.syscall({clone3}, 0, 0); print(ctypes.get_errno()); \
         libc.syscall({acct}, 0); print(ctypes.get_errno()); \
         t = threading.Thread(target=int); t.start(); t.join(); print('thread')",
        clone3 = libc::SYS_clone3,
        acct = libc::SYS_acct,
    );
    let rules =
        SeccompRules::denying([libc::SYS_acct]).errno_for(libc::SYS_clone3, libc::ENOSYS as u16);
    let output = Restriction::builder()
        .command(python)
        .args(["-c", &script])
        .seccomp(SeccompPolicy::Rules(rules))
        .build()
        .expect("a valid restriction configuration")
        .output()
        .expect("the restriction launches");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{}\n{}\nthread\n", libc::ENOSYS, libc::EPERM),
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn the_curated_policy_denies_a_namespace_and_starts_threads_and_processes() {
    if !common::require::seccomp() {
        return;
    }
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        common::require::SECCOMP.skip("no python3 on this host to make the calls with");
        return;
    };
    // A host binary linked against the host's C library, which starts a thread
    // with `clone3` and falls back to `clone` on `ENOSYS`. Each `unshare`
    // reports the errno it got, and so does a raw `clone3`, which the kernel
    // itself answers `EINVAL` for its empty arguments. The thread and the
    // forked process report that they ran. Unsharing the descriptor table is
    // not a namespace, so it stays allowed.
    let script = format!(
        "import ctypes, os, threading; libc = ctypes.CDLL(None, use_errno=True); \
         print(ctypes.get_errno() if libc.unshare({newuser}) else 0); \
         print(ctypes.get_errno() if libc.unshare({files}) else 0); \
         libc.syscall({clone3}, 0, 0); print(ctypes.get_errno()); \
         t = threading.Thread(target=int); t.start(); t.join(); print('thread'); \
         pid = os.fork(); pid or os._exit(0); os.waitpid(pid, 0); print('fork')",
        newuser = libc::CLONE_NEWUSER,
        files = libc::CLONE_FILES,
        clone3 = libc::SYS_clone3,
    );
    let run = |policy: SeccompPolicy| {
        let output = Restriction::builder()
            .command(python)
            .args(["-c", &script])
            .seccomp(policy)
            .build()
            .expect("a valid restriction configuration")
            .output()
            .expect("the restriction launches");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    assert_eq!(
        run(SeccompPolicy::Rules(SeccompRules::curated())),
        format!("{}\n0\n{}\nthread\nfork\n", libc::EPERM, libc::ENOSYS),
    );
    // Where the host lets an unprivileged process create a user namespace, the
    // same script under a policy without the rules creates one, which pins the
    // refusals above on the curated policy rather than on the host.
    if common::require::userns() {
        let control = SeccompRules::denying([libc::SYS_acct]);
        assert_eq!(
            run(SeccompPolicy::Rules(control)),
            format!("0\n0\n{}\nthread\nfork\n", libc::EINVAL),
        );
    }
}

#[test]
fn the_signal_scope_keeps_another_process_s_limits_and_scheduling_out_of_reach() {
    if !common::require::seccomp() || !common::landlock_scope() {
        return;
    }
    let Some(python) = ["/usr/bin/python3", "/bin/python3"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        common::require::LANDLOCK_SCOPE.skip("no python3 on this host to make the calls with");
        return;
    };
    // A process of the calling user's, outside the restriction. The kernel
    // lets a process of the same user change its limits and its scheduling,
    // and no Landlock scope governs either, so the default signal scope brings
    // the process filter with it, whatever seccomp policy the restriction has:
    // here none. Each call reports the errno it got, or 0. The command's own
    // limits, niceness and affinity stay its to change, through the forms that
    // name the caller with an id of 0. The niceness asked for is the most
    // there is, which the kernel lets the same user set whatever the
    // process's is now: a host's scheduler may have raised this test's, and
    // the process inherits it.
    let mut other = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("a process to reach");
    let script = format!(
        "import os, resource\n\
         def attempt(call):\n    \
             try:\n        call(); print(0)\n    \
             except OSError as error: print(error.errno)\n\
         cpus = os.sched_getaffinity(0)\n\
         attempt(lambda: resource.prlimit({other}, resource.RLIMIT_CORE, (0, 0)))\n\
         attempt(lambda: os.setpriority(os.PRIO_PROCESS, {other}, 19))\n\
         attempt(lambda: os.sched_setaffinity({other}, cpus))\n\
         attempt(lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, 0)))\n\
         attempt(lambda: os.nice(1))\n\
         attempt(lambda: os.sched_setaffinity(0, cpus))\n",
        other = other.id(),
    );
    let run = |scopes: Option<&[LandlockScope]>| {
        let builder = grant_system_trees(Restriction::builder())
            .command(python)
            .args(["-c", &script]);
        let builder = match scopes {
            Some(scopes) => builder.landlock_scope(scopes.iter().copied()),
            None => builder,
        };
        let restriction = builder.build().expect("a valid restriction configuration");
        let filtered = restriction.resolved_inputs().process_filter.is_some();
        let output = restriction.output().expect("the restriction launches");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            filtered,
        )
    };
    let scoped = run(None);
    // With the signal scope off the filter goes with it, and the command
    // reaches the other process, which pins the refusals above on the filter
    // rather than on the host.
    let unscoped = run(Some(&[LandlockScope::AbstractUnixSocket]));
    let _ = other.kill();
    let _ = other.wait();
    let eperm = libc::EPERM;
    assert_eq!(
        scoped,
        (format!("{eperm}\n{eperm}\n{eperm}\n0\n0\n0\n"), true)
    );
    assert_eq!(unscoped, ("0\n0\n0\n0\n0\n0\n".to_string(), false));
}

#[test]
fn a_missing_command_is_an_exec_setup_error() {
    if !common::require::seccomp() {
        return;
    }
    let result = Restriction::builder()
        .command("/ferroday-cage/no/such/binary")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("a valid restriction configuration")
        .run();
    match result {
        Err(Error::Setup { step, .. }) => assert_eq!(step, SetupStep::Exec),
        other => panic!("expected an exec setup error, got {other:?}"),
    }
}

#[test]
fn a_restriction_directs_its_output_streams() {
    if !common::require::seccomp() {
        return;
    }
    // A restriction's command inherits the caller's descriptors exactly as a
    // cage's does, so closing the caller's terminal to it takes the output pair
    // as well as standard input. Standard output is discarded and standard
    // error goes to a pipe the caller supplies; the command reports what each
    // was wired to, taking a copy of standard output onto file descriptor 3
    // first so the redirection cannot answer for it.
    let Some(shell) = ["/bin/sh", "/usr/bin/sh"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        common::require::SECCOMP.skip("no shell on this host");
        return;
    };
    let (mut reader, writer) = std::io::pipe().expect("a pipe");
    let restriction = grant_system_trees(Restriction::builder())
        .landlock_fs(FsAccess::READ, "/proc")
        .command(shell)
        .args([
            "-c",
            "exec 3>&1; readlink /proc/self/fd/3 >&2; echo err >&2",
        ])
        .stdin(Stdio::Null)
        .stdout(Stdio::Null)
        .stderr(Stdio::from_fd(writer.into()))
        .build()
        .expect("a valid restriction configuration");
    let status = restriction.run().expect("the restriction launches");
    assert!(status.success());
    // The plan shares the caller's descriptor for its whole life, so the write
    // end closes only once the restriction is gone.
    drop(restriction);

    let mut captured = String::new();
    std::io::Read::read_to_string(&mut reader, &mut captured)
        .expect("the pipe reads to end-of-file");
    let mut lines = captured.lines();
    assert_eq!(
        lines.next(),
        Some("/dev/null"),
        "a null standard output resolves to the null device: {captured:?}",
    );
    assert_eq!(
        lines.next(),
        Some("err"),
        "the descriptor disposition carries what the command wrote: {captured:?}",
    );
}

#[test]
fn a_restriction_runs_on_a_terminal_of_its_own() {
    if !common::require::seccomp() {
        return;
    }
    // A host-allocated pseudoterminal needs no devpts instance, so the fallback
    // gets the same interactive story a cage does: isatty holds on all three
    // streams, the command has a controlling terminal, and it is not the
    // caller's. The command process is the session leader here, there being no
    // PID namespace and so no init above it.
    let Some(shell) = ["/bin/sh", "/usr/bin/sh"]
        .into_iter()
        .find(|path| Path::new(path).exists())
    else {
        common::require::SECCOMP.skip("no shell on this host");
        return;
    };
    let restriction = grant_system_trees(Restriction::builder())
        .landlock_fs(FsAccess::READ, "/proc")
        .command(shell)
        .args([
            "-c",
            "for fd in 0 1 2; do [ -t $fd ] || exit 1; done; stty size",
        ])
        .build()
        .expect("a valid restriction configuration");
    let (mut running, mut pty) = restriction
        .spawn_terminal(&Terminal::new().size(30, 100))
        .expect("the restriction launches on a terminal");

    let mut written = Vec::new();
    std::io::Read::read_to_end(&mut pty, &mut written).expect("the primary drains to end-of-file");
    let status = running.wait().expect("the outcome is collected");
    let written = String::from_utf8_lossy(&written);
    assert!(status.success(), "isatty must hold on all three: {written}");
    assert!(
        written.contains("30 100"),
        "the command sees the stated size: {written}",
    );
}

#[test]
fn a_restricted_terminal_launch_is_refused_against_a_directed_stream() {
    if !common::require::seccomp() {
        return;
    }
    let restriction = Restriction::builder()
        .command("/bin/true")
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .stdin(Stdio::Null)
        .build()
        .expect("the restriction itself is valid");
    let err = restriction
        .spawn_terminal(&Terminal::new())
        .expect_err("a terminal launch is refused");
    assert!(
        matches!(
            err,
            Error::Config(ferroday_cage::ConfigError::StreamAttachmentConflict { .. })
        ),
        "{err:?}",
    );
}
