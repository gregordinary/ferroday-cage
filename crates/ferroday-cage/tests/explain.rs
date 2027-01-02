//! Integration tests for the explanation of what a launch would decide: each
//! thing is explained, and then tried inside the launch, and the two must agree.
//!
//! An explanation that is wrong once is worse than none, so the guard is the
//! kernel's own answer. A refusal the explanation did not state fails a test,
//! and so does a stated refusal the probe gets past.
//!
//! The probe is this test binary, run again inside a sandbox on an empty root
//! holding the host's own userland, or under a restriction, so the calls under
//! test are made directly. One probe makes system calls, and another opens
//! paths for reading, for writing and to run them. Destinations are probed in
//! the netstack suite, which has a stack to attach.

mod common;

use std::io::{Error, Read as _};
use std::path::{Path, PathBuf};

use common::probe::{self, Outcomes};
use ferroday_cage::{
    CageBuilder, Decision, DependsOn, Explanation, FilterAnswer, FsAccess, LandingKind,
    LandlockScope, Mechanism, PathAccess, PathQuery, Restriction, RestrictionBuilder,
    SeccompAction, SeccompArg, SeccompPolicy, SeccompRules, SockFilter, SyscallQuery, Verdict,
};

/// Set inside the launch to make the probe test probe rather than return.
const PROBE: &str = "FERRODAY_CAGE_TEST_EXPLAIN_PROBE";

/// What a call came to in the probe: it returned, it failed with an errno, or
/// the process that made it was killed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Came {
    Returned,
    Failed(i32),
    Killed,
}

/// What a probe reports for a call whose process was killed.
const KILLED: &str = "killed";

/// One system call the suite asks about: the query that states it, the call
/// itself, and what it comes to where no filter refuses it.
struct Asked {
    /// The key the probe reports it under.
    name: &'static str,
    /// The call as a query spells it. An argument the call passes a pointer or
    /// a descriptor in is left unstated.
    query: &'static str,
    /// Makes the call, in a process of its own.
    make: fn() -> Result<libc::c_long, i32>,
    /// What the kernel answers it in a sandbox, where no filter refuses it.
    /// More than one where hosts differ.
    unfiltered: &'static [Came],
}

/// `KEY_SPEC_SESSION_KEYRING`, as `keyctl` takes it.
const SESSION_KEYRING: libc::c_long = -3;
/// `MFD_NOEXEC_SEAL`, which libc does not name everywhere.
const MFD_NOEXEC_SEAL: libc::c_long = 0x8;
/// `TIOCSTI`.
const TIOCSTI: libc::c_long = 0x5412;
/// The mask the probe asks `umask` for, which is the usual one.
const MASK: libc::c_long = 0o022;

/// Every call the suite asks about. Each is harmless where it runs: it changes
/// nothing outside the process that makes it, which ends at once.
const CALLS: &[Asked] = &[
    Asked {
        name: "unix-socket",
        query: "socket,1,1,0",
        make: || {
            call(
                libc::SYS_socket,
                &[
                    libc::AF_UNIX as libc::c_long,
                    libc::SOCK_STREAM as libc::c_long,
                ],
            )
        },
        unfiltered: &[Came::Returned],
    },
    Asked {
        name: "vsock-socket",
        query: "socket,40,1,0",
        make: || {
            call(
                libc::SYS_socket,
                &[
                    libc::AF_VSOCK as libc::c_long,
                    libc::SOCK_STREAM as libc::c_long,
                ],
            )
        },
        // A kernel without the vsock module answers as the filter does.
        unfiltered: &[Came::Returned, Came::Failed(libc::EAFNOSUPPORT)],
    },
    Asked {
        name: "unshare-mounts",
        query: "unshare,0x20000",
        make: || call(libc::SYS_unshare, &[libc::CLONE_NEWNS as libc::c_long]),
        unfiltered: &[Came::Returned],
    },
    Asked {
        name: "unshare-nothing",
        query: "unshare,0",
        make: || call(libc::SYS_unshare, &[0]),
        unfiltered: &[Came::Returned],
    },
    Asked {
        name: "mount",
        query: "mount",
        make: || call(libc::SYS_mount, &[]),
        // The kernel reads the target's path first, and there is none.
        unfiltered: &[Came::Failed(libc::EFAULT)],
    },
    Asked {
        name: "memfd",
        query: "memfd_create,,0",
        make: || {
            call(
                libc::SYS_memfd_create,
                &[c"probe".as_ptr() as libc::c_long, 0],
            )
        },
        unfiltered: &[Came::Returned],
    },
    Asked {
        name: "memfd-sealed",
        query: "memfd_create,,8",
        make: || {
            call(
                libc::SYS_memfd_create,
                &[c"probe".as_ptr() as libc::c_long, MFD_NOEXEC_SEAL],
            )
        },
        // A kernel before 6.3 does not know the flag.
        unfiltered: &[Came::Returned, Came::Failed(libc::EINVAL)],
    },
    Asked {
        name: "keyring",
        query: "keyctl,0,0xfffffffffffffffd,0",
        make: || call(libc::SYS_keyctl, &[0, SESSION_KEYRING, 0]),
        unfiltered: &[Came::Returned],
    },
    Asked {
        name: "priority-own",
        query: "setpriority,0,0,19",
        make: || {
            call(
                libc::SYS_setpriority,
                &[libc::PRIO_PROCESS as libc::c_long, 0, 19],
            )
        },
        unfiltered: &[Came::Returned],
    },
    Asked {
        name: "priority-other",
        query: "setpriority,0,1,19",
        make: || {
            call(
                libc::SYS_setpriority,
                &[libc::PRIO_PROCESS as libc::c_long, 1, 19],
            )
        },
        // Process 1 is the sandbox's own first process, or one of the host's
        // that the kernel does not let the caller change.
        unfiltered: &[
            Came::Returned,
            Came::Failed(libc::EPERM),
            Came::Failed(libc::ESRCH),
        ],
    },
    Asked {
        name: "times",
        query: "times,0",
        make: || call(libc::SYS_times, &[0]),
        unfiltered: &[Came::Returned],
    },
    Asked {
        name: "mask",
        query: "umask,18",
        make: || call(libc::SYS_umask, &[MASK]),
        unfiltered: &[Came::Returned],
    },
    Asked {
        name: "inject",
        query: "ioctl,,0x5412",
        make: || call(libc::SYS_ioctl, &[-1, TIOCSTI, 0]),
        unfiltered: &[Came::Failed(libc::EBADF)],
    },
    Asked {
        name: "clone3",
        query: "clone3",
        make: || call(libc::SYS_clone3, &[0, 0]),
        // The size is less than the structure's first version.
        unfiltered: &[Came::Failed(libc::EINVAL)],
    },
];

/// Makes the syscall `number` with `args`, zeroes after them, and returns what
/// it returned or the errno it failed with.
#[expect(unsafe_code)]
fn call(number: libc::c_long, args: &[libc::c_long]) -> Result<libc::c_long, i32> {
    let mut all = [0; 6];
    all[..args.len()].copy_from_slice(args);
    let [first, second, third, fourth, fifth, sixth] = all;
    // SAFETY: the one pointer among the arguments of the calls above is to a
    // string that outlives the call, and none of them writes to the caller's
    // memory.
    let returned = unsafe { libc::syscall(number, first, second, third, fourth, fifth, sixth) };
    match returned {
        -1 => Err(Error::last_os_error().raw_os_error().unwrap_or(0)),
        returned => Ok(returned),
    }
}

/// Makes `asked`'s call in a process of its own, and says what it came to.
#[expect(unsafe_code)]
fn attempt(asked: &Asked) -> Came {
    // SAFETY: the child is a copy of the one thread the probe runs its test on,
    // and makes one plain syscall before it ends with `_exit`.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", Error::last_os_error());
    if child == 0 {
        let code = match (asked.make)() {
            Ok(_) => 0,
            Err(errno) => errno,
        };
        // SAFETY: `_exit` ends the child.
        unsafe { libc::_exit(code) }
    }
    let mut status = 0;
    // SAFETY: the status is an int of this frame's.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    if libc::WIFSIGNALED(status) {
        assert_eq!(libc::WTERMSIG(status), libc::SIGSYS, "{}", asked.name);
        return Came::Killed;
    }
    match libc::WEXITSTATUS(status) {
        0 => Came::Returned,
        errno => Came::Failed(errno),
    }
}

#[test]
fn probe_the_calls() {
    if probe::asked(PROBE).is_none() {
        return;
    }
    for asked in CALLS {
        match attempt(asked) {
            Came::Returned => probe::report_errno(asked.name, Ok(())),
            Came::Failed(errno) => probe::report_errno(asked.name, Err(errno)),
            Came::Killed => probe::report(asked.name, KILLED),
        }
    }
    probe::done();
}

/// What the probe reported `asked`'s call came to.
fn came(report: &Outcomes, asked: &Asked) -> Came {
    match report.get(asked.name) {
        KILLED => Came::Killed,
        _ => match report.errno(asked.name) {
            Ok(()) => Came::Returned,
            Err(errno) => Came::Failed(errno),
        },
    }
}

/// Holds what `explain` says of every call to what `report` says it came to
/// under the same configuration, `what`.
///
/// `unfiltered` is what each call comes to where nothing refuses it, for the
/// calls whose answer a restriction's kernel gives differently.
#[track_caller]
fn assert_agree(
    what: &str,
    explain: impl Fn(&SyscallQuery) -> Explanation,
    report: &Outcomes,
    unfiltered: impl Fn(&Asked) -> Vec<Came>,
) {
    for asked in CALLS {
        let query: SyscallQuery = asked.query.parse().expect("a query");
        let explanation = explain(&query);
        let came = came(report, asked);
        let open = unfiltered(asked);
        match &explanation.verdict {
            Verdict::Refused { by, .. } => {
                let Decision::Syscall(decision) = &explanation.findings[*by].decision else {
                    panic!("{what}: {} is no system call's finding", asked.name);
                };
                let expected = match decision.answers[..] {
                    [FilterAnswer::Errno(errno)] => Came::Failed(errno.into()),
                    [FilterAnswer::KillProcess | FilterAnswer::KillThread] => Came::Killed,
                    _ => panic!("{what}: {} has no one answer:\n{explanation}", asked.name),
                };
                assert_eq!(came, expected, "{what}: {}\n{explanation}", asked.name);
            }
            Verdict::NotRefused => {
                assert!(
                    open.contains(&came),
                    "{what}: {} came to {came:?}, and was explained as:\n{explanation}",
                    asked.name
                );
            }
            // The keyring filter is there or not by what the kernel answered
            // the launch, and it answers ENOSYS where it is.
            Verdict::Depends { on, .. } if on[..] == [DependsOn::SessionKeyring] => {
                assert!(
                    open.contains(&came) || came == Came::Failed(libc::ENOSYS),
                    "{what}: {} came to {came:?}, and was explained as:\n{explanation}",
                    asked.name
                );
            }
            other => panic!(
                "{what}: {} is stated in full, and its verdict is {other:?}",
                asked.name
            ),
        }
    }
}

/// Explains every call under the sandbox `builder` makes, runs the probe in it,
/// and holds the two to each other. Returns the explanation of each call, by
/// its name, for a test to hold to what it expects of the configuration.
#[track_caller]
fn explained_then_probed(what: &str, builder: CageBuilder) -> Vec<(&'static str, Explanation)> {
    let cage = probing(builder).build().expect("the sandbox builds");
    let output = cage.output().expect("the sandbox launches");
    let report = common::probe_outcomes(&output, what);
    assert_agree(
        what,
        |query| cage.explain_syscall(query),
        &report,
        |asked| asked.unfiltered.to_vec(),
    );
    explanations(|query| cage.explain_syscall(query))
}

/// The explanation of each call, by its name.
fn explanations(
    explain: impl Fn(&SyscallQuery) -> Explanation,
) -> Vec<(&'static str, Explanation)> {
    CALLS
        .iter()
        .map(|asked| (asked.name, explain(&asked.query.parse().expect("a query"))))
        .collect()
}

/// Whether `explained` says the call `name` is refused.
#[track_caller]
fn refused(explained: &[(&'static str, Explanation)], name: &str) -> bool {
    let (_, explanation) = explained
        .iter()
        .find(|(asked, _)| *asked == name)
        .unwrap_or_else(|| panic!("no call is named {name}"));
    matches!(explanation.verdict, Verdict::Refused { .. })
}

/// `builder`, running the probe.
fn probing(builder: CageBuilder) -> CageBuilder {
    common::probing(
        builder,
        &common::test_name!(probe_the_calls),
        PROBE,
        "calls",
    )
}

/// A sandbox on the host's userland, which the probe runs in.
fn sandbox() -> CageBuilder {
    common::host_userland()
}

/// Whether this host can build a sandbox that installs a filter, reporting the
/// skip where it cannot.
fn host_runs_filters() -> bool {
    common::require::userns() && common::require::seccomp()
}

/// The number of the host's call `name`.
fn number(name: &str) -> i64 {
    SeccompRules::syscall(name).unwrap_or_else(|| panic!("the host has {name}"))
}

#[test]
fn a_plain_sandbox_s_calls_come_to_what_is_explained() {
    if !host_runs_filters() {
        return;
    }
    let explained = explained_then_probed("plain", sandbox());
    assert!(refused(&explained, "vsock-socket"));
    assert!(!refused(&explained, "unix-socket"));
    assert!(!refused(&explained, "unshare-mounts"));
    assert!(!refused(&explained, "memfd"));

    let allowed = explained_then_probed("vsock allowed", sandbox().allow_vsock(true));
    assert!(!refused(&allowed, "vsock-socket"));
}

#[test]
fn the_mount_and_memfd_filters_calls_come_to_what_is_explained() {
    if !host_runs_filters() {
        return;
    }
    let explained = explained_then_probed("noexec", sandbox().noexec_writable(true));
    assert!(refused(&explained, "unshare-mounts"));
    assert!(refused(&explained, "mount"));
    assert!(refused(&explained, "memfd"));
    assert!(!refused(&explained, "unshare-nothing"));
    assert!(!refused(&explained, "memfd-sealed"));
}

#[test]
fn the_curated_roster_s_calls_come_to_what_is_explained() {
    if !host_runs_filters() {
        return;
    }
    let curated = || sandbox().seccomp(SeccompPolicy::Rules(SeccompRules::curated()));
    let explained = explained_then_probed("curated", curated());
    for name in ["unshare-mounts", "mount", "keyring", "inject", "clone3"] {
        assert!(refused(&explained, name), "{name}");
    }
    assert!(!refused(&explained, "unshare-nothing"));
    assert!(!refused(&explained, "mask"));

    // The same policy with its refusals reported answers the same.
    let reported = explained_then_probed("curated, reported", curated().seccomp_reports(true));
    assert_eq!(reported, explained);

    // Over the launch's own filters, which refuse some of the same calls.
    let both = explained_then_probed("curated, noexec", curated().noexec_writable(true));
    assert!(refused(&both, "memfd"));
}

#[test]
fn a_policy_s_own_rules_calls_come_to_what_is_explained() {
    if !host_runs_filters() {
        return;
    }
    let rules = SeccompRules::curated()
        .rule(number("umask"), [SeccompArg::eq_dword(0, MASK as u64)])
        .errno_for(number("times"), libc::EDOM as u16)
        .relax(number("unshare"));
    let explained = explained_then_probed("rules", sandbox().seccomp(SeccompPolicy::Rules(rules)));
    assert!(refused(&explained, "mask"));
    assert!(refused(&explained, "times"));
    assert!(!refused(&explained, "unshare-mounts"));
    assert!(refused(&explained, "mount"));
}

#[test]
fn a_policy_that_kills_comes_to_what_is_explained() {
    if !host_runs_filters() {
        return;
    }
    let rules = SeccompRules::denying([number("times")]).listed_action(SeccompAction::KillProcess);
    let explained = explained_then_probed("kill", sandbox().seccomp(SeccompPolicy::Rules(rules)));
    assert!(refused(&explained, "times"));
    assert!(!refused(&explained, "mask"));
}

#[test]
fn a_precompiled_program_s_calls_come_to_what_is_explained() {
    if !host_runs_filters() {
        return;
    }
    /// `BPF_LD | BPF_W | BPF_ABS`, `BPF_JMP | BPF_JEQ | BPF_K` and
    /// `BPF_RET | BPF_K`.
    const LOAD: u16 = 0x20;
    const EQUAL: u16 = 0x15;
    const RETURN: u16 = 0x06;
    /// `SECCOMP_RET_ALLOW`, and `SECCOMP_RET_ERRNO` with `EDOM`.
    const ALLOW: u32 = 0x7fff_0000;
    const EDOM: u32 = 0x0005_0000 | libc::EDOM as u32;
    let insn = |code, jt, k| SockFilter { code, jt, jf: 0, k };
    // The call's number is the first word of what a filter reads.
    let times = u32::try_from(number("times")).expect("a call's number");
    let program = vec![
        insn(LOAD, 0, 0),
        insn(EQUAL, 1, times),
        insn(RETURN, 0, ALLOW),
        insn(RETURN, 0, EDOM),
    ];
    let explained = explained_then_probed(
        "program",
        sandbox().seccomp(SeccompPolicy::Program(program)),
    );
    assert!(refused(&explained, "times"));
    assert!(!refused(&explained, "mask"));
}

#[test]
fn the_process_filter_s_calls_come_to_what_is_explained() {
    if !host_runs_filters() || !common::landlock_scope() {
        return;
    }
    let shared = sandbox()
        .pid_namespace(false)
        .landlock_scope([LandlockScope::Signal]);
    let explained = explained_then_probed("shared", shared);
    assert!(refused(&explained, "priority-other"));
    assert!(!refused(&explained, "priority-own"));
}

/// A restriction that runs the probe.
fn restricted() -> RestrictionBuilder {
    common::probing_restriction(&common::test_name!(probe_the_calls), PROBE, "calls")
}

#[test]
fn a_restriction_s_calls_come_to_what_is_explained() {
    if !common::require::seccomp() {
        return;
    }
    let restriction: Restriction = restricted()
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
        .build()
        .expect("the restriction builds");
    let output = restriction.output().expect("the restriction launches");
    let report = common::probe_outcomes(&output, "restriction");
    assert_agree(
        "restriction",
        |query| restriction.explain_syscall(query),
        &report,
        // A restriction's command has no namespace of its own, so the kernel
        // refuses it a new one where no filter does.
        |asked| match asked.name {
            "unshare-mounts" => vec![Came::Failed(libc::EPERM)],
            _ => asked.unfiltered.to_vec(),
        },
    );
    let explained = explanations(|query| restriction.explain_syscall(query));
    assert!(refused(&explained, "vsock-socket"));
    assert!(refused(&explained, "mount"));
    assert!(refused(&explained, "keyring"));
    // A restriction scopes signals by default where the kernel can, and the
    // process filter comes with the scope.
    assert_eq!(
        refused(&explained, "priority-other"),
        ferroday_cage::host::landlock_enforces_scope(LandlockScope::Signal)
    );
}

/// Set inside the launch to make the path probe probe rather than return: the
/// paths to try, separated by [`BETWEEN`].
const PATHS: &str = "FERRODAY_CAGE_TEST_EXPLAIN_PATHS";

/// What separates the paths the probe is given.
const BETWEEN: char = '|';

/// What every file of the suite's trees begins with, so that a probe can tell
/// the host's file from an empty one standing where it is hidden.
const MARKER: &[u8] = b"the host's own";

/// What a path came to in the probe, each way of opening it: `Ok` or the
/// errno. `seen` is whether a read found the host's own content there.
#[derive(Debug)]
struct Opened {
    read: Result<(), i32>,
    seen: bool,
    write: Result<(), i32>,
    execute: Result<(), i32>,
}

/// The errno of a failure, or 0 where it has none.
fn errno_of(error: &Error) -> i32 {
    error.raw_os_error().unwrap_or(0)
}

#[test]
fn probe_the_paths() {
    let Some(asked) = probe::asked(PATHS) else {
        return;
    };
    let asked = asked.into_string().expect("the paths are text");
    for (at, path) in asked.split(BETWEEN).enumerate() {
        let path = Path::new(path);
        let directory = path.is_dir();
        // A read: of a file's content, or of a directory's entries.
        let mut seen = false;
        let read = match directory {
            true => std::fs::read_dir(path).map(drop),
            false => std::fs::File::open(path).and_then(|mut file| {
                let mut start = vec![0; MARKER.len()];
                let got = file.read(&mut start)?;
                seen = &start[..got] == MARKER;
                Ok(())
            }),
        };
        // A write: an open for writing that changes nothing, or an entry
        // made in a directory and taken away again.
        let write = match directory {
            true => {
                let made = path.join("made-by-the-probe");
                std::fs::write(&made, b"").and_then(|()| std::fs::remove_file(&made))
            }
            false => std::fs::OpenOptions::new().write(true).open(path).map(drop),
        };
        // An execute: the program run to its end, on the probe's own streams,
        // since opening any other would be one more path for Landlock to judge.
        let execute = std::process::Command::new(path).status().map(drop);
        probe::report_errno(
            format!("read-{at}"),
            read.as_ref().map(drop).map_err(errno_of),
        );
        probe::report(format!("seen-{at}"), seen);
        probe::report_errno(
            format!("write-{at}"),
            write.as_ref().map(drop).map_err(errno_of),
        );
        probe::report_errno(
            format!("execute-{at}"),
            execute.as_ref().map(drop).map_err(errno_of),
        );
    }
    probe::done();
}

/// What the probe reported of the `at`th path.
fn opened(report: &Outcomes, at: usize) -> Opened {
    Opened {
        read: report.errno(&format!("read-{at}")),
        seen: report.get(&format!("seen-{at}")) == "true",
        write: report.errno(&format!("write-{at}")),
        execute: report.errno(&format!("execute-{at}")),
    }
}

/// One path the suite asks about, and what it is.
#[derive(Clone)]
struct AskedPath {
    /// The path, as the command names it.
    path: PathBuf,
    /// Whether a program stands there that runs to a successful end where
    /// nothing refuses it. Only such a path's execute is compared: a file
    /// that is no program fails to run by its own mode.
    program: bool,
}

/// A path that holds no program.
fn data(path: impl Into<PathBuf>) -> AskedPath {
    AskedPath {
        path: path.into(),
        program: false,
    }
}

/// A path that holds a program.
fn program(path: impl Into<PathBuf>) -> AskedPath {
    AskedPath {
        path: path.into(),
        program: true,
    }
}

/// Holds the explanation of each of `asked` to what the probe found opening
/// it under the same configuration, `what`.
#[track_caller]
fn assert_paths_agree(
    what: &str,
    asked: &[AskedPath],
    explain: impl Fn(&PathQuery) -> Explanation,
    report: &Outcomes,
) -> Vec<Explanation> {
    let mut explanations = Vec::new();
    for (at, asked) in asked.iter().enumerate() {
        let path = asked.path.display();
        let explanation = explain(&PathQuery::new(&asked.path).expect("an absolute path"));
        let found = opened(report, at);
        let said =
            format!("{what}: {path} came to {found:?}, and was explained as:\n{explanation}");
        let Decision::Leads(landing) = &explanation.findings[0].decision else {
            panic!("{what}: {path} has no landing");
        };
        // The refusal of each way, by the mechanism that makes it.
        let refusals: Vec<(PathAccess, Mechanism)> = match &explanation.verdict {
            Verdict::Refused { .. } => {
                match landing.kind {
                    // An empty file or directory stands there, or nothing.
                    LandingKind::Hidden => assert!(!found.seen, "{said}"),
                    LandingKind::Missing => assert_eq!(found.read, Err(libc::ENOENT), "{said}"),
                    LandingKind::Loops => assert_eq!(found.read, Err(libc::ELOOP), "{said}"),
                    other => panic!("{what}: {path} is refused whole as {other:?}"),
                }
                explanations.push(explanation);
                continue;
            }
            Verdict::NotRefused => Vec::new(),
            Verdict::Partly { refused, .. } => refused
                .iter()
                .map(|refusal| (refusal.access, explanation.findings[refusal.by].mechanism))
                .collect(),
            other => panic!("{what}: {path} has the verdict {other:?}:\n{explanation}"),
        };
        let expected = |access| {
            let by = refusals.iter().find(|(refused, _)| *refused == access);
            match by.map(|(_, mechanism)| (access, *mechanism)) {
                None => Ok(()),
                Some((PathAccess::Write, Mechanism::Mount)) => Err(libc::EROFS),
                Some(_) => Err(libc::EACCES),
            }
        };
        assert_eq!(found.read, expected(PathAccess::Read), "{said}");
        // The kernel asks an entry's own permissions before it asks the mount,
        // so a write the mount refuses fails by them first where the command
        // does not own the entry, as it owns none of the host's own files.
        let owned = explanation
            .findings
            .iter()
            .all(|finding| match &finding.decision {
                Decision::File(facts) => facts.uid == facts.command_uid,
                _ => true,
            });
        match (expected(PathAccess::Write), owned) {
            (Err(libc::EROFS), false) => assert!(
                matches!(found.write, Err(libc::EROFS | libc::EACCES)),
                "{said}"
            ),
            (expected, _) => assert_eq!(found.write, expected, "{said}"),
        }
        if asked.program {
            assert_eq!(found.execute, expected(PathAccess::Execute), "{said}");
        }
        // What is read where nothing refuses the read is the host's own file.
        if found.read.is_ok() && !landing.directory && landing.kind == LandingKind::Host {
            assert!(found.seen || asked.program, "{said}");
        }
        explanations.push(explanation);
    }
    explanations
}

/// The trees the path tests bind: `tree`, holding `data.txt`, `sub/inner.txt`,
/// the program `prog`, a link `link` to `data.txt`, a link `out` to
/// `/other/far.txt` and a link `round` to itself, and `other`, holding
/// `far.txt`.
fn path_trees(tag: &str) -> (PathBuf, PathBuf) {
    let scratch = common::scratch_dir(tag);
    let (tree, other) = (scratch.join("tree"), scratch.join("other"));
    std::fs::create_dir_all(tree.join("sub")).expect("a directory");
    std::fs::create_dir_all(&other).expect("a directory");
    for file in [
        tree.join("data.txt"),
        tree.join("sub/inner.txt"),
        other.join("far.txt"),
    ] {
        std::fs::write(file, MARKER).expect("a file");
    }
    // A program of the host's own, which runs wherever its libraries are.
    let source = std::fs::canonicalize("/bin/true").expect("the host has true");
    std::fs::copy(source, tree.join("prog")).expect("the program is copied");
    for (target, link) in [
        ("data.txt", "link"),
        ("/other/far.txt", "out"),
        ("round", "round"),
    ] {
        std::os::unix::fs::symlink(target, tree.join(link)).expect("a link");
    }
    (tree, other)
}

/// The paths of a sandbox that binds the trees at `/work` and `/other`.
fn sandbox_paths() -> Vec<AskedPath> {
    vec![
        data("/work/data.txt"),
        program("/work/prog"),
        data("/work/link"),
        data("/work/out"),
        data("/work/sub"),
        data("/work/sub/inner.txt"),
        data("/work/absent"),
        data("/work/round"),
        data("/other/far.txt"),
        program("/usr/bin/true"),
        data("/usr"),
        data("/tmp"),
        data("/home"),
    ]
}

/// Explains `asked` under the sandbox `builder` makes, runs the path probe in
/// it over the same paths, and holds the two to each other.
#[track_caller]
fn paths_explained_then_probed(
    what: &str,
    builder: CageBuilder,
    asked: &[AskedPath],
) -> Vec<Explanation> {
    let listed: Vec<String> = (asked.iter())
        .map(|asked| asked.path.display().to_string())
        .collect();
    let builder = common::probing(
        builder,
        &common::test_name!(probe_the_paths),
        PATHS,
        listed.join(&BETWEEN.to_string()),
    );
    let cage = builder.build().expect("the sandbox builds");
    let output = cage.output().expect("the sandbox launches");
    let report = common::probe_outcomes(&output, what);
    assert_paths_agree(what, asked, |query| cage.explain_path(query), &report)
}

/// The ways of opening the path `name` that `explained` says are refused.
#[track_caller]
fn path_refusals(asked: &[AskedPath], explained: &[Explanation], name: &str) -> Vec<PathAccess> {
    let at = (asked.iter())
        .position(|asked| asked.path == Path::new(name))
        .unwrap_or_else(|| panic!("no path is {name}"));
    match &explained[at].verdict {
        Verdict::NotRefused => Vec::new(),
        Verdict::Partly { refused, .. } => refused.iter().map(|refusal| refusal.access).collect(),
        Verdict::Refused { .. } => vec![PathAccess::Read, PathAccess::Write, PathAccess::Execute],
        other => panic!("{name} has the verdict {other:?}"),
    }
}

#[test]
fn a_sandbox_s_paths_open_as_explained() {
    if !host_runs_filters() {
        return;
    }
    let (tree, other) = path_trees("explain-paths");
    let asked = sandbox_paths();
    let bound = || sandbox().bind(&tree, "/work").bind(&other, "/other");

    let plain = paths_explained_then_probed("bound", bound(), &asked);
    assert_eq!(path_refusals(&asked, &plain, "/work/data.txt"), []);
    assert_eq!(path_refusals(&asked, &plain, "/work/prog"), []);
    assert_eq!(path_refusals(&asked, &plain, "/work/out"), []);
    assert_eq!(
        path_refusals(&asked, &plain, "/usr/bin/true"),
        [PathAccess::Write]
    );
    assert_eq!(path_refusals(&asked, &plain, "/work/absent").len(), 3);

    // The same tree read-only.
    let read_only = paths_explained_then_probed(
        "read-only",
        sandbox().bind_ro(&tree, "/work").bind(&other, "/other"),
        &asked,
    );
    assert_eq!(
        path_refusals(&asked, &read_only, "/work/data.txt"),
        [PathAccess::Write]
    );
    assert_eq!(path_refusals(&asked, &read_only, "/work/out"), []);

    // A path made read-only inside it, and one hidden: by its own name and
    // through a link.
    let part = paths_explained_then_probed(
        "read-only and hidden in part",
        bound().read_only("/work/sub").hide("/work/data.txt"),
        &asked,
    );
    assert_eq!(
        path_refusals(&asked, &part, "/work/sub/inner.txt"),
        [PathAccess::Write]
    );
    assert_eq!(path_refusals(&asked, &part, "/work/prog"), []);
    assert_eq!(path_refusals(&asked, &part, "/work/link").len(), 3);

    // A hidden directory, and what a pattern hides.
    let hidden = paths_explained_then_probed(
        "a hidden directory",
        bound().hide("/work/sub").hide_matching("/other", ["*.txt"]),
        &asked,
    );
    assert_eq!(
        path_refusals(&asked, &hidden, "/work/sub/inner.txt").len(),
        3
    );
    assert_eq!(path_refusals(&asked, &hidden, "/work/out").len(), 3);

    // Another tree mounted over a directory of the first.
    let mut over = asked.clone();
    over.push(data("/work/sub/far.txt"));
    let covered = paths_explained_then_probed(
        "a bind over a bind",
        bound().bind(&other, "/work/sub"),
        &over,
    );
    assert_eq!(path_refusals(&over, &covered, "/work/sub/far.txt"), []);
    assert_eq!(
        path_refusals(&over, &covered, "/work/sub/inner.txt").len(),
        3
    );

    // Where no writable mount runs a program.
    let noexec = paths_explained_then_probed("noexec", bound().noexec_writable(true), &asked);
    assert_eq!(
        path_refusals(&asked, &noexec, "/work/prog"),
        [PathAccess::Execute]
    );
    assert_eq!(
        path_refusals(&asked, &noexec, "/usr/bin/true"),
        [PathAccess::Write]
    );
}

#[test]
fn a_sandbox_s_paths_open_as_explained_under_landlock() {
    if !host_runs_filters() || !common::require::landlock(ferroday_cage::host::landlock_abi()) {
        return;
    }
    let (tree, other) = path_trees("explain-paths-landlock");
    let asked = sandbox_paths();
    let rx = FsAccess::READ | FsAccess::EXECUTE;
    let granted = sandbox()
        .bind(&tree, "/work")
        .bind(&other, "/other")
        // What the probe itself needs: the host's programs and libraries, and
        // its own binary.
        .landlock_fs(rx, "/usr")
        .landlock_fs(rx, probe::PROBE_PATH)
        .landlock_fs(FsAccess::READ, "/work")
        .landlock_fs(FsAccess::READ | FsAccess::WRITE, "/work/sub")
        .landlock_fs(rx, "/work/prog");
    let explained = paths_explained_then_probed("landlock", granted, &asked);
    assert_eq!(
        path_refusals(&asked, &explained, "/work/data.txt"),
        [PathAccess::Write, PathAccess::Execute]
    );
    assert_eq!(
        path_refusals(&asked, &explained, "/work/sub/inner.txt"),
        [PathAccess::Execute]
    );
    assert_eq!(
        path_refusals(&asked, &explained, "/work/prog"),
        [PathAccess::Write]
    );
    // No grant covers the other tree, whichever name reaches it.
    assert_eq!(path_refusals(&asked, &explained, "/other/far.txt").len(), 3);
    assert_eq!(path_refusals(&asked, &explained, "/work/out").len(), 3);
    assert_eq!(
        path_refusals(&asked, &explained, "/tmp"),
        [PathAccess::Read, PathAccess::Write]
    );
}

#[test]
fn a_restriction_s_paths_open_as_explained() {
    if !common::require::landlock(ferroday_cage::host::landlock_abi()) {
        return;
    }
    let (tree, other) = path_trees("explain-paths-restriction");
    let asked = vec![
        data(tree.join("data.txt")),
        program(tree.join("prog")),
        data(tree.join("link")),
        data(tree.join("sub")),
        data(tree.join("sub/inner.txt")),
        data(tree.join("absent")),
        data(other.join("far.txt")),
        program("/usr/bin/true"),
    ];
    let listed: Vec<String> = (asked.iter())
        .map(|asked| asked.path.display().to_string())
        .collect();
    let probing = common::probing_restriction(
        &common::test_name!(probe_the_paths),
        PATHS,
        listed.join(&BETWEEN.to_string()),
    );
    let rx = FsAccess::READ | FsAccess::EXECUTE;
    let binary = std::env::current_exe().expect("the test binary has a path");
    let restriction = common::grant_system_trees(probing)
        .landlock_fs(rx, binary)
        .landlock_fs(FsAccess::READ, &tree)
        .landlock_fs(FsAccess::READ | FsAccess::WRITE, tree.join("sub"))
        .landlock_fs(rx, tree.join("prog"))
        .build()
        .expect("the restriction builds");
    let output = restriction.output().expect("the restriction launches");
    let report = common::probe_outcomes(&output, "restriction");
    let explained = assert_paths_agree(
        "restriction",
        &asked,
        |query| restriction.explain_path(query),
        &report,
    );
    let name = |path: PathBuf| path.display().to_string();
    assert_eq!(
        path_refusals(&asked, &explained, &name(tree.join("data.txt"))),
        [PathAccess::Write, PathAccess::Execute]
    );
    assert_eq!(
        path_refusals(&asked, &explained, &name(tree.join("sub/inner.txt"))),
        [PathAccess::Execute]
    );
    assert_eq!(
        path_refusals(&asked, &explained, &name(other.join("far.txt"))).len(),
        3
    );
    assert_eq!(
        path_refusals(&asked, &explained, "/usr/bin/true"),
        [PathAccess::Write]
    );
}
