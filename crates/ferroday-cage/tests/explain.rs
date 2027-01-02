//! Integration tests for the explanation of what a launch would decide: each
//! thing is explained, and then tried inside the launch, and the two must agree.
//!
//! An explanation that is wrong once is worse than none, so the guard is the
//! kernel's own answer. A refusal the explanation did not state fails a test,
//! and so does a stated refusal the probe gets past.
//!
//! The probe is this test binary, run again inside a sandbox on an empty root
//! holding the host's own userland, or under a restriction, so the calls under
//! test are made directly.

mod common;

use std::io::Error;

use common::probe::{self, Outcomes};
use ferroday_cage::{
    CageBuilder, Decision, DependsOn, Explanation, FilterAnswer, LandlockScope, Restriction,
    RestrictionBuilder, SeccompAction, SeccompArg, SeccompPolicy, SeccompRules, SockFilter,
    SyscallQuery, Verdict,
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
                &[libc::AF_UNIX.into(), libc::SOCK_STREAM.into()],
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
                &[libc::AF_VSOCK.into(), libc::SOCK_STREAM.into()],
            )
        },
        // A kernel without the vsock module answers as the filter does.
        unfiltered: &[Came::Returned, Came::Failed(libc::EAFNOSUPPORT)],
    },
    Asked {
        name: "unshare-mounts",
        query: "unshare,0x20000",
        make: || call(libc::SYS_unshare, &[libc::CLONE_NEWNS.into()]),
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
