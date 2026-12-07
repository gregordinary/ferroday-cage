use super::*;
#[cfg(target_pointer_width = "64")]
use crate::mechanism::seccomp::eval::{self, Call};

// A test that compiles a `Rules` policy for the host, or names a syscall by
// libc's number, carries `#[cfg(target_pointer_width = "64")]`. A policy
// compiles for a 64-bit host alone, and libc's numbers are the `i64` a
// rule takes only on a 64-bit target, so such a test has nothing to run on
// a 32-bit one. The test below holds the gate to `host_target_arch`.

/// A call of `syscall` on the host's architecture, with `args` and then
/// zeroes.
#[cfg(target_pointer_width = "64")]
fn host_call(syscall: i64, args: &[u64]) -> Call {
    Call::new(
        audit_arch(host_target_arch().unwrap()),
        u32::try_from(syscall).unwrap(),
        args,
    )
}

#[test]
fn a_policy_compiles_for_the_host_exactly_where_pointers_are_64_bits() {
    assert_eq!(
        host_target_arch().is_ok(),
        cfg!(target_pointer_width = "64")
    );
}

#[test]
fn fs_access_composes_and_contains() {
    let rx = FsAccess::READ | FsAccess::EXECUTE;
    assert!(rx.contains(FsAccess::READ));
    assert!(rx.contains(FsAccess::EXECUTE));
    assert!(!rx.contains(FsAccess::WRITE));
}

#[test]
fn fs_access_bit_operations() {
    assert!(FsAccess::empty().is_empty());
    assert_eq!(FsAccess::default(), FsAccess::empty());
    assert_eq!(
        FsAccess::all(),
        FsAccess::READ | FsAccess::WRITE | FsAccess::EXECUTE | FsAccess::RESOLVE_UNIX
    );

    let mut set = FsAccess::READ;
    set |= FsAccess::WRITE;
    assert!(set.contains(FsAccess::WRITE));

    // Masking keeps only the shared rights.
    assert_eq!(set & FsAccess::EXECUTE, FsAccess::empty());
    assert_eq!(set & FsAccess::READ, FsAccess::READ);
    set &= FsAccess::READ;
    assert_eq!(set, FsAccess::READ);

    // Complement stays within the modeled rights.
    assert_eq!(
        !FsAccess::WRITE,
        FsAccess::READ | FsAccess::EXECUTE | FsAccess::RESOLVE_UNIX
    );
    assert_eq!(!FsAccess::all(), FsAccess::empty());
    assert_eq!(!FsAccess::empty(), FsAccess::all());
}

#[test]
fn read_lowers_to_file_and_dir_reads() {
    let bits = FsAccess::READ.to_landlock();
    // Read maps to the file and directory read rights, plus device ioctls
    // (see `a_read_or_write_grant_allows_device_ioctls`).
    assert_eq!(
        bits,
        fs_access::READ_FILE | fs_access::READ_DIR | fs_access::IOCTL_DEV
    );
}

#[test]
fn fs_access_displays_and_parses_in_rwx_order() {
    assert_eq!(FsAccess::empty().to_string(), "");
    assert_eq!(FsAccess::READ.to_string(), "r");
    assert_eq!((FsAccess::READ | FsAccess::EXECUTE).to_string(), "rx");
    assert_eq!(FsAccess::all().to_string(), "rwxu");
    assert_eq!(FsAccess::RESOLVE_UNIX.to_string(), "u");
    // Display and FromStr round-trip across every subset.
    for bits in 0..=0b1111u8 {
        let access = [
            FsAccess::READ,
            FsAccess::WRITE,
            FsAccess::EXECUTE,
            FsAccess::RESOLVE_UNIX,
        ]
        .into_iter()
        .enumerate()
        .filter(|(at, _)| bits & (1 << at) != 0)
        .fold(FsAccess::empty(), |set, (_, right)| set | right);
        assert_eq!(access.to_string().parse::<FsAccess>(), Ok(access));
    }
}

#[test]
fn fs_access_parse_is_order_and_case_insensitive() {
    let rwx = FsAccess::READ | FsAccess::WRITE | FsAccess::EXECUTE;
    assert_eq!("xwr".parse::<FsAccess>(), Ok(rwx));
    assert_eq!("RWX".parse::<FsAccess>(), Ok(rwx));
    assert_eq!("UXWR".parse::<FsAccess>(), Ok(FsAccess::all()));
}

/// The unix-socket restriction is handled only where it is on, a grant of
/// its right alone enrolls no file right, and such a grant where the
/// restriction is off is refused rather than read as granting nothing.
#[test]
fn the_unix_socket_restriction_is_handled_only_where_it_applies() {
    let mut files = Request::default();
    files.grant_fs(FsAccess::all(), Path::new("/usr"));
    let plan = files.lower(false).unwrap();
    assert_eq!(plan.landlock_handled, fs_access::ALL);
    assert_eq!(
        plan.landlock[0].access & fs_access::RESOLVE_UNIX,
        0,
        "a grant's right is dropped where nothing handles it"
    );
    let plan = files.lower(true).unwrap();
    assert_eq!(
        plan.landlock_handled,
        fs_access::ALL | fs_access::RESOLVE_UNIX
    );

    let mut sockets = Request::default();
    sockets.grant_fs(FsAccess::RESOLVE_UNIX, Path::new("/run/egress"));
    assert!(matches!(
        sockets.lower(false),
        Err(ConfigError::ResolveUnixUnhandled { .. })
    ));
    sockets.set_resolve_unix(true);
    let plan = sockets.lower(false).unwrap();
    assert_eq!(plan.landlock_handled, fs_access::RESOLVE_UNIX);
    assert_eq!(plan.landlock[0].access, fs_access::RESOLVE_UNIX);
    assert!(sockets.is_unrestricted(), "a socket grant closes no file");

    let mut off = Request::default();
    off.set_resolve_unix(false);
    assert_eq!(off.lower(true).unwrap().landlock_handled, 0);
    assert_eq!(
        Request::default().lower(true).unwrap().landlock_handled,
        fs_access::RESOLVE_UNIX
    );
}

/// Asked for, the restriction is refused on a kernel below ABI 9 or
/// without Landlock; as a default, it is dropped there, and kept on ABI 9.
#[test]
fn the_unix_socket_restriction_is_refused_when_named_and_dropped_as_a_default() {
    assert_eq!(fs_access_for_abi(8) & fs_access::RESOLVE_UNIX, 0);
    assert_ne!(fs_access_for_abi(9) & fs_access::RESOLVE_UNIX, 0);
    let lowered = |default| {
        let mut request = Request::default();
        request.grant_fs(FsAccess::all(), Path::new("/"));
        request.lower(default).unwrap()
    };
    for abi in [None, Some(5), Some(8)] {
        assert!(
            matches!(
                settle_resolve_unix(&mut lowered(true), true, || abi),
                Err(ConfigError::LandlockResolveUnixUnenforceable { abi: refused }) if refused == abi
            ),
            "{abi:?}"
        );
        let mut plan = lowered(true);
        settle_resolve_unix(&mut plan, false, || abi).unwrap();
        assert_eq!(plan.landlock_handled, fs_access::ALL, "{abi:?}");
        assert_eq!(plan.landlock[0].access & fs_access::RESOLVE_UNIX, 0);
    }
    let mut plan = lowered(true);
    settle_resolve_unix(&mut plan, true, || Some(9)).unwrap();
    assert_eq!(
        plan.landlock_handled,
        fs_access::ALL | fs_access::RESOLVE_UNIX
    );
    // A plan without the restriction asks the kernel nothing.
    settle_resolve_unix(&mut lowered(false), true, || unreachable!()).unwrap();
}

#[test]
fn fs_access_parse_rejects_unknown_and_repeated_letters() {
    let err = "rq".parse::<FsAccess>().unwrap_err();
    assert_eq!(err.text(), "rq");
    assert!(err.to_string().contains("r, w, x, and u"));
    assert!("rr".parse::<FsAccess>().is_err());
}

#[test]
fn net_access_composes_and_contains() {
    let bc = NetAccess::BIND | NetAccess::CONNECT;
    assert!(bc.contains(NetAccess::BIND));
    assert!(bc.contains(NetAccess::CONNECT));
    assert_eq!(NetAccess::all(), bc);

    let mut set = NetAccess::BIND;
    set |= NetAccess::CONNECT;
    assert!(set.contains(NetAccess::CONNECT));

    // Masking keeps only the shared rights; complement stays in the set.
    assert_eq!(set & NetAccess::BIND, NetAccess::BIND);
    set &= NetAccess::BIND;
    assert_eq!(set, NetAccess::BIND);
    assert_eq!(!NetAccess::BIND, NetAccess::CONNECT);
    assert_eq!(!NetAccess::all(), NetAccess::empty());
    assert_eq!(!NetAccess::empty(), NetAccess::all());
    assert!(NetAccess::empty().is_empty());
    assert_eq!(NetAccess::default(), NetAccess::empty());
}

#[test]
fn net_access_lowers_to_kernel_rights() {
    assert_eq!(NetAccess::BIND.to_landlock(), net_access::BIND_TCP);
    assert_eq!(NetAccess::CONNECT.to_landlock(), net_access::CONNECT_TCP);
    assert_eq!(NetAccess::all().to_landlock(), net_access::ALL);
}

#[test]
fn net_access_displays_and_parses_in_bc_order() {
    assert_eq!(NetAccess::empty().to_string(), "");
    assert_eq!(NetAccess::BIND.to_string(), "b");
    assert_eq!(NetAccess::CONNECT.to_string(), "c");
    assert_eq!(NetAccess::all().to_string(), "bc");
    // Display and FromStr round-trip across every subset.
    for access in [
        NetAccess::empty(),
        NetAccess::BIND,
        NetAccess::CONNECT,
        NetAccess::all(),
    ] {
        assert_eq!(access.to_string().parse::<NetAccess>(), Ok(access));
    }
    // Order- and case-insensitive, like FsAccess.
    assert_eq!("cb".parse::<NetAccess>(), Ok(NetAccess::all()));
    assert_eq!("BC".parse::<NetAccess>(), Ok(NetAccess::all()));
}

#[test]
fn net_access_parse_rejects_unknown_and_repeated_letters() {
    let err = "bz".parse::<NetAccess>().unwrap_err();
    assert_eq!(err.text(), "bz");
    assert!(err.to_string().contains("b and c"));
    assert!("bb".parse::<NetAccess>().is_err());
}

#[test]
fn net_abi_mask_narrows_by_version() {
    // Network rights arrive together in ABI 4; nothing below it.
    assert_eq!(net_access_for_abi(1), 0);
    assert_eq!(net_access_for_abi(3), 0);
    assert_eq!(net_access_for_abi(4), net_access::ALL);
    assert_eq!(net_access_for_abi(5), net_access::ALL);
}

#[test]
fn net_grant_masked_away_reflects_the_abi() {
    // A network grant is masked away below ABI 4, but enforceable at ABI 4
    // and above.
    assert!(net_grant_masked_away(net_access::ALL, 3));
    assert!(!net_grant_masked_away(net_access::ALL, 4));
    // No network grant requested (zero mask) drops nothing.
    assert!(!net_grant_masked_away(0, 3));
    // The judgement is per access kind: a surviving filesystem grant at the
    // same ABI must not mask a dropped network grant, or a configured
    // network boundary would silently vanish (H2).
    assert!(net_grant_masked_away(net_access::ALL, 1));
}

#[test]
fn fs_grant_masked_away_reflects_the_abi() {
    // A filesystem grant keeps its ABI-1 base rights, so it is never masked
    // away on any Landlock kernel.
    assert!(!fs_grant_masked_away(fs_access::ALL, 1));
    // No filesystem grant requested (zero mask) drops nothing.
    assert!(!fs_grant_masked_away(0, 1));
}

#[test]
fn net_grants_lower_to_rules_and_the_handled_set() {
    let mut request = Request::default();
    request.grant_net(NetAccess::BIND, 8080);
    request.grant_net(NetAccess::CONNECT, 443);
    let plan = request.lower(false).unwrap();
    assert_eq!(plan.landlock_net.len(), 2);
    assert_eq!(plan.landlock_net[0].port, 8080);
    assert_eq!(plan.landlock_net[0].access, net_access::BIND_TCP);
    assert_eq!(plan.landlock_net[1].port, 443);
    assert_eq!(plan.landlock_net[1].access, net_access::CONNECT_TCP);
    // Any network grant enrolls the full modeled network set, so an
    // ungranted right is denied rather than left unrestricted.
    assert_eq!(plan.landlock_net_handled, net_access::ALL);
    // Filesystem rules and their handled set stay empty.
    assert!(plan.landlock.is_empty());
    assert_eq!(plan.landlock_handled, 0);
}

#[test]
fn a_net_only_request_is_restricting() {
    let mut request = Request::default();
    request.grant_net(NetAccess::BIND, 0);
    assert!(!request.is_unrestricted());
}

#[test]
fn abi_mask_narrows_by_version() {
    // v1 excludes REFER, TRUNCATE, and IOCTL_DEV.
    let v1 = fs_access_for_abi(1);
    assert_eq!(v1 & fs_access::REFER, 0);
    assert_eq!(v1 & fs_access::TRUNCATE, 0);
    assert_eq!(v1 & fs_access::IOCTL_DEV, 0);
    // v3 gains REFER and TRUNCATE but not IOCTL_DEV.
    let v3 = fs_access_for_abi(3);
    assert_ne!(v3 & fs_access::REFER, 0);
    assert_ne!(v3 & fs_access::TRUNCATE, 0);
    assert_eq!(v3 & fs_access::IOCTL_DEV, 0);
    // v5 is the full set.
    assert_eq!(fs_access_for_abi(5), fs_access::ALL);
}

#[test]
fn the_curated_denylist_covers_each_category_it_claims() {
    use syscalls::Sysno;

    // The roster is not exhaustive, but it grows only additively, so one
    // representative of each category it does cover must stay in it.
    let list = curated_denylist();
    for sysno in [
        // Filesystem topology, including the new-mount API in full and the
        // file-handle pair that reaches an inode without a path.
        Sysno::mount,
        Sysno::pivot_root,
        Sysno::open_tree,
        Sysno::fsopen,
        Sysno::fsconfig,
        Sysno::fsmount,
        Sysno::fspick,
        Sysno::move_mount,
        Sysno::open_tree_attr,
        Sysno::name_to_handle_at,
        Sysno::open_by_handle_at,
        // Kernel modules, the keyring, and the administrative surfaces.
        Sysno::init_module,
        Sysno::keyctl,
        Sysno::setns,
        // Tracing, cross-process memory, and the exploit primitives beside
        // them.
        Sysno::ptrace,
        Sysno::process_vm_readv,
        Sysno::pidfd_getfd,
        Sysno::kcmp,
        Sysno::perf_event_open,
        Sysno::bpf,
        Sysno::userfaultfd,
        // Execution domain, and the asynchronous submission ring a filter
        // cannot see through.
        Sysno::personality,
        Sysno::io_uring_setup,
        // The clock, quotas by device and by descriptor, and the kernel's
        // log.
        Sysno::clock_settime,
        Sysno::quotactl,
        Sysno::quotactl_fd,
        Sysno::syslog,
    ] {
        assert!(
            list.contains(&(sysno.id() as i64)),
            "{sysno} left the curated denylist",
        );
    }

    #[cfg(target_arch = "x86_64")]
    assert!(list.contains(&(Sysno::modify_ldt.id() as i64)));
}

#[test]
#[cfg(target_pointer_width = "64")]
fn curated_profile_compiles() {
    let program = compile_seccomp(&SeccompPolicy::Rules(SeccompRules::curated())).unwrap();
    assert!(!program.is_empty());
}

#[test]
fn the_curated_denylist_denies_the_terminal_injection_ioctls_by_request() {
    use syscalls::Sysno;

    // `ioctl` is denied by request, not outright: a sandboxed command asks
    // devices for things the ordinary way, and only the two requests that
    // write to a terminal's input queue are refused.
    let ioctl = Sysno::ioctl.id() as i64;
    assert!(
        !curated_denylist().contains(&ioctl),
        "ioctl is denied by request, so it must not be listed unconditionally",
    );
    let rules = curated_ioctl_rules();
    assert!(rules.iter().all(|rule| rule.syscall == ioctl));
    let requests: Vec<u64> = rules
        .iter()
        .flat_map(|rule| rule.conditions.iter())
        .map(|arg| arg.value)
        .collect();
    assert_eq!(requests, [TIOCSTI, TIOCLINUX]);
    // The low 32 bits alone: the kernel takes the request as an
    // `unsigned int`, so a 64-bit comparison would miss a request carrying
    // anything above bit 31 that is nonetheless dispatched as this one.
    for arg in rules.iter().flat_map(|rule| rule.conditions.iter()) {
        assert_eq!(arg.index, 1);
        assert!(matches!(arg.len, SeccompArgLen::Dword));
        assert!(matches!(arg.compare, SeccompCompare::Eq));
    }
}

#[test]
#[cfg(target_arch = "x86_64")]
fn a_denylist_is_prefixed_with_the_x32_guard_on_x86_64() {
    // A denylist (permissive default) is bypassable through the x32 ABI, so
    // the compiled program must begin with the guard denying that range.
    let program = compile_seccomp(&SeccompPolicy::Rules(SeccompRules::curated())).unwrap();
    let guard = x32_deny_prologue();
    assert!(program.len() > guard.len());
    assert_eq!(&program[..guard.len()], &guard[..]);
}

#[test]
fn the_x32_guard_emits_the_expected_instructions() {
    // Five hand-emitted instructions with hand-computed jump offsets: the
    // one raw-BPF fragment in the crate, and the one place a wrong constant
    // would silently disable a guard rather than fail. Assert them exactly.
    //
    // Both false branches must land on instruction 5, the first of
    // seccompiler's own program: from [1] that is 1 + 1 + jf(3) = 5, and
    // from [3] it is 3 + 1 + jf(1) = 5.
    let guard = x32_deny_prologue();
    assert_eq!(
        guard,
        [
            // [0] A = seccomp_data.arch
            SockFilter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 4,
            },
            // [1] if A != AUDIT_ARCH_X86_64: jump past the guard
            SockFilter {
                code: 0x15,
                jt: 0,
                jf: 3,
                k: 0xC000_003E,
            },
            // [2] A = seccomp_data.nr
            SockFilter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 0,
            },
            // [3] if A & __X32_SYSCALL_BIT == 0: jump past the guard
            SockFilter {
                code: 0x45,
                jt: 0,
                jf: 1,
                k: 0x4000_0000,
            },
            // [4] return ENOSYS
            SockFilter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x0005_0000 | 38,
            },
        ],
    );
}

#[test]
#[cfg(target_arch = "x86_64")]
fn the_x32_guard_denies_whatever_the_policy_lets_run() {
    // A listed action that lets the call run, and an errno the policy gives
    // one syscall by its 64-bit number. Neither describes an x32 call, and
    // the guard answers every one of them ENOSYS all the same.
    let rules = SeccompRules::denying([libc::SYS_ptrace])
        .listed_action(SeccompAction::Log)
        .errno_for(libc::SYS_keyctl, EPERM);
    let program = compile_seccomp(&SeccompPolicy::Rules(rules)).unwrap();
    let enosys = ret_value(SeccompAction::Errno(ENOSYS));
    for syscall in [libc::SYS_keyctl, libc::SYS_ptrace, libc::SYS_getpid] {
        let x32 = host_call(syscall | i64::from(X32_SYSCALL_BIT), &[]);
        assert_eq!(eval::run(&program, &x32), enosys, "x32 syscall {syscall}");
    }
    // The 64-bit calls keep the answers the policy gives them.
    for (syscall, action) in [
        (libc::SYS_keyctl, SeccompAction::Errno(EPERM)),
        (libc::SYS_ptrace, SeccompAction::Log),
        (libc::SYS_getpid, SeccompAction::Allow),
    ] {
        let call = host_call(syscall, &[]);
        assert_eq!(eval::run(&program, &call), ret_value(action), "{syscall}");
    }
}

#[test]
fn eperm_is_the_kernels() {
    assert_eq!(i32::from(EPERM), libc::EPERM);
}

#[test]
#[cfg(target_pointer_width = "64")]
fn the_curated_roster_extended_refuses_its_own_entries_and_the_added_ones() {
    const AF_INET: u64 = libc::AF_INET as u64;
    let tiocsti = 0x5412;
    let rules = SeccompRules::curated()
        .rule(libc::SYS_socket, [SeccompArg::eq_dword(0, AF_INET)])
        .rule(libc::SYS_sethostname, [])
        .errno_for(libc::SYS_io_uring_setup, ENOSYS);
    let program = compile_seccomp(&SeccompPolicy::Rules(rules)).unwrap();
    let eperm = ret_value(SeccompAction::Errno(EPERM));
    let enosys = ret_value(SeccompAction::Errno(ENOSYS));
    let allow = ret_value(SeccompAction::Allow);
    let answer = |syscall: i64, args: &[u64]| eval::run(&program, &host_call(syscall, args));

    // The roster's own entries, plain, by argument, and its errno.
    assert_eq!(answer(libc::SYS_mount, &[]), eperm);
    assert_eq!(answer(libc::SYS_ioctl, &[0, tiocsti]), eperm);
    assert_eq!(answer(libc::SYS_clone3, &[0, 88]), enosys);
    // The caller's additions.
    assert_eq!(answer(libc::SYS_socket, &[AF_INET]), eperm);
    assert_eq!(answer(libc::SYS_sethostname, &[]), eperm);
    // The caller's errno answers a syscall the roster lists, and leaves
    // the roster's other io_uring entries as they were.
    assert_eq!(answer(libc::SYS_io_uring_setup, &[]), enosys);
    assert_eq!(answer(libc::SYS_io_uring_enter, &[]), eperm);
    // What neither lists runs.
    assert_eq!(answer(libc::SYS_socket, &[libc::AF_UNIX as u64]), allow);
    assert_eq!(answer(libc::SYS_getpid, &[]), allow);
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_syscall_the_caller_lists_and_answers_is_refused_over_the_roster_too() {
    // The roster yields to the caller's errno, but the caller's own listing
    // and errno for one syscall still contradict each other.
    let rules = SeccompRules::curated()
        .rule(libc::SYS_sethostname, [])
        .errno_for(libc::SYS_sethostname, ENOSYS);
    assert!(matches!(
        compile_seccomp(&SeccompPolicy::Rules(rules)),
        Err(ConfigError::SeccompInvalid { .. })
    ));
}

#[test]
#[cfg(target_pointer_width = "64")]
fn the_curated_rosters_reporting_filter_notifies_exactly_its_refusals() {
    use crate::mechanism::seccomp::{RET_USER_NOTIF, X32_SYSCALL_BIT, is_reported};

    let program = compile_seccomp(&SeccompPolicy::Rules(SeccompRules::curated())).unwrap();
    let notifying = seccomp::notifying(&program).expect("every return is a constant");
    let tiocsti = 0x5412;
    let new_user = libc::CLONE_NEWUSER as u64;
    let mut notified = 0;
    for nr in (0..600).chain((0..600).map(|nr| nr | i64::from(X32_SYSCALL_BIT))) {
        for args in [&[][..], &[0, tiocsti], &[new_user], &[libc::AF_INET as u64]] {
            let call = host_call(nr, args);
            let (original, rewritten) = (eval::run(&program, &call), eval::run(&notifying, &call));
            if is_reported(original) {
                assert_eq!(rewritten, RET_USER_NOTIF, "{nr} {args:?}");
                notified += 1;
            } else {
                assert_eq!(rewritten, original, "{nr} {args:?}");
            }
        }
    }
    assert!(notified > 0);
    // A refusal is held for the listener, an answer of absence is not.
    let held = |nr, args: &[u64]| eval::run(&notifying, &host_call(nr, args)) == RET_USER_NOTIF;
    assert!(held(libc::SYS_mount, &[]));
    assert!(held(libc::SYS_ioctl, &[0, tiocsti]));
    assert!(!held(libc::SYS_ioctl, &[0, 0x5413]));
    assert!(!held(libc::SYS_clone3, &[]));
    assert!(!held(libc::SYS_getpid, &[]));
}

#[test]
#[cfg(target_pointer_width = "64")]
fn reports_install_the_notifying_program_and_answer_by_the_compiled_one() {
    let mut request = Request::default();
    request.set_seccomp(SeccompPolicy::Rules(SeccompRules::curated()));
    let compiled = request.lower(false).unwrap().seccomp.unwrap();
    request.set_seccomp_reports(true);
    let plan = request.lower(false).unwrap();
    let reported = plan.reported.expect("the refusals are reported");
    assert_eq!(&*reported.answers, &compiled[..]);
    assert_eq!(plan.seccomp, seccomp::notifying(&compiled));
    assert_eq!(reported.arch, audit_arch(host_target_arch().unwrap()));
}

#[test]
#[cfg(target_pointer_width = "64")]
fn reports_are_refused_where_the_listener_could_not_be_handed_over() {
    let lowered = |policy: Option<SeccompPolicy>| {
        let mut request = Request::default();
        if let Some(policy) = policy {
            request.set_seccomp(policy);
        }
        request.set_seccomp_reports(true);
        request.lower(false).map(|_| ())
    };
    let core = [
        libc::SYS_read,
        libc::SYS_write,
        libc::SYS_execve,
        libc::SYS_exit_group,
    ];
    assert!(matches!(
        lowered(None),
        Err(ConfigError::SeccompReportsUnfiltered)
    ));
    // An allowlist without sendmsg, and one allowing it only on a standard
    // stream, which no channel of the launch's is.
    assert!(matches!(
        lowered(Some(SeccompPolicy::Rules(SeccompRules::allowing(core)))),
        Err(ConfigError::SeccompReportsUndelivered)
    ));
    let on_stdout =
        SeccompRules::allowing(core).rule(libc::SYS_sendmsg, [SeccompArg::eq_qword(0, 1)]);
    assert!(matches!(
        lowered(Some(SeccompPolicy::Rules(on_stdout))),
        Err(ConfigError::SeccompReportsUndelivered)
    ));
    // A denylist naming it, and a deny-everything program.
    assert!(matches!(
        lowered(Some(SeccompPolicy::Rules(SeccompRules::denying([
            libc::SYS_sendmsg
        ])))),
        Err(ConfigError::SeccompReportsUndelivered)
    ));
    let refuse_all = vec![SockFilter {
        code: bpf::RET_K,
        jt: 0,
        jf: 0,
        k: ret_value(SeccompAction::Errno(EPERM)),
    }];
    assert!(matches!(
        lowered(Some(SeccompPolicy::Program(refuse_all))),
        Err(ConfigError::SeccompReportsUndelivered)
    ));
    // A program whose answer is computed.
    let computed = vec![
        SockFilter {
            code: 0x00,
            jt: 0,
            jf: 0,
            k: ret_value(SeccompAction::Allow),
        },
        SockFilter {
            code: 0x16,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    assert!(matches!(
        lowered(Some(SeccompPolicy::Program(computed))),
        Err(ConfigError::SeccompReportsUnrewritable)
    ));
    // A program the kernel would refuse, though the call it is asked
    // about returns before reaching what the kernel refuses: a jump
    // past its end on the branch not taken.
    let past_the_end = vec![
        SockFilter {
            code: bpf::JMP_JEQ_K,
            jt: 0,
            jf: 7,
            k: 0,
        },
        SockFilter {
            code: bpf::RET_K,
            jt: 0,
            jf: 0,
            k: ret_value(SeccompAction::Allow),
        },
    ];
    assert!(matches!(
        lowered(Some(SeccompPolicy::Program(past_the_end))),
        Err(ConfigError::SeccompInvalid { reason }) if reason.contains("verifier")
    ));
    // Allowing sendmsg admits them.
    let mut with_sendmsg = core.to_vec();
    with_sendmsg.push(libc::SYS_sendmsg);
    assert!(
        lowered(Some(SeccompPolicy::Rules(SeccompRules::allowing(
            with_sendmsg
        ))))
        .is_ok()
    );
    assert!(lowered(Some(SeccompPolicy::Rules(SeccompRules::curated()))).is_ok());
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_relaxed_entry_runs_and_the_rest_of_the_roster_still_refuses() {
    let new_user = libc::CLONE_NEWUSER as u64;
    let tiocsti = 0x5412;
    let relaxed = SeccompRules::curated()
        .relax(libc::SYS_ptrace)
        .relax(libc::SYS_unshare)
        .relax(libc::SYS_clone3);
    let program = compile_seccomp(&SeccompPolicy::Rules(relaxed)).unwrap();
    let answer = |syscall: i64, args: &[u64]| eval::run(&program, &host_call(syscall, args));
    let eperm = ret_value(SeccompAction::Errno(EPERM));
    let allow = ret_value(SeccompAction::Allow);
    assert_eq!(answer(libc::SYS_ptrace, &[]), allow);
    // Every entry for the syscall goes, its conditions with it.
    assert_eq!(answer(libc::SYS_unshare, &[new_user]), allow);
    // An errno answer of the roster's is an entry too.
    assert_eq!(answer(libc::SYS_clone3, &[]), allow);
    // What is not relaxed is refused as before.
    assert_eq!(answer(libc::SYS_clone, &[new_user]), eperm);
    assert_eq!(answer(libc::SYS_mount, &[]), eperm);
    assert_eq!(answer(libc::SYS_ioctl, &[0, tiocsti]), eperm);
    // The caller's own rule still refuses a relaxed syscall.
    let relisted = SeccompRules::curated()
        .relax(libc::SYS_ptrace)
        .rule(libc::SYS_ptrace, []);
    let program = compile_seccomp(&SeccompPolicy::Rules(relisted)).unwrap();
    assert_eq!(
        eval::run(&program, &host_call(libc::SYS_ptrace, &[])),
        eperm
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_relaxation_that_relaxes_nothing_is_refused() {
    // Rules that do not start from the roster, and a syscall it holds no
    // entry for.
    for rules in [
        SeccompRules::denying([libc::SYS_ptrace]).relax(libc::SYS_ptrace),
        SeccompRules::curated().relax(libc::SYS_getpid),
    ] {
        assert!(matches!(
            compile_seccomp(&SeccompPolicy::Rules(rules)),
            Err(ConfigError::SeccompInvalid { .. })
        ));
    }
}

#[test]
#[cfg(target_pointer_width = "64")]
fn the_curated_policy_denies_creating_a_namespace() {
    let program = compile_seccomp(&SeccompPolicy::Rules(SeccompRules::curated())).unwrap();
    let eperm = ret_value(SeccompAction::Errno(EPERM));
    let allow = ret_value(SeccompAction::Allow);
    let sigchld = libc::SIGCHLD as u64;
    let new = [
        libc::CLONE_NEWNS,
        libc::CLONE_NEWCGROUP,
        libc::CLONE_NEWUTS,
        libc::CLONE_NEWIPC,
        libc::CLONE_NEWUSER,
        libc::CLONE_NEWPID,
        libc::CLONE_NEWNET,
    ]
    .map(|flag| flag as u64);

    // Every namespace flag, alone or beside others, refuses the call.
    for flag in new {
        for flags in [flag, flag | sigchld, flag | libc::CLONE_NEWUSER as u64] {
            let clone = host_call(libc::SYS_clone, &[flags]);
            assert_eq!(eval::run(&program, &clone), eperm, "clone {flags:#x}");
            let unshare = host_call(libc::SYS_unshare, &[flags]);
            assert_eq!(eval::run(&program, &unshare), eperm, "unshare {flags:#x}");
        }
    }
    let new_time = host_call(libc::SYS_unshare, &[libc::CLONE_NEWTIME as u64]);
    assert_eq!(eval::run(&program, &new_time), eperm);
    // Bits above the low 32 hide nothing: `clone` never reads them, and
    // `unshare` refuses them itself.
    let high = host_call(libc::SYS_unshare, &[1 << 32 | libc::CLONE_NEWUSER as u64]);
    assert_eq!(eval::run(&program, &high), eperm);

    // A process or a thread starts as usual. glibc's thread flags, its
    // fork's, and a vfork-style spawn are all flags without a namespace.
    let thread = (libc::CLONE_VM
        | libc::CLONE_FS
        | libc::CLONE_FILES
        | libc::CLONE_SIGHAND
        | libc::CLONE_THREAD
        | libc::CLONE_SYSVSEM
        | libc::CLONE_SETTLS
        | libc::CLONE_PARENT_SETTID
        | libc::CLONE_CHILD_CLEARTID) as u64;
    let fork = (libc::CLONE_CHILD_SETTID | libc::CLONE_CHILD_CLEARTID) as u64 | sigchld;
    let spawn = (libc::CLONE_VM | libc::CLONE_VFORK) as u64 | sigchld;
    for flags in [thread, fork, spawn] {
        let clone = host_call(libc::SYS_clone, &[flags]);
        assert_eq!(eval::run(&program, &clone), allow, "clone {flags:#x}");
    }
    // Unsharing what is not a namespace stays allowed. The exit signal's
    // byte is `clone`'s, so a signal number sharing `CLONE_NEWTIME`'s bit
    // is not mistaken for it.
    let files = host_call(libc::SYS_unshare, &[libc::CLONE_FILES as u64]);
    assert_eq!(eval::run(&program, &files), allow);
    let signal = host_call(libc::SYS_clone, &[libc::CLONE_NEWTIME as u64 | sigchld]);
    assert_eq!(eval::run(&program, &signal), allow);

    // `clone3` is answered ENOSYS, whatever it was asked, so the C library
    // falls back to `clone`.
    let clone3 = host_call(libc::SYS_clone3, &[0, 88]);
    assert_eq!(
        eval::run(&program, &clone3),
        ret_value(SeccompAction::Errno(ENOSYS))
    );
}

#[test]
#[cfg(target_arch = "x86_64")]
fn an_allowlist_has_no_x32_guard() {
    // An allowlist's denying default already refuses an unmatched x32
    // number, so no guard is prepended.
    let program = compile_seccomp(&SeccompPolicy::Rules(SeccompRules::allowing([
        libc::SYS_read,
    ])))
    .unwrap();
    assert!(
        !program
            .iter()
            .any(|insn| insn.code == bpf::JMP_JSET_K && insn.k == X32_SYSCALL_BIT)
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn seccomp_policies_report_whether_they_restrict() {
    assert!(SeccompPolicy::Rules(SeccompRules::curated()).restricts());
    assert!(SeccompPolicy::Rules(SeccompRules::denying([libc::SYS_ptrace])).restricts());
    // An allowlist denies every unlisted syscall, so it restricts even when
    // it lists nothing.
    assert!(SeccompPolicy::Rules(SeccompRules::allowing([])).restricts());
    // An empty denylist denies nothing.
    assert!(!SeccompPolicy::Rules(SeccompRules::denying([])).restricts());
    // A denylist whose listed action still allows denies nothing.
    assert!(
        !SeccompPolicy::Rules(
            SeccompRules::denying([libc::SYS_ptrace]).listed_action(SeccompAction::Allow)
        )
        .restricts()
    );
}

#[test]
fn a_no_op_seccomp_policy_does_not_save_a_restriction_from_the_empty_guard() {
    // A filter that denies nothing leaves a restriction unconfined, so it
    // must not count as a restriction.
    let mut empty = Request::default();
    empty.set_seccomp(SeccompPolicy::Rules(SeccompRules::denying([])));
    assert!(empty.is_unrestricted());
    // The curated policy, which does deny, counts.
    let mut curated = Request::default();
    curated.set_seccomp(SeccompPolicy::Rules(SeccompRules::curated()));
    assert!(!curated.is_unrestricted());
}

#[test]
fn a_read_or_write_grant_allows_device_ioctls() {
    // IOCTL_DEV is in the handled set, so it must be granted with read or
    // write access or a granted device path would deny all driver ioctls.
    assert_ne!(FsAccess::READ.to_landlock() & fs_access::IOCTL_DEV, 0);
    assert_ne!(FsAccess::WRITE.to_landlock() & fs_access::IOCTL_DEV, 0);
    // An execute-only grant does not, so device ioctls stay denied there.
    assert_eq!(FsAccess::EXECUTE.to_landlock() & fs_access::IOCTL_DEV, 0);
}

#[test]
#[cfg(target_pointer_width = "64")]
fn argument_conditioned_rules_compile() {
    // An allowlist that permits ioctl only for a specific request, plus a
    // masked-eq condition, compiles to a non-empty program.
    let rules = SeccompRules::allowing([libc::SYS_read, libc::SYS_write])
        .rule(libc::SYS_ioctl, [SeccompArg::eq_dword(1, 0x5413)])
        .rule(
            libc::SYS_clone,
            [SeccompArg::masked_eq_qword(0, 0x1000_0000, 0)],
        );
    let program = compile_seccomp(&SeccompPolicy::Rules(rules)).unwrap();
    assert!(!program.is_empty());
}

#[test]
#[cfg(target_pointer_width = "64")]
fn an_unconditional_listing_dominates_a_condition() {
    // A syscall listed both unconditionally and with a condition matches
    // unconditionally: the compiled program equals the one from the plain
    // listing alone, and the extra condition changes nothing.
    let plain = compile_seccomp(&SeccompPolicy::Rules(SeccompRules::allowing([
        libc::SYS_ioctl,
    ])))
    .unwrap();
    let with_redundant_condition = compile_seccomp(&SeccompPolicy::Rules(
        SeccompRules::allowing([libc::SYS_ioctl])
            .rule(libc::SYS_ioctl, [SeccompArg::eq_dword(1, 0x5413)]),
    ))
    .unwrap();
    assert_eq!(plain, with_redundant_condition);
}

#[test]
#[cfg(target_pointer_width = "64")]
fn an_out_of_range_argument_index_is_rejected() {
    // A syscall has six argument registers (indices 0 through 5); an index
    // past them is rejected when the condition is lowered.
    let rules = SeccompRules::allowing([libc::SYS_read])
        .rule(libc::SYS_ioctl, [SeccompArg::eq_dword(6, 0)]);
    assert!(matches!(
        compile_seccomp(&SeccompPolicy::Rules(rules)),
        Err(ConfigError::SeccompInvalid { .. })
    ));
}

#[test]
fn an_over_long_program_is_rejected() {
    // A precompiled escape-hatch program longer than the kernel ceiling is
    // rejected at build time, so its length cannot wrap when narrowed to a
    // u16 for the kernel's sock_fprog.
    let instruction = SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    };
    let program = vec![instruction; BPF_MAXINSNS + 1];
    let mut request = Request::default();
    request.set_seccomp(SeccompPolicy::Program(program));
    assert!(matches!(
        request.lower(false),
        Err(ConfigError::SeccompProgramTooLong {
            len,
            max: BPF_MAXINSNS,
        }) if len == BPF_MAXINSNS + 1
    ));
}

#[test]
fn a_maximal_program_is_accepted() {
    // Exactly BPF_MAXINSNS instructions is at the boundary and allowed.
    let instruction = SockFilter {
        code: 0,
        jt: 0,
        jf: 0,
        k: 0,
    };
    let program = vec![instruction; BPF_MAXINSNS];
    assert_eq!(
        compile_seccomp(&SeccompPolicy::Program(program))
            .unwrap()
            .len(),
        BPF_MAXINSNS,
    );
}

#[test]
fn capability_names_round_trip() {
    for &cap in Capability::ALL {
        // Display produces the canonical name, which parses back.
        let name = cap.to_string();
        assert_eq!(name.parse::<Capability>(), Ok(cap));
        // The snake form, the cap- prefix, and upper case all parse too.
        let snake = name.replace('-', "_");
        assert_eq!(snake.parse::<Capability>(), Ok(cap));
        assert_eq!(format!("CAP_{snake}").parse::<Capability>(), Ok(cap));
        assert_eq!(name.to_uppercase().parse::<Capability>(), Ok(cap));
    }
}

#[test]
fn unknown_capability_name_is_rejected() {
    let err = "not-a-cap".parse::<Capability>().unwrap_err();
    assert_eq!(err.text(), "not-a-cap");
    assert!(err.to_string().contains("not-a-cap"));
}

/// `SeccompPolicy` is `Clone`, and stays so.
///
/// It was a hand-written impl and is now a derive, which the committed API
/// snapshot omits as noise along with every other derived impl in the
/// crate. Losing the trait would therefore no longer show up in that diff,
/// so it is pinned here instead — where the type is, rather than in the
/// snapshot the change moved it out of.
#[test]
#[cfg(target_pointer_width = "64")]
fn a_seccomp_policy_clones() {
    let program = compile_seccomp(&SeccompPolicy::Rules(SeccompRules::curated()))
        .expect("the curated policy compiles");
    for policy in [
        SeccompPolicy::Rules(SeccompRules::curated()),
        SeccompPolicy::Rules(SeccompRules::denying([libc::SYS_ptrace])),
        SeccompPolicy::Program(program),
    ] {
        let copy = policy.clone();
        assert_eq!(format!("{policy:?}"), format!("{copy:?}"));
    }
}

#[test]
fn capability_all_has_no_duplicates() {
    let mut names: Vec<&str> = Capability::ALL.iter().map(|cap| cap.as_str()).collect();
    names.sort_unstable();
    let count = names.len();
    names.dedup();
    assert_eq!(names.len(), count, "capability names must be unique");
}

/// The roster names every capability bit the kernel defines.
///
/// `ALL` is derived from the declaration, so a variant cannot be missing
/// from it; what this catches is the other direction, which nothing else
/// can. A capability the kernel gained and this enum has not is one a
/// keep-list cannot name, and it shows up here as a bit no variant claims.
///
/// Asked against the bits `rustix` gives a name, rather than against every
/// bit of the word: the set is a bitflags type with a catch-all, so its
/// `all()` holds the reserved high bits too, and `iter_names` is the set
/// the kernel actually defines.
#[test]
fn every_capability_bit_has_a_variant() {
    let claimed = Capability::ALL
        .iter()
        .fold(CapabilitySet::empty(), |set, cap| set | cap.to_set());
    let unclaimed: Vec<&str> = CapabilitySet::all()
        .iter_names()
        .filter(|(_, bit)| !claimed.contains(*bit))
        .map(|(name, _)| name)
        .collect();
    assert!(
        unclaimed.is_empty(),
        "capabilities the kernel defines and this enum does not name: {unclaimed:?}",
    );
}

#[test]
fn drop_all_lowers_to_empty_keep_set() {
    let mut request = Request::default();
    request.drop_all_capabilities();
    let plan = request.lower(false).unwrap();
    assert_eq!(plan.keep_caps, Some(0));
}

#[test]
fn keep_list_lowers_to_named_bits() {
    let mut request = Request::default();
    request.keep_capabilities([Capability::NetBindService, Capability::Chown]);
    let plan = request.lower(false).unwrap();
    let expected = (CapabilitySet::NET_BIND_SERVICE | CapabilitySet::CHOWN).bits();
    assert_eq!(plan.keep_caps, Some(expected));
}

#[test]
fn no_hardening_lowers_to_an_empty_plan() {
    let plan = Request::default().lower(false).unwrap();
    assert!(plan.landlock.is_empty());
    assert_eq!(plan.landlock_handled, 0);
    assert!(plan.landlock_net.is_empty());
    assert_eq!(plan.landlock_net_handled, 0);
    assert_eq!(plan.landlock_scoped, 0);
    assert!(plan.landlock_labels.is_empty());
    assert!(plan.seccomp.is_none());
    assert!(plan.keep_caps.is_none());
    assert!(plan.is_empty());
}

#[test]
fn the_file_rights_are_the_kernels_access_file() {
    // The kernel accepts these, and only these, on a rule whose target is
    // not a directory. Every right besides them acts on a directory's
    // entries.
    // `RESOLVE_UNIX` among them: a grant on one socket allows that socket,
    // measured on Linux 7.1.
    assert_eq!(
        fs_access::FILE,
        fs_access::EXECUTE
            | fs_access::WRITE_FILE
            | fs_access::READ_FILE
            | fs_access::TRUNCATE
            | fs_access::IOCTL_DEV
            | fs_access::RESOLVE_UNIX,
    );
    // Every grant keeps something on a file, so narrowing one never leaves
    // a rule that permits nothing.
    for access in [FsAccess::READ, FsAccess::WRITE, FsAccess::EXECUTE] {
        assert_ne!(
            access.to_landlock() & fs_access::FILE & fs_access_for_abi(1),
            0
        );
    }
}

#[test]
fn rule_labels_name_filesystem_grants_then_network_grants() {
    // The command stage numbers the rules in the order it adds them,
    // filesystem first, and a reported position indexes these labels.
    let mut request = Request::default();
    request.grant_net(NetAccess::CONNECT, 443);
    request.grant_fs(FsAccess::READ | FsAccess::EXECUTE, Path::new("/usr"));
    request.grant_fs(FsAccess::READ | FsAccess::WRITE, Path::new("/dev/null"));
    let plan = request.lower(false).unwrap();
    assert_eq!(
        plan.landlock_labels,
        ["rx on /usr", "rw on /dev/null", "c on tcp:443"],
    );
}

#[test]
fn a_right_is_enforced_from_the_abi_that_brought_it() {
    let base = FsAccess::READ | FsAccess::WRITE | FsAccess::EXECUTE;
    assert!(fs_enforced(base, Some(1)), "the base rights are ABI 1's");
    assert!(
        !fs_enforced(base, None),
        "nothing is enforced without Landlock"
    );
    assert!(!fs_enforced(FsAccess::RESOLVE_UNIX, Some(8)));
    assert!(fs_enforced(FsAccess::RESOLVE_UNIX, Some(9)));
    assert!(
        !fs_enforced(base | FsAccess::RESOLVE_UNIX, Some(8)),
        "every right in the set"
    );
    assert!(fs_enforced(FsAccess::empty(), Some(1)));
    assert!(!fs_enforced(FsAccess::empty(), None));

    assert!(!net_enforced(NetAccess::CONNECT, Some(3)));
    assert!(net_enforced(NetAccess::all(), Some(4)));
    assert!(!net_enforced(NetAccess::BIND, None));

    for scope in LandlockScope::ALL.iter().copied() {
        assert!(!scope_enforced(scope, Some(5)), "{scope}");
        assert!(scope_enforced(scope, Some(6)), "{scope}");
        assert!(!scope_enforced(scope, None), "{scope}");
    }
}

#[test]
fn scopes_arrive_together_in_abi_6() {
    assert_eq!(scope_for_abi(5), 0);
    assert_eq!(
        scope_for_abi(6),
        LandlockScope::bits_of(LandlockScope::ALL.iter().copied()),
    );
    assert_eq!(scope_for_abi(9), scope_for_abi(6));
}

/// Whether `result` refuses `scope` on a kernel that reported `abi`.
fn refuses_scope(result: Result<(), ConfigError>, scope: &str, abi: Option<i32>) -> bool {
    matches!(
        result,
        Err(ConfigError::LandlockScopeUnenforceable { scope: refused, abi: reported })
            if refused == scope && reported == abi
    )
}

#[test]
fn a_scope_is_refused_where_the_kernel_cannot_enforce_it() {
    let both = scope::SIGNAL | scope::ABSTRACT_UNIX_SOCKET;
    for abi in [Some(6), Some(9)] {
        assert!(ensure_scopes_enforceable(both, abi).is_ok());
    }
    // Below ABI 6, and with no Landlock at all, every scope is refused,
    // naming the first of them.
    for abi in [None, Some(1), Some(5)] {
        assert!(refuses_scope(
            ensure_scopes_enforceable(scope::SIGNAL, abi),
            "signal",
            abi,
        ));
        assert!(refuses_scope(
            ensure_scopes_enforceable(scope::ABSTRACT_UNIX_SOCKET, abi),
            "abstract-unix-socket",
            abi,
        ));
        assert!(ensure_scopes_enforceable(both, abi).is_err());
        // No scope asked for, nothing to refuse.
        assert!(ensure_scopes_enforceable(0, abi).is_ok());
    }
}

#[test]
fn a_sandbox_refuses_the_signal_scope_only_without_a_pid_namespace() {
    let mut request = Request::default();
    request.set_scope([LandlockScope::Signal]);
    let plan = request.lower(false).unwrap();
    let unasked = || -> Option<i32> { panic!("the ABI was probed with nothing to check") };

    // Behind a PID namespace the scope is additive, so nothing is checked
    // and the ABI is never probed. Host networking does not change that.
    assert!(
        plan.ensure_sandbox_enforceable(false, false, unasked)
            .is_ok()
    );
    assert!(
        plan.ensure_sandbox_enforceable(true, false, unasked)
            .is_ok()
    );
    // Without one it is the only bound on signalling the host's processes.
    for abi in [None, Some(5)] {
        assert!(refuses_scope(
            plan.ensure_sandbox_enforceable(false, true, || abi),
            "signal",
            abi,
        ));
    }
    assert!(
        plan.ensure_sandbox_enforceable(false, true, || Some(6))
            .is_ok()
    );
}

#[test]
fn a_host_network_sandbox_refuses_what_it_cannot_enforce_on_the_host_network() {
    let unasked = || -> Option<i32> { panic!("the ABI was probed with nothing to check") };

    let mut scoped = Request::default();
    scoped.set_scope([LandlockScope::AbstractUnixSocket]);
    let scoped = scoped.lower(false).unwrap();
    // In a network namespace of its own, and without a PID namespace, the
    // socket scope is additive.
    assert!(
        scoped
            .ensure_sandbox_enforceable(false, true, unasked)
            .is_ok()
    );
    for abi in [None, Some(5)] {
        assert!(refuses_scope(
            scoped.ensure_sandbox_enforceable(true, false, || abi),
            "abstract-unix-socket",
            abi,
        ));
    }
    assert!(
        scoped
            .ensure_sandbox_enforceable(true, false, || Some(6))
            .is_ok()
    );

    // A network grant needs only ABI 4, so at ABI 5 the grant passes and
    // the scope beside it is what is refused.
    let mut granted = Request::default();
    granted.grant_net(NetAccess::CONNECT, 443);
    let mut both = granted.clone();
    let granted = granted.lower(false).unwrap();
    assert!(
        granted
            .ensure_sandbox_enforceable(false, true, unasked)
            .is_ok()
    );
    for abi in [None, Some(3)] {
        assert!(matches!(
            granted.ensure_sandbox_enforceable(true, false, || abi),
            Err(ConfigError::HostNetworkLandlockUnenforceable { abi: reported })
                if reported == abi
        ));
    }
    assert!(
        granted
            .ensure_sandbox_enforceable(true, false, || Some(4))
            .is_ok()
    );
    both.set_scope([LandlockScope::AbstractUnixSocket]);
    let both = both.lower(false).unwrap();
    assert!(refuses_scope(
        both.ensure_sandbox_enforceable(true, false, || Some(5)),
        "abstract-unix-socket",
        Some(5),
    ));
}

#[test]
fn landlock_scopes_round_trip_by_name() {
    for &scope in LandlockScope::ALL {
        assert_eq!(scope.to_string().parse::<LandlockScope>(), Ok(scope));
    }
    assert_eq!(
        "ABSTRACT_UNIX_SOCKET".parse::<LandlockScope>(),
        Ok(LandlockScope::AbstractUnixSocket),
    );
    let err = "signals".parse::<LandlockScope>().unwrap_err();
    assert_eq!(err.text(), "signals");
    assert!(
        err.to_string().contains("signal, abstract-unix-socket"),
        "{err}"
    );
    // The kernel's own bits, distinct from each other.
    assert_eq!(LandlockScope::AbstractUnixSocket.to_landlock(), 1);
    assert_eq!(LandlockScope::Signal.to_landlock(), 2);
    assert_eq!(
        LandlockScope::bits_of([LandlockScope::Signal, LandlockScope::Signal]),
        scope::SIGNAL,
    );
}

#[test]
fn a_scope_alone_is_hardening_but_not_a_restriction() {
    let mut request = Request::default();
    request.set_scope([LandlockScope::Signal]);
    // A restriction asks for scopes unasked, so they cannot be what saves
    // one from the empty-restriction guard.
    assert!(request.is_unrestricted());
    let plan = request.lower(false).unwrap();
    assert_eq!(plan.landlock_scoped, scope::SIGNAL);
    assert!(!plan.is_empty());
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_syscall_number_no_filter_can_name_is_refused() {
    // Below zero, past the 32 bits a comparison holds, and at the x32 bit
    // where x86_64's aliases begin: refused, where the compiler backend
    // would panic on the first two.
    for number in [-1, i64::from(u32::MAX) + 1, i64::from(X32_SYSCALL_BIT)] {
        for rules in [
            SeccompRules::denying([number]),
            SeccompRules::allowing([libc::SYS_read]).rule(number, []),
            SeccompRules::denying([]).errno_for(number, 38),
        ] {
            assert!(
                matches!(
                    compile_seccomp(&SeccompPolicy::Rules(rules)),
                    Err(ConfigError::SeccompInvalid { .. })
                ),
                "{number} is refused",
            );
        }
    }
    // The last number below the ceiling is a legitimate one to name.
    assert!(
        compile_seccomp(&SeccompPolicy::Rules(SeccompRules::denying([i64::from(
            X32_SYSCALL_BIT - 1
        )])))
        .is_ok()
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_dword_operand_wider_than_32_bits_is_refused() {
    // A mask of `1 << 32` would truncate to zero and match every call.
    for arg in [
        SeccompArg::masked_eq_dword(0, 1 << 32, 0),
        SeccompArg::eq_dword(0, 1 << 32),
        SeccompArg::eq_dword(0, u64::MAX),
    ] {
        let rules = SeccompRules::denying([]).rule(libc::SYS_clone, [arg]);
        assert!(
            matches!(
                compile_seccomp(&SeccompPolicy::Rules(rules)),
                Err(ConfigError::SeccompInvalid { .. })
            ),
            "{arg:?} is refused",
        );
    }
    // The widest 32-bit operands, and a wide one compared as a qword, are
    // all fine.
    for arg in [
        SeccompArg::masked_eq_dword(0, u64::from(u32::MAX), u64::from(u32::MAX)),
        SeccompArg::masked_eq_qword(0, 1 << 32, 0),
    ] {
        let rules = SeccompRules::denying([]).rule(libc::SYS_clone, [arg]);
        assert!(compile_seccomp(&SeccompPolicy::Rules(rules)).is_ok());
    }
}

#[test]
fn the_return_values_are_the_kernels() {
    // The fragments ahead of seccompiler's program return these directly,
    // so they are pinned to `<linux/seccomp.h>`.
    assert_eq!(ret_value(SeccompAction::Allow), 0x7fff_0000);
    assert_eq!(ret_value(SeccompAction::Errno(38)), 0x0005_0026);
    assert_eq!(ret_value(SeccompAction::Log), 0x7ffc_0000);
    assert_eq!(ret_value(SeccompAction::KillThread), 0);
    assert_eq!(ret_value(SeccompAction::KillProcess), 0x8000_0000);
}

#[test]
fn the_errno_prologue_emits_the_expected_instructions() {
    // Hand-emitted like the x32 guard, so asserted exactly. From [1] a
    // match skips [2]; [2] jumps 1 + 2 * 2 = 5 forward, to [8], the first
    // instruction past the prologue; each comparison's false branch skips
    // its own return.
    let errnos = BTreeMap::from([(435, 38), (163, 1)]);
    let prologue = errno_prologue(AUDIT_ARCH_AARCH64, &errnos);
    let insn = |code, jt, jf, k| SockFilter { code, jt, jf, k };
    assert_eq!(
        prologue,
        [
            insn(0x20, 0, 0, 4),
            insn(0x15, 1, 0, AUDIT_ARCH_AARCH64),
            insn(0x05, 0, 0, 5),
            insn(0x20, 0, 0, 0),
            insn(0x15, 0, 1, 163),
            insn(0x06, 0, 0, 0x0005_0001),
            insn(0x15, 0, 1, 435),
            insn(0x06, 0, 0, 0x0005_0026),
        ],
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn an_errno_prologue_sits_between_the_x32_guard_and_the_filter() {
    let rules = SeccompRules::denying([libc::SYS_acct]).errno_for(libc::SYS_clone3, 38);
    let program = compile_seccomp(&SeccompPolicy::Rules(rules)).unwrap();
    let arch = audit_arch(host_target_arch().unwrap());
    let prologue = errno_prologue(arch, &BTreeMap::from([(libc::SYS_clone3, 38)]));
    let guard = if cfg!(target_arch = "x86_64") { 5 } else { 0 };
    assert_eq!(&program[guard..guard + prologue.len()], &prologue[..]);
    // An errno alone is a restriction: it refuses the syscall it names.
    assert!(
        SeccompPolicy::Rules(SeccompRules::denying([]).errno_for(libc::SYS_clone3, 38)).restricts()
    );
}

#[test]
#[cfg(target_pointer_width = "64")]
fn a_syscall_both_listed_and_given_an_errno_is_refused() {
    for rules in [
        SeccompRules::denying([libc::SYS_clone3]).errno_for(libc::SYS_clone3, 38),
        SeccompRules::allowing([libc::SYS_read])
            .rule(libc::SYS_clone3, [SeccompArg::eq_qword(1, 0)])
            .errno_for(libc::SYS_clone3, 38),
    ] {
        assert!(matches!(
            compile_seccomp(&SeccompPolicy::Rules(rules)),
            Err(ConfigError::SeccompInvalid { .. })
        ));
    }
}

#[test]
#[cfg(target_pointer_width = "64")]
fn an_errno_no_failed_syscall_reports_is_refused() {
    // Zero answers a call with a success it never performed: `getpid`
    // reports pid 0, and a `clone3` caller takes itself for the child.
    // Past 4095 the C library reads the answer as a returned value.
    for errno in [0, MAX_ERRNO + 1, u16::MAX] {
        for (rules, names) in [
            (
                SeccompRules::denying([]).errno_for(libc::SYS_clone3, errno),
                format!("syscall number {}", libc::SYS_clone3),
            ),
            (
                SeccompRules::denying([libc::SYS_acct]).listed_action(SeccompAction::Errno(errno)),
                "the listed action".to_string(),
            ),
            (
                SeccompRules::allowing([libc::SYS_read])
                    .default_action(SeccompAction::Errno(errno)),
                "the default action".to_string(),
            ),
        ] {
            match compile_seccomp(&SeccompPolicy::Rules(rules)) {
                Err(ConfigError::SeccompInvalid { reason }) => {
                    assert!(reason.contains(&names), "{reason}");
                    assert!(reason.contains(&format!("errno {errno},")), "{reason}");
                }
                other => panic!("errno {errno} from {names} is refused: {other:?}"),
            }
        }
    }
    // The two ends of the range are errnos a syscall fails with.
    for errno in [1, MAX_ERRNO] {
        for rules in [
            SeccompRules::denying([]).errno_for(libc::SYS_clone3, errno),
            SeccompRules::denying([libc::SYS_acct]).listed_action(SeccompAction::Errno(errno)),
            SeccompRules::allowing([libc::SYS_read]).default_action(SeccompAction::Errno(errno)),
        ] {
            assert!(
                compile_seccomp(&SeccompPolicy::Rules(rules)).is_ok(),
                "{errno}"
            );
        }
    }
}

#[test]
fn the_curated_denylist_reaches_the_newer_mount_and_pidfd_calls() {
    use syscalls::Sysno;
    let list = curated_denylist();
    for sysno in [Sysno::open_tree_attr, Sysno::pidfd_getfd] {
        assert!(list.contains(&(sysno.id() as i64)), "{sysno} is denied");
    }
}
