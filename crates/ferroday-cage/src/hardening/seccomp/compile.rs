//! Compiling a seccomp policy to the classic-BPF program the command stage
//! installs.
//!
//! seccompiler compiles the rules. What it cannot express is emitted ahead of
//! its program: the answers of the syscalls given an errno of their own
//! ([`errno_prologue`]) and the guard against x86_64's x32 range
//! ([`x32_deny_prologue`]). A policy whose refusals are reported installs the
//! compiled program rewritten to notify of them ([`reporting`]).

use std::collections::{BTreeMap, BTreeSet};

use super::{SeccompAction, SeccompPolicy, SyscallRule, check_errno};
use crate::error::ConfigError;
use crate::mechanism::seccomp::{
    self, AUDIT_ARCH_AARCH64, AUDIT_ARCH_RISCV64, AUDIT_ARCH_X86_64, ENOSYS, X32_SYSCALL_BIT, bpf,
};
use crate::mechanism::{ReportedFilter, SockFilter};

/// `BPF_MAXINSNS`, the kernel's ceiling on a classic BPF filter's length. A
/// compiled seccomp program is checked against it at build time so an
/// over-long program is rejected rather than silently truncated when its
/// length is later narrowed to a `u16` for the kernel's `sock_fprog`.
const BPF_MAXINSNS: usize = 4096;

/// Compiles a seccomp policy to a BPF program, rejecting one that exceeds the
/// kernel's instruction ceiling.
pub(in crate::hardening) fn compile_seccomp(
    policy: &SeccompPolicy,
) -> Result<Vec<SockFilter>, ConfigError> {
    let program = match policy {
        SeccompPolicy::Rules(rules) => {
            rules.check_relaxed()?;
            let (listed, errnos) = rules.lowered();
            compile_filter(rules.default_action, rules.listed_action, &listed, &errnos)?
        }
        SeccompPolicy::Program(program) => program.clone(),
    };
    // The kernel rejects a filter longer than BPF_MAXINSNS, but only if the
    // length reaching it is honest; the install path narrows the length to a
    // u16, so an over-long program (a caller's precompiled escape hatch) must
    // be caught here, before that cast can wrap it into a different filter.
    if program.len() > BPF_MAXINSNS {
        return Err(ConfigError::SeccompProgramTooLong {
            len: program.len(),
            max: BPF_MAXINSNS,
        });
    }
    Ok(program)
}

/// The filter a policy whose refusals are reported installs, the program
/// compiled from it with each refusal turned into a notification, and what its
/// listener answers each one by: the program as compiled, `answers`.
///
/// Refuses a program the kernel's verifier refuses, whose answers the listener
/// could not give; a program whose refusals no rewrite reaches (one returning
/// a computed value); and a policy that refuses the `sendmsg` the command stage
/// hands the listener over with whatever its arguments, which would hold the
/// stage in a notification nobody could answer. A rule refusing it for some
/// arguments only passes here, and the command stage makes the same check
/// against its own call before it installs the filter.
pub(in crate::hardening) fn reporting(
    answers: Vec<SockFilter>,
) -> Result<(Vec<SockFilter>, ReportedFilter), ConfigError> {
    if !seccomp::eval::accepted(&answers) {
        return Err(ConfigError::SeccompInvalid {
            reason: "seccomp reports are on, and the kernel's verifier refuses the precompiled \
                     program, so its answers cannot be read"
                .to_string(),
        });
    }
    let arch = audit_arch(host_target_arch()?);
    let notifying = seccomp::notifying(&answers).ok_or(ConfigError::SeccompReportsUnrewritable)?;
    if !hands_over_ever(&notifying, arch) {
        return Err(ConfigError::SeccompReportsUndelivered);
    }
    Ok((
        notifying,
        ReportedFilter {
            answers: answers.into(),
            arch,
        },
    ))
}

/// Whether `program` lets the command stage hand a listener over on some
/// channel: whether a `sendmsg` on one of the descriptors the stage could hold
/// runs under it.
///
/// The channel's number is chosen at launch, above the standard streams, so
/// the build asks of a range of numbers rather than of one; a policy that lets
/// none of them through is refused here, and one that lets some through is
/// checked again by the stage for the number it holds.
fn hands_over_ever(program: &[SockFilter], arch: u32) -> bool {
    (3..1024).any(|channel| seccomp::hands_over(program, arch, channel))
}

/// The audit architecture a filter for `arch` gates on.
///
/// seccompiler gates its own program on the same value and keeps it private,
/// so the fragments emitted ahead of that program state it here.
fn audit_arch(arch: seccompiler::TargetArch) -> u32 {
    match arch {
        seccompiler::TargetArch::x86_64 => AUDIT_ARCH_X86_64,
        seccompiler::TargetArch::aarch64 => AUDIT_ARCH_AARCH64,
        seccompiler::TargetArch::riscv64 => AUDIT_ARCH_RISCV64,
    }
}

/// The raw `SECCOMP_RET_*` value a BPF `ret` returns for `action`.
///
/// The fragments emitted ahead of seccompiler's program return an action
/// directly, so they take the encoding seccompiler itself uses.
fn ret_value(action: SeccompAction) -> u32 {
    u32::from(action.to_seccompiler())
}

/// Refuses a syscall number no filter can name: a negative one, and one at or
/// above [`X32_SYSCALL_BIT`].
///
/// That bit is the ceiling on every architecture: no architecture's own table
/// reaches it, and on x86_64 a number at or above it is an x32 alias, which
/// [`x32_deny_prologue`] refuses wholesale and the crate does not otherwise
/// support.
///
/// The compiler backend narrows every number to the 32 bits a BPF comparison
/// holds and would panic on one that does not fit, so this runs before it.
fn check_syscall_number(syscall: i64) -> Result<(), ConfigError> {
    if (0..i64::from(X32_SYSCALL_BIT)).contains(&syscall) {
        return Ok(());
    }
    Err(ConfigError::SeccompInvalid {
        reason: format!(
            "syscall number {syscall} is out of range: a filter names numbers from 0 \
             below {X32_SYSCALL_BIT:#x}, where x86_64's x32 aliases begin"
        ),
    })
}

/// A classic-BPF prologue answering each syscall in `errnos` with its own
/// errno, for prepending to seccompiler's program, whose one match action
/// cannot give a single syscall an answer of its own.
///
/// The numbers are the host architecture's, so the prologue applies them only
/// under that architecture's audit value and otherwise jumps past itself to
/// seccompiler's program, which reloads the arch word and refuses a foreign
/// one. The jump is a `ja` with a 32-bit offset, so no count of syscalls
/// outgrows it; the kernel's instruction ceiling bounds the count instead.
///
/// ```text
///   [0] A = seccomp_data.arch
///   [1] if A == arch: skip [2]
///   [2] jump past the prologue
///   [3] A = seccomp_data.nr
///   [4] if A != nr: skip [5]        one pair per syscall
///   [5] return ERRNO(errno)
/// ```
///
/// Every number was held to [`check_syscall_number`] first, so it fits the
/// comparison's 32 bits.
fn errno_prologue(arch: u32, errnos: &BTreeMap<i64, u16>) -> Vec<SockFilter> {
    let pairs = errnos.len();
    let past = u32::try_from(1 + 2 * pairs).unwrap_or(u32::MAX);
    let mut program = Vec::with_capacity(4 + 2 * pairs);
    program.push(SockFilter {
        code: bpf::LD_W_ABS,
        jt: 0,
        jf: 0,
        k: bpf::OFF_ARCH,
    });
    program.push(SockFilter {
        code: bpf::JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: arch,
    });
    program.push(SockFilter {
        code: bpf::JMP_JA,
        jt: 0,
        jf: 0,
        k: past,
    });
    program.push(SockFilter {
        code: bpf::LD_W_ABS,
        jt: 0,
        jf: 0,
        k: bpf::OFF_NR,
    });
    for (&syscall, &errno) in errnos {
        program.push(SockFilter {
            code: bpf::JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: syscall as u32,
        });
        program.push(SockFilter {
            code: bpf::RET_K,
            jt: 0,
            jf: 0,
            k: ret_value(SeccompAction::Errno(errno)),
        });
    }
    program
}

/// A five-instruction classic-BPF prologue answering every syscall carrying
/// `__X32_SYSCALL_BIT` with `ENOSYS`, for prepending to a denylist compiled
/// for x86_64.
///
/// Only a denylist needs it: an allowlist's denying default already refuses
/// the x32 numbers, so [`compile_filter`] emits this for a permissive default
/// alone.
///
/// A denylist gates on AUDIT_ARCH_X86_64 and then matches raw syscall numbers.
/// The x32 ABI shares that arch but sets `__X32_SYSCALL_BIT` on every number,
/// so a denied syscall (`ptrace`, `mount`, ...) issued through x32 matches no
/// rule and falls through to the allowing default. Denying the whole x32 range
/// closes that path; the crate does not otherwise support x32. The fragment
/// falls through to seccompiler's program (which reloads the arch word) when
/// the arch is not x86_64, or when the bit is clear:
///
/// ```text
///   [0] A = seccomp_data.arch
///   [1] if A != AUDIT_ARCH_X86_64: jump past the guard
///   [2] A = seccomp_data.nr
///   [3] if A & __X32_SYSCALL_BIT == 0: jump past the guard
///   [4] return ERRNO(ENOSYS)
/// ```
///
/// The answer is fixed rather than taken from the policy. A denylist's listed
/// action may itself let a syscall run (`Log` does), and the errnos a policy
/// gives single syscalls are keyed by their 64-bit numbers, so neither
/// describes the x32 range. `ENOSYS` is what a kernel built without x32
/// answers for the same numbers, so a program that probes for x32 reads it
/// as absent, and nothing is let through whatever the policy says.
fn x32_deny_prologue() -> [SockFilter; 5] {
    let ret = ret_value(SeccompAction::Errno(ENOSYS));
    [
        SockFilter {
            code: bpf::LD_W_ABS,
            jt: 0,
            jf: 0,
            k: bpf::OFF_ARCH,
        },
        SockFilter {
            code: bpf::JMP_JEQ_K,
            jt: 0,
            jf: 3,
            k: AUDIT_ARCH_X86_64,
        },
        SockFilter {
            code: bpf::LD_W_ABS,
            jt: 0,
            jf: 0,
            k: bpf::OFF_NR,
        },
        SockFilter {
            code: bpf::JMP_JSET_K,
            jt: 0,
            jf: 1,
            k: X32_SYSCALL_BIT,
        },
        SockFilter {
            code: bpf::RET_K,
            jt: 0,
            jf: 0,
            k: ret,
        },
    ]
}

/// Compiles a single-match-action filter: `listed_action` for the listed
/// syscalls (subject to any argument conditions), `default_action` for the
/// rest, and each syscall in `errnos` answered with its own errno ahead of
/// both.
///
/// A syscall's argument conditions decide whether an invocation counts as
/// matched; a matched invocation takes the `listed_action`, an unmatched one
/// the `default_action`. So conditions refine which invocations of a listed
/// syscall the listed action governs. The one per-syscall action is the errno
/// of `errnos`, which seccompiler cannot express and a prologue of its own
/// carries; a syscall given one may not be listed as well.
///
/// Every errno the filter answers with, the two actions' and those of
/// `errnos`, is held to [`check_errno`] before anything is compiled.
fn compile_filter(
    default_action: SeccompAction,
    listed_action: SeccompAction,
    rules: &[SyscallRule],
    errnos: &BTreeMap<i64, u16>,
) -> Result<Vec<SockFilter>, ConfigError> {
    let arch = host_target_arch()?;
    for &syscall in rules.iter().map(|rule| &rule.syscall).chain(errnos.keys()) {
        check_syscall_number(syscall)?;
    }
    for (answering, action) in [
        ("the default action answers with", default_action),
        ("the listed action answers with", listed_action),
    ] {
        if let SeccompAction::Errno(errno) = action {
            check_errno(answering, errno)?;
        }
    }
    for (&syscall, &errno) in errnos {
        check_errno(&format!("syscall number {syscall} is answered with"), errno)?;
    }
    if let Some(rule) = rules.iter().find(|rule| errnos.contains_key(&rule.syscall)) {
        return Err(ConfigError::SeccompInvalid {
            reason: format!(
                "syscall number {} is both listed and answered with an errno of its own; \
                 one of the two would never apply",
                rule.syscall
            ),
        });
    }
    // The prologue answers its syscalls first and falls through to the rest,
    // and the whole program is held to the kernel's ceiling afterwards. A count
    // that could not fit is refused here, before the prologue is built for it.
    if 4 + 2 * errnos.len() > BPF_MAXINSNS {
        return Err(ConfigError::SeccompProgramTooLong {
            len: 4 + 2 * errnos.len(),
            max: BPF_MAXINSNS,
        });
    }
    // An unconditional listing matches the syscall regardless of its
    // arguments and dominates any conditioned listing of the same syscall, so
    // the two are gathered separately before the map is built: unconditional
    // syscalls map to an empty rule vector (the backend's match-anything
    // form), conditioned ones to a rule per condition set (an OR).
    let mut unconditional: BTreeSet<i64> = BTreeSet::new();
    let mut conditioned: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
    for rule in rules {
        if rule.conditions.is_empty() {
            unconditional.insert(rule.syscall);
            continue;
        }
        let conditions = rule
            .conditions
            .iter()
            .map(|condition| condition.to_seccompiler())
            .collect::<Result<Vec<_>, _>>()?;
        let seccomp_rule = seccompiler::SeccompRule::new(conditions).map_err(|err| {
            ConfigError::SeccompInvalid {
                reason: err.to_string(),
            }
        })?;
        conditioned
            .entry(rule.syscall)
            .or_default()
            .push(seccomp_rule);
    }
    let mut map: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = BTreeMap::new();
    for &syscall in &unconditional {
        map.insert(syscall, Vec::new());
    }
    for (syscall, seccomp_rules) in conditioned {
        if !unconditional.contains(&syscall) {
            map.insert(syscall, seccomp_rules);
        }
    }
    let filter = seccompiler::SeccompFilter::new(
        map,
        default_action.to_seccompiler(),
        listed_action.to_seccompiler(),
        arch,
    )
    .map_err(|err| ConfigError::SeccompInvalid {
        reason: err.to_string(),
    })?;
    let program: seccompiler::BpfProgram =
        filter
            .try_into()
            .map_err(
                |err: seccompiler::BackendError| ConfigError::SeccompInvalid {
                    reason: err.to_string(),
                },
            )?;
    let compiled = program.into_iter().map(|insn| SockFilter {
        code: insn.code,
        jt: insn.jt,
        jf: insn.jf,
        k: insn.k,
    });

    // On x86_64 a denylist (a permissive default) is bypassable through the x32
    // ABI: it shares AUDIT_ARCH_X86_64 but tags every syscall number with
    // __X32_SYSCALL_BIT, so a denied number matches no rule and falls through
    // to the allowing default. Prepend a guard denying the whole x32 range. An
    // allowlist needs none — an unmatched x32 number already takes its denying
    // default — and only x86_64 aliases arch and ABI this way. seccompiler's
    // per-syscall map cannot express the guard, so it is emitted as raw BPF
    // ahead of seccompiler's program, which reloads the arch word itself.
    let needs_x32_guard =
        matches!(arch, seccompiler::TargetArch::x86_64) && default_action.is_permissive();
    let guard = needs_x32_guard.then(x32_deny_prologue);
    let answers = (!errnos.is_empty()).then(|| errno_prologue(audit_arch(arch), errnos));
    let program: Vec<SockFilter> = guard
        .into_iter()
        .flatten()
        .chain(answers.into_iter().flatten())
        .chain(compiled)
        .collect();
    Ok(program)
}

/// The seccomp target architecture for the host, or an error on an
/// architecture the compiler does not target.
fn host_target_arch() -> Result<seccompiler::TargetArch, ConfigError> {
    match std::env::consts::ARCH {
        "x86_64" => Ok(seccompiler::TargetArch::x86_64),
        "aarch64" => Ok(seccompiler::TargetArch::aarch64),
        "riscv64" => Ok(seccompiler::TargetArch::riscv64),
        other => Err(ConfigError::SeccompUnsupportedArch {
            arch: other.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardening::Request;
    #[cfg(target_pointer_width = "64")]
    use crate::hardening::seccomp::{MAX_ERRNO, SeccompArg, SeccompRules};
    #[cfg(target_pointer_width = "64")]
    use crate::mechanism::seccomp::EPERM;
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
    #[cfg(target_pointer_width = "64")]
    fn curated_profile_compiles() {
        let program = compile_seccomp(&SeccompPolicy::Rules(SeccompRules::curated())).unwrap();
        assert!(!program.is_empty());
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
                let (original, rewritten) =
                    (eval::run(&program, &call), eval::run(&notifying, &call));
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
            SeccompPolicy::Rules(SeccompRules::denying([]).errno_for(libc::SYS_clone3, 38))
                .restricts()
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
                    SeccompRules::denying([libc::SYS_acct])
                        .listed_action(SeccompAction::Errno(errno)),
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
                SeccompRules::allowing([libc::SYS_read])
                    .default_action(SeccompAction::Errno(errno)),
            ] {
                assert!(
                    compile_seccomp(&SeccompPolicy::Rules(rules)).is_ok(),
                    "{errno}"
                );
            }
        }
    }
}
