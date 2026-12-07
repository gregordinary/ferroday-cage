//! The prologues a hardening policy's compiled program carries ahead of
//! seccompiler's: what that program's single match action cannot express.

use std::collections::BTreeMap;

use super::{AUDIT_ARCH_X86_64, ENOSYS, X32_SYSCALL_BIT, bpf, jump, ret_errno, stmt};
use crate::mechanism::plan::SockFilter;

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
/// Every number was held to the compiler's `check_syscall_number` first, so it
/// fits the comparison's 32 bits.
pub(crate) fn errno_prologue(arch: u32, errnos: &BTreeMap<i64, u16>) -> Vec<SockFilter> {
    let pairs = errnos.len();
    let past = u32::try_from(1 + 2 * pairs).unwrap_or(u32::MAX);
    let mut program = Vec::with_capacity(4 + 2 * pairs);
    program.extend([
        stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
        jump(bpf::JMP_JEQ_K, arch, 1, 0),
        stmt(bpf::JMP_JA, past),
        stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    ]);
    for (&syscall, &errno) in errnos {
        program.push(jump(bpf::JMP_JEQ_K, syscall as u32, 0, 1));
        program.push(stmt(bpf::RET_K, ret_errno(errno)));
    }
    program
}

/// A five-instruction classic-BPF prologue answering every syscall carrying
/// `__X32_SYSCALL_BIT` with `ENOSYS`, for prepending to a denylist compiled
/// for x86_64.
///
/// Only a denylist needs it: an allowlist's denying default already refuses
/// the x32 numbers, so the compiler's `compile_filter` emits this for a
/// permissive default alone.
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
pub(crate) fn x32_deny_prologue() -> [SockFilter; 5] {
    [
        stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
        jump(bpf::JMP_JEQ_K, AUDIT_ARCH_X86_64, 0, 3),
        stmt(bpf::LD_W_ABS, bpf::OFF_NR),
        jump(bpf::JMP_JSET_K, X32_SYSCALL_BIT, 0, 1),
        stmt(bpf::RET_K, ret_errno(ENOSYS)),
    ]
}

#[cfg(test)]
mod tests {
    use super::super::AUDIT_ARCH_AARCH64;
    use super::*;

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
}
