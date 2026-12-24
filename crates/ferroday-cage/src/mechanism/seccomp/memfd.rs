//! The memfd filter: what keeps a command from executing a file it made in
//! memory, where the sandbox gives it no writable mount that runs one.

use super::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_ARM, AUDIT_ARCH_I386, AUDIT_ARCH_RISCV32, AUDIT_ARCH_RISCV64,
    AUDIT_ARCH_X86_64, EACCES, Family, HOST, RET_ALLOW, RET_KILL_PROCESS, X32_SYSCALL_BIT, bpf,
    branch, call, ret_errno, stmt,
};
use crate::mechanism::plan::{LaunchPlan, SockFilter};

/// `memfd_create` on x86_64, and through the x32 ABI with [`X32_SYSCALL_BIT`]
/// set.
const X86_64_MEMFD_CREATE: u32 = 319;
/// `memfd_create` on 32-bit x86.
const I386_MEMFD_CREATE: u32 = 356;
/// `memfd_create` on 32-bit arm, under the EABI.
const ARM_MEMFD_CREATE: u32 = 385;
/// `memfd_create` in the generic syscall table aarch64 and RISC-V share.
const GENERIC_MEMFD_CREATE: u32 = 279;

/// `MFD_NOEXEC_SEAL`, which makes the file without an execute bit and seals it
/// so that none can be given it. A kernel before Linux 6.3 does not know the
/// flag, and answers it `EINVAL`.
const MFD_NOEXEC_SEAL: u32 = 0x8;

/// The memfd filter for an x86 kernel: x86_64, x32, and 32-bit x86.
///
/// ```text
///   [0]  A = arch
///   [1]  x86_64 or x32: to [4]
///   [2]  32-bit x86: to [8]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  A &= !__X32_SYSCALL_BIT        an x32 call reads as its 64-bit twin
///   [6]  memfd_create: to [11]
///   [7]  allow
///   [8]  A = nr
///   [9]  memfd_create: to [11]
///   [10] allow
///   [11] A = the low half of args[1]    the file's flags
///   [12] MFD_NOEXEC_SEAL among them: to [13], else to [14]
///   [13] allow
///   [14] return EACCES
/// ```
const X86_MEMFD_FILTER: [SockFilter; 15] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    branch(1, bpf::JMP_JEQ_K, AUDIT_ARCH_X86_64, 4, 2),
    branch(2, bpf::JMP_JEQ_K, AUDIT_ARCH_I386, 8, 3),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    stmt(bpf::ALU_AND_K, !X32_SYSCALL_BIT),
    call(6, X86_64_MEMFD_CREATE, 11),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    call(9, I386_MEMFD_CREATE, 11),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    branch(12, bpf::JMP_JSET_K, MFD_NOEXEC_SEAL, 13, 14),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EACCES)),
];

/// The memfd filter for a kernel of one 64-bit architecture and its 32-bit
/// compat layer, `wide` and `narrow`, each with its own number for the call.
///
/// ```text
///   [0]  A = arch
///   [1]  the 64-bit architecture: to [4]
///   [2]  the 32-bit one: to [7]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  memfd_create: to [10]
///   [6]  allow
///   [7]  A = nr
///   [8]  memfd_create: to [10]
///   [9]  allow
///   [10] A = the low half of args[1]    the file's flags
///   [11] MFD_NOEXEC_SEAL among them: to [12], else to [13]
///   [12] allow
///   [13] return EACCES
/// ```
const fn compat_memfd_filter(wide: (u32, u32), narrow: (u32, u32)) -> [SockFilter; 14] {
    [
        stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
        branch(1, bpf::JMP_JEQ_K, wide.0, 4, 2),
        branch(2, bpf::JMP_JEQ_K, narrow.0, 7, 3),
        stmt(bpf::RET_K, RET_KILL_PROCESS),
        stmt(bpf::LD_W_ABS, bpf::OFF_NR),
        call(5, wide.1, 10),
        stmt(bpf::RET_K, RET_ALLOW),
        stmt(bpf::LD_W_ABS, bpf::OFF_NR),
        call(8, narrow.1, 10),
        stmt(bpf::RET_K, RET_ALLOW),
        stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
        branch(11, bpf::JMP_JSET_K, MFD_NOEXEC_SEAL, 12, 13),
        stmt(bpf::RET_K, RET_ALLOW),
        stmt(bpf::RET_K, ret_errno(EACCES)),
    ]
}

/// The memfd filter for an arm kernel: aarch64, and 32-bit arm natively or
/// through an arm64 kernel's compat layer.
const ARM_MEMFD_FILTER: [SockFilter; 14] = compat_memfd_filter(
    (AUDIT_ARCH_AARCH64, GENERIC_MEMFD_CREATE),
    (AUDIT_ARCH_ARM, ARM_MEMFD_CREATE),
);

/// The memfd filter for a RISC-V kernel: 64-bit, and 32-bit through its compat
/// layer, both on the generic syscall table.
const RISCV_MEMFD_FILTER: [SockFilter; 14] = compat_memfd_filter(
    (AUDIT_ARCH_RISCV64, GENERIC_MEMFD_CREATE),
    (AUDIT_ARCH_RISCV32, GENERIC_MEMFD_CREATE),
);

/// The memfd filter for `family`.
pub(super) const fn memfd_program_for(family: Family) -> &'static [SockFilter] {
    match family {
        Family::X86 => &X86_MEMFD_FILTER,
        Family::Arm => &ARM_MEMFD_FILTER,
        Family::RiscV => &RISCV_MEMFD_FILTER,
    }
}

/// The filter a launch carries where the sandbox lets no writable mount run a
/// program: it refuses `memfd_create` without `MFD_NOEXEC_SEAL`.
///
/// A memfd is a file on a mount of the kernel's own, which no flag of the
/// sandbox's mounts reaches and which runs what it holds. The kernel's
/// `vm.memfd_noexec` closes it, for a whole PID namespace, and only the host's
/// root may set it. The filter refuses what a setting of 2 does, with the same
/// `EACCES`, and a call that names neither flag too, which that setting seals
/// instead: a filter cannot change a call.
///
/// The seal keeps the file from `execve`, and not from being mapped executable.
///
/// Only the low 32 bits of the flags are read, which is all the kernel reads.
/// Every entry point a kernel of the build's family presents is checked, as the
/// [`NetworkFilter`](super::NetworkFilter) checks them, and a syscall under any
/// other audit architecture kills the process. Everything else is allowed.
pub(crate) const MEMFD_FILTER: &[SockFilter] = memfd_program_for(HOST);

/// One call the memfd filter refuses unless it is given a flag, and the errno
/// it answers with.
///
/// A fourth shape beside [`MountRefusal`](super::mount::MountRefusal), which
/// states the flags a call may be given rather than the one it must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MemfdRefusal {
    /// The syscall's name in the kernel's syscall table.
    pub(crate) syscall: &'static str,
    /// The argument that holds the flags, by its position from 0.
    pub(crate) argument: u8,
    /// The flag the call runs with, and is refused without.
    pub(crate) required: u32,
    /// The errno the call is answered with.
    pub(crate) errno: u16,
}

/// What [`MEMFD_FILTER`] refuses, the same at every entry point of every
/// family. Everything else it allows.
///
/// The provenance record reports these, and the unit tests hold every family's
/// program to them.
pub(crate) const MEMFD_FILTER_REFUSALS: &[MemfdRefusal] = &[MemfdRefusal {
    syscall: "memfd_create",
    argument: 1,
    required: MFD_NOEXEC_SEAL,
    errno: EACCES,
}];

/// Whether a launch of `plan` installs [`MEMFD_FILTER`]: where the sandbox lets
/// no writable mount run a program.
///
/// Read from the plan alone, so the launch and the provenance record cannot
/// disagree, and a further command run in a sandbox carries the plan's answer.
///
/// It allocates nothing, and the command stage asks it after the fork.
pub(crate) fn installs_memfd_filter(plan: &LaunchPlan) -> bool {
    plan.noexec_writable
}
