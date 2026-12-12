//! The mount filter: what keeps a command in the mount namespace it was given,
//! as it was given it.

use super::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_ARM, AUDIT_ARCH_I386, AUDIT_ARCH_RISCV32, AUDIT_ARCH_RISCV64,
    AUDIT_ARCH_X86_64, ENOSYS, EPERM, Family, HOST, RET_ALLOW, RET_KILL_PROCESS, X32_SYSCALL_BIT,
    bpf, ret_errno, stmt,
};
use crate::mechanism::plan::{LaunchPlan, SockFilter};

/// The calls that change a mount namespace, create one, or enter one, under the
/// numbers every architecture shares, as each syscall added since Linux 5.1
/// has. The older ones are [`MountCalls`].
const OPEN_TREE: u32 = 428;
const MOVE_MOUNT: u32 = 429;
const FSMOUNT: u32 = 432;
const CLONE3: u32 = 435;
const MOUNT_SETATTR: u32 = 442;
const OPEN_TREE_ATTR: u32 = 467;

/// The calls that change a mount namespace, create one, or enter one, by the
/// numbers one syscall table gives those it numbers for itself.
struct MountCalls {
    /// `mount`.
    mount: u32,
    /// `umount2`.
    umount2: u32,
    /// `pivot_root`.
    pivot_root: u32,
    /// `clone`.
    clone: u32,
    /// `unshare`.
    unshare: u32,
    /// `setns`.
    setns: u32,
}

/// The mount calls on x86_64, and through the x32 ABI with
/// [`X32_SYSCALL_BIT`] set.
const X86_64_MOUNT_CALLS: MountCalls = MountCalls {
    mount: 165,
    umount2: 166,
    pivot_root: 155,
    clone: 56,
    unshare: 272,
    setns: 308,
};
/// The mount calls on 32-bit x86.
const I386_MOUNT_CALLS: MountCalls = MountCalls {
    mount: 21,
    umount2: 52,
    pivot_root: 217,
    clone: 120,
    unshare: 310,
    setns: 346,
};
/// `umount` on 32-bit x86, the one entry point of any family that has the call
/// beside `umount2`.
const I386_UMOUNT: u32 = 22;
/// The mount calls on 32-bit arm, under the EABI.
const ARM_MOUNT_CALLS: MountCalls = MountCalls {
    mount: 21,
    umount2: 52,
    pivot_root: 218,
    clone: 120,
    unshare: 337,
    setns: 375,
};
/// The mount calls in the generic syscall table aarch64 and RISC-V share.
const GENERIC_MOUNT_CALLS: MountCalls = MountCalls {
    mount: 40,
    umount2: 39,
    pivot_root: 41,
    clone: 220,
    unshare: 97,
    setns: 268,
};

/// `CLONE_NEWNS`, the flag that creates or names a mount namespace.
const CLONE_NEWNS: u32 = 0x0002_0000;

/// The flag of every kind of namespace but a mount namespace:
/// `CLONE_NEWTIME`, `CLONE_NEWCGROUP`, `CLONE_NEWUTS`, `CLONE_NEWIPC`,
/// `CLONE_NEWUSER`, `CLONE_NEWPID` and `CLONE_NEWNET`.
const OTHER_NAMESPACES: u32 =
    0x80 | 0x0200_0000 | 0x0400_0000 | 0x0800_0000 | 0x1000_0000 | 0x2000_0000 | 0x4000_0000;

/// What `unshare` unshares that is no namespace: `CLONE_VM`, `CLONE_FS`,
/// `CLONE_FILES`, `CLONE_SIGHAND`, `CLONE_THREAD` and `CLONE_SYSVSEM`.
///
/// The flags the curated seccomp roster lets `unshare` run with, as
/// [`UNSHARE_PERMITTED`] is the mount filter's, and for the same reason.
pub(crate) const UNSHARE_NO_NAMESPACE: u32 = 0x100 | 0x200 | 0x400 | 0x800 | 0x1_0000 | 0x4_0000;

/// The flags `unshare` runs with: [`OTHER_NAMESPACES`] and
/// [`UNSHARE_NO_NAMESPACE`].
///
/// These rather than the ones it is refused with, since a kernel gives the call
/// a new way to create a mount namespace by giving it a new flag, as it did with
/// `UNSHARE_EMPTY_MNTNS`.
const UNSHARE_PERMITTED: u32 = OTHER_NAMESPACES | UNSHARE_NO_NAMESPACE;

/// One conditional jump standing at `at`: to `holds` when the test holds, and to
/// `fails` when it does not, each the position of an instruction further on.
///
/// Positions rather than the distances [`jump`](super::jump) takes, so each is
/// the number the program's listing gives it. One that is not further on, or
/// too far for the instruction to reach, fails the build.
const fn branch(at: usize, code: u16, k: u32, holds: usize, fails: usize) -> SockFilter {
    const fn distance(at: usize, to: usize) -> u8 {
        assert!(to > at && to - at - 1 <= u8::MAX as usize);
        (to - at - 1) as u8
    }
    super::jump(code, k, distance(at, holds), distance(at, fails))
}

/// A test, standing at `at`, for the syscall `nr`: to `then` where it is the
/// call, and on to the next instruction where it is not.
const fn call(at: usize, nr: u32, then: usize) -> SockFilter {
    branch(at, bpf::JMP_JEQ_K, nr, then, at + 1)
}

/// The mount filter for an x86 kernel: x86_64, x32, and 32-bit x86.
///
/// ```text
///   [0]  A = arch
///   [1]  x86_64 or x32: to [4]
///   [2]  32-bit x86: to [13]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  A &= !__X32_SYSCALL_BIT        an x32 call reads as its 64-bit twin
///   [6]  mount: to [38]
///   [7]  umount2: to [38]
///   [8]  pivot_root: to [38]
///   [9]  clone: to [28]
///   [10] unshare: to [30]
///   [11] setns: to [34]
///   [12] to [21]
///   [13] A = nr
///   [14] mount: to [38]
///   [15] umount: to [38]
///   [16] umount2: to [38]
///   [17] pivot_root: to [38]
///   [18] clone: to [28]
///   [19] unshare: to [30]
///   [20] setns: to [34]
///   [21] open_tree: to [38]             the numbers both tables share
///   [22] move_mount: to [38]
///   [23] fsmount: to [38]
///   [24] mount_setattr: to [38]
///   [25] open_tree_attr: to [38]
///   [26] clone3: to [39]
///   [27] allow
///   [28] A = the low half of args[0]    clone's flags
///   [29] CLONE_NEWNS among them: to [38], else to [37]
///   [30] A = the low half of args[0]    unshare's flags
///   [31] any but those permitted among them: to [38]
///   [32] A = the high half of args[0]
///   [33] 0: to [37], else to [38]
///   [34] A = the low half of args[1]    setns's namespace types
///   [35] 0, any type: to [38]
///   [36] any but those permitted among them: to [38], else to [37]
///   [37] allow
///   [38] return EPERM
///   [39] return ENOSYS
/// ```
const X86_MOUNT_FILTER: [SockFilter; 40] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    branch(1, bpf::JMP_JEQ_K, AUDIT_ARCH_X86_64, 4, 2),
    branch(2, bpf::JMP_JEQ_K, AUDIT_ARCH_I386, 13, 3),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    stmt(bpf::ALU_AND_K, !X32_SYSCALL_BIT),
    call(6, X86_64_MOUNT_CALLS.mount, 38),
    call(7, X86_64_MOUNT_CALLS.umount2, 38),
    call(8, X86_64_MOUNT_CALLS.pivot_root, 38),
    call(9, X86_64_MOUNT_CALLS.clone, 28),
    call(10, X86_64_MOUNT_CALLS.unshare, 30),
    call(11, X86_64_MOUNT_CALLS.setns, 34),
    stmt(bpf::JMP_JA, 8),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    call(14, I386_MOUNT_CALLS.mount, 38),
    call(15, I386_UMOUNT, 38),
    call(16, I386_MOUNT_CALLS.umount2, 38),
    call(17, I386_MOUNT_CALLS.pivot_root, 38),
    call(18, I386_MOUNT_CALLS.clone, 28),
    call(19, I386_MOUNT_CALLS.unshare, 30),
    call(20, I386_MOUNT_CALLS.setns, 34),
    call(21, OPEN_TREE, 38),
    call(22, MOVE_MOUNT, 38),
    call(23, FSMOUNT, 38),
    call(24, MOUNT_SETATTR, 38),
    call(25, OPEN_TREE_ATTR, 38),
    call(26, CLONE3, 39),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    branch(29, bpf::JMP_JSET_K, CLONE_NEWNS, 38, 37),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    branch(31, bpf::JMP_JSET_K, !UNSHARE_PERMITTED, 38, 32),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_HIGH),
    branch(33, bpf::JMP_JEQ_K, 0, 37, 38),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    branch(35, bpf::JMP_JEQ_K, 0, 38, 36),
    branch(36, bpf::JMP_JSET_K, !OTHER_NAMESPACES, 38, 37),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EPERM)),
    stmt(bpf::RET_K, ret_errno(ENOSYS)),
];

/// The mount filter for an arm kernel: aarch64, and 32-bit arm natively or
/// through an arm64 kernel's compat layer.
///
/// ```text
///   [0]  A = arch
///   [1]  aarch64: to [4]
///   [2]  32-bit arm: to [12]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  mount: to [36]
///   [6]  umount2: to [36]
///   [7]  pivot_root: to [36]
///   [8]  clone: to [26]
///   [9]  unshare: to [28]
///   [10] setns: to [32]
///   [11] to [19]
///   [12] A = nr
///   [13] mount: to [36]
///   [14] umount2: to [36]
///   [15] pivot_root: to [36]
///   [16] clone: to [26]
///   [17] unshare: to [28]
///   [18] setns: to [32]
///   [19] open_tree: to [36]             the numbers both tables share
///   [20] move_mount: to [36]
///   [21] fsmount: to [36]
///   [22] mount_setattr: to [36]
///   [23] open_tree_attr: to [36]
///   [24] clone3: to [37]
///   [25] allow
///   [26] A = the low half of args[0]    clone's flags
///   [27] CLONE_NEWNS among them: to [36], else to [35]
///   [28] A = the low half of args[0]    unshare's flags
///   [29] any but those permitted among them: to [36]
///   [30] A = the high half of args[0]
///   [31] 0: to [35], else to [36]
///   [32] A = the low half of args[1]    setns's namespace types
///   [33] 0, any type: to [36]
///   [34] any but those permitted among them: to [36], else to [35]
///   [35] allow
///   [36] return EPERM
///   [37] return ENOSYS
/// ```
const ARM_MOUNT_FILTER: [SockFilter; 38] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    branch(1, bpf::JMP_JEQ_K, AUDIT_ARCH_AARCH64, 4, 2),
    branch(2, bpf::JMP_JEQ_K, AUDIT_ARCH_ARM, 12, 3),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    call(5, GENERIC_MOUNT_CALLS.mount, 36),
    call(6, GENERIC_MOUNT_CALLS.umount2, 36),
    call(7, GENERIC_MOUNT_CALLS.pivot_root, 36),
    call(8, GENERIC_MOUNT_CALLS.clone, 26),
    call(9, GENERIC_MOUNT_CALLS.unshare, 28),
    call(10, GENERIC_MOUNT_CALLS.setns, 32),
    stmt(bpf::JMP_JA, 7),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    call(13, ARM_MOUNT_CALLS.mount, 36),
    call(14, ARM_MOUNT_CALLS.umount2, 36),
    call(15, ARM_MOUNT_CALLS.pivot_root, 36),
    call(16, ARM_MOUNT_CALLS.clone, 26),
    call(17, ARM_MOUNT_CALLS.unshare, 28),
    call(18, ARM_MOUNT_CALLS.setns, 32),
    call(19, OPEN_TREE, 36),
    call(20, MOVE_MOUNT, 36),
    call(21, FSMOUNT, 36),
    call(22, MOUNT_SETATTR, 36),
    call(23, OPEN_TREE_ATTR, 36),
    call(24, CLONE3, 37),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    branch(27, bpf::JMP_JSET_K, CLONE_NEWNS, 36, 35),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    branch(29, bpf::JMP_JSET_K, !UNSHARE_PERMITTED, 36, 30),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_HIGH),
    branch(31, bpf::JMP_JEQ_K, 0, 35, 36),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    branch(33, bpf::JMP_JEQ_K, 0, 36, 34),
    branch(34, bpf::JMP_JSET_K, !OTHER_NAMESPACES, 36, 35),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EPERM)),
    stmt(bpf::RET_K, ret_errno(ENOSYS)),
];

/// The mount filter for a RISC-V kernel: 64-bit, and 32-bit through its compat
/// layer, both on the generic syscall table.
///
/// ```text
///   [0]  A = arch
///   [1]  64-bit: to [4]
///   [2]  32-bit: to [4]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  mount: to [28]
///   [6]  umount2: to [28]
///   [7]  pivot_root: to [28]
///   [8]  clone: to [18]
///   [9]  unshare: to [20]
///   [10] setns: to [24]
///   [11] open_tree: to [28]
///   [12] move_mount: to [28]
///   [13] fsmount: to [28]
///   [14] mount_setattr: to [28]
///   [15] open_tree_attr: to [28]
///   [16] clone3: to [29]
///   [17] allow
///   [18] A = the low half of args[0]    clone's flags
///   [19] CLONE_NEWNS among them: to [28], else to [27]
///   [20] A = the low half of args[0]    unshare's flags
///   [21] any but those permitted among them: to [28]
///   [22] A = the high half of args[0]
///   [23] 0: to [27], else to [28]
///   [24] A = the low half of args[1]    setns's namespace types
///   [25] 0, any type: to [28]
///   [26] any but those permitted among them: to [28], else to [27]
///   [27] allow
///   [28] return EPERM
///   [29] return ENOSYS
/// ```
const RISCV_MOUNT_FILTER: [SockFilter; 30] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    branch(1, bpf::JMP_JEQ_K, AUDIT_ARCH_RISCV64, 4, 2),
    branch(2, bpf::JMP_JEQ_K, AUDIT_ARCH_RISCV32, 4, 3),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    call(5, GENERIC_MOUNT_CALLS.mount, 28),
    call(6, GENERIC_MOUNT_CALLS.umount2, 28),
    call(7, GENERIC_MOUNT_CALLS.pivot_root, 28),
    call(8, GENERIC_MOUNT_CALLS.clone, 18),
    call(9, GENERIC_MOUNT_CALLS.unshare, 20),
    call(10, GENERIC_MOUNT_CALLS.setns, 24),
    call(11, OPEN_TREE, 28),
    call(12, MOVE_MOUNT, 28),
    call(13, FSMOUNT, 28),
    call(14, MOUNT_SETATTR, 28),
    call(15, OPEN_TREE_ATTR, 28),
    call(16, CLONE3, 29),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    branch(19, bpf::JMP_JSET_K, CLONE_NEWNS, 28, 27),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    branch(21, bpf::JMP_JSET_K, !UNSHARE_PERMITTED, 28, 22),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_HIGH),
    branch(23, bpf::JMP_JEQ_K, 0, 27, 28),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    branch(25, bpf::JMP_JEQ_K, 0, 28, 26),
    branch(26, bpf::JMP_JSET_K, !OTHER_NAMESPACES, 28, 27),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EPERM)),
    stmt(bpf::RET_K, ret_errno(ENOSYS)),
];

/// The mount filter for `family`.
pub(super) const fn mount_program_for(family: Family) -> &'static [SockFilter] {
    match family {
        Family::X86 => &X86_MOUNT_FILTER,
        Family::Arm => &ARM_MOUNT_FILTER,
        Family::RiscV => &RISCV_MOUNT_FILTER,
    }
}

/// The filter a launch carries where its profile rests on a name in a tree the
/// command can write: it keeps the command in the mount namespace it was given,
/// as it was given it.
///
/// The kernel refuses renaming or removing an entry that is a mount point, with
/// `EBUSY`, and asks that of the mount namespace of the caller alone. The locks
/// the nested user namespace puts on the sandbox's mounts keep what they cover
/// covered wherever the command goes, and say nothing of the name they stand
/// at. A command that holds a descriptor of the directory and leaves the
/// namespace renames the entry, and whatever reads the tree by name afterwards
/// reads what the command puts in its place: the host's own tools, and the next
/// sandbox over the tree, whose own mounts then land on that.
///
/// Every way out is refused, with `EPERM`:
///
/// - **Changing the namespace's mounts**: `mount`, `umount`, `umount2`,
///   `pivot_root`, `move_mount`, `open_tree`, `open_tree_attr`, `fsmount` and
///   `mount_setattr`. A command that puts a root of its own in place of the
///   sandbox's, with `pivot_root`, or with `move_mount` beneath it where the
///   kernel moves a mount there, detaches the sandbox's whole tree, since the
///   lock moves to the new root.
/// - **A mount namespace of its own**: `clone` and `unshare` with
///   `CLONE_NEWNS`, which begins with a copy of these mounts that the calls
///   above would change, and on the kernels that have them
///   `OPEN_TREE_NAMESPACE`, `FSMOUNT_NAMESPACE` and `UNSHARE_EMPTY_MNTNS`, each
///   of which begins with none of them. `unshare` runs with the flags
///   [`UNSHARE_PERMITTED`] names alone.
/// - **Another's mount namespace**: `setns` with `CLONE_NEWNS`, or with no type,
///   which takes a namespace of any.
///
/// `clone3` takes its flags in memory, where a filter cannot read them, and is
/// answered `ENOSYS`, so that the C library falls back to `clone`. A user
/// namespace, and one of every other kind, is created and entered as without
/// the filter.
///
/// A Landlock filesystem right closes part of this: the kernel refuses a
/// process under one changing its mounts. It does not refuse it a mount
/// namespace that begins empty, so the filter is installed with or without one.
///
/// Only the low 32 bits of `clone`'s flags and `setns`'s type are read, which
/// is all the kernel reads of either. `unshare` is refused with any bit above
/// them. Every entry point a kernel of the build's family presents is checked,
/// as the [`NetworkFilter`](super::NetworkFilter) checks them, and a syscall
/// under any other audit architecture kills the process. Everything else is
/// allowed.
pub(crate) const MOUNT_FILTER: &[SockFilter] = mount_program_for(HOST);

/// One call the mount filter refuses: the call, the flags it runs with where the
/// refusal depends on them, and the errno it answers with.
///
/// A third shape beside [`Refusal`](super::Refusal), which states the values a
/// call is refused at, and [`ProcessRefusal`](super::ProcessRefusal), since what
/// decides these is the bits of a flags argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MountRefusal {
    /// The syscall's name in the kernel's syscall table.
    pub(crate) syscall: &'static str,
    /// The flags the call runs with, or `None` where it never runs.
    pub(crate) permitted: Option<PermittedFlags>,
    /// The errno the call is answered with.
    pub(crate) errno: u16,
}

/// The flags a call runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PermittedFlags {
    /// The argument that holds the flags, by its position from 0.
    pub(crate) argument: u8,
    /// Every flag the call may be given. With any other it is refused.
    pub(crate) flags: u32,
    /// Whether the call runs given none at all.
    pub(crate) none: bool,
}

/// A refusal of `syscall`, whatever it is asked.
const fn refused(syscall: &'static str) -> MountRefusal {
    MountRefusal {
        syscall,
        permitted: None,
        errno: EPERM,
    }
}

/// A refusal of `syscall` unless the flags in its argument `argument` are among
/// `flags`, and are some, unless `none`.
const fn refused_but(syscall: &'static str, argument: u8, flags: u32, none: bool) -> MountRefusal {
    MountRefusal {
        syscall,
        permitted: Some(PermittedFlags {
            argument,
            flags,
            none,
        }),
        errno: EPERM,
    }
}

/// What [`MOUNT_FILTER`] refuses on `family`, each refusal applying at every
/// entry point that has the call. Everything else it allows.
pub(super) const fn mount_refusals_for(family: Family) -> &'static [MountRefusal] {
    /// The refusals of every family.
    const EVERY: [MountRefusal; 12] = [
        refused("mount"),
        refused("umount2"),
        refused("pivot_root"),
        refused("move_mount"),
        refused("open_tree"),
        refused("open_tree_attr"),
        refused("fsmount"),
        refused("mount_setattr"),
        refused_but("clone", 0, !CLONE_NEWNS, true),
        refused_but("unshare", 0, UNSHARE_PERMITTED, true),
        refused_but("setns", 1, OTHER_NAMESPACES, false),
        MountRefusal {
            syscall: "clone3",
            permitted: None,
            errno: ENOSYS,
        },
    ];
    /// Those, and the call only 32-bit x86 has.
    const X86: [MountRefusal; 13] = {
        let mut refusals = [refused("umount"); 13];
        let mut each = 0;
        while each < EVERY.len() {
            refusals[each] = EVERY[each];
            each += 1;
        }
        refusals
    };
    match family {
        Family::X86 => &X86,
        Family::Arm | Family::RiscV => &EVERY,
    }
}

/// What [`MOUNT_FILTER`] refuses, as [`mount_refusals_for`] states it for the
/// build's family.
///
/// The provenance record reports these. The unit tests hold every family's
/// program to its own: each refusal is made, and nothing else is.
pub(crate) const MOUNT_FILTER_REFUSALS: &[MountRefusal] = mount_refusals_for(HOST);

/// Whether a launch of `plan` installs [`MOUNT_FILTER`]: where its profile rests
/// on a name in a tree the command can write, as the build settles it, and the
/// caller left the filter on.
///
/// Read from the plan alone, so the launch and the provenance record cannot
/// disagree. A further command run in a sandbox carries the plan's answer, though
/// its own plan holds none of the mounts it was settled from.
///
/// It allocates nothing, and the command stage asks it after the fork.
pub(crate) fn installs_mount_filter(plan: &LaunchPlan) -> bool {
    plan.mount_filter
}
