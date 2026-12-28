//! The seccomp filters the launch installs, and the classic-BPF vocabulary
//! they are written in.
//!
//! Six kinds of program reach the kernel through [`install`]: a caller's
//! hardening policy, compiled at build time by the `hardening` layer; the
//! [`NetworkFilter`], which a launch carries wherever its sandbox has a network
//! namespace of its own or its command is held to Landlock's network rights;
//! [`PROCESS_FILTER`], which a launch carries where the Landlock signal scope
//! holds a command sharing the PID namespace of processes outside the sandbox;
//! [`MOUNT_FILTER`], which a launch carries where its profile rests on a name in
//! a tree the command can write, or lets no writable mount run a program;
//! [`MEMFD_FILTER`], which a launch carries under the second of those; and
//! [`KEYRING_FILTER`], which a launch carries where it cannot give the sandbox a
//! session keyring of its own. This module states the last five outright, the
//! mount filter and the memfd filter in a module each, and the prologues a
//! compiled policy carries ahead of seccompiler's program in another. The
//! opcodes, the `seccomp_data` offsets, the audit architectures, the answers,
//! and the [`stmt`] and [`jump`] that build an instruction from them are the
//! one vocabulary all of it is written in. They are named here rather than
//! taken from a binding, so the crate's raw BPF is self-contained and
//! reviewable.

mod memfd;
mod mount;
#[cfg(feature = "hardening")]
mod prologue;

#[cfg(any(feature = "hardening", test))]
pub(crate) use super::postfork::seccomp::eval;
pub(crate) use super::postfork::seccomp::install;
#[cfg(feature = "hardening")]
pub(crate) use super::postfork::seccomp::{hands_over, install_listening};
pub(crate) use memfd::{MEMFD_FILTER, MEMFD_FILTER_REFUSALS, installs_memfd_filter};
#[cfg(feature = "hardening")]
pub(crate) use mount::UNSHARE_NO_NAMESPACE;
pub(crate) use mount::{MOUNT_FILTER, MOUNT_FILTER_REFUSALS, installs_mount_filter};
#[cfg(feature = "hardening")]
pub(crate) use prologue::{errno_prologue, x32_deny_prologue};

use rustix::thread::UnshareFlags;

use super::plan::{LaunchPlan, SockFilter};
use super::postfork::seccomp::install_in_probe;
#[cfg(feature = "hardening")]
use super::postfork::seccomp::{LISTENER_HELD, install_listening_in_probe};
use super::sys;
#[cfg(feature = "hardening")]
use crate::host::SeccompListenerBlocker;

/// Classic-BPF opcodes and `seccomp_data` field offsets.
pub(crate) mod bpf {
    /// `BPF_LD | BPF_W | BPF_ABS`: load a 32-bit word from a fixed offset in
    /// `seccomp_data` into the accumulator.
    pub(crate) const LD_W_ABS: u16 = 0x20;
    /// `BPF_ALU | BPF_AND | BPF_K`: keep only the accumulator's bits that `k`
    /// also has.
    pub(crate) const ALU_AND_K: u16 = 0x54;
    /// `BPF_JMP | BPF_JEQ | BPF_K`: branch on the accumulator equalling `k`.
    pub(crate) const JMP_JEQ_K: u16 = 0x15;
    /// `BPF_JMP | BPF_JSET | BPF_K`: branch on the accumulator sharing any bit
    /// with `k`.
    pub(crate) const JMP_JSET_K: u16 = 0x45;
    /// `BPF_JMP | BPF_JA`: jump forward `k` instructions unconditionally. A form
    /// of the network filter puts `ja 0`, which goes on to the next
    /// instruction, in place of a test it leaves out.
    pub(crate) const JMP_JA: u16 = 0x05;
    /// `BPF_RET | BPF_K`: return `k` as the seccomp action.
    pub(crate) const RET_K: u16 = 0x06;
    /// `BPF_RET | BPF_A`: return the accumulator as the seccomp action.
    #[cfg(any(feature = "hardening", test))]
    pub(crate) const RET_A: u16 = 0x16;

    /// The rest of the instructions the kernel's seccomp verifier accepts,
    /// which no program of the crate's own emits and a caller's precompiled
    /// one may: the evaluator interprets them. `K` takes the operand from the
    /// instruction, `X` from the index register.
    #[cfg(any(feature = "hardening", test))]
    pub(crate) mod more {
        /// `BPF_LD | BPF_W | BPF_LEN`: the accumulator takes the length of
        /// `seccomp_data`, 64.
        pub(crate) const LD_W_LEN: u16 = 0x80;
        /// `BPF_LDX | BPF_W | BPF_LEN`: the index register takes it.
        pub(crate) const LDX_W_LEN: u16 = 0x81;
        /// `BPF_LD | BPF_IMM`: the accumulator takes `k`.
        pub(crate) const LD_IMM: u16 = 0x00;
        /// `BPF_LDX | BPF_IMM`: the index register takes `k`.
        pub(crate) const LDX_IMM: u16 = 0x01;
        /// `BPF_LD | BPF_MEM`: the accumulator takes scratch word `k`.
        pub(crate) const LD_MEM: u16 = 0x60;
        /// `BPF_LDX | BPF_MEM`: the index register takes scratch word `k`.
        pub(crate) const LDX_MEM: u16 = 0x61;
        /// `BPF_ST`: scratch word `k` takes the accumulator.
        pub(crate) const ST: u16 = 0x02;
        /// `BPF_STX`: scratch word `k` takes the index register.
        pub(crate) const STX: u16 = 0x03;
        /// `BPF_MISC | BPF_TAX`: the index register takes the accumulator.
        pub(crate) const TAX: u16 = 0x07;
        /// `BPF_MISC | BPF_TXA`: the accumulator takes the index register.
        pub(crate) const TXA: u16 = 0x87;
        /// `BPF_ALU | BPF_NEG`: the accumulator is negated.
        pub(crate) const ALU_NEG: u16 = 0x84;
        /// `BPF_ALU`, the class of the arithmetic instructions, each of which
        /// is `ALU | op | source`.
        pub(crate) const ALU: u16 = 0x04;
        /// `BPF_JMP`, the class of the jumps, each `JMP | test | source`.
        pub(crate) const JMP: u16 = 0x05;
        /// `BPF_X`: the operand is the index register rather than `k`.
        pub(crate) const X: u16 = 0x08;
        /// The arithmetic operations the verifier accepts, by their `op`
        /// field: add, subtract, multiply, divide, or, and, shift left, shift
        /// right, exclusive or. `BPF_MOD` is not among them.
        pub(crate) const ADD: u16 = 0x00;
        /// `BPF_SUB`.
        pub(crate) const SUB: u16 = 0x10;
        /// `BPF_MUL`.
        pub(crate) const MUL: u16 = 0x20;
        /// `BPF_DIV`.
        pub(crate) const DIV: u16 = 0x30;
        /// `BPF_OR`.
        pub(crate) const OR: u16 = 0x40;
        /// `BPF_AND`.
        pub(crate) const AND: u16 = 0x50;
        /// `BPF_LSH`.
        pub(crate) const LSH: u16 = 0x60;
        /// `BPF_RSH`.
        pub(crate) const RSH: u16 = 0x70;
        /// `BPF_XOR`.
        pub(crate) const XOR: u16 = 0xa0;
        /// The jump tests, by their `op` field: equal, greater, greater or
        /// equal, any bit in common.
        pub(crate) const JEQ: u16 = 0x10;
        /// `BPF_JGT`.
        pub(crate) const JGT: u16 = 0x20;
        /// `BPF_JGE`.
        pub(crate) const JGE: u16 = 0x30;
        /// `BPF_JSET`.
        pub(crate) const JSET: u16 = 0x40;
    }

    /// Byte offset of `seccomp_data.nr`, the syscall number.
    pub(crate) const OFF_NR: u32 = 0;
    /// Byte offset of `seccomp_data.arch`, the audit architecture of the
    /// syscall.
    pub(crate) const OFF_ARCH: u32 = 4;
    /// Byte offset of the low 32 bits of `seccomp_data.args[0]`.
    ///
    /// The argument is a 64-bit field in the kernel's byte order, which is the
    /// build's, so its low half leads on a little-endian target and trails on
    /// a big-endian one.
    pub(crate) const OFF_ARG0_LOW: u32 = if cfg!(target_endian = "little") {
        16
    } else {
        20
    };
    /// Byte offset of the high 32 bits of `seccomp_data.args[0]`, the half
    /// [`OFF_ARG0_LOW`] is not.
    pub(crate) const OFF_ARG0_HIGH: u32 = if cfg!(target_endian = "little") {
        20
    } else {
        16
    };
    /// Byte offset of the low 32 bits of `seccomp_data.args[2]`, two 64-bit
    /// arguments on from [`OFF_ARG0_LOW`].
    pub(crate) const OFF_ARG2_LOW: u32 = OFF_ARG0_LOW + 16;
    /// Byte offset of the low 32 bits of `seccomp_data.args[1]`, one 64-bit
    /// argument on from [`OFF_ARG0_LOW`].
    pub(crate) const OFF_ARG1_LOW: u32 = OFF_ARG0_LOW + 8;
}

/// `AUDIT_ARCH_X86_64`: a 64-bit x86 syscall, and an x32 one, which shares
/// the 64-bit audit architecture and is told apart only by
/// [`X32_SYSCALL_BIT`].
pub(crate) const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
/// `AUDIT_ARCH_I386`: a 32-bit x86 syscall, whether a 32-bit process made it
/// or a 64-bit one made it through `int 0x80`.
pub(crate) const AUDIT_ARCH_I386: u32 = 0x4000_0003;
/// `AUDIT_ARCH_AARCH64`.
pub(crate) const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
/// `AUDIT_ARCH_ARM`: a 32-bit arm syscall, native or through an arm64
/// kernel's compat layer.
pub(crate) const AUDIT_ARCH_ARM: u32 = 0x4000_0028;
/// `AUDIT_ARCH_RISCV64`.
pub(crate) const AUDIT_ARCH_RISCV64: u32 = 0xC000_00F3;
/// `AUDIT_ARCH_RISCV32`: a 32-bit RISC-V syscall, through a 64-bit kernel's
/// compat layer.
pub(crate) const AUDIT_ARCH_RISCV32: u32 = 0x4000_00F3;

/// `__X32_SYSCALL_BIT`: set on every syscall number issued through x86_64's
/// x32 ABI.
///
/// Adding it to a syscall number gives the x32 alias of the same call, under
/// the 64-bit audit architecture, which is how an x32 caller slips past a
/// filter that names only the 64-bit numbers. No architecture's own syscall
/// table reaches it.
pub(crate) const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// `SECCOMP_RET_ALLOW`: let the syscall run.
pub(crate) const RET_ALLOW: u32 = 0x7FFF_0000;
/// `SECCOMP_RET_KILL_PROCESS`: kill the whole process, as by `SIGSYS`.
pub(crate) const RET_KILL_PROCESS: u32 = 0x8000_0000;
/// `SECCOMP_RET_USER_NOTIF`: hold the syscall and notify the filter's
/// listener, whose answer the syscall returns.
#[cfg(feature = "hardening")]
pub(crate) const RET_USER_NOTIF: u32 = 0x7FC0_0000;
/// `SECCOMP_RET_LOG`: let the syscall run, and log it.
#[cfg(feature = "hardening")]
pub(crate) const RET_LOG: u32 = 0x7FFC_0000;
/// `SECCOMP_RET_ERRNO`, the action an errno answer carries in its high half.
pub(crate) const RET_ERRNO: u32 = 0x0005_0000;
/// `SECCOMP_RET_ACTION_FULL`: the bits of a return value that name its action.
#[cfg(feature = "hardening")]
pub(crate) const RET_ACTION_FULL: u32 = 0xFFFF_0000;
/// `SECCOMP_RET_DATA`: the bits of a return value that carry its data, an
/// errno answer's errno.
#[cfg(feature = "hardening")]
pub(crate) const RET_DATA: u32 = 0x0000_FFFF;

/// `SECCOMP_RET_ERRNO` with `errno` as its data: fail the syscall with that
/// errno without running it.
///
/// The hardening layer encodes a policy's actions through seccompiler's own
/// conversion instead, which covers actions no filter here returns. This
/// encoding is the launch's own filters', which cannot depend on seccompiler:
/// that ships only with the `hardening` feature.
pub(crate) const fn ret_errno(errno: u16) -> u32 {
    RET_ERRNO | errno as u32
}

/// `ENOSYS`, the error a kernel answers a syscall it does not implement with.
///
/// The generic number, which every architecture this crate builds for shares.
/// A filter answers with it where the caller should read a refusal as
/// absence.
pub(crate) const ENOSYS: u16 = 38;

/// `EAFNOSUPPORT`, the error `socket` answers for an address family the
/// kernel does not offer. The generic number, as [`ENOSYS`] is.
pub(crate) const EAFNOSUPPORT: u16 = 97;

/// `EPERM`, the error the kernel answers a caller lacking a permission a call
/// needs, and the one a seccomp policy refuses a call with by default. The
/// generic number, as [`ENOSYS`] is.
pub(crate) const EPERM: u16 = 1;

/// `EACCES`, the error `memfd_create` answers where `vm.memfd_noexec` refuses an
/// executable file. The generic number, as [`ENOSYS`] is.
pub(crate) const EACCES: u16 = 13;

/// `EPROTONOSUPPORT`, the error `socket` answers for a protocol the kernel
/// does not offer in a family. The generic number, as [`ENOSYS`] is.
pub(crate) const EPROTONOSUPPORT: u16 = 93;

/// `ENOPROTOOPT`, the error `setsockopt` answers for an option the kernel does
/// not offer at a level. The generic number, as [`ENOSYS`] is.
pub(crate) const ENOPROTOOPT: u16 = 92;

/// `ENOTTY`, the error `ioctl` answers for a request the descriptor's device
/// does not offer. The generic number, as [`ENOSYS`] is.
pub(crate) const ENOTTY: u16 = 25;

/// `AF_INET`.
const AF_INET: u32 = 2;
/// `AF_INET6`.
const AF_INET6: u32 = 10;
/// `AF_VSOCK`, the vsock address family.
const AF_VSOCK: u32 = 40;
/// `AF_SMC`, the address family of Shared Memory Communications sockets.
const AF_SMC: u32 = 43;
/// `IPPROTO_SMC` (Linux 6.11): an SMC socket created in `AF_INET` or
/// `AF_INET6`.
const IPPROTO_SMC: u32 = 256;
/// `IPPROTO_MPTCP` (Linux 5.6): a Multipath TCP socket.
const IPPROTO_MPTCP: u32 = 262;
/// `SYS_SOCKET`, the call number under which `socketcall` creates a socket.
const SYS_SOCKET: u32 = 1;
/// `SYS_SETSOCKOPT`, the call number under which `socketcall` sets a socket's
/// option.
const SYS_SETSOCKOPT: u32 = 14;
/// `SOL_TCP`, the level of a TCP socket's options: `IPPROTO_TCP`.
const SOL_TCP: u32 = 6;
/// `TCP_ULP`, the option that attaches an upper-layer protocol to a TCP socket
/// by its name.
const TCP_ULP: u32 = 31;
/// `io_uring_setup`, under the number every architecture shares, as each
/// syscall added since Linux 5.1 does.
const IO_URING_SETUP: u32 = 425;
/// `socket` on x86_64, and through the x32 ABI with [`X32_SYSCALL_BIT`] set.
const X86_64_SOCKET: u32 = 41;
/// `socketpair` on x86_64, and through the x32 ABI with [`X32_SYSCALL_BIT`]
/// set.
const X86_64_SOCKETPAIR: u32 = 53;
/// `setsockopt` on x86_64, which the 64-bit ABI alone calls by this number.
const X86_64_SETSOCKOPT: u32 = 54;
/// `setsockopt` through the x32 ABI, a number of x32's own, with
/// [`X32_SYSCALL_BIT`] set.
const X32_SETSOCKOPT: u32 = X32_SYSCALL_BIT | 541;
/// `socket` on 32-bit x86: the direct call Linux 4.3 added beside
/// `socketcall`.
const I386_SOCKET: u32 = 359;
/// `socketpair` on 32-bit x86, a direct call of the same release.
const I386_SOCKETPAIR: u32 = 360;
/// `setsockopt` on 32-bit x86, a direct call of the same release.
const I386_SETSOCKOPT: u32 = 366;
/// `socketcall` on 32-bit x86: one entry point for every socket call, its
/// arguments passed by pointer.
const I386_SOCKETCALL: u32 = 102;
/// `socket` on 32-bit arm, under the EABI.
const ARM_SOCKET: u32 = 281;
/// `socketpair` on 32-bit arm, under the EABI.
const ARM_SOCKETPAIR: u32 = 288;
/// `setsockopt` on 32-bit arm, under the EABI.
const ARM_SETSOCKOPT: u32 = 294;
/// `socket` in the generic syscall table aarch64 and RISC-V share.
const GENERIC_SOCKET: u32 = 198;
/// `socketpair` in the generic syscall table.
const GENERIC_SOCKETPAIR: u32 = 199;
/// `setsockopt` in the generic syscall table.
const GENERIC_SETSOCKOPT: u32 = 208;
/// `ioctl` on x86_64, which the 64-bit ABI alone calls by this number.
const X86_64_IOCTL: u32 = 16;
/// `ioctl` through the x32 ABI, a number of x32's own, with
/// [`X32_SYSCALL_BIT`] set.
const X32_IOCTL: u32 = X32_SYSCALL_BIT | 514;
/// `ioctl` on 32-bit x86.
const I386_IOCTL: u32 = 54;
/// `ioctl` on 32-bit arm, under the EABI.
const ARM_IOCTL: u32 = 54;
/// `ioctl` in the generic syscall table.
const GENERIC_IOCTL: u32 = 29;
/// `VHOST_VSOCK_SET_GUEST_CID`, the request that gives a vhost-vsock device
/// the context id its guest is addressed by: `_IOW(0xAF, 0x60, __u64)`, in the
/// request encoding x86, arm and RISC-V share.
const VHOST_VSOCK_SET_GUEST_CID: u32 = 0x4008_AF60;
/// `VHOST_VSOCK_SET_RUNNING`, the request that starts and stops a vhost-vsock
/// device's queues: `_IOW(0xAF, 0x61, int)`.
const VHOST_VSOCK_SET_RUNNING: u32 = 0x4004_AF61;

/// The three key-management calls, by the numbers one syscall table gives
/// them.
struct KeyCalls {
    /// `add_key`.
    add_key: u32,
    /// `request_key`.
    request_key: u32,
    /// `keyctl`.
    keyctl: u32,
}

/// The key calls on x86_64, and through the x32 ABI with [`X32_SYSCALL_BIT`]
/// set.
const X86_64_KEY_CALLS: KeyCalls = KeyCalls {
    add_key: 248,
    request_key: 249,
    keyctl: 250,
};
/// The key calls on 32-bit x86.
const I386_KEY_CALLS: KeyCalls = KeyCalls {
    add_key: 286,
    request_key: 287,
    keyctl: 288,
};
/// The key calls on 32-bit arm, under the EABI.
const ARM_KEY_CALLS: KeyCalls = KeyCalls {
    add_key: 309,
    request_key: 310,
    keyctl: 311,
};
/// The key calls in the generic syscall table aarch64 and RISC-V share.
const GENERIC_KEY_CALLS: KeyCalls = KeyCalls {
    add_key: 217,
    request_key: 218,
    keyctl: 219,
};

/// One instruction that takes no branch.
pub(super) const fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// One conditional jump: forward `jt` instructions when the test holds, `jf`
/// when it does not, each counted from the instruction after this one.
pub(super) const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// One conditional jump standing at `at`: to `holds` when the test holds, and to
/// `fails` when it does not, each the position of an instruction further on.
///
/// Positions rather than the distances [`jump`] takes, so each is
/// the number the program's listing gives it. One that is not further on, or
/// too far for the instruction to reach, fails the build.
const fn branch(at: usize, code: u16, k: u32, holds: usize, fails: usize) -> SockFilter {
    const fn distance(at: usize, to: usize) -> u8 {
        assert!(to > at && to - at - 1 <= u8::MAX as usize);
        (to - at - 1) as u8
    }
    jump(code, k, distance(at, holds), distance(at, fails))
}

/// A test, standing at `at`, for the syscall `nr`: to `then` where it is the
/// call, and on to the next instruction where it is not.
const fn call(at: usize, nr: u32, then: usize) -> SockFilter {
    branch(at, bpf::JMP_JEQ_K, nr, then, at + 1)
}

/// The network filter for an x86 kernel, x86_64, x32 and 32-bit x86, with
/// every test any of its forms makes; [`Forms::of`] leaves out the tests a form
/// does not make.
///
/// `setsockopt` and `ioctl` are tested before the x32 bit is masked off, since
/// x32 calls each by a number of its own, and the 64-bit ABI's number through
/// x32 reaches nothing.
///
/// ```text
///   [0]  A = arch
///   [1]  x86_64 or x32: to [4]
///   [2]  32-bit x86: to [14]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  setsockopt: to [36]            the network rights'
///   [6]  x32's setsockopt: to [36]      the network rights'
///   [7]  ioctl: to [41]                 a namespace's
///   [8]  x32's ioctl: to [41]           a namespace's
///   [9]  A &= !__X32_SYSCALL_BIT        an x32 call reads as its 64-bit twin
///   [10] socket: to [26]
///   [11] socketpair: to [26]
///   [12] io_uring_setup: to [48]
///   [13] allow
///   [14] A = nr
///   [15] socket: to [26]
///   [16] socketpair: to [26]
///   [17] setsockopt: to [36]            the network rights'
///   [18] ioctl: to [41]                 a namespace's
///   [19] socketcall: to [22]
///   [20] io_uring_setup: to [48]
///   [21] allow
///   [22] A = the low half of args[0]    socketcall's call number
///   [23] SYS_SOCKET: to [45]
///   [24] SYS_SETSOCKOPT: to [47]        the network rights'
///   [25] allow
///   [26] A = the low half of args[0]    the address family
///   [27] AF_VSOCK: to [45]              a namespace's
///   [28] AF_SMC: to [45]                the network rights'
///   [29] AF_INET: to [32]               the network rights'
///   [30] AF_INET6: to [32]              the network rights'
///   [31] allow
///   [32] A = the low half of args[2]    the protocol
///   [33] IPPROTO_MPTCP: to [46]
///   [34] IPPROTO_SMC: to [46]
///   [35] allow
///   [36] A = the low half of args[1]    setsockopt's level
///   [37] SOL_TCP: to [38], else to [40]
///   [38] A = the low half of args[2]    setsockopt's option
///   [39] TCP_ULP: to [47]
///   [40] allow
///   [41] A = the low half of args[1]    ioctl's request
///   [42] VHOST_VSOCK_SET_GUEST_CID: to [49]
///   [43] VHOST_VSOCK_SET_RUNNING: to [49]
///   [44] allow
///   [45] return EAFNOSUPPORT
///   [46] return EPROTONOSUPPORT
///   [47] return ENOPROTOOPT
///   [48] return ENOSYS
///   [49] return ENOTTY
/// ```
const X86_NETWORK_FILTER: [SockFilter; 50] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_X86_64, 2, 0),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_I386, 11, 0),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, X86_64_SETSOCKOPT, 30, 0),
    jump(bpf::JMP_JEQ_K, X32_SETSOCKOPT, 29, 0),
    jump(bpf::JMP_JEQ_K, X86_64_IOCTL, 33, 0),
    jump(bpf::JMP_JEQ_K, X32_IOCTL, 32, 0),
    stmt(bpf::ALU_AND_K, !X32_SYSCALL_BIT),
    jump(bpf::JMP_JEQ_K, X86_64_SOCKET, 15, 0),
    jump(bpf::JMP_JEQ_K, X86_64_SOCKETPAIR, 14, 0),
    jump(bpf::JMP_JEQ_K, IO_URING_SETUP, 35, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, I386_SOCKET, 10, 0),
    jump(bpf::JMP_JEQ_K, I386_SOCKETPAIR, 9, 0),
    jump(bpf::JMP_JEQ_K, I386_SETSOCKOPT, 18, 0),
    jump(bpf::JMP_JEQ_K, I386_IOCTL, 22, 0),
    jump(bpf::JMP_JEQ_K, I386_SOCKETCALL, 2, 0),
    jump(bpf::JMP_JEQ_K, IO_URING_SETUP, 27, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, SYS_SOCKET, 21, 0),
    jump(bpf::JMP_JEQ_K, SYS_SETSOCKOPT, 22, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, AF_VSOCK, 17, 0),
    jump(bpf::JMP_JEQ_K, AF_SMC, 16, 0),
    jump(bpf::JMP_JEQ_K, AF_INET, 2, 0),
    jump(bpf::JMP_JEQ_K, AF_INET6, 1, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG2_LOW),
    jump(bpf::JMP_JEQ_K, IPPROTO_MPTCP, 12, 0),
    jump(bpf::JMP_JEQ_K, IPPROTO_SMC, 11, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    jump(bpf::JMP_JEQ_K, SOL_TCP, 0, 2),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG2_LOW),
    jump(bpf::JMP_JEQ_K, TCP_ULP, 7, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    jump(bpf::JMP_JEQ_K, VHOST_VSOCK_SET_GUEST_CID, 6, 0),
    jump(bpf::JMP_JEQ_K, VHOST_VSOCK_SET_RUNNING, 5, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EAFNOSUPPORT)),
    stmt(bpf::RET_K, ret_errno(EPROTONOSUPPORT)),
    stmt(bpf::RET_K, ret_errno(ENOPROTOOPT)),
    stmt(bpf::RET_K, ret_errno(ENOSYS)),
    stmt(bpf::RET_K, ret_errno(ENOTTY)),
];

/// The network filter for an arm kernel, aarch64 and 32-bit arm natively or
/// through an arm64 kernel's compat layer, with every test any of its forms
/// makes.
///
/// 32-bit arm's `socketcall` belongs to the OABI. An arm kernel built with
/// OABI compatibility offers no seccomp filters at all, and an arm64 kernel's
/// compat layer is EABI only, so no kernel this filter can be installed on
/// reaches it.
///
/// ```text
///   [0]  A = arch
///   [1]  aarch64: to [4]
///   [2]  32-bit arm: to [11]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  socket: to [18]
///   [6]  socketpair: to [18]
///   [7]  setsockopt: to [28]            the network rights'
///   [8]  ioctl: to [33]                 a namespace's
///   [9]  io_uring_setup: to [40]
///   [10] allow
///   [11] A = nr
///   [12] socket: to [18]
///   [13] socketpair: to [18]
///   [14] setsockopt: to [28]            the network rights'
///   [15] ioctl: to [33]                 a namespace's
///   [16] io_uring_setup: to [40]
///   [17] allow
///   [18] A = the low half of args[0]    the address family
///   [19] AF_VSOCK: to [37]              a namespace's
///   [20] AF_SMC: to [37]                the network rights'
///   [21] AF_INET: to [24]               the network rights'
///   [22] AF_INET6: to [24]              the network rights'
///   [23] allow
///   [24] A = the low half of args[2]    the protocol
///   [25] IPPROTO_MPTCP: to [38]
///   [26] IPPROTO_SMC: to [38]
///   [27] allow
///   [28] A = the low half of args[1]    setsockopt's level
///   [29] SOL_TCP: to [30], else to [32]
///   [30] A = the low half of args[2]    setsockopt's option
///   [31] TCP_ULP: to [39]
///   [32] allow
///   [33] A = the low half of args[1]    ioctl's request
///   [34] VHOST_VSOCK_SET_GUEST_CID: to [41]
///   [35] VHOST_VSOCK_SET_RUNNING: to [41]
///   [36] allow
///   [37] return EAFNOSUPPORT
///   [38] return EPROTONOSUPPORT
///   [39] return ENOPROTOOPT
///   [40] return ENOSYS
///   [41] return ENOTTY
/// ```
const ARM_NETWORK_FILTER: [SockFilter; 42] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_AARCH64, 2, 0),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_ARM, 8, 0),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, GENERIC_SOCKET, 12, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_SOCKETPAIR, 11, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_SETSOCKOPT, 20, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_IOCTL, 24, 0),
    jump(bpf::JMP_JEQ_K, IO_URING_SETUP, 30, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, ARM_SOCKET, 5, 0),
    jump(bpf::JMP_JEQ_K, ARM_SOCKETPAIR, 4, 0),
    jump(bpf::JMP_JEQ_K, ARM_SETSOCKOPT, 13, 0),
    jump(bpf::JMP_JEQ_K, ARM_IOCTL, 17, 0),
    jump(bpf::JMP_JEQ_K, IO_URING_SETUP, 23, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, AF_VSOCK, 17, 0),
    jump(bpf::JMP_JEQ_K, AF_SMC, 16, 0),
    jump(bpf::JMP_JEQ_K, AF_INET, 2, 0),
    jump(bpf::JMP_JEQ_K, AF_INET6, 1, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG2_LOW),
    jump(bpf::JMP_JEQ_K, IPPROTO_MPTCP, 12, 0),
    jump(bpf::JMP_JEQ_K, IPPROTO_SMC, 11, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    jump(bpf::JMP_JEQ_K, SOL_TCP, 0, 2),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG2_LOW),
    jump(bpf::JMP_JEQ_K, TCP_ULP, 7, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    jump(bpf::JMP_JEQ_K, VHOST_VSOCK_SET_GUEST_CID, 6, 0),
    jump(bpf::JMP_JEQ_K, VHOST_VSOCK_SET_RUNNING, 5, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EAFNOSUPPORT)),
    stmt(bpf::RET_K, ret_errno(EPROTONOSUPPORT)),
    stmt(bpf::RET_K, ret_errno(ENOPROTOOPT)),
    stmt(bpf::RET_K, ret_errno(ENOSYS)),
    stmt(bpf::RET_K, ret_errno(ENOTTY)),
];

/// The network filter for a RISC-V kernel, 64-bit and 32-bit through its
/// compat layer, both on the generic syscall table, with every test any of its
/// forms makes.
///
/// ```text
///   [0]  A = arch
///   [1]  64-bit: to [4]
///   [2]  32-bit: to [4]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  socket: to [11]
///   [6]  socketpair: to [11]
///   [7]  setsockopt: to [21]            the network rights'
///   [8]  ioctl: to [26]                 a namespace's
///   [9]  io_uring_setup: to [33]
///   [10] allow
///   [11] A = the low half of args[0]    the address family
///   [12] AF_VSOCK: to [30]              a namespace's
///   [13] AF_SMC: to [30]                the network rights'
///   [14] AF_INET: to [17]               the network rights'
///   [15] AF_INET6: to [17]              the network rights'
///   [16] allow
///   [17] A = the low half of args[2]    the protocol
///   [18] IPPROTO_MPTCP: to [31]
///   [19] IPPROTO_SMC: to [31]
///   [20] allow
///   [21] A = the low half of args[1]    setsockopt's level
///   [22] SOL_TCP: to [23], else to [25]
///   [23] A = the low half of args[2]    setsockopt's option
///   [24] TCP_ULP: to [32]
///   [25] allow
///   [26] A = the low half of args[1]    ioctl's request
///   [27] VHOST_VSOCK_SET_GUEST_CID: to [34]
///   [28] VHOST_VSOCK_SET_RUNNING: to [34]
///   [29] allow
///   [30] return EAFNOSUPPORT
///   [31] return EPROTONOSUPPORT
///   [32] return ENOPROTOOPT
///   [33] return ENOSYS
///   [34] return ENOTTY
/// ```
const RISCV_NETWORK_FILTER: [SockFilter; 35] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_RISCV64, 2, 0),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_RISCV32, 1, 0),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, GENERIC_SOCKET, 5, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_SOCKETPAIR, 4, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_SETSOCKOPT, 13, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_IOCTL, 17, 0),
    jump(bpf::JMP_JEQ_K, IO_URING_SETUP, 23, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, AF_VSOCK, 17, 0),
    jump(bpf::JMP_JEQ_K, AF_SMC, 16, 0),
    jump(bpf::JMP_JEQ_K, AF_INET, 2, 0),
    jump(bpf::JMP_JEQ_K, AF_INET6, 1, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG2_LOW),
    jump(bpf::JMP_JEQ_K, IPPROTO_MPTCP, 12, 0),
    jump(bpf::JMP_JEQ_K, IPPROTO_SMC, 11, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    jump(bpf::JMP_JEQ_K, SOL_TCP, 0, 2),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG2_LOW),
    jump(bpf::JMP_JEQ_K, TCP_ULP, 7, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    jump(bpf::JMP_JEQ_K, VHOST_VSOCK_SET_GUEST_CID, 6, 0),
    jump(bpf::JMP_JEQ_K, VHOST_VSOCK_SET_RUNNING, 5, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EAFNOSUPPORT)),
    stmt(bpf::RET_K, ret_errno(EPROTONOSUPPORT)),
    stmt(bpf::RET_K, ret_errno(ENOPROTOOPT)),
    stmt(bpf::RET_K, ret_errno(ENOSYS)),
    stmt(bpf::RET_K, ret_errno(ENOTTY)),
];

/// A family's network filter in each form a launch installs it in.
///
/// Each family's program is written once, with every test any form makes. A
/// form leaves a test out by putting `ja 0`, a jump to the next instruction, in
/// its place, so the test's refusal is never reached and every offset around
/// it stays as written. What is left behind the jump is unreachable, which the
/// kernel's verifier allows.
struct Forms<const N: usize> {
    /// Under a network namespace of the sandbox's own alone.
    namespace: [SockFilter; N],
    /// Under Landlock's network rights alone.
    rights: [SockFilter; N],
    /// Under both.
    both: [SockFilter; N],
}

impl<const N: usize> Forms<N> {
    /// The forms of `program`, whose instructions at the positions `namespace`
    /// lists test for a refusal only a namespace needs, and at the positions
    /// `rights` lists for one only the network rights need.
    const fn of(program: [SockFilter; N], namespace: &[usize], rights: &[usize]) -> Forms<N> {
        Forms {
            namespace: without(program, rights),
            rights: without(program, namespace),
            both: program,
        }
    }

    /// The form `filter` names.
    ///
    /// A static program, which the command stage takes after the fork.
    fn get(&'static self, filter: NetworkFilter) -> &'static [SockFilter] {
        match filter {
            NetworkFilter::Namespace => &self.namespace,
            NetworkFilter::Rights => &self.rights,
            NetworkFilter::NamespaceAndRights => &self.both,
        }
    }
}

/// `program` with the instruction at each of `tests` replaced by `ja 0`.
const fn without<const N: usize>(mut program: [SockFilter; N], tests: &[usize]) -> [SockFilter; N] {
    let mut each = 0;
    while each < tests.len() {
        program[tests[each]] = stmt(bpf::JMP_JA, 0);
        each += 1;
    }
    program
}

/// [`X86_NETWORK_FILTER`]'s forms: the tests at 7, 8, 18 and 27 are a
/// namespace's, and those at 5, 6, 17, 24 and 28 through 30 the network
/// rights'.
static X86_NETWORK_FILTERS: Forms<50> = Forms::of(
    X86_NETWORK_FILTER,
    &[7, 8, 18, 27],
    &[5, 6, 17, 24, 28, 29, 30],
);
/// [`ARM_NETWORK_FILTER`]'s forms: the tests at 8, 15 and 19 are a
/// namespace's, and those at 7, 14 and 20 through 22 the network rights'.
static ARM_NETWORK_FILTERS: Forms<42> =
    Forms::of(ARM_NETWORK_FILTER, &[8, 15, 19], &[7, 14, 20, 21, 22]);
/// [`RISCV_NETWORK_FILTER`]'s forms: the tests at 8 and 12 are a namespace's,
/// and those at 7 and 13 through 15 the network rights'.
static RISCV_NETWORK_FILTERS: Forms<35> =
    Forms::of(RISCV_NETWORK_FILTER, &[8, 12], &[7, 13, 14, 15]);

/// The kernel families a build can run on, each with the syscall entry points
/// its kernel presents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    /// x86_64, x32, and 32-bit x86.
    X86,
    /// aarch64 and 32-bit arm.
    Arm,
    /// 64-bit and 32-bit RISC-V.
    RiscV,
}

/// The build's family.
///
/// Spelled with `cfg!` rather than `#[cfg]`, so every variant and every
/// family's program is compiled, and tested, on every host. The last arm is
/// riscv64: the mechanism's build guard refuses any target outside the five
/// architectures it states, and the other four are named above it.
const HOST: Family = if cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
    Family::X86
} else if cfg!(any(target_arch = "aarch64", target_arch = "arm")) {
    Family::Arm
} else {
    Family::RiscV
};

/// `filter` for `family`.
///
/// A static program, chosen without allocating, so the command stage takes
/// its filter through it after the fork.
fn network_program_for(family: Family, filter: NetworkFilter) -> &'static [SockFilter] {
    match family {
        Family::X86 => X86_NETWORK_FILTERS.get(filter),
        Family::Arm => ARM_NETWORK_FILTERS.get(filter),
        Family::RiscV => RISCV_NETWORK_FILTERS.get(filter),
    }
}

/// The filter a launch installs where a boundary of its network leaves routes
/// open, closing them: the network filter, in the form its boundaries call
/// for.
///
/// Two boundaries leave routes open. A network namespace governs the address
/// families that route through it, and the launch leaves the sandbox only its
/// loopback. Bluetooth and NFC route through none, and the kernel refuses a
/// socket of either in any namespace but the initial one, with the answer a
/// filter would give. Landlock's network rights govern TCP sockets alone. Three routes
/// pass by one or both, and `socketpair` is held to `socket`'s tests in each,
/// since it takes the same first three arguments: no pair of these families
/// connects anywhere, but creating one loads its family's module. The one
/// `socketpair` the filter lets by untested is 32-bit x86's through
/// `socketcall`, as stated below.
///
/// - **vsock**, past a namespace. An `AF_VSOCK` socket reaches the
///   hypervisor's host from a virtual machine guest, and the host's own
///   services wherever the host runs vsock loopback, from whichever network
///   namespace it was created in. `socket` with that family is answered
///   `EAFNOSUPPORT`, as a kernel built without vsock answers it, so a program
///   that probes for vsock reads it as absent. The host's vhost-vsock device,
///   where a bind of `/dev/vhost-vsock` brings it into view, reaches the same
///   services with no socket at all: a process that opens it plays a virtual
///   machine's driver, and the host's kernel carries the connections its queues
///   hold. `ioctl` with `VHOST_VSOCK_SET_GUEST_CID`, which gives the device the
///   address its guest is reached at, or `VHOST_VSOCK_SET_RUNNING`, which
///   starts its queues, is answered `ENOTTY`, as a device without the request
///   answers it, so no connection passes through the device. The other vhost
///   devices' requests, and the device's own that only set it up, carry on.
/// - **MPTCP and SMC**, past the network rights. A Multipath TCP socket,
///   `IPPROTO_MPTCP` in `AF_INET` or `AF_INET6`, and an SMC socket, `AF_SMC`
///   or `IPPROTO_SMC` in those two families, are not TCP sockets, so no right
///   governs their bind or connect, and each falls back to plain TCP with a
///   peer that does not speak it: every TCP service is theirs to reach. An
///   MPTCP or an `IPPROTO_SMC` socket is answered `EPROTONOSUPPORT`, as a
///   kernel without the protocol answers it, and an `AF_SMC` one
///   `EAFNOSUPPORT`, as one without the family does. A program that asks for
///   MPTCP where it can have it goes on with TCP. On a kernel that carries
///   SMC's TCP upper-layer protocol, from about Linux 5.17 until its removal in
///   early 2026, `setsockopt` at `SOL_TCP` with `TCP_ULP` naming `smc` turns a
///   TCP socket into an SMC one the rights then do not govern. The name is
///   passed by pointer, where a filter cannot read it, so attaching any
///   upper-layer protocol to a TCP socket is answered `ENOPROTOOPT`, as a
///   kernel without the option answers it. Kernel TLS, the `tls` protocol, is
///   refused with it, and a TLS library that asks for it does TLS itself.
/// - **Sockets out of a filter's sight**, past either, since a filter is what
///   closes the routes above. A ring creates sockets itself, so
///   `io_uring_setup` is answered `ENOSYS`, as a kernel built without io_uring
///   answers it. The other io_uring calls act on a ring that only
///   `io_uring_setup` creates, and no descriptor reaches the sandbox but those
///   the caller grants it. 32-bit x86 code creates sockets through
///   `socketcall`, which passes the family and the protocol by pointer, where
///   a filter cannot read them, and a 64-bit process reaches the call through
///   `int 0x80`. Its socket creation is answered `EAFNOSUPPORT` whatever the
///   family, and under the network rights its `setsockopt` `ENOPROTOOPT`
///   whatever the option, since it passes the level and the option by pointer
///   too. That is the answer `socket` gives for a family the kernel does
///   not offer, which a program probing for an optional facility reads as the
///   facility being absent: `useradd` opens the kernel's audit socket this
///   way, and on this answer goes on without auditing where another would
///   abort it. A 32-bit glibc program creates every socket through
///   `socketcall`, so it creates none under the filter. musl tries the direct
///   call first and is unaffected, as is every 64-bit program. Its
///   `SYS_SOCKETPAIR` is not refused, though it hides the family in the same
///   way: 32-bit glibc makes every pair through it, so refusing it would take
///   the `AF_UNIX` pairs programs talk to their own children over. A pair
///   connects to nothing outside the process that made it, and of the families
///   the filter closes none makes one, so what stays open is the loading of
///   such a family's module. 32-bit arm's
///   `socketcall` is out of reach, as [`ARM_NETWORK_FILTER`] states, and no
///   other architecture has the call.
///
/// Only the low 32 bits of a family, a protocol, a level, an option or a
/// request are compared: `socket`, `socketpair` and `setsockopt` take `int`s,
/// and `ioctl` an `unsigned int` request, and the kernel discards the rest, so
/// a family with high bits set is still `AF_VSOCK` to the kernel, and is
/// refused.
///
/// Every entry point a kernel of the build's family presents is checked: the
/// 64-bit ABI, x32 under x86_64's audit architecture, and the 32-bit compat
/// layer. A syscall under any other audit architecture kills the process, as
/// the hardening layer's filters do. No such syscall reaches a kernel this
/// build runs on. Everything else is allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NetworkFilter {
    /// Under a network namespace of the sandbox's own: vsock, and the sockets
    /// out of a filter's sight.
    Namespace,
    /// Under Landlock's network rights: MPTCP, SMC, SMC's upper-layer
    /// protocol, and the sockets out of a filter's sight.
    Rights,
    /// Under both: every route the two forms above close.
    NamespaceAndRights,
}

impl NetworkFilter {
    /// The network filter a launch of `plan` installs, or `None` where it
    /// installs none: wherever its sandbox has a network namespace of its own,
    /// and wherever its command is held to Landlock's network rights, which a
    /// network grant does in a sandbox of any network and in a restriction.
    ///
    /// The launch asks this before it installs the filter, and the provenance
    /// record asks it before it reports the filter, so the two cannot disagree.
    /// It is read from the plan alone: a grant a kernel below Landlock ABI 4
    /// narrows away still has the network rights' form installed, whose
    /// refusals then send a program that asks for MPTCP to plain TCP.
    ///
    /// It allocates nothing, and the command stage asks it after the fork.
    pub(crate) fn of(plan: &LaunchPlan) -> Option<NetworkFilter> {
        let namespace = plan.unshare.contains(UnshareFlags::NEWNET);
        #[cfg(feature = "hardening")]
        let rights = plan.hardening.landlock_net_handled != 0;
        #[cfg(not(feature = "hardening"))]
        let rights = false;
        match (namespace, rights) {
            (true, false) => Some(NetworkFilter::Namespace),
            (false, true) => Some(NetworkFilter::Rights),
            (true, true) => Some(NetworkFilter::NamespaceAndRights),
            (false, false) => None,
        }
    }

    /// The filter's program, for the build's family.
    ///
    /// A static program, which the command stage installs after the fork.
    pub(crate) fn program(self) -> &'static [SockFilter] {
        network_program_for(HOST, self)
    }

    /// What the filter refuses, each refusal applying at every entry point of
    /// the build's family that has the call. Everything else it allows.
    ///
    /// The provenance record reports these. The unit tests hold every
    /// family's lists to its programs: each refusal is made, and nothing else
    /// is.
    pub(crate) fn refusals(self) -> &'static [Refusal] {
        network_refusals_for(HOST, self)
    }
}

/// One syscall a filter of this module refuses: the call, the values its
/// first three arguments hold where the refusal depends on them, and the errno
/// it answers in place of running the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The syscall's name in the kernel's syscall table, which is the same at
    /// every entry point that has the call, where its number is not.
    pub(crate) syscall: &'static str,
    /// The value the low 32 bits of the first argument hold where the call is
    /// refused, or `None` where the refusal does not depend on it.
    pub(crate) first_argument: Option<u32>,
    /// The value the low 32 bits of the second argument hold where the call is
    /// refused, or `None` where the refusal does not depend on it.
    pub(crate) second_argument: Option<u32>,
    /// The value the low 32 bits of the third argument hold where the call is
    /// refused, or `None` where the refusal does not depend on it.
    pub(crate) third_argument: Option<u32>,
    /// The errno the call is answered with.
    pub(crate) errno: u16,
}

/// `syscall`, `socket` or `socketpair`, creating a socket of `family`, which
/// the kernel answers as a family it does not offer.
const fn family_socket(syscall: &'static str, family: u32) -> Refusal {
    Refusal {
        syscall,
        first_argument: Some(family),
        second_argument: None,
        third_argument: None,
        errno: EAFNOSUPPORT,
    }
}
/// `syscall`, `socket` or `socketpair`, creating a socket of `protocol` in
/// `family`, one family a TCP socket is created in.
const fn protocol_socket(syscall: &'static str, family: u32, protocol: u32) -> Refusal {
    Refusal {
        syscall,
        first_argument: Some(family),
        second_argument: None,
        third_argument: Some(protocol),
        errno: EPROTONOSUPPORT,
    }
}
/// `socket` creating an `AF_VSOCK` socket.
const VSOCK_SOCKET: Refusal = family_socket("socket", AF_VSOCK);
/// `socketpair` creating `AF_VSOCK` sockets.
const VSOCK_SOCKETPAIR: Refusal = family_socket("socketpair", AF_VSOCK);
/// `ioctl` with `request`, one a vhost-vsock device needs to carry a
/// connection, which the kernel answers as a request the device does not
/// offer.
const fn vhost_vsock_ioctl(request: u32) -> Refusal {
    Refusal {
        syscall: "ioctl",
        first_argument: None,
        second_argument: Some(request),
        third_argument: None,
        errno: ENOTTY,
    }
}
/// `ioctl` giving a vhost-vsock device its guest's context id.
const VHOST_VSOCK_CID: Refusal = vhost_vsock_ioctl(VHOST_VSOCK_SET_GUEST_CID);
/// `ioctl` starting a vhost-vsock device's queues.
const VHOST_VSOCK_RUNNING: Refusal = vhost_vsock_ioctl(VHOST_VSOCK_SET_RUNNING);
/// What a namespace's form refuses of vsock: a socket, a pair, and a
/// vhost-vsock device's context id and start.
const VSOCK: [Refusal; 4] = [
    VSOCK_SOCKET,
    VSOCK_SOCKETPAIR,
    VHOST_VSOCK_CID,
    VHOST_VSOCK_RUNNING,
];
/// `socket` creating an `AF_SMC` socket.
const SMC_SOCKET: Refusal = family_socket("socket", AF_SMC);
/// `socketpair` creating `AF_SMC` sockets.
const SMC_SOCKETPAIR: Refusal = family_socket("socketpair", AF_SMC);
/// `socket` creating an MPTCP socket in `AF_INET`.
const MPTCP_INET_SOCKET: Refusal = protocol_socket("socket", AF_INET, IPPROTO_MPTCP);
/// `socket` creating an SMC socket in `AF_INET`.
const SMC_INET_SOCKET: Refusal = protocol_socket("socket", AF_INET, IPPROTO_SMC);
/// `socket` creating an MPTCP socket in `AF_INET6`.
const MPTCP_INET6_SOCKET: Refusal = protocol_socket("socket", AF_INET6, IPPROTO_MPTCP);
/// `socket` creating an SMC socket in `AF_INET6`.
const SMC_INET6_SOCKET: Refusal = protocol_socket("socket", AF_INET6, IPPROTO_SMC);
/// `socketpair` creating MPTCP sockets in `AF_INET`.
const MPTCP_INET_SOCKETPAIR: Refusal = protocol_socket("socketpair", AF_INET, IPPROTO_MPTCP);
/// `socketpair` creating SMC sockets in `AF_INET`.
const SMC_INET_SOCKETPAIR: Refusal = protocol_socket("socketpair", AF_INET, IPPROTO_SMC);
/// `socketpair` creating MPTCP sockets in `AF_INET6`.
const MPTCP_INET6_SOCKETPAIR: Refusal = protocol_socket("socketpair", AF_INET6, IPPROTO_MPTCP);
/// `socketpair` creating SMC sockets in `AF_INET6`.
const SMC_INET6_SOCKETPAIR: Refusal = protocol_socket("socketpair", AF_INET6, IPPROTO_SMC);
/// `setsockopt` attaching an upper-layer protocol to a TCP socket, which the
/// kernel answers as an option it does not offer.
const ULP_SETSOCKOPT: Refusal = Refusal {
    syscall: "setsockopt",
    first_argument: None,
    second_argument: Some(SOL_TCP),
    third_argument: Some(TCP_ULP),
    errno: ENOPROTOOPT,
};
/// `io_uring_setup`, whatever it is asked.
const RING_SETUP: Refusal = Refusal {
    syscall: "io_uring_setup",
    first_argument: None,
    second_argument: None,
    third_argument: None,
    errno: ENOSYS,
};
/// `socketcall` creating a socket of any family.
const SOCKETCALL_SOCKET: Refusal = Refusal {
    syscall: "socketcall",
    first_argument: Some(SYS_SOCKET),
    second_argument: None,
    third_argument: None,
    errno: EAFNOSUPPORT,
};
/// `socketcall` setting any option of any socket, the upper-layer protocol
/// among them.
const SOCKETCALL_SETSOCKOPT: Refusal = Refusal {
    syscall: "socketcall",
    first_argument: Some(SYS_SETSOCKOPT),
    second_argument: None,
    third_argument: None,
    errno: ENOPROTOOPT,
};

/// The socket creation the network rights' form refuses, `socket`'s and then
/// `socketpair`'s, each in the order its program tests for it.
const RIGHTS_SOCKETS: [Refusal; 10] = [
    SMC_SOCKET,
    MPTCP_INET_SOCKET,
    SMC_INET_SOCKET,
    MPTCP_INET6_SOCKET,
    SMC_INET6_SOCKET,
    SMC_SOCKETPAIR,
    MPTCP_INET_SOCKETPAIR,
    SMC_INET_SOCKETPAIR,
    MPTCP_INET6_SOCKETPAIR,
    SMC_INET6_SOCKETPAIR,
];

/// `first`, then `second`: two lists of refusals as one, which a static list
/// is built from.
const fn joined<const A: usize, const B: usize, const N: usize>(
    first: [Refusal; A],
    second: [Refusal; B],
) -> [Refusal; N] {
    assert!(A + B == N);
    let mut joined = [RING_SETUP; N];
    let mut each = 0;
    while each < A {
        joined[each] = first[each];
        each += 1;
    }
    while each < N {
        joined[each] = second[each - A];
        each += 1;
    }
    joined
}

/// What `family`'s form of `filter` refuses: the socket creation a form
/// refuses, in the order its program tests for it, `socket`'s before
/// `socketpair`'s, and a namespace's form's vhost-vsock requests after its
/// vsock sockets, then the upper-layer protocol at each entry point that sets
/// it, and then the sockets out of a filter's sight.
fn network_refusals_for(family: Family, filter: NetworkFilter) -> &'static [Refusal] {
    use NetworkFilter::{Namespace, NamespaceAndRights, Rights};
    /// What the network rights' form refuses on x86 beside the sockets: the
    /// upper-layer protocol, through `setsockopt` and through `socketcall`,
    /// and the sockets out of a filter's sight.
    const X86_RIGHTS_REST: [Refusal; 4] = [
        ULP_SETSOCKOPT,
        SOCKETCALL_SETSOCKOPT,
        RING_SETUP,
        SOCKETCALL_SOCKET,
    ];
    /// What the network rights' form refuses on every other family beside the
    /// sockets.
    const RIGHTS_REST: [Refusal; 2] = [ULP_SETSOCKOPT, RING_SETUP];
    static X86_RIGHTS: [Refusal; 14] = joined(RIGHTS_SOCKETS, X86_RIGHTS_REST);
    static X86_NAMESPACE: [Refusal; 6] = joined(VSOCK, [RING_SETUP, SOCKETCALL_SOCKET]);
    static X86_BOTH: [Refusal; 18] = joined(VSOCK, X86_RIGHTS);
    static NAMESPACE: [Refusal; 5] = joined(VSOCK, [RING_SETUP]);
    static RIGHTS: [Refusal; 12] = joined(RIGHTS_SOCKETS, RIGHTS_REST);
    static BOTH: [Refusal; 16] = joined(VSOCK, RIGHTS);
    match (family, filter) {
        (Family::X86, Namespace) => &X86_NAMESPACE,
        (Family::X86, Rights) => &X86_RIGHTS,
        (Family::X86, NamespaceAndRights) => &X86_BOTH,
        (Family::Arm | Family::RiscV, Namespace) => &NAMESPACE,
        (Family::Arm | Family::RiscV, Rights) => &RIGHTS,
        (Family::Arm | Family::RiscV, NamespaceAndRights) => &BOTH,
    }
}

/// The keyring filter for an x86 kernel: x86_64, x32, and 32-bit x86.
///
/// ```text
///   [0]  A = arch
///   [1]  x86_64 or x32: to [4]
///   [2]  32-bit x86: to [10]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  A &= !__X32_SYSCALL_BIT        an x32 call reads as its 64-bit twin
///   [6]  add_key: to [15]
///   [7]  request_key: to [15]
///   [8]  keyctl: to [15]
///   [9]  allow
///   [10] A = nr
///   [11] add_key: to [15]
///   [12] request_key: to [15]
///   [13] keyctl: to [15]
///   [14] allow
///   [15] return ENOSYS
/// ```
const X86_KEYRING_FILTER: [SockFilter; 16] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_X86_64, 2, 0),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_I386, 7, 0),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    stmt(bpf::ALU_AND_K, !X32_SYSCALL_BIT),
    jump(bpf::JMP_JEQ_K, X86_64_KEY_CALLS.add_key, 8, 0),
    jump(bpf::JMP_JEQ_K, X86_64_KEY_CALLS.request_key, 7, 0),
    jump(bpf::JMP_JEQ_K, X86_64_KEY_CALLS.keyctl, 6, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, I386_KEY_CALLS.add_key, 3, 0),
    jump(bpf::JMP_JEQ_K, I386_KEY_CALLS.request_key, 2, 0),
    jump(bpf::JMP_JEQ_K, I386_KEY_CALLS.keyctl, 1, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(ENOSYS)),
];

/// The keyring filter for an arm kernel: aarch64, and 32-bit arm natively or
/// through an arm64 kernel's compat layer.
///
/// ```text
///   [0]  A = arch
///   [1]  aarch64: to [4]
///   [2]  32-bit arm: to [9]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  add_key: to [14]
///   [6]  request_key: to [14]
///   [7]  keyctl: to [14]
///   [8]  allow
///   [9]  A = nr
///   [10] add_key: to [14]
///   [11] request_key: to [14]
///   [12] keyctl: to [14]
///   [13] allow
///   [14] return ENOSYS
/// ```
const ARM_KEYRING_FILTER: [SockFilter; 15] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_AARCH64, 2, 0),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_ARM, 6, 0),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, GENERIC_KEY_CALLS.add_key, 8, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_KEY_CALLS.request_key, 7, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_KEY_CALLS.keyctl, 6, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, ARM_KEY_CALLS.add_key, 3, 0),
    jump(bpf::JMP_JEQ_K, ARM_KEY_CALLS.request_key, 2, 0),
    jump(bpf::JMP_JEQ_K, ARM_KEY_CALLS.keyctl, 1, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(ENOSYS)),
];

/// The keyring filter for a RISC-V kernel: 64-bit, and 32-bit through its
/// compat layer, both on the generic syscall table.
///
/// ```text
///   [0]  A = arch
///   [1]  64-bit: to [4]
///   [2]  32-bit: to [4]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  add_key: to [9]
///   [6]  request_key: to [9]
///   [7]  keyctl: to [9]
///   [8]  allow
///   [9]  return ENOSYS
/// ```
const RISCV_KEYRING_FILTER: [SockFilter; 10] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_RISCV64, 2, 0),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_RISCV32, 1, 0),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, GENERIC_KEY_CALLS.add_key, 3, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_KEY_CALLS.request_key, 2, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_KEY_CALLS.keyctl, 1, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(ENOSYS)),
];

/// The keyring filter for `family`.
const fn keyring_program_for(family: Family) -> &'static [SockFilter] {
    match family {
        Family::X86 => &X86_KEYRING_FILTER,
        Family::Arm => &ARM_KEYRING_FILTER,
        Family::RiscV => &RISCV_KEYRING_FILTER,
    }
}

/// The filter a launch carries where it cannot give the sandbox a session
/// keyring of its own: `add_key`, `request_key`, and `keyctl` answer `ENOSYS`.
///
/// A launch joins a fresh session keyring before it forks anything, which ends
/// the sandbox's possession of the keys the caller's session holds. Where the
/// join is refused, the caller's keyring stays, and with it the possession. This filter then keeps the keys out of the sandbox's reach: with
/// the three calls refused whole, no process of the sandbox reads, links,
/// searches, or adds a key through any operation, whichever operations a
/// policy the launch runs under allows. The launch stage's
/// `replace_session_keyring` says when it is installed and what it leaves.
///
/// `ENOSYS` is what a kernel built without key support answers, so a program
/// that probes for the keyring reads it as absent. Every entry point a kernel
/// of the build's family presents is checked, as the [`NetworkFilter`] checks
/// them, and a syscall under any other audit architecture kills the process.
/// Everything else is allowed.
///
/// The curated seccomp denylist refuses the same three calls, with `EPERM`,
/// where a caller asks for it. That is a policy of the `hardening` layer,
/// compiled for the host's architecture alone; this filter is the launch's
/// own, in every build, which is why it states the calls itself.
pub(crate) const KEYRING_FILTER: &[SockFilter] = keyring_program_for(HOST);

/// What [`KEYRING_FILTER`] refuses, at every entry point of every family.
///
/// Stated for the unit tests, which hold every family's program to it: each
/// refusal is made, and nothing else is. No provenance record reports it,
/// since whether a launch installs the filter is settled only by what the
/// kernel answers the launch's join.
#[cfg(test)]
const KEYRING_FILTER_REFUSALS: &[Refusal] = &[
    Refusal {
        syscall: "add_key",
        first_argument: None,
        second_argument: None,
        third_argument: None,
        errno: ENOSYS,
    },
    Refusal {
        syscall: "request_key",
        first_argument: None,
        second_argument: None,
        third_argument: None,
        errno: ENOSYS,
    },
    Refusal {
        syscall: "keyctl",
        first_argument: None,
        second_argument: None,
        third_argument: None,
        errno: ENOSYS,
    },
];

/// The calls that change a process's resource limits, scheduling, or I/O
/// priority, by the numbers one syscall table gives them.
struct ProcessCalls {
    /// `prlimit64`.
    prlimit64: u32,
    /// `sched_setaffinity`.
    sched_setaffinity: u32,
    /// `sched_setscheduler`.
    sched_setscheduler: u32,
    /// `sched_setparam`.
    sched_setparam: u32,
    /// `sched_setattr`.
    sched_setattr: u32,
    /// `setpriority`.
    setpriority: u32,
    /// `ioprio_set`.
    ioprio_set: u32,
}

/// The process calls on x86_64, and through the x32 ABI with
/// [`X32_SYSCALL_BIT`] set.
const X86_64_PROCESS_CALLS: ProcessCalls = ProcessCalls {
    prlimit64: 302,
    sched_setaffinity: 203,
    sched_setscheduler: 144,
    sched_setparam: 142,
    sched_setattr: 314,
    setpriority: 141,
    ioprio_set: 251,
};
/// The process calls on 32-bit x86.
const I386_PROCESS_CALLS: ProcessCalls = ProcessCalls {
    prlimit64: 340,
    sched_setaffinity: 241,
    sched_setscheduler: 156,
    sched_setparam: 154,
    sched_setattr: 351,
    setpriority: 97,
    ioprio_set: 289,
};
/// The process calls on 32-bit arm, under the EABI.
const ARM_PROCESS_CALLS: ProcessCalls = ProcessCalls {
    prlimit64: 369,
    sched_setaffinity: 241,
    sched_setscheduler: 156,
    sched_setparam: 154,
    sched_setattr: 380,
    setpriority: 97,
    ioprio_set: 314,
};
/// The process calls in the generic syscall table aarch64 and RISC-V share.
const GENERIC_PROCESS_CALLS: ProcessCalls = ProcessCalls {
    prlimit64: 261,
    sched_setaffinity: 122,
    sched_setscheduler: 119,
    sched_setparam: 118,
    sched_setattr: 274,
    setpriority: 140,
    ioprio_set: 30,
};

/// `PRIO_PROCESS`: `setpriority`'s first argument where its second names one
/// process.
const PRIO_PROCESS: u32 = 0;
/// `IOPRIO_WHO_PROCESS`: `ioprio_set`'s first argument where its second names
/// one process.
const IOPRIO_WHO_PROCESS: u32 = 1;

/// The process filter for an x86 kernel: x86_64, x32, and 32-bit x86.
///
/// ```text
///   [0]  A = arch
///   [1]  x86_64 or x32: to [4]
///   [2]  32-bit x86: to [14]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  A &= !__X32_SYSCALL_BIT        an x32 call reads as its 64-bit twin
///   [6]  prlimit64: to [23]
///   [7]  sched_setaffinity: to [23]
///   [8]  sched_setscheduler: to [23]
///   [9]  sched_setparam: to [23]
///   [10] sched_setattr: to [23]
///   [11] setpriority: to [25]
///   [12] ioprio_set: to [27]
///   [13] allow
///   [14] A = nr
///   [15] prlimit64: to [23]
///   [16] sched_setaffinity: to [23]
///   [17] sched_setscheduler: to [23]
///   [18] sched_setparam: to [23]
///   [19] sched_setattr: to [23]
///   [20] setpriority: to [25]
///   [21] ioprio_set: to [27]
///   [22] allow
///   [23] A = the low half of args[0]    the pid
///   [24] 0: to [31], else to [32]
///   [25] A = the low half of args[0]    setpriority's which
///   [26] PRIO_PROCESS: to [29], else to [32]
///   [27] A = the low half of args[0]    ioprio_set's which
///   [28] IOPRIO_WHO_PROCESS: to [29], else to [32]
///   [29] A = the low half of args[1]    who
///   [30] 0: to [31], else to [32]
///   [31] allow
///   [32] return EPERM
/// ```
const X86_PROCESS_FILTER: [SockFilter; 33] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_X86_64, 2, 0),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_I386, 11, 0),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    stmt(bpf::ALU_AND_K, !X32_SYSCALL_BIT),
    jump(bpf::JMP_JEQ_K, X86_64_PROCESS_CALLS.prlimit64, 16, 0),
    jump(
        bpf::JMP_JEQ_K,
        X86_64_PROCESS_CALLS.sched_setaffinity,
        15,
        0,
    ),
    jump(
        bpf::JMP_JEQ_K,
        X86_64_PROCESS_CALLS.sched_setscheduler,
        14,
        0,
    ),
    jump(bpf::JMP_JEQ_K, X86_64_PROCESS_CALLS.sched_setparam, 13, 0),
    jump(bpf::JMP_JEQ_K, X86_64_PROCESS_CALLS.sched_setattr, 12, 0),
    jump(bpf::JMP_JEQ_K, X86_64_PROCESS_CALLS.setpriority, 13, 0),
    jump(bpf::JMP_JEQ_K, X86_64_PROCESS_CALLS.ioprio_set, 14, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, I386_PROCESS_CALLS.prlimit64, 7, 0),
    jump(bpf::JMP_JEQ_K, I386_PROCESS_CALLS.sched_setaffinity, 6, 0),
    jump(bpf::JMP_JEQ_K, I386_PROCESS_CALLS.sched_setscheduler, 5, 0),
    jump(bpf::JMP_JEQ_K, I386_PROCESS_CALLS.sched_setparam, 4, 0),
    jump(bpf::JMP_JEQ_K, I386_PROCESS_CALLS.sched_setattr, 3, 0),
    jump(bpf::JMP_JEQ_K, I386_PROCESS_CALLS.setpriority, 4, 0),
    jump(bpf::JMP_JEQ_K, I386_PROCESS_CALLS.ioprio_set, 5, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, 0, 6, 7),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, PRIO_PROCESS, 2, 5),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, IOPRIO_WHO_PROCESS, 0, 3),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    jump(bpf::JMP_JEQ_K, 0, 0, 1),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EPERM)),
];

/// The process filter for an arm kernel: aarch64, and 32-bit arm natively or
/// through an arm64 kernel's compat layer.
///
/// ```text
///   [0]  A = arch
///   [1]  aarch64: to [4]
///   [2]  32-bit arm: to [13]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  prlimit64: to [22]
///   [6]  sched_setaffinity: to [22]
///   [7]  sched_setscheduler: to [22]
///   [8]  sched_setparam: to [22]
///   [9]  sched_setattr: to [22]
///   [10] setpriority: to [24]
///   [11] ioprio_set: to [26]
///   [12] allow
///   [13] A = nr
///   [14] prlimit64: to [22]
///   [15] sched_setaffinity: to [22]
///   [16] sched_setscheduler: to [22]
///   [17] sched_setparam: to [22]
///   [18] sched_setattr: to [22]
///   [19] setpriority: to [24]
///   [20] ioprio_set: to [26]
///   [21] allow
///   [22] A = the low half of args[0]    the pid
///   [23] 0: to [30], else to [31]
///   [24] A = the low half of args[0]    setpriority's which
///   [25] PRIO_PROCESS: to [28], else to [31]
///   [26] A = the low half of args[0]    ioprio_set's which
///   [27] IOPRIO_WHO_PROCESS: to [28], else to [31]
///   [28] A = the low half of args[1]    who
///   [29] 0: to [30], else to [31]
///   [30] allow
///   [31] return EPERM
/// ```
const ARM_PROCESS_FILTER: [SockFilter; 32] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_AARCH64, 2, 0),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_ARM, 10, 0),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.prlimit64, 16, 0),
    jump(
        bpf::JMP_JEQ_K,
        GENERIC_PROCESS_CALLS.sched_setaffinity,
        15,
        0,
    ),
    jump(
        bpf::JMP_JEQ_K,
        GENERIC_PROCESS_CALLS.sched_setscheduler,
        14,
        0,
    ),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.sched_setparam, 13, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.sched_setattr, 12, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.setpriority, 13, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.ioprio_set, 14, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, ARM_PROCESS_CALLS.prlimit64, 7, 0),
    jump(bpf::JMP_JEQ_K, ARM_PROCESS_CALLS.sched_setaffinity, 6, 0),
    jump(bpf::JMP_JEQ_K, ARM_PROCESS_CALLS.sched_setscheduler, 5, 0),
    jump(bpf::JMP_JEQ_K, ARM_PROCESS_CALLS.sched_setparam, 4, 0),
    jump(bpf::JMP_JEQ_K, ARM_PROCESS_CALLS.sched_setattr, 3, 0),
    jump(bpf::JMP_JEQ_K, ARM_PROCESS_CALLS.setpriority, 4, 0),
    jump(bpf::JMP_JEQ_K, ARM_PROCESS_CALLS.ioprio_set, 5, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, 0, 6, 7),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, PRIO_PROCESS, 2, 5),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, IOPRIO_WHO_PROCESS, 0, 3),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    jump(bpf::JMP_JEQ_K, 0, 0, 1),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EPERM)),
];

/// The process filter for a RISC-V kernel: 64-bit, and 32-bit through its
/// compat layer, both on the generic syscall table.
///
/// ```text
///   [0]  A = arch
///   [1]  64-bit: to [4]
///   [2]  32-bit: to [4]
///   [3]  any other architecture: kill
///   [4]  A = nr
///   [5]  prlimit64: to [13]
///   [6]  sched_setaffinity: to [13]
///   [7]  sched_setscheduler: to [13]
///   [8]  sched_setparam: to [13]
///   [9]  sched_setattr: to [13]
///   [10] setpriority: to [15]
///   [11] ioprio_set: to [17]
///   [12] allow
///   [13] A = the low half of args[0]    the pid
///   [14] 0: to [21], else to [22]
///   [15] A = the low half of args[0]    setpriority's which
///   [16] PRIO_PROCESS: to [19], else to [22]
///   [17] A = the low half of args[0]    ioprio_set's which
///   [18] IOPRIO_WHO_PROCESS: to [19], else to [22]
///   [19] A = the low half of args[1]    who
///   [20] 0: to [21], else to [22]
///   [21] allow
///   [22] return EPERM
/// ```
const RISCV_PROCESS_FILTER: [SockFilter; 23] = [
    stmt(bpf::LD_W_ABS, bpf::OFF_ARCH),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_RISCV64, 2, 0),
    jump(bpf::JMP_JEQ_K, AUDIT_ARCH_RISCV32, 1, 0),
    stmt(bpf::RET_K, RET_KILL_PROCESS),
    stmt(bpf::LD_W_ABS, bpf::OFF_NR),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.prlimit64, 7, 0),
    jump(
        bpf::JMP_JEQ_K,
        GENERIC_PROCESS_CALLS.sched_setaffinity,
        6,
        0,
    ),
    jump(
        bpf::JMP_JEQ_K,
        GENERIC_PROCESS_CALLS.sched_setscheduler,
        5,
        0,
    ),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.sched_setparam, 4, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.sched_setattr, 3, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.setpriority, 4, 0),
    jump(bpf::JMP_JEQ_K, GENERIC_PROCESS_CALLS.ioprio_set, 5, 0),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, 0, 6, 7),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, PRIO_PROCESS, 2, 5),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
    jump(bpf::JMP_JEQ_K, IOPRIO_WHO_PROCESS, 0, 3),
    stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
    jump(bpf::JMP_JEQ_K, 0, 0, 1),
    stmt(bpf::RET_K, RET_ALLOW),
    stmt(bpf::RET_K, ret_errno(EPERM)),
];

/// The process filter for `family`.
const fn process_program_for(family: Family) -> &'static [SockFilter] {
    match family {
        Family::X86 => &X86_PROCESS_FILTER,
        Family::Arm => &ARM_PROCESS_FILTER,
        Family::RiscV => &RISCV_PROCESS_FILTER,
    }
}

/// The filter a launch carries where the Landlock signal scope holds a command
/// that shares the PID namespace of processes outside the sandbox: it refuses
/// the calls that change another process's resource limits, scheduling, or I/O
/// priority, which the scope does not govern.
///
/// The signal scope keeps the command from signalling a process outside its
/// Landlock domain. The kernel also lets a process change the limits and the
/// scheduling of any process whose user ids match its own, and no Landlock
/// hook governs that: lowering another process's `RLIMIT_CPU` with
/// `prlimit64` ends it as surely as a signal, and `sched_setaffinity`,
/// `sched_setscheduler`, `sched_setparam`, `sched_setattr`, `setpriority` and
/// `ioprio_set` pin and demote it. Behind a PID namespace of the sandbox's own
/// the command names no process outside it, and nothing is installed. A
/// restriction, and a sandbox under `pid_namespace(false)`, share the PID
/// namespace of the calling user's other processes, and there the filter
/// refuses the calls the scope does not govern.
///
/// The kernel also lets a process of the same user write some of another's
/// `/proc/<pid>` files without a ptrace check: `oom_score_adj` and `oom_adj`
/// raise its out-of-memory priority, `autogroup` demotes its share of the
/// processor, and `coredump_filter` and `clear_refs` are others. Those are file
/// writes, which no filter refuses by path: a
/// Landlock domain that governs writing files, and grants none beneath
/// `/proc`, refuses them.
///
/// Each call runs where it names the caller, with an id of 0, and is answered
/// `EPERM`, what the kernel answers for a process the caller may not change,
/// where it names any other: the C library's `setrlimit` and `getrlimit` pass
/// 0 to `prlimit64`, `nice` passes `PRIO_PROCESS` and 0 to `setpriority`, and
/// `taskset` and `ionice` running a command pass 0 as well. A filter cannot
/// tell the caller's own id, or a thread's, from another process's, so a call
/// naming one is refused too: `pthread_setaffinity_np`, `pthread_setschedparam`
/// and `pthread_setschedprio` name a thread by its id, and fail. `setpriority`
/// and `ioprio_set` can also name a process group or every process of a user,
/// which their first argument says, so only `PRIO_PROCESS` and
/// `IOPRIO_WHO_PROCESS` with an id of 0 run. Turning the signal scope off
/// turns the filter off with it.
///
/// Only the low 32 bits of each argument are compared: a pid and a `which` are
/// `int`s, whose high half the kernel discards. Every entry point a kernel of
/// the build's family presents is checked, as the [`NetworkFilter`] checks
/// them, and a syscall under any other audit architecture kills the process.
/// Everything else is allowed.
pub(crate) const PROCESS_FILTER: &[SockFilter] = process_program_for(HOST);

/// One call the process filter refuses unless it names the caller: the call,
/// where its arguments name the process, and the errno it answers with.
///
/// A second shape beside [`Refusal`], which states the values a call is
/// refused at, since what is refused here is every value but the one that
/// names the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProcessRefusal {
    /// The syscall's name in the kernel's syscall table.
    pub(crate) syscall: &'static str,
    /// The argument naming the process, by its position from 0: the call runs
    /// only where its low 32 bits hold 0, which names the caller.
    pub(crate) process_argument: u8,
    /// Where the first argument says what the process argument names, the
    /// value naming one process: the call runs only where the first
    /// argument's low 32 bits hold it. `None` where the process argument
    /// always names one process.
    pub(crate) one_process: Option<u32>,
    /// The errno the call is answered with.
    pub(crate) errno: u16,
}

/// A refusal of `syscall`, whose first argument is the pid.
const fn pid_first(syscall: &'static str) -> ProcessRefusal {
    ProcessRefusal {
        syscall,
        process_argument: 0,
        one_process: None,
        errno: EPERM,
    }
}

/// What [`PROCESS_FILTER`] refuses, the same at every entry point of every
/// family, each of which has every one of the calls. Everything else it
/// allows.
///
/// The provenance record reports these. The unit tests hold every family's
/// program to them: each refusal is made, and nothing else is.
pub(crate) const PROCESS_FILTER_REFUSALS: &[ProcessRefusal] = &[
    pid_first("prlimit64"),
    pid_first("sched_setaffinity"),
    pid_first("sched_setscheduler"),
    pid_first("sched_setparam"),
    pid_first("sched_setattr"),
    ProcessRefusal {
        syscall: "setpriority",
        process_argument: 1,
        one_process: Some(PRIO_PROCESS),
        errno: EPERM,
    },
    ProcessRefusal {
        syscall: "ioprio_set",
        process_argument: 1,
        one_process: Some(IOPRIO_WHO_PROCESS),
        errno: EPERM,
    },
];

/// Whether a launch of `plan` installs [`PROCESS_FILTER`]: wherever the
/// Landlock signal scope holds its command and the command shares the PID
/// namespace of processes outside the sandbox, as a restriction's does and a
/// sandbox's under `pid_namespace(false)` does.
///
/// Read from the plan alone, so the launch and the provenance record cannot
/// disagree. A scope in the plan of such a launch is one the kernel enforces:
/// a restriction drops its default scopes on a kernel below Landlock ABI 6,
/// and refuses one it names there at build, as a sandbox without a PID
/// namespace refuses the signal scope.
///
/// It allocates nothing, and the command stage asks it after the fork.
pub(crate) fn installs_process_filter(plan: &LaunchPlan) -> bool {
    #[cfg(feature = "hardening")]
    let scoped = plan.hardening.landlock_scoped & crate::mechanism::landlock::scope::SIGNAL != 0;
    #[cfg(not(feature = "hardening"))]
    let scoped = false;
    scoped && !plan.pid_namespace
}

/// The program `program` is with its refusals turned into notifications, for a
/// filter whose refusals are reported.
///
/// Every `RET` of an errno answer returns `SECCOMP_RET_USER_NOTIF` instead,
/// except an answer of `ENOSYS`, which tells the command the call does not
/// exist so that it falls back, and is no refusal to report. Every other
/// return is kept. The listener answers each notification with what `program`
/// answers the call ([`eval`]), so the command sees what it would have without
/// the reports.
///
/// `None` where the program returns a computed value (`RET A`), which no
/// rewrite of its instructions can reach.
#[cfg(feature = "hardening")]
pub(crate) fn notifying(program: &[SockFilter]) -> Option<Vec<SockFilter>> {
    program
        .iter()
        .map(|insn| match insn.code {
            bpf::RET_A => None,
            bpf::RET_K if is_reported(insn.k) => Some(SockFilter {
                k: RET_USER_NOTIF,
                ..*insn
            }),
            _ => Some(*insn),
        })
        .collect()
}

/// Whether `ret`, a `SECCOMP_RET_*` value, is an answer a reporting filter
/// notifies its listener of: an errno other than `ENOSYS`.
#[cfg(feature = "hardening")]
pub(crate) fn is_reported(ret: u32) -> bool {
    ret & RET_ACTION_FULL == RET_ERRNO && ret & RET_DATA != u32::from(ENOSYS)
}

/// Whether this process can install a seccomp filter, found by installing the
/// [`NetworkFilter`] in a forked child that does nothing else and exits.
///
/// Whatever refuses a launch's install refuses this one, so the answer is
/// exact: a kernel built without `CONFIG_SECCOMP_FILTER` answers the install
/// `EINVAL`, and a seccomp policy the caller already runs under, such as a
/// container runtime's, may answer the `seccomp` syscall with an errno or kill
/// whatever makes it. Either way the child fails and the caller is untouched.
/// A query made in the calling process answers less. `PR_GET_SECCOMP` sees
/// neither case, `SECCOMP_GET_ACTION_AVAIL` is served by a kernel whose
/// filters are compiled out, and a probe of the `seccomp` syscall itself dies
/// with the caller under a policy that kills.
///
/// The child sets no-new-privileges first. A launch installs the filter
/// holding the capability its nested user namespace grants instead, and the
/// kernel accepts either. A fork that fails answers `false`: it established
/// nothing, and a launch would fail at the same fork.
pub(crate) fn installable() -> bool {
    // SAFETY: `install_in_probe` makes only raw syscalls over static data,
    // with no allocation, no lock, no libc and no panic. It leaves every signal
    // blocked, as the fork hands it, so no inherited handler can run before it
    // exits.
    let installed = unsafe { sys::probe(install_in_probe) };
    installed == Ok(Some(0))
}

/// What keeps this process from installing a seccomp filter with a listener,
/// found as [`installable`] is, by installing one in a forked child that does
/// nothing else and exits.
///
/// A child that answers nothing, or cannot be forked, is
/// [`SeccompListenerBlocker::NoFilter`], as [`installable`] counts it.
#[cfg(feature = "hardening")]
pub(crate) fn listener_blocker() -> Option<SeccompListenerBlocker> {
    // SAFETY: `install_listening_in_probe` makes only raw syscalls over static
    // data, with no allocation, no lock, no libc and no panic, and leaves every
    // signal blocked, as the fork hands it.
    let answered = unsafe { sys::probe(install_listening_in_probe) };
    match answered {
        Ok(Some(0)) => None,
        Ok(Some(LISTENER_HELD)) => Some(SeccompListenerBlocker::Held),
        _ if installable() => Some(SeccompListenerBlocker::Unsupported),
        _ => Some(SeccompListenerBlocker::NoFilter),
    }
}

#[cfg(test)]
mod tests {
    use rustix::io::Errno;

    use super::eval::{self, Call, run};
    use super::memfd::memfd_program_for;
    use super::mount::{MountRefusal, mount_program_for, mount_refusals_for};
    use super::*;

    /// A syscall table of the `syscalls` crate: one per architecture a
    /// family's kernel numbers calls by.
    #[derive(Debug, Clone, Copy)]
    enum Table {
        X86_64,
        I386,
        Aarch64,
        Arm,
        Riscv64,
        Riscv32,
    }

    /// One entry point a family's kernel presents: the audit architecture its
    /// calls carry, the table that numbers them, and the bits every number
    /// carries beyond the table's, which is [`X32_SYSCALL_BIT`] on x32 and none
    /// elsewhere.
    #[derive(Debug, Clone, Copy)]
    struct EntryPoint {
        arch: u32,
        table: Table,
        tag: u32,
    }

    impl EntryPoint {
        /// The number `name` is called by at this entry point, or `None` where
        /// the entry point has no such call.
        ///
        /// Read from the `syscalls` crate's table for the architecture rather
        /// than from the constants the programs are written with, so each
        /// program is held to numbers it did not state, every family's on
        /// every host.
        fn number(self, name: &str) -> Option<u32> {
            use std::str::FromStr;
            if self.tag == X32_SYSCALL_BIT
                && let Some(&(_, own)) = X32_OWN.iter().find(|(call, _)| *call == name)
            {
                return Some(own | self.tag);
            }
            let id = match self.table {
                Table::X86_64 => syscalls::x86_64::Sysno::from_str(name).map(|call| call.id()),
                Table::I386 => syscalls::x86::Sysno::from_str(name).map(|call| call.id()),
                Table::Aarch64 => syscalls::aarch64::Sysno::from_str(name).map(|call| call.id()),
                Table::Arm => syscalls::arm::Sysno::from_str(name).map(|call| call.id()),
                Table::Riscv64 => syscalls::riscv64::Sysno::from_str(name).map(|call| call.id()),
                Table::Riscv32 => syscalls::riscv32::Sysno::from_str(name).map(|call| call.id()),
            };
            let id = u32::try_from(id.ok()?).expect("a syscall number is not negative");
            Some(id | self.tag)
        }

        /// The number of `name`, a call every entry point the tests name has.
        fn call(self, name: &str) -> u32 {
            self.number(name)
                .unwrap_or_else(|| panic!("{self:?} has no {name}"))
        }
    }

    /// The calls the tests name that x32 numbers apart from x86_64, by the
    /// numbers the kernel's table gives them, which the `syscalls` crate's
    /// x86_64 table does not hold. The x86_64 number of such a call reaches
    /// nothing through x32.
    const X32_OWN: [(&str, u32); 2] = [("setsockopt", 541), ("ioctl", 514)];

    /// Every entry point each family's kernel presents.
    fn entry_points(family: Family) -> Vec<EntryPoint> {
        let entry = |arch, table, tag| EntryPoint { arch, table, tag };
        match family {
            Family::X86 => vec![
                entry(AUDIT_ARCH_X86_64, Table::X86_64, 0),
                entry(AUDIT_ARCH_X86_64, Table::X86_64, X32_SYSCALL_BIT),
                entry(AUDIT_ARCH_I386, Table::I386, 0),
            ],
            Family::Arm => vec![
                entry(AUDIT_ARCH_AARCH64, Table::Aarch64, 0),
                entry(AUDIT_ARCH_ARM, Table::Arm, 0),
            ],
            Family::RiscV => vec![
                entry(AUDIT_ARCH_RISCV64, Table::Riscv64, 0),
                entry(AUDIT_ARCH_RISCV32, Table::Riscv32, 0),
            ],
        }
    }

    const FAMILIES: [Family; 3] = [Family::X86, Family::Arm, Family::RiscV];

    const FILTERS: [NetworkFilter; 3] = [
        NetworkFilter::Namespace,
        NetworkFilter::Rights,
        NetworkFilter::NamespaceAndRights,
    ];

    /// Whether `filter` closes the route past a network namespace, vsock.
    fn closes_vsock(filter: NetworkFilter) -> bool {
        filter != NetworkFilter::Rights
    }

    /// Whether `filter` closes the routes past the network rights, MPTCP and
    /// SMC.
    fn closes_mptcp_and_smc(filter: NetworkFilter) -> bool {
        filter != NetworkFilter::Namespace
    }

    #[test]
    fn every_entry_point_refuses_a_vsock_socket_where_a_namespace_is() {
        for family in FAMILIES {
            for filter in FILTERS {
                let program = network_program_for(family, filter);
                let expected = if closes_vsock(filter) {
                    ret_errno(EAFNOSUPPORT)
                } else {
                    RET_ALLOW
                };
                for entry in entry_points(family) {
                    for socket in ["socket", "socketpair"].map(|name| entry.call(name)) {
                        for kind in [1, 2, 5] {
                            let call =
                                Call::new(entry.arch, socket, &[u64::from(AF_VSOCK), kind, 0]);
                            assert_eq!(
                                run(program, &call),
                                expected,
                                "{filter:?}, {entry:?}, call {socket:#x}, type {kind}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn high_bits_do_not_hide_the_vsock_family() {
        // The kernel reads the family as an int, so these are all AF_VSOCK.
        for family in FAMILIES {
            let program = network_program_for(family, NetworkFilter::Namespace);
            for entry in entry_points(family) {
                for domain in [1 << 32 | 40, u64::MAX << 32 | 40] {
                    let call = Call::new(entry.arch, entry.call("socket"), &[domain, 1, 0]);
                    assert_eq!(
                        run(program, &call),
                        ret_errno(EAFNOSUPPORT),
                        "{entry:?}, domain {domain:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_entry_point_refuses_mptcp_and_smc_where_the_network_rights_are() {
        // Stream sockets, nonblocking and close-on-exec ones, and datagram
        // ones, whose protocol the kernel refuses itself and the filter
        // answers the same.
        let kinds = [1, 1 | 0o4000 | 0o2000000, 2];
        for family in FAMILIES {
            for filter in FILTERS {
                let program = network_program_for(family, filter);
                let refused = |errno| {
                    if closes_mptcp_and_smc(filter) {
                        ret_errno(errno)
                    } else {
                        RET_ALLOW
                    }
                };
                for (entry, socket) in entry_points(family).into_iter().flat_map(|entry| {
                    ["socket", "socketpair"].map(|name| (entry, entry.call(name)))
                }) {
                    for kind in kinds {
                        // The kernel reads the family and the protocol as
                        // ints, so high bits hide neither.
                        for domain in [AF_INET, AF_INET6].map(u64::from) {
                            for domain in [domain, 1 << 32 | domain] {
                                for protocol in [IPPROTO_MPTCP, IPPROTO_SMC].map(u64::from) {
                                    for protocol in [protocol, u64::MAX << 32 | protocol] {
                                        let call = Call::new(
                                            entry.arch,
                                            socket,
                                            &[domain, kind, protocol],
                                        );
                                        assert_eq!(
                                            run(program, &call),
                                            refused(EPROTONOSUPPORT),
                                            "{filter:?}, {entry:?}, domain {domain:#x}, \
                                             protocol {protocol:#x}"
                                        );
                                    }
                                }
                                // TCP, by its number and by none, and UDP and
                                // SCTP, which no network right governs and no
                                // fallback carries to a TCP service.
                                for protocol in [0, 6, 17, 132] {
                                    let call =
                                        Call::new(entry.arch, socket, &[domain, kind, protocol]);
                                    assert_eq!(
                                        run(program, &call),
                                        RET_ALLOW,
                                        "{filter:?}, {entry:?}, domain {domain:#x}, \
                                         protocol {protocol}"
                                    );
                                }
                            }
                        }
                        // SMC over IPv4 and over IPv6, its two protocols.
                        for protocol in [0, 1] {
                            let domain = u64::from(AF_SMC);
                            let call = Call::new(entry.arch, socket, &[domain, kind, protocol]);
                            assert_eq!(
                                run(program, &call),
                                refused(EAFNOSUPPORT),
                                "{filter:?}, {entry:?}, AF_SMC, protocol {protocol}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn every_entry_point_refuses_the_vhost_vsock_device_where_a_namespace_is() {
        // `ioctl(fd, request, argument)`: the device's context id and its
        // start are refused wherever vsock is, with high bits set on the
        // request too, which the kernel reads as an unsigned int.
        let (cid, running) = (
            u64::from(VHOST_VSOCK_SET_GUEST_CID),
            u64::from(VHOST_VSOCK_SET_RUNNING),
        );
        for family in FAMILIES {
            for filter in FILTERS {
                let program = network_program_for(family, filter);
                let expected = if closes_vsock(filter) {
                    ret_errno(ENOTTY)
                } else {
                    RET_ALLOW
                };
                for entry in entry_points(family) {
                    let ioctl = entry.call("ioctl");
                    for request in [cid, running, 1 << 32 | cid, u64::MAX << 32 | running] {
                        let call = Call::new(entry.arch, ioctl, &[3, request, 0x0804_8000]);
                        assert_eq!(
                            run(program, &call),
                            expected,
                            "{filter:?}, {entry:?}, request {request:#x}"
                        );
                    }
                    // The device's other requests, which set it up and carry
                    // nothing: VHOST_SET_OWNER, VHOST_GET_FEATURES and
                    // VHOST_SET_MEM_TABLE. vhost-net's VHOST_NET_SET_BACKEND,
                    // the requests either side of the two refused, a
                    // terminal's TCGETS and FIONREAD.
                    for request in [
                        0xAF01,
                        0x8008_AF00,
                        0x4008_AF03,
                        0x4008_AF30,
                        0x4008_AF5F,
                        0x4004_AF60,
                        0x4008_AF61,
                        0x4004_AF62,
                        0x5401,
                        0x541B,
                    ] {
                        let call = Call::new(entry.arch, ioctl, &[3, request, 0x0804_8000]);
                        assert_eq!(
                            run(program, &call),
                            RET_ALLOW,
                            "{filter:?}, {entry:?}, request {request:#x}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_vhost_vsock_requests_are_the_kernels() {
        // `_IOW(VHOST_VIRTIO, 0x60, __u64)` and `_IOW(VHOST_VIRTIO, 0x61, int)`,
        // as `linux/vhost.h` defines them, encoded by rustix for the host. The
        // host is of a family the filters are written for, and x86, arm and
        // RISC-V share the encoding. Widened to compare, since the opcode's
        // type is the C library's.
        use rustix::ioctl::opcode::write;
        assert_eq!(
            i128::from(write::<u64>(0xAF, 0x60)),
            i128::from(VHOST_VSOCK_SET_GUEST_CID)
        );
        assert_eq!(
            i128::from(write::<libc::c_int>(0xAF, 0x61)),
            i128::from(VHOST_VSOCK_SET_RUNNING)
        );
    }

    #[test]
    fn every_other_family_is_allowed() {
        // AF_UNIX, AF_INET, AF_INET6, AF_NETLINK, AF_PACKET, and the families
        // either side of AF_VSOCK and of AF_SMC.
        for family in FAMILIES {
            for filter in FILTERS {
                let program = network_program_for(family, filter);
                for entry in entry_points(family) {
                    for domain in [1, 2, 10, 16, 17, 39, 41, 42, 44] {
                        let call = Call::new(entry.arch, entry.call("socket"), &[domain, 1, 0]);
                        assert_eq!(
                            run(program, &call),
                            RET_ALLOW,
                            "{filter:?}, {entry:?}, domain {domain}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn every_entry_point_refuses_io_uring_setup() {
        for family in FAMILIES {
            for filter in FILTERS {
                let program = network_program_for(family, filter);
                for entry in entry_points(family) {
                    let nr = entry.call("io_uring_setup");
                    let call = Call::new(entry.arch, nr, &[1, 0x1000]);
                    assert_eq!(
                        run(program, &call),
                        ret_errno(ENOSYS),
                        "{filter:?}, {entry:?}, nr {nr:#x}"
                    );
                    // io_uring_enter and io_uring_register act on a ring only
                    // io_uring_setup creates.
                    for other in ["io_uring_enter", "io_uring_register"] {
                        let call = Call::new(entry.arch, entry.call(other), &[3, 1, 1, 0]);
                        assert_eq!(
                            run(program, &call),
                            RET_ALLOW,
                            "{filter:?}, {entry:?}, {other}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn every_entry_point_refuses_an_upper_layer_protocol_where_the_network_rights_are() {
        // `setsockopt(fd, SOL_TCP, TCP_ULP, name, length)`: the name is behind
        // a pointer, so every upper-layer protocol is refused, `smc` and `tls`
        // alike, wherever the network rights are, and with high bits set on
        // the level or the option, which the kernel reads as ints.
        let (level, option) = (u64::from(SOL_TCP), u64::from(TCP_ULP));
        for family in FAMILIES {
            for filter in FILTERS {
                let program = network_program_for(family, filter);
                let expected = if closes_mptcp_and_smc(filter) {
                    ret_errno(ENOPROTOOPT)
                } else {
                    RET_ALLOW
                };
                for entry in entry_points(family) {
                    let setsockopt = entry.call("setsockopt");
                    for (level, option) in [
                        (level, option),
                        (1 << 32 | level, option),
                        (level, u64::MAX << 32 | option),
                    ] {
                        let call =
                            Call::new(entry.arch, setsockopt, &[3, level, option, 0x0804_8000, 4]);
                        assert_eq!(
                            run(program, &call),
                            expected,
                            "{filter:?}, {entry:?}, level {level:#x}, option {option:#x}"
                        );
                    }
                    // Every other option of a TCP socket, TCP_NODELAY and
                    // TCP_CONGESTION among them, the option's number at other
                    // levels, SOL_SOCKET's and IPPROTO_IPV6's, and no option.
                    for (level, option) in
                        [(6, 1), (6, 13), (6, 30), (6, 32), (1, 31), (41, 31), (0, 0)]
                    {
                        let call =
                            Call::new(entry.arch, setsockopt, &[3, level, option, 0x0804_8000, 4]);
                        assert_eq!(
                            run(program, &call),
                            RET_ALLOW,
                            "{filter:?}, {entry:?}, level {level}, option {option}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn socketcall_cannot_create_a_socket() {
        // The family and the protocol are behind the pointer in args[1], so
        // every socket creation is refused, with the answer `socket` gives for
        // a family the kernel does not offer; the other calls socketcall
        // carries run.
        for family in FAMILIES {
            for filter in FILTERS {
                let program = network_program_for(family, filter);
                for entry in entry_points(family) {
                    let Some(socketcall) = entry.number("socketcall") else {
                        continue;
                    };
                    let arch = entry.arch;
                    for pointer in [0, 0x0804_8000] {
                        let call = Call::new(arch, socketcall, &[u64::from(SYS_SOCKET), pointer]);
                        assert_eq!(
                            run(program, &call),
                            ret_errno(EAFNOSUPPORT),
                            "{filter:?}, pointer {pointer:#x}"
                        );
                    }
                    let high = Call::new(arch, socketcall, &[1 << 32 | u64::from(SYS_SOCKET), 0]);
                    assert_eq!(run(program, &high), ret_errno(EAFNOSUPPORT), "{filter:?}");
                    // SYS_SETSOCKOPT hides its level and option as SYS_SOCKET
                    // hides the family, so under the network rights every
                    // option it sets is refused.
                    let setsockopt = Call::new(arch, socketcall, &[14, 0x0804_8000]);
                    let expected = if closes_mptcp_and_smc(filter) {
                        ret_errno(ENOPROTOOPT)
                    } else {
                        RET_ALLOW
                    };
                    assert_eq!(run(program, &setsockopt), expected, "{filter:?}");
                    // SYS_BIND through SYS_SENDMMSG, but for
                    // SYS_SETSOCKOPT. SYS_SOCKETPAIR is among them, since
                    // 32-bit glibc makes every pair through it.
                    for call_number in (2..=20).filter(|&number| number != 14) {
                        let call = Call::new(arch, socketcall, &[call_number, 0x0804_8000]);
                        assert_eq!(
                            run(program, &call),
                            RET_ALLOW,
                            "{filter:?}, call {call_number}"
                        );
                    }
                }
            }
        }
    }

    /// Holds `program`, `family`'s, to `refusals`: every number an entry
    /// point's syscall table reaches, each over first arguments that cover
    /// every address family and every socketcall call number, with and without
    /// high bits set, is refused where a stated refusal covers it and allowed
    /// everywhere else. Third arguments covering every protocol a refusal
    /// names, and those either side of each, are paired with the families a
    /// refusal reads one under and their neighbours. Second arguments covering
    /// the level a refusal names, and those beside it, are paired with third
    /// arguments covering the option it names and those beside that, and
    /// cover the requests a refusal names and those beside them too. A refusal
    /// the list omits therefore fails as surely as one the program does not
    /// make.
    fn assert_refuses_exactly(family: Family, program: &[SockFilter], refusals: &[Refusal]) {
        for refusal in refusals {
            assert!(
                entry_points(family)
                    .into_iter()
                    .any(|entry| entry.number(refusal.syscall).is_some()),
                "{family:?} states a refusal of a call it has no entry point for: {refusal:?}"
            );
        }
        assert!(eval::accepted(program), "the kernel takes {program:?}");
        let firsts = (0..=64).chain([1 << 32 | 1, 1 << 32 | 40, u64::MAX << 32 | 40, u64::MAX]);
        let thirds = [
            1,
            6,
            255,
            256,
            257,
            261,
            262,
            263,
            1 << 32 | 262,
            u64::MAX << 32 | 256,
            u64::MAX,
        ];
        let paired = [1, 2, 3, 9, 10, 11, 43, 1 << 32 | 2, u64::MAX << 32 | 10];
        let (cid, running) = (
            u64::from(VHOST_VSOCK_SET_GUEST_CID),
            u64::from(VHOST_VSOCK_SET_RUNNING),
        );
        let seconds = [
            0,
            1,
            5,
            6,
            7,
            41,
            1 << 32 | 6,
            u64::MAX << 32 | 6,
            cid - 1,
            cid,
            cid + 1,
            running,
            running + 1,
            1 << 32 | cid,
            u64::MAX << 32 | running,
        ];
        let options = [1, 6, 30, 31, 32, 1 << 32 | 31, u64::MAX << 32 | 31];
        let pointer = 0x0804_8000;
        let arguments: Vec<[u64; 3]> = firsts
            .map(|first| [first, pointer, 0])
            .chain(
                paired
                    .into_iter()
                    .flat_map(|first| thirds.map(|third| [first, pointer, third])),
            )
            .chain(
                [3, 1 << 32 | 3]
                    .into_iter()
                    .flat_map(|first| seconds.map(|second| (first, second)))
                    .flat_map(|(first, second)| options.map(|third| [first, second, third])),
            )
            .collect();
        for entry in entry_points(family) {
            for nr in (0..1024).map(|base| base | entry.tag) {
                for &[first, second, third] in &arguments {
                    // The low 32 bits, as the filter compares them.
                    let low = [first as u32, second as u32, third as u32];
                    let expected = refusals
                        .iter()
                        .find(|refusal| {
                            entry.number(refusal.syscall) == Some(nr)
                                && refusal.first_argument.is_none_or(|value| value == low[0])
                                && refusal.second_argument.is_none_or(|value| value == low[1])
                                && refusal.third_argument.is_none_or(|value| value == low[2])
                        })
                        .map_or(RET_ALLOW, |refusal| ret_errno(refusal.errno));
                    let call = Call::new(entry.arch, nr, &[first, second, third]);
                    assert_eq!(
                        eval::execute(program, &call),
                        Some(expected),
                        "{entry:?}, nr {nr:#x}, arguments {first:#x}, {second:#x} and {third:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn each_program_refuses_exactly_what_its_refusals_state() {
        for family in FAMILIES {
            for filter in FILTERS {
                assert_refuses_exactly(
                    family,
                    network_program_for(family, filter),
                    network_refusals_for(family, filter),
                );
            }
            assert_refuses_exactly(family, keyring_program_for(family), KEYRING_FILTER_REFUSALS);
        }
    }

    /// Holds `program`, `family`'s process filter, to `refusals`: every number
    /// an entry point's syscall table reaches, over first and second arguments
    /// that cover the caller's id, other ids, the values that name one process
    /// and those beside them, with and without high bits set, is refused where
    /// a refusal names the call and the arguments do not name the caller, and
    /// allowed everywhere else.
    fn assert_refuses_all_but_the_caller(
        family: Family,
        program: &[SockFilter],
        refusals: &[ProcessRefusal],
    ) {
        for refusal in refusals {
            for entry in entry_points(family) {
                assert!(
                    entry.number(refusal.syscall).is_some(),
                    "{entry:?} has no {}",
                    refusal.syscall
                );
            }
        }
        assert!(eval::accepted(program), "the kernel takes {program:?}");
        let values = [
            0,
            1,
            2,
            3,
            4242,
            u64::from(u32::MAX),
            1 << 32,
            1 << 32 | 1,
            u64::MAX << 32 | 4242,
            u64::MAX,
        ];
        for entry in entry_points(family) {
            for nr in (0..1024).map(|base| base | entry.tag) {
                for first in values {
                    for second in values {
                        // The low 32 bits, as the filter compares them.
                        let low = [first as u32, second as u32];
                        let expected = refusals
                            .iter()
                            .find(|refusal| entry.number(refusal.syscall) == Some(nr))
                            .map_or(RET_ALLOW, |refusal| {
                                let caller = low[usize::from(refusal.process_argument)] == 0
                                    && refusal.one_process.is_none_or(|one| low[0] == one);
                                if caller {
                                    RET_ALLOW
                                } else {
                                    ret_errno(refusal.errno)
                                }
                            });
                        let call = Call::new(entry.arch, nr, &[first, second, 0x0804_8000]);
                        assert_eq!(
                            eval::execute(program, &call),
                            Some(expected),
                            "{entry:?}, nr {nr:#x}, arguments {first:#x} and {second:#x}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn each_process_filter_refuses_every_process_but_the_caller() {
        for family in FAMILIES {
            assert_refuses_all_but_the_caller(
                family,
                process_program_for(family),
                PROCESS_FILTER_REFUSALS,
            );
        }
    }

    #[test]
    fn the_process_filter_lets_the_c_library_name_the_caller() {
        // setrlimit through prlimit64 with a pid of 0, nice through
        // setpriority(PRIO_PROCESS, 0), and ionice running a command through
        // ioprio_set(IOPRIO_WHO_PROCESS, 0); a thread's own id is refused, as
        // pthread_setaffinity_np passes it.
        for family in FAMILIES {
            let program = process_program_for(family);
            for entry in entry_points(family) {
                let call = |name: &str, args: &[u64]| {
                    run(program, &Call::new(entry.arch, entry.call(name), args))
                };
                assert_eq!(call("prlimit64", &[0, 0, 0x1000, 0]), RET_ALLOW);
                assert_eq!(call("setpriority", &[0, 0, 5]), RET_ALLOW);
                assert_eq!(call("ioprio_set", &[1, 0, 0x6000]), RET_ALLOW);
                assert_eq!(
                    call("sched_setaffinity", &[4243, 128, 0x1000]),
                    ret_errno(EPERM),
                    "{entry:?}"
                );
                // setpriority's PRIO_PGRP and PRIO_USER, the caller's own group
                // and user included.
                for which in [1, 2] {
                    assert_eq!(call("setpriority", &[which, 0, 5]), ret_errno(EPERM));
                }
            }
        }
    }

    /// Holds `program`, `family`'s mount filter, to `refusals`: every number an
    /// entry point's syscall table reaches, over every one-bit flags argument,
    /// each beside another, and with bits above the low half set, in the first
    /// two arguments, is refused where a refusal names the call and the flags
    /// are not all permitted, and allowed everywhere else.
    fn assert_refuses_all_but_the_permitted(
        family: Family,
        program: &[SockFilter],
        refusals: &[MountRefusal],
    ) {
        for refusal in refusals {
            assert!(
                entry_points(family)
                    .into_iter()
                    .any(|entry| entry.number(refusal.syscall).is_some()),
                "{family:?} states a refusal of a call it has no entry point for: {refusal:?}"
            );
        }
        assert!(eval::accepted(program), "the kernel takes {program:?}");
        let flags: Vec<u64> = (0..32)
            .flat_map(|bit| {
                // Alone, and beside CLONE_NEWUSER.
                [1 << bit, 1 << bit | 0x1000_0000]
            })
            .chain([0, 1 << 32, 1 << 37, 1 << 37 | 0x1000_0000, u64::MAX << 32])
            .collect();
        for entry in entry_points(family) {
            for nr in (0..1024).map(|base| base | entry.tag) {
                let refusal = refusals
                    .iter()
                    .find(|refusal| entry.number(refusal.syscall) == Some(nr));
                for argument in [0, 1] {
                    for &value in &flags {
                        let mut args = [0x1000_0000, 0x1000_0000, 0x0804_8000];
                        args[argument] = value;
                        let expected = refusal.map_or(RET_ALLOW, |refusal| {
                            let runs = refusal.permitted.is_some_and(|permitted| {
                                let given = args[usize::from(permitted.argument)];
                                // clone and setns take an int of it, and unshare
                                // all of it.
                                let read = match refusal.syscall {
                                    "unshare" => given,
                                    _ => given & u64::from(u32::MAX),
                                };
                                read & !u64::from(permitted.flags) == 0
                                    && (permitted.none || read != 0)
                            });
                            if runs {
                                RET_ALLOW
                            } else {
                                ret_errno(refusal.errno)
                            }
                        });
                        assert_eq!(
                            eval::execute(program, &Call::new(entry.arch, nr, &args)),
                            Some(expected),
                            "{entry:?}, nr {nr:#x}, arguments {args:#x?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn each_mount_filter_refuses_every_way_out_of_the_mount_namespace() {
        for family in FAMILIES {
            assert_refuses_all_but_the_permitted(
                family,
                mount_program_for(family),
                mount_refusals_for(family),
            );
        }
        assert_eq!(MOUNT_FILTER_REFUSALS, mount_refusals_for(HOST));
    }

    #[test]
    fn the_mount_filter_leaves_every_other_namespace_to_the_command() {
        // A thread and a child of the C library's, a browser's zygote in its
        // user, PID and network namespaces, a joined network namespace, and the
        // ways `unshare` and `setns` name a mount namespace.
        for family in FAMILIES {
            let program = mount_program_for(family);
            for entry in entry_points(family) {
                let call = |name: &str, args: &[u64]| {
                    run(program, &Call::new(entry.arch, entry.call(name), args))
                };
                let thread = 0x003d_0f00;
                let vfork = 0x4111;
                let zygote = 0x1000_0000 | 0x2000_0000 | 0x4000_0000;
                for flags in [17, thread, vfork, zygote | 17] {
                    assert_eq!(call("clone", &[flags]), RET_ALLOW, "{entry:?} {flags:#x}");
                }
                assert_eq!(call("unshare", &[zygote]), RET_ALLOW, "{entry:?}");
                assert_eq!(call("setns", &[3, 0x4000_0000]), RET_ALLOW, "{entry:?}");
                let newns = 0x0002_0000;
                for (name, args) in [
                    ("clone", [newns | 17, 0]),
                    ("clone", [newns | 0x1000_0000 | 17, 0]),
                    ("unshare", [newns, 0]),
                    ("unshare", [newns | 0x1000_0000, 0]),
                    // UNSHARE_EMPTY_MNTNS.
                    ("unshare", [0x0010_0000, 0]),
                    ("setns", [3, newns]),
                    ("setns", [3, 0]),
                    // A pidfd's, of several types at once.
                    ("setns", [3, newns | 0x1000_0000]),
                ] {
                    assert_eq!(
                        call(name, &args),
                        ret_errno(EPERM),
                        "{entry:?} {name} {args:#x?}"
                    );
                }
                assert_eq!(
                    call("clone3", &[0x1000, 88]),
                    ret_errno(ENOSYS),
                    "{entry:?}"
                );
            }
        }
    }

    #[test]
    fn each_memfd_filter_refuses_a_file_that_is_not_sealed_and_nothing_else() {
        for family in FAMILIES {
            let program = memfd_program_for(family);
            assert!(eval::accepted(program), "the kernel takes {program:?}");
            for entry in entry_points(family) {
                for nr in (0..1024).map(|base| base | entry.tag) {
                    let refusal = MEMFD_FILTER_REFUSALS
                        .iter()
                        .find(|refusal| entry.number(refusal.syscall) == Some(nr));
                    // Each flag alone and beside MFD_CLOEXEC, none, and one above
                    // the half the kernel reads.
                    let flags = (0..32).flat_map(|bit| [1 << bit, 1 << bit | 1]).chain([
                        0,
                        0x8 << 32,
                        u64::from(u32::MAX),
                    ]);
                    for flags in flags {
                        // The seal's own bit, in the arguments that hold no flags.
                        let args = [0x8, flags, 0x8];
                        let expected = match refusal {
                            Some(refusal) if flags & u64::from(refusal.required) == 0 => {
                                assert_eq!(refusal.argument, 1);
                                ret_errno(refusal.errno)
                            }
                            _ => RET_ALLOW,
                        };
                        assert_eq!(
                            eval::execute(program, &Call::new(entry.arch, nr, &args)),
                            Some(expected),
                            "{entry:?}, nr {nr:#x}, flags {flags:#x}"
                        );
                    }
                }
                assert!(entry.number("memfd_create").is_some(), "{entry:?}");
            }
        }
        assert_eq!(MEMFD_FILTER_REFUSALS[0].required, libc::MFD_NOEXEC_SEAL);
    }

    #[test]
    fn the_host_reports_its_own_familys_refusals() {
        for filter in FILTERS {
            assert_eq!(filter.refusals(), network_refusals_for(HOST, filter));
            assert_eq!(filter.program(), network_program_for(HOST, filter));
        }
    }

    #[test]
    fn an_unrelated_syscall_is_allowed() {
        // getpid under several entry points: 39 on x86_64 and x32, 20 on
        // 32-bit x86, 172 on aarch64 and RISC-V. Then a number that is
        // socket's under another architecture of the same family, which is not
        // mistaken for it under this one.
        let cases: [(Family, u32, u32); 7] = [
            (Family::X86, AUDIT_ARCH_X86_64, 39),
            (Family::X86, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT | 39),
            (Family::X86, AUDIT_ARCH_I386, 20),
            (Family::X86, AUDIT_ARCH_I386, X86_64_SOCKET),
            (Family::Arm, AUDIT_ARCH_AARCH64, 172),
            (Family::Arm, AUDIT_ARCH_ARM, GENERIC_SOCKET),
            (Family::RiscV, AUDIT_ARCH_RISCV32, 172),
        ];
        for (family, arch, nr) in cases {
            for filter in FILTERS {
                let call = Call::new(
                    arch,
                    nr,
                    &[
                        u64::from(AF_VSOCK),
                        u64::from(SYS_SOCKET),
                        u64::from(IPPROTO_MPTCP),
                    ],
                );
                assert_eq!(
                    run(network_program_for(family, filter), &call),
                    RET_ALLOW,
                    "{family:?}, {filter:?}, arch {arch:#x}, nr {nr}"
                );
            }
        }
    }

    #[test]
    fn a_foreign_architecture_is_killed() {
        let foreign = [
            (Family::X86, AUDIT_ARCH_AARCH64),
            (Family::Arm, AUDIT_ARCH_X86_64),
            (Family::Arm, AUDIT_ARCH_I386),
            (Family::RiscV, AUDIT_ARCH_ARM),
        ];
        for (family, arch) in foreign {
            let call = Call::new(arch, 39, &[]);
            let programs = FILTERS
                .map(|filter| network_program_for(family, filter))
                .into_iter()
                .chain([
                    keyring_program_for(family),
                    process_program_for(family),
                    mount_program_for(family),
                    memfd_program_for(family),
                ]);
            for program in programs {
                assert_eq!(run(program, &call), RET_KILL_PROCESS, "{family:?}");
            }
        }
    }

    #[test]
    fn the_host_runs_its_own_familys_filters() {
        let expected = if cfg!(any(target_arch = "x86_64", target_arch = "x86")) {
            Family::X86
        } else if cfg!(any(target_arch = "aarch64", target_arch = "arm")) {
            Family::Arm
        } else {
            Family::RiscV
        };
        assert_eq!(HOST, expected);
        for filter in FILTERS {
            assert_eq!(filter.program(), network_program_for(expected, filter));
        }
        assert_eq!(KEYRING_FILTER, keyring_program_for(expected));
        assert_eq!(PROCESS_FILTER, process_program_for(expected));
        assert_eq!(MOUNT_FILTER, mount_program_for(expected));
        assert_eq!(MEMFD_FILTER, memfd_program_for(expected));
    }

    #[test]
    fn the_native_numbers_are_the_c_librarys() {
        // libc spells a syscall number as a `c_long`, whose width is the
        // target's, so each is read into the filter's own type to compare.
        assert_eq!(Ok(IO_URING_SETUP), u32::try_from(libc::SYS_io_uring_setup));
        assert_eq!(AF_VSOCK, libc::AF_VSOCK as u32);
        assert_eq!(AF_INET, libc::AF_INET as u32);
        assert_eq!(AF_INET6, libc::AF_INET6 as u32);
        assert_eq!(IPPROTO_MPTCP, libc::IPPROTO_MPTCP as u32);
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(Ok(X86_64_SOCKET), u32::try_from(libc::SYS_socket));
            assert_eq!(Ok(X86_64_IOCTL), u32::try_from(libc::SYS_ioctl));
            let calls = X86_64_PROCESS_CALLS;
            for (number, named) in [
                (calls.prlimit64, libc::SYS_prlimit64),
                (calls.sched_setaffinity, libc::SYS_sched_setaffinity),
                (calls.sched_setscheduler, libc::SYS_sched_setscheduler),
                (calls.sched_setparam, libc::SYS_sched_setparam),
                (calls.sched_setattr, libc::SYS_sched_setattr),
                (calls.setpriority, libc::SYS_setpriority),
                (calls.ioprio_set, libc::SYS_ioprio_set),
            ] {
                assert_eq!(Ok(number), u32::try_from(named));
            }
        }
        // A `c_int` with one C library and a `c_uint` with another.
        assert_eq!(i64::from(PRIO_PROCESS), i64::from(libc::PRIO_PROCESS));
        #[cfg(target_arch = "x86")]
        {
            assert_eq!(Ok(I386_SOCKET), u32::try_from(libc::SYS_socket));
            assert_eq!(Ok(I386_SOCKETCALL), u32::try_from(libc::SYS_socketcall));
            assert_eq!(Ok(I386_IOCTL), u32::try_from(libc::SYS_ioctl));
        }
        #[cfg(target_arch = "arm")]
        {
            assert_eq!(Ok(ARM_SOCKET), u32::try_from(libc::SYS_socket));
            assert_eq!(Ok(ARM_IOCTL), u32::try_from(libc::SYS_ioctl));
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        {
            assert_eq!(Ok(GENERIC_SOCKET), u32::try_from(libc::SYS_socket));
            assert_eq!(Ok(GENERIC_IOCTL), u32::try_from(libc::SYS_ioctl));
        }
    }

    #[test]
    fn the_errnos_are_the_kernels() {
        assert_eq!(i32::from(ENOSYS), Errno::NOSYS.raw_os_error());
        assert_eq!(i32::from(EAFNOSUPPORT), Errno::AFNOSUPPORT.raw_os_error());
        assert_eq!(i32::from(EPERM), Errno::PERM.raw_os_error());
        assert_eq!(i32::from(EACCES), Errno::ACCESS.raw_os_error());
        assert_eq!(
            i32::from(EPROTONOSUPPORT),
            Errno::PROTONOSUPPORT.raw_os_error()
        );
        assert_eq!(i32::from(ENOTTY), Errno::NOTTY.raw_os_error());
    }

    #[cfg(feature = "hardening")]
    #[test]
    fn a_rewritten_program_notifies_where_the_original_refuses_with_an_errno() {
        let refuse = |errno| stmt(bpf::RET_K, ret_errno(errno));
        // Call 5 refused with EPERM, call 6 answered ENOSYS, call 7 killed, the
        // rest allowed.
        let program = [
            stmt(bpf::LD_W_ABS, bpf::OFF_NR),
            jump(bpf::JMP_JEQ_K, 5, 0, 1),
            refuse(1),
            jump(bpf::JMP_JEQ_K, 6, 0, 1),
            refuse(ENOSYS),
            jump(bpf::JMP_JEQ_K, 7, 0, 1),
            stmt(bpf::RET_K, RET_KILL_PROCESS),
            stmt(bpf::RET_K, RET_ALLOW),
        ];
        let rewritten = notifying(&program).expect("every return is a constant");
        let call = |nr| Call::new(AUDIT_ARCH_X86_64, nr, &[]);
        assert_eq!(run(&rewritten, &call(5)), RET_USER_NOTIF);
        assert_eq!(run(&rewritten, &call(6)), ret_errno(ENOSYS));
        assert_eq!(run(&rewritten, &call(7)), RET_KILL_PROCESS);
        assert_eq!(run(&rewritten, &call(8)), RET_ALLOW);
        // A computed return cannot be rewritten.
        assert_eq!(
            notifying(&[stmt(bpf::more::LD_IMM, RET_ALLOW), stmt(bpf::RET_A, 0)]),
            None
        );
    }
}
