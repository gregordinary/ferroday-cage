//! The curated roster: the syscalls a hardened command is refused, outright, by
//! argument, or with an errno of their own.

use super::{SeccompArg, SyscallRule};
use crate::mechanism::seccomp::{ENOSYS, UNSHARE_NO_NAMESPACE};

/// The curated denylist: dangerous or rarely-legitimate syscalls, denied with
/// `EPERM`. Named through the `syscalls` crate so the numbers are correct for
/// the host architecture. Not exhaustive — a convenience posture.
///
/// The list denies `io_uring_setup`/`io_uring_enter`/`io_uring_register`
/// because io_uring can carry filesystem and network operations
/// (`IORING_OP_OPENAT`, `IORING_OP_CONNECT`, ...) that a syscall filter never
/// sees. That same limitation means an *allowlist* a caller authors is
/// bypassable if it permits the io_uring syscalls but denies the operations
/// io_uring can perform: filter the io_uring syscalls too, or leave them
/// unlisted so the allowlist's default action denies them. See
/// [`SeccompRules`].
///
/// One of the three parts of the roster [`SeccompRules::curated`] starts from,
/// which [`SeccompRules::lowered`] puts together.
///
/// [`SeccompRules`]: crate::hardening::seccomp::SeccompRules
/// [`SeccompRules::curated`]: crate::hardening::seccomp::SeccompRules::curated
/// [`SeccompRules::lowered`]: crate::hardening::seccomp::SeccompRules::lowered
fn curated_denylist() -> impl Iterator<Item = i64> {
    use syscalls::Sysno;
    // Filesystem topology, kernel modules, the keyring, tracing, time, and
    // other administrative surfaces a sandboxed command has no business
    // reaching. Every entry of the base roster exists on all three
    // seccomp-supported architectures; anything that does not is added after it,
    // under the architecture it belongs to.
    let base = [
        Sysno::mount,
        Sysno::umount2,
        Sysno::pivot_root,
        Sysno::mount_setattr,
        Sysno::move_mount,
        Sysno::open_tree,
        Sysno::open_tree_attr,
        Sysno::fsopen,
        Sysno::fsconfig,
        Sysno::fsmount,
        Sysno::fspick,
        // A file handle names an inode by (mount id, opaque handle) rather than
        // by path, so it reaches across the mount topology the way the calls
        // above reshape it. Opening one needs CAP_DAC_READ_SEARCH, which the
        // sandbox's own user namespace grants.
        Sysno::name_to_handle_at,
        Sysno::open_by_handle_at,
        Sysno::swapon,
        Sysno::swapoff,
        Sysno::reboot,
        Sysno::kexec_load,
        // i386 never gained `kexec_file_load`. No policy compiles for a 32-bit
        // host, but the roster is still built there, so the name is left out.
        #[cfg(not(target_arch = "x86"))]
        Sysno::kexec_file_load,
        Sysno::init_module,
        Sysno::finit_module,
        Sysno::delete_module,
        Sysno::add_key,
        Sysno::keyctl,
        Sysno::request_key,
        Sysno::bpf,
        Sysno::ptrace,
        // The natural complements to ptrace: cross-process memory access and
        // descriptor theft, reachable against another process of the same uid
        // in a restriction (no PID namespace) where ptrace alone would not
        // suffice. `pidfd_getfd` copies a descriptor out of a process under
        // the same ptrace check `process_vm_readv` makes, and `kcmp` compares
        // two processes' open files, memory and other kernel objects under
        // it. A program comparing two descriptors of its own with `kcmp` is
        // refused as well.
        Sysno::process_vm_readv,
        Sysno::process_vm_writev,
        Sysno::pidfd_getfd,
        Sysno::kcmp,
        Sysno::perf_event_open,
        // Handing page-fault resolution to userspace is a standard primitive
        // for widening a kernel race into a reliable exploit, and nothing a
        // sandboxed build needs.
        Sysno::userfaultfd,
        // Changing the execution domain can weaken protections the sandbox
        // relies on (for instance READ_IMPLIES_EXEC, or re-enabling layout
        // randomization the caller disabled).
        Sysno::personality,
        // io_uring is a submission ring for asynchronous syscalls; denying it
        // keeps operations from reaching the kernel outside the filter's view.
        Sysno::io_uring_setup,
        Sysno::io_uring_enter,
        Sysno::io_uring_register,
        Sysno::settimeofday,
        Sysno::clock_settime,
        Sysno::clock_adjtime,
        Sysno::adjtimex,
        Sysno::setns,
        Sysno::acct,
        Sysno::quotactl,
        // `quotactl` on a filesystem named by a descriptor rather than by its
        // block device.
        Sysno::quotactl_fd,
        // The kernel's log, which no namespace partitions: where
        // `kernel.dmesg_restrict` is off, any process reads every message the
        // host's kernel logged, its addresses and other users' devices among
        // them. `/dev/kmsg` gives the same log through `open` and `read`. A
        // sandbox's managed `/dev` holds no `kmsg`, but a restriction sees the
        // host's, which only a Landlock domain granting no read over it closes.
        Sysno::syslog,
    ];

    // `modify_ldt` changes the execution domain like `personality` does, and is
    // denied for the same reason — but the local descriptor table is an x86
    // construct, so the name exists only there.
    #[cfg(target_arch = "x86_64")]
    let arch_specific = [Sysno::modify_ldt];
    #[cfg(not(target_arch = "x86_64"))]
    let arch_specific: [Sysno; 0] = [];

    base.into_iter()
        .chain(arch_specific)
        .map(|sysno| sysno.id() as i64)
}

/// `TIOCSTI`: push one character into a terminal's input queue, as though it
/// had been typed.
const TIOCSTI: u64 = 0x5412;
/// `TIOCLINUX`: the Linux console multiplexer, whose `TIOCL_SETSEL`/
/// `TIOCL_PASTESEL` subcommands paste a console selection into the input queue
/// and so reach the same place `TIOCSTI` does.
const TIOCLINUX: u64 = 0x541C;

/// Every rule of the curated roster's: the syscalls it refuses outright, and
/// the `ioctl` requests and the flags of `clone` and `unshare` it refuses by
/// argument. Its errno answers are [`curated_errnos`].
///
/// Handed out one at a time, so a question about the roster stops at the rule
/// that answers it.
pub(super) fn curated_rules() -> impl Iterator<Item = SyscallRule> {
    curated_denylist()
        .map(SyscallRule::unconditional)
        .chain(curated_ioctl_rules())
        .chain(curated_namespace_rules())
}

/// The curated denylist's argument-conditioned entries: the two `ioctl`
/// requests that write to a terminal's input queue.
///
/// Denied by request rather than by syscall, because `ioctl` itself is the
/// ordinary way to ask anything of a device and a sandboxed command needs it.
/// A command that holds a descriptor for the caller's terminal — an inherited
/// standard stream, or `/dev/tty` while it shares the caller's session — can
/// otherwise use these to enqueue characters that the caller's shell reads and
/// runs once the sandbox exits. Modern kernels gate `TIOCSTI` behind the
/// `dev.tty.legacy_tiocsti` sysctl, which defaults to off, and grant it only
/// for the process's own controlling terminal; this denies it outright, on
/// every kernel, whichever terminal is named. See [`Stdio`](crate::Stdio),
/// which decides whether the sandbox reaches the *caller's* terminal at all —
/// the reach this exists to close. A terminal launch
/// ([`Cage::spawn_terminal`](crate::Cage::spawn_terminal)) reaches none of it
/// whatever `Stdio` says, since the sandbox has a terminal of its own; the
/// denial still applies there, and denies an operation on a terminal nobody
/// else can see, which is the price of a denylist that does not ask whose
/// terminal it is.
///
/// The comparison is on the low 32 bits because `ioctl`'s request argument
/// reaches the kernel as an `unsigned int`: the high half is discarded before
/// dispatch, so comparing all 64 bits would let a request with anything set
/// above bit 31 pass the filter and still be honoured.
fn curated_ioctl_rules() -> impl Iterator<Item = SyscallRule> {
    [TIOCSTI, TIOCLINUX].into_iter().map(|request| SyscallRule {
        syscall: syscalls::Sysno::ioctl.id() as i64,
        conditions: vec![SeccompArg::eq_dword(1, request)],
    })
}

/// The curated denylist's namespace entries: `clone` whenever its flags create
/// a namespace of any kind, and `unshare` whenever its flags are not all among
/// those that create none.
///
/// `setns` is denied outright, and these close the other way in. A command
/// that creates a user namespace holds every capability inside it, and with a
/// network namespace beside it reaches netfilter and the rest of the network
/// configuration a capability gates. Denied by flag rather than by syscall,
/// because `clone` is how every process and thread starts.
///
/// `unshare` runs only with the flags [`UNSHARE_NO_NAMESPACE`] names, as the
/// mount filter lets it run only with those it names, since a kernel gives the
/// call a new way to create a namespace by giving it a new flag, as
/// `UNSHARE_EMPTY_MNTNS` creates a mount namespace that begins empty. `clone`
/// is refused by the namespace flags themselves: its 32 flag bits are all
/// spent, the low byte carrying the exit signal, so a flag added since reaches
/// `clone3` alone. `CLONE_NEWTIME` is therefore `unshare`'s alone, its bit
/// falling in `clone`'s low byte.
///
/// One rule per refused bit of the low 32, since a masked comparison tests its
/// mask's bits against a single value, and "any of these bits" is the union of
/// the one-bit tests. `clone` reads no more of its flags than the low 32 bits,
/// and `unshare` is refused any bit above them besides.
///
/// `clone3` takes its flags in a structure a filter cannot read, which is why
/// [`curated_errnos`] answers it `ENOSYS`: the C library then falls back to
/// `clone`, where these rules see the flags.
fn curated_namespace_rules() -> impl Iterator<Item = SyscallRule> {
    use rustix::thread::UnshareFlags;
    use syscalls::Sysno;

    let created = UnshareFlags::NEWNS
        | UnshareFlags::NEWCGROUP
        | UnshareFlags::NEWUTS
        | UnshareFlags::NEWIPC
        | UnshareFlags::NEWUSER
        | UnshareFlags::NEWPID
        | UnshareFlags::NEWNET;
    let one_bit = |syscall: Sysno, bit: u32| SyscallRule {
        syscall: syscall.id() as i64,
        conditions: vec![SeccompArg::masked_eq_dword(
            0,
            u64::from(bit),
            u64::from(bit),
        )],
    };
    let clone = created
        .iter()
        .map(move |flag| one_bit(Sysno::clone, flag.bits()));
    let unshare = (0..u32::BITS)
        .map(|shift| 1u32 << shift)
        .filter(|bit| bit & UNSHARE_NO_NAMESPACE == 0)
        .map(move |bit| one_bit(Sysno::unshare, bit))
        .chain(std::iter::once(SyscallRule {
            syscall: Sysno::unshare.id() as i64,
            conditions: vec![SeccompArg::ge_qword(0, 1 << 32)],
        }));
    clone.chain(unshare)
}

/// The syscalls the curated policy answers with an errno of their own: `clone3`
/// with `ENOSYS`, which the C library reads as a kernel without it.
///
/// Denied with the policy's `EPERM`, `clone3` would fail every thread glibc
/// 2.34 and later starts. Allowed, it would create the namespaces
/// [`curated_namespace_rules`] refuse through `clone`, since its flags are out
/// of the filter's sight.
pub(super) fn curated_errnos() -> impl Iterator<Item = (i64, u16)> {
    std::iter::once((syscalls::Sysno::clone3.id() as i64, ENOSYS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardening::seccomp::{SeccompArgLen, SeccompCompare};

    #[test]
    fn the_curated_denylist_covers_each_category_it_claims() {
        use syscalls::Sysno;

        // The roster is not exhaustive, but it grows only additively, so one
        // representative of each category it does cover must stay in it.
        let list: Vec<i64> = curated_denylist().collect();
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
    fn the_curated_denylist_denies_the_terminal_injection_ioctls_by_request() {
        use syscalls::Sysno;

        // `ioctl` is denied by request, not outright: a sandboxed command asks
        // devices for things the ordinary way, and only the two requests that
        // write to a terminal's input queue are refused.
        let ioctl = Sysno::ioctl.id() as i64;
        assert!(
            curated_denylist().all(|syscall| syscall != ioctl),
            "ioctl is denied by request, so it must not be listed unconditionally",
        );
        let rules: Vec<SyscallRule> = curated_ioctl_rules().collect();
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
    fn the_curated_denylist_reaches_the_newer_mount_and_pidfd_calls() {
        use syscalls::Sysno;
        let list: Vec<i64> = curated_denylist().collect();
        for sysno in [Sysno::open_tree_attr, Sysno::pidfd_getfd] {
            assert!(list.contains(&(sysno.id() as i64)), "{sysno} is denied");
        }
    }
}
