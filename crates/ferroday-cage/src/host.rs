//! Host support probing for unprivileged user namespaces.
//!
//! The sandbox is built from unprivileged user namespaces, and several common
//! host configurations disable them. [`userns_blocker`] inspects the host for
//! the known ones, so that a denial surfaces as an explanation rather than a
//! raw `EPERM`, and so that test suites can skip sandbox tests explicitly on
//! hosts that cannot run them. [`range_map_blocker`] does the same for
//! uid/gid range maps, whose availability depends on the caller's privilege
//! and, for the delegated tier, on the shadow suite's helpers.
//! [`peer_in_own_user_namespace`] asks of the process at the other end of a
//! unix socket whether it runs in the caller's own user namespace, which no
//! sandbox's process does. [`apparmor_unconfined_restriction`] and
//! [`ptrace_scope`] read two settings that decide whether a program's AppArmor
//! exemption from the restriction of unprivileged user namespaces stays its
//! own.
//! [`tun_blocker`] says whether a network stack can have the device it needs,
//! and [`key_quota`] how many more sandboxes the caller's key quota holds.

use std::ffi::CString;
use std::fmt;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, OFlags, XattrFlags};
use rustix::io::Errno;
use rustix::rand::GetRandomFlags;

use crate::number;

/// A host configuration known to block unprivileged user namespace creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UsernsBlocker {
    /// The `kernel.unprivileged_userns_clone` sysctl is `0`.
    ///
    /// This out-of-tree sysctl appears on Debian-derived kernels; `0` denies
    /// user namespace creation to unprivileged processes.
    UnprivilegedUsernsCloneDisabled,
    /// The `user.max_user_namespaces` sysctl is `0`.
    ///
    /// A limit of zero denies user namespace creation outright.
    MaxUserNamespacesIsZero,
    /// The `user.max_user_namespaces` sysctl is `1`, and a launch needs two.
    ///
    /// The sandbox creates one user namespace, and the command enters a nested
    /// one before it hardens — which is what locks the flags of the mounts the
    /// sandbox established. A namespace is charged against the sysctl at every
    /// level up to the initial namespace, so a ceiling of one admits the first
    /// and refuses the second.
    ///
    /// The condition is necessary and not sufficient, as every blocker here is:
    /// a host whose ceiling is four with three namespaces already live fails
    /// the same way, and only the launch can know that. It surfaces there as
    /// [`Error::NamespaceLimitReached`](crate::Error::NamespaceLimitReached).
    MaxUserNamespacesBelowNesting,
    /// The `kernel.apparmor_restrict_unprivileged_userns` sysctl is `1`, and
    /// the restriction it enables applies to this process.
    ///
    /// On Ubuntu-derived systems AppArmor then refuses a user namespace to a
    /// program no profile exempts. It lets such a program create one and moves
    /// it, as it does, into a profile that refuses it every capability there,
    /// so a launch fails at its first step that uses one: writing the
    /// namespace's identity map. A program whose own AppArmor profile allows
    /// `userns` is exempt, and so is a privileged one. A program a profile
    /// confines in a mode that refuses answers to that profile instead, which
    /// [`confinement`] names.
    ApparmorRestrictsUnprivilegedUserns,
}

impl fmt::Display for UsernsBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            UsernsBlocker::UnprivilegedUsernsCloneDisabled => {
                "the kernel.unprivileged_userns_clone sysctl is 0; set it to 1 to permit \
                 unprivileged user namespace creation"
            }
            UsernsBlocker::MaxUserNamespacesIsZero => {
                "the user.max_user_namespaces sysctl is 0; raise it to permit user \
                 namespace creation"
            }
            UsernsBlocker::MaxUserNamespacesBelowNesting => {
                "the user.max_user_namespaces sysctl is 1, and every launch holds two user \
                 namespaces: the sandbox's own, and the nested one its command enters to \
                 lock the sandbox's mount flags. Raise the sysctl to at least 2"
            }
            UsernsBlocker::ApparmorRestrictsUnprivilegedUserns => {
                "the kernel.apparmor_restrict_unprivileged_userns sysctl is 1, and AppArmor \
                 refuses this program the use of a user namespace of its own; give the \
                 program an AppArmor profile that permits user namespaces, or set the sysctl \
                 to 0, which lifts the restriction for every program on the host"
            }
        })
    }
}

/// Probes the host for configurations that block unprivileged user namespace
/// creation, returning the first one identified.
///
/// The probe is best-effort. It reads sysctl values, and where AppArmor's
/// restriction of unprivileged user namespaces is enabled it also forks a
/// short-lived child that creates a user namespace and uses a capability in
/// it, since whether the restriction applies to this program no file says. It
/// changes nothing in the calling process. `None` means no known blocker was
/// found, not a guarantee that namespace creation succeeds — a seccomp filter
/// or an LSM policy can still deny it. The blockers describe creation by
/// unprivileged processes; a privileged process may be exempt from some of
/// them.
pub fn userns_blocker() -> Option<UsernsBlocker> {
    if userns_clone_disabled() {
        return Some(UsernsBlocker::UnprivilegedUsernsCloneDisabled);
    }
    // The budget, not merely its presence: a launch holds two user namespaces,
    // so a ceiling of one admits the sandbox's and refuses the nested one the
    // command enters. Reporting that here turns a launch-time `ENOSPC` into a
    // condition a caller can check for before it starts.
    match sysctl("/proc/sys/user/max_user_namespaces").value() {
        Some(0) => return Some(UsernsBlocker::MaxUserNamespacesIsZero),
        Some(1) => return Some(UsernsBlocker::MaxUserNamespacesBelowNesting),
        _ => {}
    }
    if apparmor_restricts_userns() {
        return Some(UsernsBlocker::ApparmorRestrictsUnprivilegedUserns);
    }
    None
}

/// The host configuration that refuses a user namespace's creation with `EPERM`
/// or `EACCES`, for a launch that met one; [`userns_blocker`] without the
/// `user.max_user_namespaces` sysctl.
///
/// That limit answers `ENOSPC`, so it is never why a creation was refused with
/// either, whatever it is set to, and
/// [`Error::NamespaceLimitReached`](crate::Error::NamespaceLimitReached) names
/// it where it is.
pub(crate) fn userns_refusal() -> Option<UsernsBlocker> {
    if userns_clone_disabled() {
        return Some(UsernsBlocker::UnprivilegedUsernsCloneDisabled);
    }
    apparmor_restricts_userns().then_some(UsernsBlocker::ApparmorRestrictsUnprivilegedUserns)
}

/// Whether the `kernel.unprivileged_userns_clone` sysctl, where the kernel has
/// it, refuses an unprivileged process a user namespace.
fn userns_clone_disabled() -> bool {
    sysctl("/proc/sys/kernel/unprivileged_userns_clone").value() == Some(0)
}

/// Whether AppArmor's restriction of unprivileged user namespaces applies to
/// this process: the `kernel.apparmor_restrict_unprivileged_userns` sysctl is
/// `1`, no profile confines this process in a mode that refuses, and a user
/// namespace this process creates, in a forked child, cannot be used.
///
/// The sysctl alone does not answer it. A program whose AppArmor profile
/// allows `userns` is exempt, and so is a privileged one, and neither shows in
/// a file. Only a namespace found usable clears what the sysctl says, so a
/// probe that could not run leaves the restriction standing.
///
/// The restriction governs a process no profile confines. One that a profile
/// confines in a mode that refuses, as a container runtime's does, answers to
/// that profile instead, and the probe's namespace can be refused by it: a
/// mount, for one. A launch names that profile where it refuses a mount, as
/// [`Error::MountRefused`](crate::Error::MountRefused), so the restriction is
/// not weighed for such a process, and nothing is forked. Nor is it where the
/// sysctl is not `1`.
pub(crate) fn apparmor_restricts_userns() -> bool {
    sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").value() == Some(1)
        && confinement().is_none()
        && crate::mechanism::probe_userns() != crate::mechanism::Probe::Allowed
}

/// What a sysctl reads as to this process.
///
/// A sysctl the running kernel lacks is no setting of the host's, while one
/// the kernel refuses this process a read of is a setting this process cannot
/// weigh: the kernel lets only root read some. A caller that weighs a setting
/// says which of the two it met.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SysctlReading {
    /// The sysctl's value.
    Value(i64),
    /// The running kernel has no such sysctl.
    Absent,
    /// The kernel has the sysctl and refuses this process a read of it, or
    /// what the read returned was not an integer.
    Unreadable,
}

impl SysctlReading {
    /// The sysctl's value, where it was read.
    pub fn value(self) -> Option<i64> {
        match self {
            SysctlReading::Value(value) => Some(value),
            SysctlReading::Absent | SysctlReading::Unreadable => None,
        }
    }
}

/// What `kernel.apparmor_restrict_unprivileged_unconfined` reads as.
///
/// At `1`, a process no AppArmor profile confines that changes into a profile,
/// as `aa-exec -p` does, is given the profile stacked on the unconfined label
/// rather than the profile alone, and AppArmor's restriction of unprivileged
/// user namespaces governs that stack as it governs the unconfined label. A
/// profile that exempts a program from the restriction, as the one the
/// crate's AppArmor template makes, is then reached by its path alone. Below
/// `1`, any user's program enters such a profile by changing into it.
///
/// Ubuntu's kernels let any user read this sysctl. Others let only root, and
/// an unprivileged caller there reads [`SysctlReading::Unreadable`].
pub fn apparmor_unconfined_restriction() -> SysctlReading {
    sysctl("/proc/sys/kernel/apparmor_restrict_unprivileged_unconfined")
}

/// What Yama's `kernel.yama.ptrace_scope` reads as.
///
/// At `0` and `1` a process may trace one of its own user's that asks to be
/// traced, as `PTRACE_TRACEME` asks, and so may stop a program it starts at its
/// first instruction and write code into it there. A program whose AppArmor
/// profile exempts it from the restriction of unprivileged user namespaces is
/// then a way for that code to reach the profile's grant. At `2` only a
/// process holding `CAP_SYS_PTRACE` traces another, and at `3` none does.
/// [`SysctlReading::Absent`] is a kernel without Yama, where tracing one's
/// own processes is allowed as at `0`.
pub fn ptrace_scope() -> SysctlReading {
    sysctl("/proc/sys/kernel/yama/ptrace_scope")
}

/// The supported Landlock ABI version, or `None` when the running kernel
/// offers no Landlock security module.
///
/// The version rises as the kernel gains filesystem and network access
/// rights; [`CageBuilder::landlock_fs`] enforces best-effort down to it. A
/// `None` result means a Landlock request is refused rather than applied: at
/// build where Landlock is its only boundary, and at launch otherwise.
///
/// [`CageBuilder::landlock_fs`]: crate::CageBuilder::landlock_fs
#[cfg(feature = "hardening")]
pub fn landlock_abi() -> Option<i32> {
    crate::mechanism::probe_landlock_abi()
}

/// Whether the running kernel's Landlock enforces every right in `access`.
///
/// A right is enforced where the kernel governs it, so a grant of it is applied
/// rather than narrowed away: [`FsAccess::READ`], [`FsAccess::WRITE`] and
/// [`FsAccess::EXECUTE`] on every kernel that offers Landlock (ABI 1), and
/// [`FsAccess::RESOLVE_UNIX`] from Landlock ABI 9. Two parts of a right arrive
/// after the right itself and are not weighed here: truncation, part of
/// `WRITE`, is governed from ABI 3, and device `ioctl` from ABI 5. `false`
/// without Landlock.
///
/// A build asks the same question of a right nothing else bounds, and refuses
/// one this answers `false` for, such as
/// [`landlock_resolve_unix`](crate::CageBuilder::landlock_resolve_unix) on a
/// kernel below ABI 9. A caller asks it first to choose a posture the kernel
/// enforces:
///
/// ```no_run
/// use ferroday_cage::{Cage, FsAccess, host};
///
/// # fn main() -> ferroday_cage::Result<()> {
/// let cage = Cage::builder()
///     .host_rootfs()
///     .landlock_resolve_unix(host::landlock_enforces_fs(FsAccess::RESOLVE_UNIX))
///     .command("/usr/bin/make")
///     .build()?;
/// # let _ = cage;
/// # Ok(())
/// # }
/// ```
///
/// [`FsAccess::READ`]: crate::FsAccess::READ
/// [`FsAccess::WRITE`]: crate::FsAccess::WRITE
/// [`FsAccess::EXECUTE`]: crate::FsAccess::EXECUTE
/// [`FsAccess::RESOLVE_UNIX`]: crate::FsAccess::RESOLVE_UNIX
#[cfg(feature = "hardening")]
pub fn landlock_enforces_fs(access: crate::FsAccess) -> bool {
    crate::hardening::fs_enforced(access, landlock_abi())
}

/// Whether the running kernel's Landlock enforces every right in `access`:
/// from Landlock ABI 4 (Linux 6.7), and `false` without Landlock.
///
/// Below it a network grant is narrowed away where a network namespace bounds
/// the command, and refused where the grant is the only bound, as under
/// [`Network::Host`](crate::Network::Host); see
/// [`CageBuilder::landlock_net`](crate::CageBuilder::landlock_net).
#[cfg(feature = "hardening")]
pub fn landlock_enforces_net(access: crate::NetAccess) -> bool {
    crate::hardening::net_enforced(access, landlock_abi())
}

/// Whether the running kernel's Landlock enforces `scope`: from Landlock ABI 6
/// (Linux 6.12), and `false` without Landlock.
///
/// Below it a scope is narrowed away where a namespace also bounds its reach,
/// and refused where nothing else does; see
/// [`CageBuilder::landlock_scope`](crate::CageBuilder::landlock_scope).
#[cfg(feature = "hardening")]
pub fn landlock_enforces_scope(scope: crate::LandlockScope) -> bool {
    crate::hardening::scope_enforced(scope, landlock_abi())
}

/// Whether this process can install a seccomp filter.
///
/// `false` on a kernel built without `CONFIG_SECCOMP_FILTER`, and where a
/// seccomp policy the caller already runs under refuses the `seccomp` syscall,
/// as a container runtime's profile can. A sandbox and a restriction then fail
/// to launch, since the filter that refuses vsock cannot be installed, unless
/// [`allow_vsock`](crate::CageBuilder::allow_vsock) allowed it. A seccomp policy
/// of the hardening layer would fail to install too.
///
/// The probe forks a short-lived child that installs the filter a launch
/// installs and exits, so it answers what a launch would meet rather than what
/// the kernel was configured with. It changes nothing in the calling process.
/// A fork that fails answers `false`.
pub fn seccomp_available() -> bool {
    crate::mechanism::seccomp::installable()
}

/// Why this process cannot install a seccomp filter with a listener, which a
/// launch whose filter's refusals are reported needs; see
/// [`CageBuilder::seccomp_reports`](crate::CageBuilder::seccomp_reports).
#[cfg(feature = "hardening")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SeccompListenerBlocker {
    /// This process can install no seccomp filter at all, as
    /// [`seccomp_available`] reports.
    NoFilter,
    /// A filter this process already runs under holds a listener, as a runtime
    /// that intercepts syscalls installs, and a process may be under one such
    /// filter at most. The launch fails with
    /// [`Error::SeccompListenerHeld`](crate::Error::SeccompListenerHeld).
    Held,
    /// The kernel installs a filter, and none with a listener. gVisor's kernel
    /// is one.
    Unsupported,
}

#[cfg(feature = "hardening")]
impl fmt::Display for SeccompListenerBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SeccompListenerBlocker::NoFilter => "this process cannot install a seccomp filter",
            SeccompListenerBlocker::Held => {
                "a seccomp filter this process runs under holds the one listener a process may have"
            }
            SeccompListenerBlocker::Unsupported => {
                "the kernel installs no seccomp filter with a listener"
            }
        })
    }
}

/// Probes for what keeps this process from installing a seccomp filter with a
/// listener, or `None` where it can install one.
///
/// The probe forks as [`seccomp_available`]'s does, and changes nothing in the
/// calling process.
#[cfg(feature = "hardening")]
pub fn seccomp_listener_blocker() -> Option<SeccompListenerBlocker> {
    crate::mechanism::seccomp::listener_blocker()
}

/// Why a network stack cannot open `/dev/net/tun`, the device a sandbox's tap
/// interface is made through.
///
/// A launch meets the same refusal as the stack attaches, which the `netstack`
/// feature reports as `NetStackError::TapOpen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TunBlocker {
    /// There is no `/dev/net/tun`, as in a container whose runtime was not
    /// asked for the device.
    Absent,
    /// The device node stands for no driver: the running kernel has neither
    /// the tun driver nor a module of it that it could load.
    NoDriver,
    /// The open was refused, or failed for another reason.
    ///
    /// The node's permissions, a container's device rules and a security
    /// module's policy each refuse it.
    #[non_exhaustive]
    Refused {
        /// The error number the open failed with.
        errno: i32,
    },
}

impl TunBlocker {
    /// The blocker an open of the device that failed with `errno` met.
    fn of_errno(errno: Errno) -> Self {
        match errno {
            Errno::NOENT | Errno::NOTDIR => TunBlocker::Absent,
            Errno::NXIO | Errno::NODEV => TunBlocker::NoDriver,
            _ => TunBlocker::Refused {
                errno: errno.raw_os_error(),
            },
        }
    }
}

impl fmt::Display for TunBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunBlocker::Absent => f.write_str(
                "there is no /dev/net/tun; load the kernel's tun module, or give a container the \
                 device, with --device /dev/net/tun",
            ),
            TunBlocker::NoDriver => f.write_str(
                "/dev/net/tun has no driver behind it; load the kernel's tun module, or run a \
                 kernel that has one",
            ),
            TunBlocker::Refused { errno } => write!(
                f,
                "/dev/net/tun cannot be opened for reading and writing: {}; the node's \
                 permissions, a container's device rules or a security module's policy can \
                 refuse it",
                std::io::Error::from_raw_os_error(*errno)
            ),
        }
    }
}

/// Probes whether this process can open `/dev/net/tun`, which a sandbox with a
/// network stack needs, returning why not where it cannot.
///
/// The probe opens the device as a launch does and closes it again. That
/// creates no interface, and needs no capability. The kernel may load its tun
/// module in answer, as it does for a launch.
///
/// `None` means the device opened. What else a stack needs is the sandbox's
/// own: its interface is created in the sandbox's network namespace, over
/// which the launch holds every capability.
pub fn tun_blocker() -> Option<TunBlocker> {
    open_tun().err().map(TunBlocker::of_errno)
}

/// Opens `/dev/net/tun`, close-on-exec and nonblocking, as a stack's poll loop
/// requires.
///
/// The descriptor belongs to the network namespace this process is in as it
/// opens the device, and an interface it creates is created there.
///
/// Post-fork safe: one syscall on a static path.
pub(crate) fn open_tun() -> Result<OwnedFd, Errno> {
    rustix::fs::open(
        c"/dev/net/tun",
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
}

/// What a sandbox's session keyring is charged against its user's quota of
/// bytes: its description, `_ses`, with the terminator. A keyring holding
/// nothing is charged for nothing else.
const SESSION_KEYRING_BYTES: u64 = 5;

/// A user's kernel key quota, and how much of it is used.
///
/// The kernel holds each user to a number of keys and to the bytes they take,
/// `kernel.keys.maxkeys` and `kernel.keys.maxbytes`, 200 and 20000 by default.
/// Root has limits of its own, `kernel.keys.root_maxkeys` and
/// `kernel.keys.root_maxbytes`. Every running sandbox holds one key, the
/// session keyring it was given in place of the caller's, so the quota bounds
/// how many run at once. A launch past it fails with
/// [`Error::KeyQuotaExhausted`](crate::Error::KeyQuotaExhausted).
///
/// A sandbox gives its key back once it has ended. One on a terminal gives it
/// back once its [`Pty`](crate::Pty) is dropped as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct KeyQuota {
    /// How many keys the user holds, whichever program they belong to.
    pub keys: u64,
    /// How many keys the user may hold.
    pub max_keys: u64,
    /// How many bytes the user's keys are charged for.
    pub bytes: u64,
    /// How many bytes the user's keys may be charged for.
    pub max_bytes: u64,
}

impl KeyQuota {
    /// How many more sandboxes can run at once before the quota is spent, by
    /// the keys left and by the bytes left, whichever is fewer.
    ///
    /// The quota is shared with every other key the user holds, so what is
    /// left can change before a launch asks for it. Where the kernel has no
    /// keyring to give, as in a container whose seccomp policy refuses
    /// `keyctl`, a sandbox is charged nothing and this bounds nothing.
    pub fn sandboxes_left(&self) -> u64 {
        let keys = self.max_keys.saturating_sub(self.keys);
        let bytes = self.max_bytes.saturating_sub(self.bytes);
        keys.min(bytes / SESSION_KEYRING_BYTES)
    }
}

/// The key quota of the user this process runs as, the one the sandboxes it
/// launches are charged against.
///
/// Read from `/proc/key-users`, which lists each user holding a key, or for a
/// user holding none from the sysctls that set the limits. The kernel charges
/// a key to the real uid of the process that makes it, so that is the user
/// asked about.
///
/// `None` where the kernel has no key support, so that a sandbox is given no
/// keyring and no quota applies, and where what is asked cannot be read.
pub fn key_quota() -> Option<KeyQuota> {
    let uid = rustix::process::getuid().as_raw();
    let users = std::fs::read_to_string("/proc/key-users").ok()?;
    key_quota_of(&users, uid).or_else(|| {
        let limit = |name: &str| {
            let root = if uid == 0 && root_is_the_hosts() {
                "root_"
            } else {
                ""
            };
            let limit = sysctl(&format!("/proc/sys/kernel/keys/{root}{name}")).value()?;
            u64::try_from(limit).ok()
        };
        Some(KeyQuota {
            keys: 0,
            max_keys: limit("maxkeys")?,
            bytes: 0,
            max_bytes: limit("maxbytes")?,
        })
    })
}

/// The quota `users`, a `/proc/key-users`, gives `uid`, or `None` where it has
/// no line for it, as for a user that holds no key.
///
/// A line is `uid: usage nkeys/nikeys qnkeys/maxkeys qnbytes/maxbytes`, of
/// which the last two pairs are what the quota is weighed by.
fn key_quota_of(users: &str, uid: u32) -> Option<KeyQuota> {
    let line = users.lines().find_map(|line| {
        let (user, rest) = line.split_once(':')?;
        (number::digits::<u32>(user.trim()) == Some(uid)).then_some(rest)
    })?;
    let pair = |field: &str| {
        let (used, limit) = field.split_once('/')?;
        Some((number::digits(used)?, number::digits(limit)?))
    };
    let mut fields = line.split_whitespace().skip(2);
    let (keys, max_keys) = pair(fields.next()?)?;
    let (bytes, max_bytes) = pair(fields.next()?)?;
    Some(KeyQuota {
        keys,
        max_keys,
        bytes,
        max_bytes,
    })
}

/// Whether uid 0 of this process's user namespace is the host's, which the
/// kernel holds to key limits of its own, and not a user a container's or a
/// sandbox's namespace shows as 0.
///
/// The initial user namespace maps every id to itself, and so may a nested one
/// whose uid 0 is then its parent's. A map that says anything else is taken
/// for a user the ordinary limits hold.
fn root_is_the_hosts() -> bool {
    std::fs::read_to_string("/proc/self/uid_map")
        .is_ok_and(|map| map.split_whitespace().eq(["0", "0", "4294967295"]))
}

/// Why a sandbox with a PID namespace of its own cannot mount the fresh procfs
/// that namespace needs.
///
/// The kernel lets a process inside a user namespace mount a procfs only where
/// its mount namespace already holds one that is fully visible: a procfs
/// mounted at its own root, with no mount lying on any of its entries except
/// the permanently empty directories the kernel keeps for mounting on, such as
/// `/proc/sys/fs/binfmt_misc`. A container runtime masks entries of the
/// container's procfs by mounting over them, `/proc/kcore` and `/proc/sys`
/// among them, and a sandbox's user namespace locks those mounts in place, so
/// inside a container started with the runtime's defaults no procfs qualifies,
/// whatever the sandbox does. The mount fails with `EPERM`, which a launch
/// reports as [`Error::ProcfsRefused`](crate::Error::ProcfsRefused).
///
/// Two remedies exist, in the order to consider them. The first is unmasking
/// the runtime's procfs: Docker's `--security-opt systempaths=unconfined`,
/// Podman's `--security-opt 'unmask=/proc/*'`, or Kubernetes' `procMount:
/// Unmasked`, which needs `hostUsers: false`. The second is sharing the caller's PID namespace, with
/// [`CageBuilder::pid_namespace(false)`](crate::CageBuilder::pid_namespace). The managed
/// profile then binds the existing procfs, masks included, and needs no fresh
/// one; the command can then see and signal the processes of the caller's PID
/// namespace that run as the same user, which the `hardening` feature's
/// `LandlockScope::Signal` refuses.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProcfsBlocker {
    /// Mounts lie on entries of every procfs the mount namespace holds.
    #[non_exhaustive]
    Covered {
        /// Where each such mount is mounted, in the order the mount table
        /// lists them.
        mounts: Vec<PathBuf>,
    },
    /// The kernel refused the mount, and no mount lies on the procfs.
    ///
    /// The rule weighs the existing procfs's own flags as well: a procfs
    /// mounted read-only, or with access-time settings other than the default,
    /// does not count. A security module's policy or a seccomp filter can
    /// refuse the mount too.
    Refused,
}

impl fmt::Display for ProcfsBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProcfsBlocker::Covered { mounts } => {
                f.write_str(
                    "the kernel mounts a fresh procfs only where an existing one is fully \
                     visible, and mounts cover entries of the one this process runs under, as a \
                     container runtime's masks do: ",
                )?;
                for (at, mount) in mounts.iter().enumerate() {
                    let lead = if at == 0 { "" } else { ", " };
                    write!(f, "{lead}{}", mount.display())?;
                }
                f.write_str(
                    "; unmask the procfs, with Docker's --security-opt systempaths=unconfined, \
                     Podman's --security-opt 'unmask=/proc/*' or Kubernetes' procMount: Unmasked, \
                     or share the caller's PID namespace with pid_namespace(false)",
                )
            }
            ProcfsBlocker::Refused => f.write_str(
                "the kernel refused a fresh procfs although no mount covers the existing one; \
                 its read-only or access-time flags, a security module's policy, or a seccomp \
                 filter can refuse it, and sharing the caller's PID namespace with \
                 pid_namespace(false) needs no fresh procfs",
            ),
        }
    }
}

/// Probes whether a sandbox with a PID namespace of its own can mount the
/// fresh procfs it needs, returning why not where it cannot.
///
/// The probe forks a short-lived child that creates a user, a mount and a PID
/// namespace and mounts a procfs inside them, as a launch does, so it answers
/// what a launch would meet, including the conditions no file reports. It then
/// reads this process's mount table to say why: [`ProcfsBlocker::Covered`]
/// names the mounts lying on the procfs.
///
/// `None` means the procfs mounted, or that the probe could not create the
/// namespaces to try it in. The second leaves the diagnosis to
/// [`userns_blocker`], the boundary that owns it, as [`overlay_blocker`] does.
/// The probe changes nothing in the calling process, and its mount goes away
/// with the child's namespaces.
pub fn procfs_blocker() -> Option<ProcfsBlocker> {
    match crate::mechanism::probe_procfs_mount() {
        crate::mechanism::Probe::Refused => Some(procfs_refusal()),
        crate::mechanism::Probe::Allowed | crate::mechanism::Probe::Inconclusive => None,
    }
}

/// Why the kernel refused a fresh procfs, read from this process's mount table:
/// the mounts covering every procfs it holds, or [`ProcfsBlocker::Refused`]
/// where the table shows a procfs nothing covers or cannot be read.
///
/// Asked once a refusal is known, by the probe and by a launch whose procfs
/// mount failed. The mount table is the one the sandbox's mount namespace was
/// copied from.
pub(crate) fn procfs_refusal() -> ProcfsBlocker {
    mount_table()
        .and_then(|table| procfs_covers(&table))
        .map_or(ProcfsBlocker::Refused, |mounts| ProcfsBlocker::Covered {
            mounts,
        })
}

/// A security module's policy confining this process, in a mode that refuses
/// what the policy does not allow.
///
/// A launch names one where it has met a refusal only a security module can
/// have made, as [`Error::MountRefused`](crate::Error::MountRefused).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Confinement {
    /// An AppArmor profile, or a stack of profiles.
    ///
    /// Read from `/proc/self/attr/apparmor/current`, which the kernel offers
    /// from Linux 5.8, and named only in a mode that refuses. A profile in
    /// complain mode logs what it would refuse, and one in unconfined mode,
    /// such as a profile that exists to grant a program user namespaces,
    /// refuses nothing.
    #[non_exhaustive]
    AppArmor {
        /// The profile's name, or a stack's names joined by `//&`, as the
        /// kernel writes them.
        profile: String,
        /// The mode, as the kernel writes it: `enforce` or `kill`, or `mixed`
        /// for a stack whose profiles' modes differ.
        mode: String,
    },
}

impl Confinement {
    /// The confinement an AppArmor label states, as the kernel writes one for
    /// a process: the profile's name, or a stack's, then its mode in
    /// parentheses, or `unconfined` alone for a process no profile confines.
    /// `None` for that, and for a mode that refuses nothing.
    ///
    /// A profile's name can hold ` (`, so the mode is what follows the last
    /// one, which the kernel writes after the name.
    fn of_apparmor_label(label: &str) -> Option<Confinement> {
        let label = label.trim_end_matches(['\n', '\0']);
        let (profile, mode) = label.strip_suffix(')')?.rsplit_once(" (")?;
        if profile.is_empty() || matches!(mode, "complain" | "unconfined") {
            return None;
        }
        Some(Confinement::AppArmor {
            profile: profile.to_string(),
            mode: mode.to_string(),
        })
    }
}

impl fmt::Display for Confinement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // The name is the policy author's, not the kernel's, and an
            // Ubuntu-derived kernel lets root in a user namespace load policy
            // (`kernel.unprivileged_userns_apparmor_policy`), so it is escaped
            // as any string another party supplied is.
            Confinement::AppArmor { profile, mode } => {
                write!(f, "the AppArmor profile {profile:?} in {mode} mode")
            }
        }
    }
}

/// The security module's policy confining this process, where one confines it
/// in a mode that refuses: the AppArmor profile
/// `/proc/self/attr/apparmor/current` names.
///
/// `None` where AppArmor is not active, where no profile, or one that refuses
/// nothing, confines this process, and below Linux 5.8, which has no such
/// file. A launch's setup stage runs under the profile this process does, since
/// nothing between the fork and a mount executes a program. The exception is
/// AppArmor's restriction of unprivileged user namespaces, which moves the
/// stage into a profile of its own as it creates its user namespace, and which
/// a launch reports as [`Error::UsernsUnavailable`](crate::Error::UsernsUnavailable)
/// instead; see [`UsernsBlocker::ApparmorRestrictsUnprivilegedUserns`].
pub fn confinement() -> Option<Confinement> {
    let label = std::fs::read_to_string("/proc/self/attr/apparmor/current").ok()?;
    Confinement::of_apparmor_label(&label)
}

/// Probes whether a launch with a cgroup of its own beneath `parent`, holding
/// the tree to `limits`, would be refused its cgroup, returning why where it
/// would.
///
/// It answers what [`CageBuilder::cgroup_parent`] and
/// [`CageBuilder::cgroup_limit`] meet at launch, by the launch's own steps
/// rather than a reading of the parent's files: it creates a cgroup and its
/// leaf beneath `parent` as a launch does, enabling the controllers the limits
/// need and writing the limits, forks a short-lived child that moves itself
/// into the leaf as the launch stage moves, and removes both once the child
/// has exited. The
/// [`CgroupRefusal`] it returns is the one the launch would fail with, as
/// [`Error::CgroupRefused`](crate::Error::CgroupRefused). That covers a parent
/// that does not exist, one outside a cgroup v2 hierarchy or on a read-only
/// one, one not delegated to this process, a missing controller, a parent
/// holding processes, a limit's file the kernel lacks, and a caller in a cgroup
/// the launch cannot move out of into the parent's subtree.
///
/// `None` means a launch would be given its cgroup. It also means a step failed
/// for a reason of the host's that no refusal names, such as running out of
/// descriptors, which a launch reports as
/// [`Error::Cgroup`](crate::Error::Cgroup), or that a value the build
/// refuses, such as a relative `parent`, stopped the probe before it began.
///
/// The probe changes the parent as a launch does, and as a launch leaves it:
/// the controllers the limits need, and the `memory` and `pids` controllers a
/// launch accounts with where the parent offers them, stay enabled in its
/// `cgroup.subtree_control`. A parent holding processes refuses before
/// anything is changed.
///
/// [`CageBuilder::cgroup_parent`]: crate::CageBuilder::cgroup_parent
/// [`CageBuilder::cgroup_limit`]: crate::CageBuilder::cgroup_limit
/// [`CgroupRefusal`]: crate::CgroupRefusal
pub fn cgroup_blocker(
    parent: impl AsRef<Path>,
    limits: &[crate::CgroupLimit],
) -> Option<crate::CgroupRefusal> {
    crate::cgroup::probe(parent.as_ref(), limits)
}

/// The directory of the cgroup v2 hierarchy that this process runs in, as
/// this process's mount table places it: `/sys/fs/cgroup/user.slice/…` on a
/// host that mounts the hierarchy at `/sys/fs/cgroup`.
///
/// `None` where this process is in no cgroup v2 hierarchy, or where none its
/// mount table shows holds its cgroup, as inside a cgroup namespace whose
/// hierarchy was mounted from outside it.
///
/// A caller that runs in a delegated cgroup names it with
/// [`CageBuilder::cgroup_parent`] once it has moved itself into a leaf beside
/// the sandboxes' cgroups, since a cgroup holding processes cannot enable a
/// controller for its children. The move is the caller's to make: the library
/// moves no process of the caller's. [`cgroup_blocker`] then answers whether
/// the cgroup can hold a launch's.
///
/// A process moves with its threads, except a thread already exiting, which
/// the kernel leaves in the cgroup until its exit completes. Until then the
/// cgroup cannot enable a controller for its children, and a launch whose
/// limits need one is refused with [`CgroupRefusal::ParentHoldsProcesses`],
/// although `cgroup.procs`, which lists only each process's leader, may list
/// nothing. A caller whose threads can be ending as it moves waits for the
/// cgroup's `cgroup.threads` to list none.
///
/// [`CageBuilder::cgroup_parent`]: crate::CageBuilder::cgroup_parent
/// [`CgroupRefusal::ParentHoldsProcesses`]: crate::CgroupRefusal::ParentHoldsProcesses
pub fn own_cgroup() -> Option<PathBuf> {
    let membership = std::fs::read("/proc/self/cgroup").ok()?;
    let mountinfo = mount_table()?;
    cgroup_directory(&membership, &mountinfo)
}

/// Where the cgroup `membership`, a `/proc/self/cgroup`, names in the cgroup
/// v2 hierarchy lies in `mountinfo`, a `/proc/self/mountinfo` table: beneath
/// the first cgroup v2 mount whose root holds it.
///
/// Both are read as bytes. A cgroup is named by whoever creates it, the owner
/// of a delegated one among them, and the kernel writes its path into
/// `membership` as it stands, so a name that is not UTF-8 is a name like any
/// other.
fn cgroup_directory(membership: &[u8], mountinfo: &[u8]) -> Option<PathBuf> {
    // The unified hierarchy's line has hierarchy id 0 and no controller list.
    let own = crate::path::from_bytes(
        membership
            .split(|&byte| byte == b'\n')
            .find_map(|line| line.strip_prefix(b"0::"))?,
    );
    cgroup2_mounts(mountinfo).find_map(|entry| {
        let beneath = own.strip_prefix(&entry.root).ok()?;
        Some(match beneath.as_os_str().is_empty() {
            true => entry.mount_point,
            false => entry.mount_point.join(beneath),
        })
    })
}

/// How much more memory this process can take before a cgroup stops it, as
/// far as the cgroups it runs in say: for its own cgroup and each one above
/// it, the lower of `memory.max` and `memory.high`, less what the cgroup holds
/// that the kernel cannot give back, and the least of those.
///
/// What a cgroup holds is its `memory.current`. The page cache is counted in
/// it, and a run that writes a tree fills the cgroup with cache up to its
/// limit, which the kernel drops as the memory is wanted: `memory.stat`'s
/// `inactive_file` and `active_file` are that, and are left out.
///
/// `None` where no cgroup of the v2 hierarchy limits the process, or the
/// hierarchy cannot be read. A limit of the v1 hierarchy is not read.
#[cfg(feature = "tarball")]
pub(crate) fn cgroup_memory_room() -> Option<u64> {
    let own = own_cgroup()?;
    let mut least = None;
    for cgroup in own.ancestors() {
        // Every cgroup has this file, the hierarchy's root too, and a
        // directory above the hierarchy's mount has none.
        if !cgroup.join("cgroup.controllers").exists() {
            break;
        }
        let read = |file: &str| std::fs::read(cgroup.join(file)).ok();
        let room = cgroup_room(
            read("memory.max").as_deref(),
            read("memory.high").as_deref(),
            read("memory.current").as_deref(),
            read("memory.stat").as_deref(),
        );
        least = match (least, room) {
            (Some(least), Some(room)) => Some(u64::min(least, room)),
            (least, room) => least.or(room),
        };
    }
    least
}

/// The room one cgroup leaves, from its `memory.max`, `memory.high`,
/// `memory.current` and `memory.stat` as read, each `None` where the cgroup
/// has no such file, as its hierarchy's root has none and a cgroup without the
/// memory controller has none. `None` where the cgroup states no limit, or
/// what it holds cannot be read: a limit with nothing to hold against it says
/// nothing of the room.
#[cfg(feature = "tarball")]
fn cgroup_room(
    max: Option<&[u8]>,
    high: Option<&[u8]>,
    current: Option<&[u8]>,
    stat: Option<&[u8]>,
) -> Option<u64> {
    // A file that states no limit reads `max`, which is no number.
    let stated = |file: Option<&[u8]>| crate::number::digits::<u64>(file?.trim_ascii());
    let limit = match (stated(max), stated(high)) {
        (Some(max), Some(high)) => max.min(high),
        (max, high) => max.or(high)?,
    };
    let current = stated(current)?;
    let reclaimable = stat
        .unwrap_or_default()
        .split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let (name, value) = line.split_at(line.iter().position(|&byte| byte == b' ')?);
            matches!(name, b"inactive_file" | b"active_file")
                .then(|| crate::number::digits::<u64>(value.trim_ascii()))?
        })
        .fold(0, u64::saturating_add);
    Some(limit.saturating_sub(current.saturating_sub(reclaimable)))
}

/// How much memory the host could give a new workload without swapping, by
/// the kernel's own estimate: `MemAvailable` of `/proc/meminfo`. `None` where
/// it cannot be read.
#[cfg(feature = "tarball")]
pub(crate) fn available_memory() -> Option<u64> {
    meminfo_available(&std::fs::read("/proc/meminfo").ok()?)
}

/// `MemAvailable` of `meminfo`, a `/proc/meminfo`, in bytes. The kernel
/// states it in kibibytes.
#[cfg(feature = "tarball")]
fn meminfo_available(meminfo: &[u8]) -> Option<u64> {
    let stated = meminfo
        .split(|&byte| byte == b'\n')
        .find_map(|line| line.strip_prefix(b"MemAvailable:"))?
        .trim_ascii();
    let kibibytes = crate::number::digits::<u64>(stated.strip_suffix(b"kB")?.trim_ascii())?;
    kibibytes.checked_mul(1024)
}

/// Whether the process that connected the other end of `socket`, a connected
/// unix socket, runs in this process's own user namespace.
///
/// For a program that serves a socket on behalf of a sandbox, such as one that
/// runs further commands in it through [`Running::exec`], and must refuse what
/// the sandbox's own processes send it. Their credentials do not set them
/// apart: a sandbox maps its identities onto the caller's, so `SO_PEERCRED`
/// reports a sandboxed process with the caller's own uid and gid, and a check
/// of the uid admits it. Its user namespace does: every sandbox's process runs
/// in a namespace nested below the caller's.
// A restriction exists only where the hardening feature is built, and a link to
// it does not resolve elsewhere, so the sentence naming it is written for that
// build alone.
#[cfg_attr(
    feature = "hardening",
    doc = "A [`Restriction`](crate::Restriction)'s command runs in the caller's own, so it \
           is not told apart here, and a socket it can reach is one it can use."
)]
///
/// The peer is the process that called `connect`, or, where `socket` is the end
/// that did, the one that called `listen`, so either end can ask. The kernel
/// names it most exactly from Linux 6.11, by a pidfd and the namespace the
/// pidfd's process runs in. From Linux 6.5 the namespace is read through
/// `/proc` by the pid that pidfd's process holds, and counts only where that
/// process still runs once it has been read. Before 6.5 the pid is
/// `SO_PEERCRED`'s, opened as a pidfd and read the same way, which leaves a
/// window between the connection and the check: a peer that exited in it can
/// have its pid taken by another process, which is then the one asked about.
///
/// # Errors
///
/// The OS error where the peer cannot be read: it has exited, has no pid in
/// this process's PID namespace, or runs where this process may not read its
/// namespace, or `/proc` is not mounted. A caller refusing what it cannot
/// place refuses such a peer.
///
/// [`Running::exec`]: crate::Running::exec
pub fn peer_in_own_user_namespace(socket: impl AsFd) -> std::io::Result<bool> {
    let own = crate::mechanism::NamespaceId::own_user()?;
    Ok(crate::mechanism::peer::of_peer(socket.as_fd())? == own)
}

/// The effective uid of the process at the other end of `socket`, a connected
/// unix socket, as `SO_PEERCRED` reports it.
///
/// For a program that connects to a socket whose server it must know before it
/// trusts it with something, such as descriptors of its own. The uid is the one
/// the process had when it called `connect`, or, where `socket` is the end that
/// did, when the other called `listen`.
///
/// The uid is as this process's user namespace numbers it, which is not enough
/// to place the peer: a sandbox's process reports the uid its sandbox maps it
/// from, the caller's own by default, and a uid this namespace's map does not
/// hold reads as the overflow uid. [`peer_in_own_user_namespace`] says whether
/// the uid is one of this namespace's own. A socket with no such peer, one that
/// is not connected or not a unix one, reads as `u32::MAX`, which is no one's.
///
/// # Errors
///
/// The OS error where `socket` is not a socket.
pub fn peer_uid(socket: impl AsFd) -> std::io::Result<u32> {
    Ok(crate::mechanism::sys::socket_peer_uid(socket.as_fd())?)
}

/// The pid of the process at the other end of `socket`, a connected unix
/// socket, as `SO_PEERCRED` reports it, or `None` where this process's PID
/// namespace has no pid for it.
///
/// For a record of who asked for something, such as a log line. It is the
/// process that called `connect`, or, where `socket` is the end that did, the
/// one that called `listen`. That process can have exited since, or have handed
/// its end to another, and once it has exited its pid can be another
/// process's. So a pid places no peer and authorizes nothing:
/// [`peer_in_own_user_namespace`] and [`peer_uid`] are what a server admits a
/// client by.
///
/// A socket with no such peer, one that is not connected or not a unix one, has
/// no pid either.
///
/// # Errors
///
/// The OS error where `socket` is not a socket.
pub fn peer_pid(socket: impl AsFd) -> std::io::Result<Option<u32>> {
    let pid = crate::mechanism::sys::socket_peer_pid(socket.as_fd())?;
    Ok(pid.map(|pid| pid.as_raw_nonzero().get().unsigned_abs()))
}

/// The procfs entries the kernel keeps as permanently empty directories for
/// other filesystems to mount on, relative to the procfs's root. A mount on
/// one leaves the procfs fully visible.
const PROCFS_MOUNT_POINTS: [&str; 2] = ["sys/fs/binfmt_misc", "fs/nfsd"];

/// The mounts lying on entries of every procfs in `mountinfo`, a
/// `/proc/self/mountinfo` table, or `None` where the table holds no procfs, or
/// holds one no mount covers.
///
/// A procfs counts where it is mounted at its own root, which a bind of one of
/// its subdirectories is not. What covers it is every mount whose parent it is,
/// except one on a [permanently empty directory](PROCFS_MOUNT_POINTS). A mount
/// stacked on such a mount covers that mount and not the procfs.
fn procfs_covers(mountinfo: &[u8]) -> Option<Vec<PathBuf>> {
    let mounts: Vec<MountEntry> = mount_entries(mountinfo, |_| true).collect();
    let mut covering = Vec::new();
    let mut found = false;
    for procfs in mounts
        .iter()
        .filter(|entry| entry.fstype == b"proc" && entry.root == Path::new("/"))
    {
        found = true;
        let covers: Vec<&PathBuf> = mounts
            .iter()
            .filter(|entry| entry.parent == procfs.id && entry.id != procfs.id)
            .filter(|entry| {
                entry
                    .mount_point
                    .strip_prefix(&procfs.mount_point)
                    .is_ok_and(|beneath| {
                        !PROCFS_MOUNT_POINTS
                            .iter()
                            .any(|empty| beneath == Path::new(empty))
                    })
            })
            .map(|entry| &entry.mount_point)
            .collect();
        if covers.is_empty() {
            return None;
        }
        covering.extend(covers.into_iter().cloned());
    }
    found.then_some(covering)
}

/// The mounts of the cgroup v2 hierarchy in `mountinfo`, a
/// `/proc/self/mountinfo` table, in the table's order: the hierarchy's own
/// mount and every bind of a directory of it.
pub(crate) fn cgroup2_mounts(mountinfo: &[u8]) -> impl Iterator<Item = MountEntry> + '_ {
    mount_entries(mountinfo, |fstype| fstype == b"cgroup2")
}

/// This process's mount table, `/proc/self/mountinfo`, read whole, or `None`
/// where it cannot be read.
///
/// The one read of the table: the procfs diagnostic, [`own_cgroup`] and a
/// restriction's cgroup check each parse it through [`MountEntry`], and each
/// keeps its own answer for a table it cannot read. It is read as bytes, not
/// text. The kernel writes a mount's path as it stands but for the four bytes
/// it escapes, so a path that is not UTF-8 reaches the table unchanged, and
/// one such mount anywhere in the namespace would make the whole table
/// unreadable as text.
pub(crate) fn mount_table() -> Option<Vec<u8>> {
    std::fs::read("/proc/self/mountinfo").ok()
}

/// The lines of `mountinfo`, a `/proc/self/mountinfo` table, that read as
/// mounts of a filesystem type `wanted` takes, in the table's order.
fn mount_entries(
    mountinfo: &[u8],
    wanted: impl Fn(&[u8]) -> bool,
) -> impl Iterator<Item = MountEntry> {
    mountinfo
        .split(|&byte| byte == b'\n')
        .filter_map(move |line| MountEntry::parse(line, &wanted))
}

/// One line of a `/proc/self/mountinfo` table: the fields of it the crate
/// reads.
pub(crate) struct MountEntry {
    /// The mount's id.
    id: u64,
    /// The id of the mount it is mounted on.
    parent: u64,
    /// The directory of its filesystem that the mount presents.
    root: PathBuf,
    /// Where it is mounted.
    pub(crate) mount_point: PathBuf,
    /// Its filesystem type, as the table writes it: a FUSE filesystem's
    /// subtype is its server's to name.
    fstype: Vec<u8>,
    /// Its filesystem's options, the superblock's, comma-separated, which a
    /// mount of a filesystem shares with every other mount of it.
    super_options: Vec<u8>,
}

impl MountEntry {
    /// Reads one line, or `None` where it is not one the kernel writes or its
    /// filesystem type is not one `wanted` takes, which is asked before
    /// anything of the line is copied: a host can hold thousands of mounts.
    ///
    /// The fields are space-separated, with optional fields before a lone `-`
    /// and the filesystem type after it. A path is written with a space, a tab,
    /// a newline and a backslash as three-digit octal escapes, and every other
    /// byte as it is.
    fn parse(line: &[u8], wanted: impl Fn(&[u8]) -> bool) -> Option<MountEntry> {
        let mut fields = line.split(|&byte| byte == b' ');
        let id = number::digits(fields.next()?)?;
        let parent = number::digits(fields.next()?)?;
        let _device = fields.next()?;
        let root = fields.next()?;
        let mount_point = fields.next()?;
        let mut filesystem = fields.skip_while(|field| *field != b"-").skip(1);
        let fstype = filesystem.next().filter(|fstype| wanted(fstype))?;
        let _source = filesystem.next();
        let super_options = filesystem.next().unwrap_or_default().to_vec();
        Some(MountEntry {
            id,
            parent,
            root: unescape_mount_path(root)?,
            mount_point: unescape_mount_path(mount_point)?,
            fstype: fstype.to_vec(),
            super_options,
        })
    }

    /// Whether the mount's filesystem carries the option `name`: `nsdelegate`
    /// on a mount of the cgroup v2 hierarchy, for one, which the kernel sets
    /// for the whole hierarchy and shows on each of its mounts.
    pub(crate) fn has_option(&self, name: &[u8]) -> bool {
        self.super_options
            .split(|&byte| byte == b',')
            .any(|option| option == name)
    }
}

/// A mount table path with its octal escapes decoded, or `None` where an
/// escape is malformed.
///
/// The kernel writes an escape as a backslash and three octal digits, and a
/// backslash in a path as such an escape itself, so the three bytes after a
/// backslash it wrote are octal digits, and spell one byte. They are read digit
/// by digit, since `from_str_radix` also takes a leading `+`.
fn unescape_mount_path(bytes: &[u8]) -> Option<PathBuf> {
    let mut path = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\' {
            let digits = bytes.get(at + 1..at + 4)?;
            let byte = digits.iter().try_fold(0u8, |byte, digit| match digit {
                b'0'..=b'7' => byte.checked_mul(8)?.checked_add(digit - b'0'),
                _ => None,
            })?;
            path.push(byte);
            at += 4;
        } else {
            path.push(bytes[at]);
            at += 1;
        }
    }
    Some(crate::path::from_bytes(&path).to_path_buf())
}

/// Reads a sysctl's file under `/proc/sys`, for the leading integer it holds.
///
/// A file that does not exist is a sysctl the running kernel lacks. A read the
/// kernel refuses, as it refuses an unprivileged process one of a sysctl only
/// root may read, and contents that do not parse are
/// [`SysctlReading::Unreadable`]. A caller asking only for a value takes
/// [`SysctlReading::value`], for which both are a setting it cannot weigh.
fn sysctl(path: &str) -> SysctlReading {
    match std::fs::read_to_string(path) {
        Ok(contents) => contents
            .split_whitespace()
            .next()
            .and_then(|value| value.parse().ok())
            .map_or(SysctlReading::Unreadable, SysctlReading::Value),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => SysctlReading::Absent,
        Err(_) => SysctlReading::Unreadable,
    }
}

/// The ids the kernel presents an owner or a group as to a user namespace whose
/// map does not hold it: the overflow uid and gid, `nobody` and `nogroup`.
///
/// Read from `/proc/sys/kernel/overflowuid` and `overflowgid`, which a host may
/// set, and 65534 each, the kernel's default, where either cannot be read.
#[cfg(feature = "tarball")]
pub(crate) fn overflow_ids() -> (u32, u32) {
    let read = |path| {
        sysctl(path)
            .value()
            .and_then(|id| u32::try_from(id).ok())
            .unwrap_or(65534)
    };
    (
        read("/proc/sys/kernel/overflowuid"),
        read("/proc/sys/kernel/overflowgid"),
    )
}

/// A host condition known to make a uid/gid range map unavailable.
///
/// The single-identity map needs none of this; the conditions concern the
/// range tiers: writing a map directly requires capabilities over the parent
/// user namespace, and delegating to the shadow suite requires working,
/// privileged helpers and a subordinate allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RangeMapBlocker {
    /// The library was built without the `subid` feature, and the caller
    /// holds no capabilities over its user namespace.
    ///
    /// Without the feature the only bundled delegate writes maps directly,
    /// which requires `CAP_SETUID` and `CAP_SETGID` — running as root, or
    /// inside an already range-mapped namespace.
    SubidFeatureDisabled,
    /// The calling process runs under `no_new_privs`, so the shadow suite's
    /// helpers run without their privilege.
    ///
    /// A helper holds its privilege as a setuid bit or a file capability, and
    /// an exec under `no_new_privs` honours neither, so every map it is asked to
    /// write fails with `EPERM`. The flag is inherited and cannot be cleared:
    /// a process started under a service manager's `NoNewPrivileges=` setting,
    /// or by a launcher that set it, has it for good. The remedy is to start
    /// the caller without it.
    NoNewPrivileges,
    /// A shadow suite helper is not on `PATH`.
    ///
    /// The commonest cause is a container runtime installed without its
    /// recommended packages. The helpers ship with the shadow suite's
    /// subordinate-id tools: `uidmap` on Debian, Devuan, and Ubuntu,
    /// `shadow-subids` on Alpine, `shadow` elsewhere.
    #[non_exhaustive]
    HelperMissing {
        /// The missing helper, `newuidmap` or `newgidmap`.
        helper: &'static str,
    },
    /// A helper exists but holds no privilege.
    ///
    /// A working helper is either setuid-root or carries the needed
    /// capability as a file capability; this one is neither. openSUSE's
    /// `shadow.paranoid` permissions profile ships the helpers this way,
    /// and a copy that did not preserve `security.*` extended attributes
    /// loses a file capability while leaving the file looking intact.
    #[non_exhaustive]
    HelperUnprivileged {
        /// The unprivileged helper.
        path: PathBuf,
    },
    /// A subordinate file is a symbolic link, which the helpers refuse.
    ///
    /// `newuidmap` opens the file with `O_NOFOLLOW` and reports the
    /// refusal as a missing-privilege error, obscuring the real cause.
    #[non_exhaustive]
    SubordinateFileSymlink {
        /// The offending file, `/etc/subuid` or `/etc/subgid`.
        path: &'static str,
    },
    /// The calling user has no subordinate id allocation.
    NoSubordinateAllocation,
    /// The caller's subordinate allocation could not be determined at all.
    ///
    /// Distinct from [`NoSubordinateAllocation`](Self::NoSubordinateAllocation),
    /// which is the query answering that there is none. This is the query
    /// failing to answer: `getsubids` exists but did not report, a file that
    /// says what the caller holds cannot be read, or `nsswitch.conf` sources
    /// subordinate ids from a module beyond `files` and `getsubids`, the only
    /// tool that consults it, is not installed. On that last host the
    /// subordinate files are not the authority, so the remedy is to install
    /// `getsubids`, not to add entries to them.
    #[non_exhaustive]
    SubordinateAllocationUnknown {
        /// What the query could not do, and what would let it.
        reason: String,
    },
    /// A helper holds its privilege, but on a filesystem mounted `nosuid`,
    /// where the kernel honours neither a setuid bit nor a file capability.
    ///
    /// Executed there, the helper runs with the caller's own ids and
    /// capabilities, and every map it is asked to write fails.
    #[non_exhaustive]
    HelperOnNosuidMount {
        /// The helper.
        path: PathBuf,
    },
}

impl fmt::Display for RangeMapBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RangeMapBlocker::SubidFeatureDisabled => f.write_str(
                "the caller holds no CAP_SETUID/CAP_SETGID over its user namespace, and the \
                 library was built without the `subid` feature, so no delegate can establish \
                 a range map; enable the feature, or run with those capabilities",
            ),
            RangeMapBlocker::NoNewPrivileges => f.write_str(
                "the calling process runs under no_new_privs, so newuidmap and newgidmap run \
                 without the setuid bit or file capability that is their privilege; start the \
                 caller without the flag",
            ),
            RangeMapBlocker::HelperMissing { helper } => write!(
                f,
                "{helper} was not found on PATH; install the shadow suite's subordinate-id \
                 helpers (packaged as uidmap on Debian and Ubuntu, shadow-subids on Alpine, \
                 and shadow on most other distributions)",
            ),
            RangeMapBlocker::HelperUnprivileged { path } => write!(
                f,
                "{} is neither setuid-root nor granted a file capability, so it cannot \
                 establish maps; reinstall the shadow suite's subordinate-id helpers or \
                 restore the packaged privilege",
                path.display(),
            ),
            RangeMapBlocker::SubordinateFileSymlink { path } => write!(
                f,
                "{path} is a symbolic link, which the shadow helpers refuse to follow; make \
                 it a regular file",
            ),
            RangeMapBlocker::NoSubordinateAllocation => f.write_str(
                "the calling user has no subordinate id allocation; grant one with \
                 usermod --add-subuids and --add-subgids, or entries in /etc/subuid and \
                 /etc/subgid",
            ),
            RangeMapBlocker::SubordinateAllocationUnknown { reason } => write!(
                f,
                "the calling user's subordinate id allocation could not be determined: {reason}",
            ),
            RangeMapBlocker::HelperOnNosuidMount { path } => write!(
                f,
                "{} is on a filesystem mounted nosuid, which honours neither its setuid bit nor \
                 its file capability, so it cannot establish maps; install the shadow suite's \
                 subordinate-id helpers on a filesystem mounted without nosuid",
                path.display(),
            ),
        }
    }
}

/// A host condition known to prevent an unprivileged overlay-rooted cage.
///
/// A cage rooted on an overlay ([`CageBuilder::overlay_rootfs`]) mounts an
/// overlay from inside its user namespace. Two host properties gate that, and
/// each maps to a variant here.
///
/// [`CageBuilder::overlay_rootfs`]: crate::CageBuilder::overlay_rootfs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OverlayBlocker {
    /// An unprivileged overlay mount was refused.
    ///
    /// The running kernel predates unprivileged overlay in a user namespace
    /// (before Linux 5.11), the upper layer sits on an overlay itself, as a
    /// container's own root does, or the overlay filesystem is otherwise
    /// unavailable.
    Unsupported,
    /// The upper layer's filesystem does not support the `user.*` extended-
    /// attribute namespace.
    ///
    /// An unprivileged overlay records its metadata — whiteouts and opaque
    /// markers — in `user.*` xattrs. tmpfs gained support for them only in
    /// Linux 6.6; an on-disk filesystem (ext4, xfs, btrfs) supports them
    /// throughout. Place the overlay's upper layer on such a filesystem, or use
    /// a newer kernel.
    UpperUnsupported,
}

impl fmt::Display for OverlayBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OverlayBlocker::Unsupported => {
                "the kernel refused an unprivileged overlay mount; overlay in a user namespace \
                 needs Linux 5.11 or later, and an upper layer that is not on an overlay itself, \
                 as a container's own root is"
            }
            OverlayBlocker::UpperUnsupported => {
                "the upper layer's filesystem does not support user.* extended attributes, which \
                 an unprivileged overlay records its metadata in; put the upper on an on-disk \
                 filesystem such as ext4, xfs, or btrfs, or use Linux 6.6 or later for a tmpfs \
                 upper"
            }
        })
    }
}

/// Probes the host for a condition that prevents an unprivileged overlay-rooted
/// cage whose upper layer sits on the filesystem hosting `scratch_dir`.
///
/// `scratch_dir` is a directory on the filesystem the overlay's upper layer
/// will live on; the probe tests that filesystem for `user.*` xattr support and
/// forks a throwaway child that attempts an unprivileged overlay mount. It
/// returns the first blocker found, or `None` when an overlay-rooted cage should
/// be establishable.
///
/// The probe is best-effort. It creates and removes temporary files and
/// directories under `scratch_dir` and forks a short-lived child, but changes no
/// durable state; `None` is the absence of a known blocker, not a guarantee.
/// When the probe cannot set up a user namespace to test in — because
/// unprivileged user namespaces are themselves unavailable — it returns `None`
/// and leaves that diagnosis to [`userns_blocker`], the boundary that owns it.
/// Test suites use it to skip overlay tests explicitly on hosts that cannot run
/// them, as they use [`userns_blocker`] and [`range_map_blocker`].
pub fn overlay_blocker(scratch_dir: impl AsRef<Path>) -> Option<OverlayBlocker> {
    match overlay_support(scratch_dir.as_ref()) {
        OverlaySupport::Blocked(blocker) => Some(blocker),
        OverlaySupport::Supported | OverlaySupport::Unknown => None,
    }
}

/// What probing a directory's filesystem for an overlay's upper answered.
///
/// [`overlay_blocker`] without its two reasons to name no blocker joined: a
/// caller that means to remember the answer keeps one that says something of
/// the filesystem, and not one that says the probe could not be made in this
/// directory.
pub(crate) enum OverlaySupport {
    /// An overlay with its upper on this filesystem mounted.
    Supported,
    /// One cannot be established, for this reason.
    Blocked(OverlayBlocker),
    /// The probe could not be made: nothing could be written in the directory,
    /// or no user namespace created to mount one in.
    Unknown,
}

/// Whether an unprivileged overlay can be established whose upper layer sits on
/// the filesystem hosting `scratch_dir`; see [`overlay_blocker`].
pub(crate) fn overlay_support(scratch_dir: &Path) -> OverlaySupport {
    // The upper-filesystem gate first: it is a direct, fork-free xattr write on
    // the target filesystem, and it identifies the specific "upper cannot record
    // metadata" case a bare mount test would miss (a pre-6.6 tmpfs mounts but
    // cannot record whiteouts).
    let holds_user_xattr = holds_user_xattr(scratch_dir);
    if holds_user_xattr == Some(false) {
        return OverlaySupport::Blocked(OverlayBlocker::UpperUnsupported);
    }
    // The mount gate: can an unprivileged overlay mount at all on this kernel?
    match (holds_user_xattr, overlay_mounts(scratch_dir)) {
        (_, Some(false)) => OverlaySupport::Blocked(OverlayBlocker::Unsupported),
        (Some(true), Some(true)) => OverlaySupport::Supported,
        _ => OverlaySupport::Unknown,
    }
}

/// A probe entry name: `prefix` followed by 16 hex digits of kernel entropy.
///
/// Every probe entry is created exclusively — `O_EXCL` for the xattr probe's
/// file, `mkdirat` for the mount probe's directory — so an unpredictable name is
/// not what makes the probe safe against a hostile neighbour. It is what keeps
/// one from parking a squatter at a name the probe is bound to choose and
/// turning the preflight into a standing denial of service.
fn probe_name(prefix: &str) -> String {
    format!("{prefix}{}", unique_hex())
}

/// Sixteen hex digits that no two calls are likely to share, for naming a
/// filesystem entry apart from every concurrent caller's.
///
/// They are 64 random bits combined by exclusive-or with a seed: the process id
/// in the high half, which tells concurrent processes apart, and a process-wide
/// counter in the low half, which tells apart the calls of one process. With the
/// kernel's randomness, two calls share a name as often as two random numbers of
/// 64 bits are equal, and the seed adds nothing. The seed is for a host where
/// `getrandom` fails and leaves nothing behind: the name is then the seed
/// itself, which is no other call's, though a neighbour could guess it.
///
/// Neither is what makes the naming safe: every caller creates its entry with
/// `O_EXCL` or `mkdirat` and treats a collision as a failure. What the
/// randomness buys is that a neighbour cannot park a squatter at a name this is
/// bound to choose.
pub(crate) fn unique_hex() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Distinguishes calls within one process, where the pid cannot.
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let mut random = [0u8; 8];
    // A failure is tolerated: the seed then names the entry, predictably.
    let _ = fill_random(&mut random);
    let seed = (u64::from(std::process::id()) << 32)
        | (COUNTER.fetch_add(1, Ordering::Relaxed) & u64::from(u32::MAX));
    format!("{:0UNIQUE_HEX_DIGITS$x}", seed ^ u64::from_ne_bytes(random))
}

/// How many lowercase hex digits [`unique_hex`] writes: a `u64`'s, every one
/// spelled, so a reader such as the staging sweep can recognize its names.
pub(crate) const UNIQUE_HEX_DIGITS: usize = 16;

/// Fills `buf` from the kernel's randomness.
///
/// A short read is resumed where it stopped, and `EINTR` is retried. A read of
/// nothing into a buffer with room left is not an answer `getrandom` documents,
/// so it is reported as `EIO` rather than retried, which would spin. What a
/// failure leaves filled stays in `buf`.
///
/// What a failure means is the caller's to decide. [`unique_hex`] carries on
/// without the randomness, on its seed, while the network stack refuses to start
/// without the entropy its TCP sequence numbers need.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), Errno> {
    fill_from(buf, |rest| {
        // The call `clippy.toml` sends every other site here for: this is that
        // answer.
        #[expect(clippy::disallowed_methods)]
        rustix::rand::getrandom(rest, GetRandomFlags::empty())
    })
}

/// The body of [`fill_random`], with each read made by `read`.
///
/// Split so the answers the kernel rarely gives, a short read, an
/// interruption, and a read of nothing, are reachable from a test.
fn fill_from(
    buf: &mut [u8],
    mut read: impl FnMut(&mut [u8]) -> Result<usize, Errno>,
) -> Result<(), Errno> {
    let mut filled = 0;
    while filled < buf.len() {
        match read(&mut buf[filled..]) {
            Ok(0) => return Err(Errno::IO),
            Ok(read) => filled += read,
            Err(Errno::INTR) => {}
            Err(errno) => return Err(errno),
        }
    }
    Ok(())
}

/// Whether the filesystem hosting `dir` holds a `user.*` extended attribute,
/// without which it cannot back an unprivileged overlay, or `None` where the
/// probe does not say.
///
/// A write that fails for any reason other than the namespace being unsupported
/// (a full disk, a permission quirk) does not say: the probe reports only the
/// specific unsupported-namespace signal.
fn holds_user_xattr(dir: &Path) -> Option<bool> {
    // A directory that does not open, or that nothing can be written in, says
    // nothing of its filesystem.
    let parent = crate::provision::containment::open_top(dir, OFlags::RDONLY).ok()?;
    let name = probe_name(".fcage-xattr-probe-");
    let probe = create_probe_file(&parent, &name).ok()?;
    // The attribute goes on the descriptor rather than the name, so the write
    // cannot land anywhere the exclusive create did not reach.
    let result = rustix::fs::fsetxattr(&probe, "user.fcage.probe", b"1", XattrFlags::empty());
    drop(probe);
    let _ = rustix::fs::unlinkat(&parent, name.as_str(), AtFlags::empty());
    match result {
        Ok(()) => Some(true),
        Err(errno) if crate::mechanism::xattr_unsupported(errno) => Some(false),
        Err(_) => None,
    }
}

/// Creates the xattr probe's file at `name` under `parent`, refusing anything
/// already there.
///
/// `O_EXCL | O_NOFOLLOW`: the scratch directory may be shared with other local
/// users, so the probe must only ever hold a file it created itself. Anything
/// already at the name — a regular file, or a symlink aimed at a file the caller
/// can write — fails the create with `EEXIST` instead of being truncated and
/// written through.
fn create_probe_file(parent: &OwnedFd, name: &str) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(
        parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
}

/// Whether an unprivileged overlay mounts on this host, tested by mounting a
/// throwaway overlay under `scratch_dir` in a forked child.
///
/// `None` when the probe is inconclusive — it could not lay out the test
/// directories, or could not create a user namespace to test in — so only a
/// genuine mount refusal reads as one.
fn overlay_mounts(scratch_dir: &Path) -> Option<bool> {
    let parent = crate::provision::containment::open_top(scratch_dir, OFlags::RDONLY).ok()?;
    let name = probe_name(".fcage-overlay-probe-");
    // `mkdirat` refuses a name that already exists — including one another user
    // planted as a symlink — so, like the xattr probe's `O_EXCL` create, the
    // probe works only inside a directory it created itself. Mode `0700` keeps
    // the layer directories laid out below out of a neighbour's reach.
    rustix::fs::mkdirat(&parent, name.as_str(), Mode::RWXU).ok()?;

    // The probe child opens its layers by path, as the launch does; that is
    // safe because this base directory is fresh, private, and unpredictably
    // named.
    let base = scratch_dir.join(&name);
    let outcome = overlay_mount_probe(&base);
    // The mount leaves a mode-`0` directory in its work area. Empty, it goes
    // as the calling user; anything left inside it is what the single-map
    // escalation clears. Best effort: the verdict does not depend on it.
    let _ = crate::provision::remove_tree(&base, &crate::IdentityMap::Single, None);
    match outcome? {
        crate::mechanism::Probe::Allowed => Some(true),
        crate::mechanism::Probe::Refused => Some(false),
        crate::mechanism::Probe::Inconclusive => None,
    }
}

/// Lays out the probe's lower, upper, and work directories under `base` and
/// runs the fork-based mount test, returning its outcome or `None` when the
/// layout could not be prepared.
///
/// `base` was just created empty and private by [`overlay_mounts`], so
/// each layer directory is created outright: a name already taken is a surprise
/// worth failing on, not something to reuse. The child opens each layer without
/// following a link, as the launch does, so it is named by its canonical path.
fn overlay_mount_probe(base: &Path) -> Option<crate::mechanism::Probe> {
    let base = std::fs::canonicalize(base).ok()?;
    let dir = |name: &str| {
        let path = base.join(name);
        std::fs::create_dir(&path).ok()?;
        CString::new(path.into_os_string().into_vec()).ok()
    };
    let lower = dir("lower")?;
    let upper = dir("upper")?;
    let work = dir("work")?;
    Some(crate::mechanism::probe_overlay_mount(&lower, &upper, &work))
}

/// Probes the host for conditions that make a uid/gid range map unavailable,
/// returning the first one identified.
///
/// Returns `None` when a range map should be establishable: the caller holds
/// `CAP_SETUID` and `CAP_SETGID` in its effective set (enough to write a map
/// directly), or (with the `subid` feature) the shadow suite's helpers are
/// present, privileged, and backed by an allocation.
///
/// The capability check reflects the effective set only. The direct tier and
/// the kernel's map write both require the capabilities effective and do not
/// raise them from the permitted set, so a caller that has parked them in
/// `permitted` — after a privilege-lowering wrapper, say — reads as needing
/// the delegate until it raises them into effective itself.
///
/// A map naming the parent namespace's uid 0 among its outside ids needs
/// `CAP_SETFCAP` as well. That is a property of the request, which the probe
/// does not know: for a direct write the build judges it. Only a root caller's
/// own uid is outside uid 0, so an unprivileged caller's delegated map never
/// names it. A root caller's exec of a helper grants every capability in its
/// bounding set, whatever capabilities the helper's file carries, unless the
/// caller set `SECBIT_NOROOT`. shadow's helpers keep `CAP_SETFCAP` for such a
/// map since shadow 4.9. So a helper's own file capabilities do not decide it,
/// and the probe does not read them for it.
///
/// The probe is best-effort and read-only; `None` is an absence of known
/// blockers, not a guarantee.
pub fn range_map_blocker() -> Option<RangeMapBlocker> {
    // A caller that can write a map directly needs nothing else, and has no
    // blocker: no refusal of a direct write is `None` here too. The map's
    // outside ids are the request's, which the probe does not know, so it asks
    // about none of them.
    crate::idmap::direct_write_refusal(&[], crate::idmap::effective_capabilities())?;

    #[cfg(not(feature = "subid"))]
    {
        Some(RangeMapBlocker::SubidFeatureDisabled)
    }
    #[cfg(feature = "subid")]
    {
        delegated_blocker()
    }
}

/// The delegated-tier checks behind [`range_map_blocker`]: whatever stops the
/// helpers themselves, then the allocation.
#[cfg(feature = "subid")]
fn delegated_blocker() -> Option<RangeMapBlocker> {
    if let Err(blocker) = shadow_helpers() {
        return Some(blocker);
    }

    match crate::idmap::probe_allocation() {
        None => {}
        Some((_, crate::idmap::AllocationUnusable::Empty)) => {
            return Some(RangeMapBlocker::NoSubordinateAllocation);
        }
        // The query could not answer, which is a different diagnosis from an
        // empty allocation and has a different remedy — most often "install
        // getsubids", on a host whose subordinate ids come from a directory
        // service rather than from the files. Reporting the empty-allocation
        // blocker here would advise adding /etc/subuid entries, which on such a
        // host is wrong twice over: the user may well have an allocation, and
        // the files are not the authority.
        Some((kind, unusable)) => {
            return Some(RangeMapBlocker::SubordinateAllocationUnknown {
                reason: unusable.to_string(kind),
            });
        }
    }

    None
}

/// The shadow suite's helpers, at the absolute paths they were found and judged
/// at.
#[cfg(feature = "subid")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShadowHelpers {
    /// The helper that writes a uid map.
    pub(crate) newuidmap: PathBuf,
    /// The helper that writes a gid map.
    pub(crate) newgidmap: PathBuf,
}

/// The shadow suite's helpers on this host, or why they cannot establish a map
/// where something known stands in their way.
///
/// The conditions are the caller's own `no_new_privs`, a helper absent from
/// `PATH`, holding no privilege, or on a filesystem mounted `nosuid`, which
/// honours none, and a subordinate file the helpers refuse to open. Each one
/// fails every map the helpers are asked to write, whatever the request and
/// whatever the allocation.
///
/// The one answer to whether the helpers can work here.
/// [`SubidMapper`](crate::SubidMapper)'s `resolve` asks it before it reports a
/// map, so a build and a provisioner's preflight refuse a host the launch would
/// fail on. [`range_map_blocker`] asks it before the allocation, so the probe
/// and the delegate name the same condition. A helper is judged at the path
/// [`find_on_path`] resolves, which the answer carries: the delegate executes
/// the helper there, and looks for it no second time.
#[cfg(feature = "subid")]
pub(crate) fn shadow_helpers() -> Result<ShadowHelpers, RangeMapBlocker> {
    use rustix::thread::CapabilitySet;

    // First, since it defeats every helper whatever the helper's own state.
    if crate::idmap::no_new_privs() {
        return Err(RangeMapBlocker::NoNewPrivileges);
    }

    let found = |helper, capability| {
        let path = find_on_path(helper).ok_or(RangeMapBlocker::HelperMissing { helper })?;
        let privilege = helper_privilege(&path, capability);
        let nosuid = on_nosuid_mount(&path);
        judge_helper(path, privilege, nosuid)
    };
    let helpers = ShadowHelpers {
        newuidmap: found("newuidmap", CapabilitySet::SETUID)?,
        newgidmap: found("newgidmap", CapabilitySet::SETGID)?,
    };

    for path in ["/etc/subuid", "/etc/subgid"] {
        if std::fs::symlink_metadata(path)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(RangeMapBlocker::SubordinateFileSymlink { path });
        }
    }

    Ok(helpers)
}

/// Whether the helper at `path`, holding `privilege`, can work, on a
/// filesystem mounted `nosuid` or not.
#[cfg(feature = "subid")]
fn judge_helper(
    path: PathBuf,
    privilege: HelperPrivilege,
    nosuid: bool,
) -> Result<PathBuf, RangeMapBlocker> {
    match privilege {
        HelperPrivilege::None => Err(RangeMapBlocker::HelperUnprivileged { path }),
        HelperPrivilege::SetuidRoot | HelperPrivilege::FileCaps if nosuid => {
            Err(RangeMapBlocker::HelperOnNosuidMount { path })
        }
        HelperPrivilege::SetuidRoot | HelperPrivilege::FileCaps => Ok(path),
    }
}

/// Whether the filesystem `path` lies on is mounted `nosuid`, where an exec
/// gains neither a setuid bit's ids nor a file capability. A mount `statvfs`
/// cannot read is taken for one without the option.
#[cfg(feature = "subid")]
fn on_nosuid_mount(path: &std::path::Path) -> bool {
    rustix::fs::statvfs(path)
        .is_ok_and(|mount| mount.f_flag.contains(rustix::fs::StatVfsMountFlags::NOSUID))
}

/// How a shadow helper holds its privilege, if at all.
///
/// A file-capability helper needs only the one capability its map file asks
/// for. `CAP_SETFCAP` matters only to a map naming the parent namespace's uid 0,
/// which is a root caller's, and a root caller's exec does not take its
/// capabilities from the file; see [`range_map_blocker`].
#[cfg(feature = "subid")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelperPrivilege {
    /// Setuid-root: full privilege when run.
    SetuidRoot,
    /// File capabilities carrying the needed `CAP_SETUID`/`CAP_SETGID`.
    FileCaps,
    /// Neither: the helper cannot work.
    None,
}

/// Determines a helper's privilege: the setuid bit, or the needed capability
/// in its `security.capability` extended attribute. Podman's probe accepts
/// either, and so does this one; a mode check alone would misreport
/// capability-based installations (Alpine's, for one) as unprivileged.
#[cfg(feature = "subid")]
fn helper_privilege(
    path: &std::path::Path,
    capability: rustix::thread::CapabilitySet,
) -> HelperPrivilege {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    if let Ok(meta) = std::fs::metadata(path)
        && meta.uid() == 0
        && meta.permissions().mode() & 0o4000 != 0
    {
        return HelperPrivilege::SetuidRoot;
    }

    let mut buf = [0u8; 40];
    let Ok(len) = rustix::fs::getxattr(path, crate::file_capability::NAME, &mut buf[..]) else {
        return HelperPrivilege::None;
    };
    file_capability_privilege(&buf[..len], capability)
}

/// What a helper's `security.capability` attribute grants it, for a helper
/// that needs `capability`.
///
/// The kernel reports a capability that counts in the reader's user namespace
/// in the plain form, whichever it is stored in, and one that counts only in
/// another in the namespaced form, with that namespace's root. Executed here,
/// a helper carrying the second is granted nothing, and so is one carrying a
/// value the kernel does not report.
#[cfg(feature = "subid")]
fn file_capability_privilege(
    attribute: &[u8],
    capability: rustix::thread::CapabilitySet,
) -> HelperPrivilege {
    let Some(held) = crate::file_capability::FileCapability::decode(attribute) else {
        return HelperPrivilege::None;
    };
    if held.root().is_some_and(|root| root != 0) {
        return HelperPrivilege::None;
    }
    // Without the effective flag the capability is permitted but not raised
    // at exec, so a helper that is not itself capability-aware — and
    // `newuidmap` is not — runs without it and fails. Reporting such a helper
    // as privileged would have the probe name no blocker where there is one.
    if !held.effective() {
        return HelperPrivilege::None;
    }
    if u64::from(held.permitted_low()) & capability.bits() == 0 {
        return HelperPrivilege::None;
    }
    HelperPrivilege::FileCaps
}

/// Finds an executable on `PATH`, returning its absolute path.
///
/// What the helpers are found by, and the tools the delegate asks for the
/// caller's allocation.
///
/// Only absolute `PATH` entries are searched. An empty or relative entry names
/// the process's working directory, and resolving a privileged helper against
/// whatever directory the process happens to be in is not a lookup this should
/// perform; [`command::search_candidates`](crate::command) takes the same position for
/// the sandbox's own path lookup, for the same reason. A file the caller has no
/// execute permission on is passed over, as an `execvp` of the name passes over
/// it: the permission is asked of the caller's effective ids, which are what an
/// exec is judged by, and a permission bit set for someone else is not it.
#[cfg(feature = "subid")]
pub(crate) fn find_on_path(name: &str) -> Option<PathBuf> {
    find_in(&std::env::var_os("PATH")?, name)
}

/// [`find_on_path`], among the entries of `path`.
#[cfg(feature = "subid")]
fn find_in(path: &std::ffi::OsStr, name: &str) -> Option<PathBuf> {
    use rustix::fs::{Access, CWD, accessat};

    for dir in std::env::split_paths(path) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(name);
        if let Ok(meta) = std::fs::metadata(&candidate)
            && meta.is_file()
            && permitted(|flags| accessat(CWD, &candidate, Access::EXEC_OK, flags))
        {
            return Some(candidate);
        }
    }
    None
}

/// Whether `ask`, an access check, permits the caller, asked of its effective
/// ids where the host can be.
///
/// The check that takes a flag is `faccessat2`, which arrived in Linux 5.8,
/// two releases after the kernel this crate runs on. An older kernel answers
/// it `ENOSYS`, and a seccomp profile written before the call existed answers
/// `EPERM`, which no access check gives a request to execute. Either way the
/// question goes to the call that takes no flag, which every kernel has and
/// such a profile allows. It judges by the real ids, which are the effective
/// ones in every caller but a set-id program.
#[cfg(feature = "subid")]
fn permitted(ask: impl Fn(rustix::fs::AtFlags) -> Result<(), rustix::io::Errno>) -> bool {
    use rustix::fs::AtFlags;
    use rustix::io::Errno;

    match ask(AtFlags::EACCESS) {
        Ok(()) => true,
        Err(Errno::NOSYS | Errno::PERM) => ask(AtFlags::empty()).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::{Scratch, set_mode};

    use super::*;

    #[cfg(feature = "tarball")]
    #[test]
    fn a_cgroups_room_is_its_limit_less_what_it_cannot_give_back() {
        let stat = b"anon 1000\nfile 5000\ninactive_file 3000\nactive_file 1500\nshmem 500\n";
        let room = |max: &[u8], high: &[u8]| {
            cgroup_room(Some(max), Some(high), Some(b"7000\n"), Some(stat))
        };
        // Of the 7000 held, 4500 is page cache the kernel drops.
        assert_eq!(room(b"10000\n", b"max\n"), Some(7500));
        // The lower of the two limits is the one that is met first.
        assert_eq!(room(b"10000\n", b"8000\n"), Some(5500));
        assert_eq!(room(b"max\n", b"9000\n"), Some(6500));
        assert_eq!(room(b"max\n", b"max\n"), None, "no limit is stated");
        // The hierarchy's root has none of the files.
        assert_eq!(cgroup_room(None, None, None, None), None);
        // A limit says nothing of the room where what is held cannot be read.
        assert_eq!(cgroup_room(Some(b"10000\n"), None, None, Some(stat)), None);
        // Without the breakdown, everything held counts.
        let held = |current: &[u8]| cgroup_room(Some(b"10000\n"), None, Some(current), None);
        assert_eq!(held(b"7000\n"), Some(3000));
        assert_eq!(
            held(b"12000\n"),
            Some(0),
            "a cgroup over its limit has none"
        );
    }

    #[cfg(feature = "tarball")]
    #[test]
    fn available_memory_is_read_from_meminfo_in_bytes() {
        let meminfo = b"MemTotal:       32000000 kB\nMemFree:         1000000 kB\n\
            MemAvailable:   20000000 kB\nBuffers:               1 kB\n";
        assert_eq!(meminfo_available(meminfo), Some(20_000_000 * 1024));
        assert_eq!(meminfo_available(b"MemTotal: 1 kB\n"), None);
        assert_eq!(meminfo_available(b"MemAvailable: plenty kB\n"), None);
        assert_eq!(meminfo_available(b"MemAvailable: 12\n"), None, "no unit");
        // This host's own reads, whatever its cgroups say.
        assert!(available_memory().is_some_and(|available| available > 0));
        let _ = cgroup_memory_room();
    }
    #[cfg(feature = "subid")]
    use crate::file_capability;

    #[test]
    fn a_process_s_cgroup_lies_beneath_the_cgroup2_mount_that_holds_it() {
        let table = "24 30 0:22 / /sys rw,nosuid - sysfs sysfs rw\n\
                     31 24 0:27 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw\n";
        let at = |membership: &str, table: &str| {
            cgroup_directory(membership.as_bytes(), table.as_bytes())
        };
        assert_eq!(
            at("0::/user.slice/run-r1.scope\n", table),
            Some(PathBuf::from("/sys/fs/cgroup/user.slice/run-r1.scope"))
        );
        assert_eq!(at("0::/\n", table), Some(PathBuf::from("/sys/fs/cgroup")));
        // A v1 hierarchy's line names no cgroup of the unified one.
        assert_eq!(at("1:name=systemd:/user.slice\n", table), None);
        assert_eq!(
            at("0::/a\n", "24 30 0:22 / /sys rw - sysfs sysfs rw\n"),
            None
        );
        // A mount presenting a subtree holds only what lies beneath its root.
        let subtree = "40 30 0:27 /machine/ct /mnt/cgroup rw - cgroup2 cgroup2 rw\n";
        assert_eq!(at("0::/elsewhere\n", subtree), None);
        assert_eq!(
            at("0::/machine/ct/leaf\n", subtree),
            Some(PathBuf::from("/mnt/cgroup/leaf"))
        );
    }

    /// A mount table holding a mount at a path that is not UTF-8, which the
    /// kernel writes as it stands: a byte past ASCII is no escape.
    const UNREADABLE_AS_TEXT: &[u8] = b"\
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/root rw
22 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
90 22 0:70 / /proc/not-utf8-\xff rw,relatime - tmpfs none rw
91 28 0:71 / /mnt/\xfe\\040x rw,relatime - fuse.\xfd /dev/fuse rw
31 28 0:27 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw
";

    #[test]
    fn a_mount_at_a_path_that_is_not_utf8_leaves_the_rest_of_the_table_read() {
        let cgroup2: Vec<PathBuf> = cgroup2_mounts(UNREADABLE_AS_TEXT)
            .map(|entry| entry.mount_point)
            .collect();
        assert_eq!(cgroup2, [PathBuf::from("/sys/fs/cgroup")]);
        assert_eq!(
            cgroup_directory(b"0::/user.slice/run-r1.scope\n", UNREADABLE_AS_TEXT),
            Some(PathBuf::from("/sys/fs/cgroup/user.slice/run-r1.scope"))
        );
        assert_eq!(
            procfs_covers(UNREADABLE_AS_TEXT),
            Some(vec![
                crate::path::from_bytes(b"/proc/not-utf8-\xff").to_path_buf()
            ]),
            "the mount is named with its path's bytes",
        );
        // A byte past ASCII and an escape side by side, and a FUSE subtype
        // that is not UTF-8.
        let fuse = mount_entries(UNREADABLE_AS_TEXT, |_| true)
            .find(|entry| entry.id == 91)
            .expect("the FUSE mount reads");
        assert_eq!(fuse.mount_point, crate::path::from_bytes(b"/mnt/\xfe x"));
        assert_eq!(fuse.fstype, b"fuse.\xfd");
    }

    #[test]
    fn a_mount_path_escape_is_three_octal_digits() {
        let read = |path: &[u8]| unescape_mount_path(path);
        assert_eq!(read(b"/a\\040b\\134c"), Some(PathBuf::from("/a b\\c")));
        for malformed in [
            &b"/a\\+40"[..],
            b"/a\\-40",
            b"/a\\ 40",
            b"/a\\08x",
            b"/a\\400",
            b"/a\\04",
        ] {
            assert_eq!(read(malformed), None, "{malformed:?}");
        }
    }

    #[test]
    fn a_cgroup_whose_name_is_not_utf8_lies_beneath_its_mount() {
        let table = b"31 24 0:27 / /sys/fs/cgroup rw,nosuid shared:9 - cgroup2 cgroup2 rw\n";
        assert_eq!(
            cgroup_directory(b"0::/user.slice/not-utf8-\xff/leaf\n", table),
            Some(
                crate::path::from_bytes(b"/sys/fs/cgroup/user.slice/not-utf8-\xff/leaf")
                    .to_path_buf()
            )
        );
        // A v1 hierarchy's line that is not UTF-8 is passed over like another.
        assert_eq!(
            cgroup_directory(b"1:name=\xfe:/x\n0::/a\n", table),
            Some(PathBuf::from("/sys/fs/cgroup/a"))
        );
    }

    #[test]
    fn probe_runs_without_panicking() {
        // The result is host-dependent; the probe itself must always be safe
        // to call.
        let _ = userns_blocker();
        let _ = procfs_blocker();
        let _ = confinement();
    }

    /// The procfs and its masks as a container runtime with its defaults lays
    /// them out: subdirectories bound read-only onto themselves, files covered
    /// with a bind of `/dev/null`, and a directory with an empty tmpfs.
    const CONTAINER_MOUNTINFO: &str = "\
600 599 0:45 / / rw,relatime master:1 - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
601 600 0:48 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
602 600 0:49 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
640 601 0:48 /bus /proc/bus ro,nosuid,nodev,noexec,relatime - proc proc rw
643 601 0:48 /sys /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc rw
645 601 0:53 / /proc/acpi ro,relatime - tmpfs tmpfs ro
646 601 0:49 /null /proc/kcore rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
647 601 0:49 /null /proc/key\\040list rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755
";

    /// A host's procfs, with systemd's `binfmt_misc` automount and the
    /// filesystem it mounts on top.
    const HOST_MOUNTINFO: &str = "\
28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/root rw
22 28 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
41 22 0:36 / /proc/sys/fs/binfmt_misc rw,relatime shared:13 - autofs systemd-1 rw,fd=32
826 41 0:68 / /proc/sys/fs/binfmt_misc rw,nosuid,nodev,noexec,relatime shared:383 - binfmt_misc binfmt_misc rw
";

    #[test]
    fn a_runtimes_masks_cover_its_procfs() {
        assert_eq!(
            procfs_covers(CONTAINER_MOUNTINFO.as_bytes()),
            Some(
                [
                    "/proc/bus",
                    "/proc/sys",
                    "/proc/acpi",
                    "/proc/kcore",
                    "/proc/key list",
                ]
                .map(PathBuf::from)
                .to_vec()
            ),
            "every mount on the procfs is named, a bound subdirectory included, \
             and a path's octal escape is decoded",
        );
    }

    #[test]
    fn a_mount_on_a_permanently_empty_directory_covers_nothing() {
        // The automount sits on a directory the kernel keeps empty for it, and
        // the filesystem on top of that is the automount's child, not the
        // procfs's.
        assert_eq!(procfs_covers(HOST_MOUNTINFO.as_bytes()), None);
    }

    #[test]
    fn one_procfs_nothing_covers_leaves_the_rule_met() {
        // The kernel accepts a new procfs where any one already mounted is
        // fully visible, so a masked one beside a clear one explains nothing.
        let both = format!(
            "{CONTAINER_MOUNTINFO}700 600 0:48 / /host-proc rw,nosuid,nodev,noexec,relatime - \
             proc proc rw\n"
        );
        assert_eq!(procfs_covers(both.as_bytes()), None);
        // A bind of a procfs subdirectory is no procfs root of its own.
        let bound = "\
1 0 0:1 / / rw - tmpfs tmpfs rw
2 1 0:48 /sys /proc rw,nosuid - proc proc rw
";
        assert_eq!(
            procfs_covers(bound.as_bytes()),
            None,
            "no procfs is mounted at its root"
        );
        assert_eq!(procfs_covers(b""), None);
    }

    #[test]
    fn a_covered_procfs_names_its_mounts_and_the_remedies() {
        let blocker = ProcfsBlocker::Covered {
            mounts: vec![PathBuf::from("/proc/kcore"), PathBuf::from("/proc/acpi")],
        };
        let rendered = blocker.to_string();
        assert!(
            rendered.contains(": /proc/kcore, /proc/acpi;"),
            "{rendered}"
        );
        for remedy in [
            "systempaths=unconfined",
            "'unmask=/proc/*'",
            "procMount: Unmasked",
            "pid_namespace(false)",
        ] {
            assert!(rendered.contains(remedy), "{remedy}: {rendered}");
        }
    }

    #[test]
    fn an_apparmor_label_names_a_profile_only_in_a_mode_that_refuses() {
        let named = |label: &str| {
            Confinement::of_apparmor_label(label)
                .map(|Confinement::AppArmor { profile, mode }| (profile, mode))
        };
        let pair = |profile: &str, mode: &str| Some((profile.to_string(), mode.to_string()));
        assert_eq!(
            named("docker-default (enforce)\n"),
            pair("docker-default", "enforce")
        );
        assert_eq!(
            named("/usr/bin/man (enforce)\n"),
            pair("/usr/bin/man", "enforce")
        );
        assert_eq!(named("a//&b (mixed)\n"), pair("a//&b", "mixed"));
        assert_eq!(named("strict (kill)"), pair("strict", "kill"));
        // A name holding the separator keeps it: the mode is what follows the
        // last one.
        assert_eq!(named("x (y) (enforce)\n"), pair("x (y)", "enforce"));

        // No profile, or one that refuses nothing.
        assert_eq!(named("unconfined\n"), None);
        assert_eq!(named("vscode (unconfined)\n"), None);
        assert_eq!(named("learning (complain)\n"), None);
        // Not a label the kernel writes.
        assert_eq!(named(""), None);
        assert_eq!(named(" (enforce)"), None);
        assert_eq!(named("docker-default"), None);
    }

    #[test]
    fn a_confinement_names_its_profile_escaped() {
        let rendered = Confinement::AppArmor {
            profile: "docker-default".to_string(),
            mode: "enforce".to_string(),
        }
        .to_string();
        assert_eq!(
            rendered,
            "the AppArmor profile \"docker-default\" in enforce mode"
        );
        let rendered = Confinement::AppArmor {
            profile: "evil\x1b[2J".to_string(),
            mode: "enforce".to_string(),
        }
        .to_string();
        assert!(!rendered.contains('\x1b'), "{rendered}");
    }

    #[cfg(feature = "subid")]
    #[test]
    fn a_file_the_caller_cannot_execute_is_passed_over_on_path() {
        if rustix::process::geteuid().is_root() {
            ferroday_cage_testkit::require::premise_unmet(
                "root executes a file any of whose execute bits is set",
            );
            return;
        }
        let dir = Scratch::new("find-on-path");
        // The calling user owns each file, so the owner's bits are its own,
        // whatever the group's and everyone else's grant.
        for (entry, mode) in [("first", 0o611), ("second", 0o644), ("third", 0o700)] {
            std::fs::create_dir(dir.join(entry)).unwrap();
            let tool = dir.join(entry).join("tool");
            std::fs::write(&tool, b"#!/bin/sh\n").unwrap();
            set_mode(&tool, mode);
        }
        // A directory is no executable, searchable as it is, and a relative
        // entry is not searched at all.
        std::fs::create_dir_all(dir.join("directory/tool")).unwrap();
        let entries = ["directory", "first", "second", "third"].map(|entry| dir.join(entry));
        let path = std::env::join_paths(std::iter::once(PathBuf::from("relative")).chain(entries))
            .expect("the entries join");
        assert_eq!(find_in(&path, "tool"), Some(dir.join("third/tool")));
        assert_eq!(find_in(&path, "other"), None);
    }

    #[cfg(feature = "subid")]
    #[test]
    fn an_access_check_the_host_cannot_ask_by_effective_id_is_asked_plainly() {
        use rustix::fs::AtFlags;
        use rustix::io::Errno;

        // What the flagged call answers, then the plain one, and the verdict.
        for (flagged, plain, verdict) in [
            (Ok(()), Err(Errno::ACCESS), true),
            (Err(Errno::ACCESS), Ok(()), false),
            (Err(Errno::NOENT), Ok(()), false),
            // A kernel before the call, and a seccomp profile before it.
            (Err(Errno::NOSYS), Ok(()), true),
            (Err(Errno::NOSYS), Err(Errno::ACCESS), false),
            (Err(Errno::PERM), Ok(()), true),
            (Err(Errno::PERM), Err(Errno::ACCESS), false),
        ] {
            let ask = |flags: AtFlags| match flags.contains(AtFlags::EACCESS) {
                true => flagged,
                false => plain,
            };
            assert_eq!(permitted(ask), verdict, "{flagged:?} then {plain:?}");
        }
    }

    /// A `security.capability` attribute of the second revision: the magic
    /// word with the effective flag where asked for, then the permitted and
    /// inheritable masks of the low and high words.
    #[cfg(feature = "subid")]
    fn capability_attribute(effective: bool, permitted_low: u32) -> Vec<u8> {
        let flags = if effective {
            file_capability::FLAGS_EFFECTIVE
        } else {
            0
        };
        let magic = file_capability::REVISION_2 | flags;
        [magic, permitted_low, 0, 0, 0]
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect()
    }

    /// shadow installs `newuidmap` with `cap_setuid+ep` and nothing else, and
    /// that helper writes every map an unprivileged caller can ask for: only a
    /// map naming the parent's uid 0 needs `CAP_SETFCAP`, and that map is a
    /// root caller's, whose exec does not take its capabilities from the file.
    #[cfg(feature = "subid")]
    #[test]
    fn a_helper_granted_only_its_own_capability_is_a_working_one() {
        use rustix::thread::CapabilitySet;

        let setuid = u32::try_from(CapabilitySet::SETUID.bits()).expect("a low-word capability");
        let setgid = u32::try_from(CapabilitySet::SETGID.bits()).expect("a low-word capability");
        assert_eq!(
            file_capability_privilege(&capability_attribute(true, setuid), CapabilitySet::SETUID),
            HelperPrivilege::FileCaps,
        );
        assert_eq!(
            file_capability_privilege(&capability_attribute(true, setgid), CapabilitySet::SETGID),
            HelperPrivilege::FileCaps,
        );

        // The capability the map file asks for is the one that counts.
        assert_eq!(
            file_capability_privilege(&capability_attribute(true, setgid), CapabilitySet::SETUID),
            HelperPrivilege::None,
        );
        // Permitted but not raised at exec, which `newuidmap` does not do itself.
        assert_eq!(
            file_capability_privilege(&capability_attribute(false, setuid), CapabilitySet::SETUID),
            HelperPrivilege::None,
        );
        // An attribute too short to carry a permitted mask grants nothing.
        assert_eq!(
            file_capability_privilege(
                &capability_attribute(true, setuid)[..6],
                CapabilitySet::SETUID
            ),
            HelperPrivilege::None,
        );
    }

    /// `newuidmap` installed with its file capability from inside a user
    /// namespace carries one that counts in that namespace alone, which the
    /// kernel reports with the namespace's root and grants nothing for here.
    #[cfg(feature = "subid")]
    #[test]
    fn a_capability_of_another_user_namespace_grants_a_helper_nothing() {
        use rustix::thread::CapabilitySet;

        let setuid = u32::try_from(CapabilitySet::SETUID.bits()).expect("a low-word capability");
        let plain = capability_attribute(true, setuid);
        let rooted = |root: u32| {
            let mut attribute = plain.clone();
            attribute[..4].copy_from_slice(
                &(file_capability::REVISION_3 | file_capability::FLAGS_EFFECTIVE).to_le_bytes(),
            );
            attribute.extend(root.to_le_bytes());
            attribute
        };
        let privilege =
            |attribute: &[u8]| file_capability_privilege(attribute, CapabilitySet::SETUID);
        assert_eq!(privilege(&rooted(1000)), HelperPrivilege::None);
        assert_eq!(privilege(&rooted(0)), HelperPrivilege::FileCaps);

        // The obsolete first revision, one no kernel has, and a value whose
        // length is not its revision's.
        let revised = |revision: u32| {
            let mut attribute = plain.clone();
            attribute[..4]
                .copy_from_slice(&(revision | file_capability::FLAGS_EFFECTIVE).to_le_bytes());
            attribute
        };
        assert_eq!(
            privilege(&revised(file_capability::REVISION_2)),
            HelperPrivilege::FileCaps
        );
        assert_eq!(privilege(&revised(0x0100_0000)), HelperPrivilege::None);
        assert_eq!(
            privilege(&revised(0x0100_0000)[..12]),
            HelperPrivilege::None
        );
        assert_eq!(privilege(&revised(0x0400_0000)), HelperPrivilege::None);
        assert_eq!(
            privilege(&revised(file_capability::REVISION_3)),
            HelperPrivilege::None
        );
        assert_eq!(privilege(&plain[..12]), HelperPrivilege::None);
        assert_eq!(
            privilege(&[plain.as_slice(), &[0]].concat()),
            HelperPrivilege::None
        );
    }

    /// A filesystem mounted `nosuid` disarms a helper's privilege, a setuid
    /// bit and a file capability alike, so a helper there is no working one,
    /// and says why. One holding no privilege is reported as that.
    #[cfg(feature = "subid")]
    #[test]
    fn a_privileged_helper_on_a_nosuid_mount_is_no_working_one() {
        let path = || PathBuf::from("/usr/bin/newuidmap");
        for privilege in [HelperPrivilege::SetuidRoot, HelperPrivilege::FileCaps] {
            assert_eq!(judge_helper(path(), privilege, false), Ok(path()));
            assert_eq!(
                judge_helper(path(), privilege, true),
                Err(RangeMapBlocker::HelperOnNosuidMount { path: path() })
            );
        }
        assert_eq!(
            judge_helper(path(), HelperPrivilege::None, true),
            Err(RangeMapBlocker::HelperUnprivileged { path: path() })
        );
        // Every init that follows the usual flags mounts procfs nosuid.
        assert!(on_nosuid_mount(std::path::Path::new("/proc/self")));
    }

    #[test]
    fn overlay_probe_runs_without_panicking_and_cleans_up() {
        // The result is host-dependent, but the probe — which forks a child and
        // creates temporary files and directories — must always be safe to call
        // and must leave nothing behind under the scratch directory.
        let dir = Scratch::new("overlay-probe");
        let _ = overlay_blocker(&dir);
        // No probe residue remains in the scratch directory.
        let leftovers = ferroday_cage_testkit::scratch::entries(&dir);
        assert!(
            leftovers.is_empty(),
            "the overlay probe left {leftovers:?} behind",
        );
    }

    #[test]
    fn unique_hex_distinguishes_calls_within_one_process() {
        // The doc comment promises a name no concurrent caller collides with,
        // and the promise has to hold when `getrandom` is unavailable — where
        // the entropy is the seed alone. A pid seed cannot distinguish two calls
        // in one process, so the process-wide counter is what makes this true
        // rather than the randomness.
        let names: std::collections::HashSet<String> = (0..1000).map(|_| unique_hex()).collect();
        assert_eq!(names.len(), 1000, "unique_hex repeated a name");
        assert!(names.iter().all(|name| name.len() == UNIQUE_HEX_DIGITS));
    }

    #[test]
    fn a_fill_resumes_a_short_read_where_it_stopped() {
        // Three bytes at a time, counting up, so a fill that restarted rather
        // than resumed would overwrite what it had and leave the tail zero.
        let mut next = 1u8;
        let mut buf = [0u8; 8];
        fill_from(&mut buf, |rest| {
            let take = rest.len().min(3);
            for byte in &mut rest[..take] {
                *byte = next;
                next += 1;
            }
            Ok(take)
        })
        .expect("the fill completes");
        assert_eq!(buf, [1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn a_fill_retries_an_interruption_and_reports_a_failure() {
        let mut interrupted = false;
        let mut buf = [0u8; 4];
        fill_from(&mut buf, |rest| match interrupted {
            false => {
                interrupted = true;
                Err(Errno::INTR)
            }
            true => {
                rest.fill(7);
                Ok(rest.len())
            }
        })
        .expect("an interruption is retried");
        assert_eq!(buf, [7; 4]);

        assert_eq!(
            fill_from(&mut buf, |_| Err(Errno::NOSYS)),
            Err(Errno::NOSYS),
            "any other failure is the caller's to judge",
        );
    }

    #[test]
    fn a_read_of_nothing_ends_the_fill_rather_than_spinning() {
        let mut reads = 0;
        let mut buf = [0u8; 8];
        let outcome = fill_from(&mut buf, |_| {
            reads += 1;
            assert!(reads < 100, "the fill spun on a read of nothing");
            Ok(0)
        });
        assert_eq!(outcome, Err(Errno::IO));
        assert_eq!(reads, 1);
    }

    #[test]
    fn the_kernels_randomness_fills_a_buffer() {
        let mut buf = [0u8; 64];
        fill_random(&mut buf).expect("the kernel's randomness is available");
        assert!(buf.iter().any(|&byte| byte != 0));
        // An empty buffer asks nothing of the kernel.
        fill_random(&mut []).expect("nothing to fill");
    }

    #[test]
    fn probe_names_differ_between_calls() {
        // The names carry kernel entropy, not just a pid, so a neighbour in a
        // shared scratch directory cannot predict — and squat on — the next one.
        let first = probe_name(".fcage-probe-");
        let second = probe_name(".fcage-probe-");
        assert!(first.starts_with(".fcage-probe-"));
        assert_ne!(first, second);
    }

    #[test]
    fn the_xattr_probe_refuses_a_planted_name() {
        // A neighbour who guesses the probe's name must not have the probe write
        // through what it finds there. Both plants are refused outright, and the
        // symlink's target survives intact.
        let dir = Scratch::new("plant");
        std::fs::write(dir.join("victim"), b"intact").unwrap();
        std::os::unix::fs::symlink("victim", dir.join("link")).unwrap();
        std::fs::write(dir.join("regular"), b"mine").unwrap();

        let parent = crate::provision::containment::open_top(&dir, OFlags::RDONLY).unwrap();
        for name in ["link", "regular"] {
            assert_eq!(
                create_probe_file(&parent, name).map(|_| ()),
                Err(rustix::io::Errno::EXIST),
                "the probe created {name} over a planted entry",
            );
        }
        assert_eq!(std::fs::read(dir.join("victim")).unwrap(), b"intact");

        // The mount probe's directory is created the same way, and `mkdirat`
        // refuses a planted name for the same reason.
        assert_eq!(
            rustix::fs::mkdirat(&parent, "link", Mode::RWXU),
            Err(rustix::io::Errno::EXIST),
        );
    }

    #[test]
    fn a_failed_open_of_the_tun_device_names_what_would_mend_it() {
        assert_eq!(TunBlocker::of_errno(Errno::NOENT), TunBlocker::Absent);
        assert_eq!(TunBlocker::of_errno(Errno::NODEV), TunBlocker::NoDriver);
        assert_eq!(TunBlocker::of_errno(Errno::NXIO), TunBlocker::NoDriver);
        let refused = TunBlocker::of_errno(Errno::ACCESS);
        assert_eq!(
            refused,
            TunBlocker::Refused {
                errno: libc::EACCES
            }
        );
        assert!(
            TunBlocker::Absent
                .to_string()
                .contains("--device /dev/net/tun")
        );
        assert!(
            refused.to_string().contains("Permission denied"),
            "{refused}"
        );
    }

    #[test]
    fn a_user_s_key_quota_is_its_own_line_of_the_table() {
        // As the kernel writes it, the uid padded to five columns.
        let users = "    0:   542 541/541 88/1000000 1947/25000000\n  \
                     100:     1 1/1 1/200 9/20000\n \
                     1000:     4 4/3 7/200 46/20000\n";
        let quota = key_quota_of(users, 1000).expect("the user has a line");
        assert_eq!(
            quota,
            KeyQuota {
                keys: 7,
                max_keys: 200,
                bytes: 46,
                max_bytes: 20000,
            }
        );
        assert_eq!(quota.sandboxes_left(), 193);
        assert_eq!(key_quota_of(users, 0).unwrap().max_keys, 1_000_000);
        // A uid is matched whole, and one holding no key has no line.
        assert_eq!(key_quota_of(users, 10), None);
        assert_eq!(key_quota_of("1000: 4 4/4 7/200\n", 1000), None);
        assert_eq!(key_quota_of("1000: 4 4/4 7 46/20000\n", 1000), None);
    }

    #[test]
    fn the_sandboxes_left_are_bounded_by_the_keys_and_by_the_bytes() {
        let quota = |keys, bytes| KeyQuota {
            keys,
            max_keys: 200,
            bytes,
            max_bytes: 20_000,
        };
        assert_eq!(quota(0, 0).sandboxes_left(), 200);
        assert_eq!(quota(199, 0).sandboxes_left(), 1);
        assert_eq!(quota(200, 0).sandboxes_left(), 0);
        // One keyring's bytes short of the limit, and just inside it.
        assert_eq!(quota(3, 19_996).sandboxes_left(), 0);
        assert_eq!(quota(3, 19_995).sandboxes_left(), 1);
        // A limit lowered below what the user already holds.
        assert_eq!(quota(201, 20_001).sandboxes_left(), 0);
    }

    #[test]
    fn a_sysctl_reads_as_its_leading_integer() {
        // max_user_namespaces exists on any modern kernel and holds a
        // non-negative integer.
        if let Some(value) = sysctl("/proc/sys/user/max_user_namespaces").value() {
            assert!(value >= 0);
        }
    }

    #[test]
    fn a_sysctl_the_kernel_lacks_is_absent() {
        assert_eq!(
            sysctl("/proc/sys/ferroday/cage/does_not_exist"),
            SysctlReading::Absent
        );
    }

    /// A file this process may not read is a setting it cannot weigh, not one
    /// the kernel lacks, and so is one that holds no integer.
    #[test]
    fn a_sysctl_this_process_cannot_read_is_unreadable() {
        let dir = Scratch::new("sysctl");
        let refused = dir.join("refused");
        std::fs::write(&refused, "1\n").unwrap();
        set_mode(&refused, 0o000);
        // Root reads a file whatever its mode.
        let expected = if rustix::process::geteuid().is_root() {
            SysctlReading::Value(1)
        } else {
            SysctlReading::Unreadable
        };
        assert_eq!(sysctl(refused.to_str().unwrap()), expected);

        let garbled = dir.join("garbled");
        std::fs::write(&garbled, "one\n").unwrap();
        assert_eq!(sysctl(garbled.to_str().unwrap()), SysctlReading::Unreadable);
        assert_eq!(SysctlReading::Unreadable.value(), None);
    }
}
