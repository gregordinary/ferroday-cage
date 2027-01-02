//! The sandbox launch mechanism: fork, the launch-stage pipes, and the
//! supervisor plumbing.
//!
//! This module is one of the crate's homes of `unsafe`. Its surface is the
//! calls whose soundness rests on the caller, each with its invariant
//! documented at the call site, in six kinds:
//!
//! - process creation and exec: `fork` and `clone`, `unshare`, `execve`, and
//!   the exit calls;
//! - signal state: the handlers, the signal mask, a signal descriptor, and
//!   `kill` and `tkill`;
//! - descriptors: the sweep and the closes after a fork, and taking ownership
//!   of a descriptor a call returned;
//! - hardening: Landlock's three syscalls, the seccomp install, and the
//!   notification listener's size query and `ioctl`s;
//! - calls rustix does not wrap: `keyctl`, `mount_setattr`, `getrusage`, the
//!   two socket options that name a unix socket's peer process and the pidfd
//!   request for its user namespace ([`sys`]), and the interface-flag `ioctl`s
//!   that bring a namespace's loopback up;
//! - one unchecked conversion: every signal number, those a libc reserves
//!   among them, for the reset of their dispositions after a fork.
//!
//! Everything after the fork runs in a child process under the post-fork rule
//! [`postfork`] states.
//! Every syscall the stages make themselves is issued with inline assembly,
//! through rustix's `linux_raw` backend or, for the calls rustix keeps to its
//! runtime module and those it does not wrap, the `syscalls` crate: [`sys`]
//! holds the process-level ones. Neither touches the libc `errno` slot, the
//! allocator, or a lock, which is what keeps the post-fork window
//! async-signal-safe. rustix selects that backend by target and build
//! configuration, not by the mere fact of depending on rustix, so a
//! compile-time guard (below) fails the build on any configuration where rustix
//! would fall back to its libc backend instead.
//!
//! One libc call remains, and it is the standard library's rather than the
//! stages': dropping an [`OwnedFd`] closes it through libc's `close`, which a
//! debug build precedes with an `fcntl` checking that the descriptor is open.
//! Both are async-signal-safe wrappers of a single syscall. Neither allocates
//! or takes a lock, and the `errno` either may write belongs to the one thread
//! the copy holds.
//!
//! A launch forks a short-lived stage that creates the namespaces and forks
//! the sandbox's long-lived processes (see [`child`](postfork::child) for the full process
//! tree). Channels connect the caller to them, all above the standard
//! streams' numbers (see [`above_stdio`]). The two pipes, and those that carry
//! captured output, are made by that stage, which hands the caller their read
//! ends: no write end is ever in the caller, where a fork on another thread
//! could copy it and keep the pipe from ending. The rest are created here
//! before the fork.
//!
//! - the **report pipe** carries the setup's account of itself as a stream of
//!   little-endian records, each opening with a 4-byte tag: one for each
//!   file-bind target the setup created, one saying a gated command is held at
//!   its gate, and, when a step fails, that step as the last record — step
//!   discriminant, errno, detail index. A successful `execve` closes the last
//!   write end, so end-of-file with no failure means the command is running.
//!   See [`read_report`].
//! - the **status pipe** carries the command's outcome as one record of
//!   [`STATUS_RECORD_LEN`] bytes, little-endian: how it ended, the exit code
//!   or signal, and what it used. The supervisor writes it once it has
//!   collected the command's exit; see [`encode_status`].
//! - the **control socket** (a seqpacket pair) first delivers the pipes' read
//!   ends to the caller, then the supervisor's pidfd and host pid, and carries control
//!   requests toward the supervisor; its hangup is the caller-exit signal
//!   for [`stop_with_caller`].
//! - the supervisor's **pidfd** is the kill handle.
//!
//! Some launches add to them:
//!
//! - the **terminal channel** (a seqpacket pair), for a launch on a
//!   pseudoterminal: the first process of the sandbox proper allocates it from
//!   the sandbox's own `/dev/ptmx` and sends its primary back over the channel,
//!   as one message with the descriptor attached.
//! - the **listener channel**, where a seccomp filter's refusals are reported:
//!   the command's stage sends the filter's listener over it.
//! - the **proceed gate**, which holds the command of a launch the caller
//!   releases itself until it does, and the **map gate**, which holds a sandbox
//!   until a delegate has written its identity map.
//!
//! [`stop_with_caller`]: crate::CageBuilder::stop_with_caller
//! [`read_report`]: protocol::read_report
//! [`encode_status`]: protocol::encode_status
//! [`above_stdio`]: postfork::process::above_stdio
//! [`OwnedFd`]: std::os::fd::OwnedFd

#![allow(unsafe_code)]

// The post-fork stages are async-signal-safe only because rustix issues
// syscalls through its `linux_raw` backend (inline assembly; no libc `errno`
// slot, allocator, or locks). rustix falls back to its libc backend on targets
// it has no `linux_raw` support for, on the x32 and arm64-ILP32 ABIs (a 32-bit
// pointer on an otherwise-64-bit arch), under Miri, and when `rustix_use_libc`
// or `rustix_no_linux_raw` is set via `--cfg`. Any of those would silently
// invalidate the discipline documented in `child`, so fail the build instead.
// The default `linux_raw` architecture set is x86_64, x86, aarch64, arm, and
// riscv64; architectures rustix drives only through libc by default (powerpc,
// s390x, mips) are excluded here by omission. The one selector this cannot
// observe is rustix's own `use-libc` cargo feature, a deliberate opt-out that
// no default build enables. `sys` states the kernel's signal constants and
// structure layouts for exactly this set of architectures.
#[cfg(any(
    rustix_use_libc,
    rustix_no_linux_raw,
    miri,
    not(target_os = "linux"),
    not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
    )),
    all(target_arch = "x86_64", target_pointer_width = "32"),
    all(target_arch = "aarch64", target_pointer_width = "32"),
))]
compile_error!(
    "ferroday-cage requires rustix's linux_raw backend for post-fork \
     async-signal-safety, but this target or build configuration selects \
     rustix's libc backend. See the mechanism module documentation."
);

pub(crate) mod bounds;
mod cgroup;
mod channel;
mod copyin;
mod diagnose;
#[cfg(feature = "tarball")]
mod export;
mod foreground;
mod gate;
mod launch;
#[cfg(feature = "hardening")]
mod listener;
mod namespace;
pub(crate) mod netns;
pub(crate) mod outcome;
mod overlay;
pub(crate) mod peer;
mod plan;
pub(crate) mod postfork;
mod probe;
mod procfs;
mod protocol;
mod remove;
pub(crate) mod seccomp;
#[cfg(feature = "subid")]
mod tool;
mod userns;
pub(crate) use cgroup::{JoinProbe, probe_cgroup_join};
#[cfg(test)]
pub(crate) use copyin::CopyStep;
pub(crate) use copyin::{
    COPY_DIR, COPY_END, COPY_FIFO, COPY_FILE, COPY_LEAVE, COPY_LINK, COPY_OWN, COPY_SYMLINK,
    CopyChild, CopyFailure, start_copy_in,
};
pub(crate) use diagnose::{launch_channel_error, wait_syscall_error};
#[cfg(feature = "tarball")]
pub(crate) use export::{
    DATA_FAILED, ExportStep, FRAME_DIR, FRAME_END, FRAME_ERROR, FRAME_FILE, FRAME_LEAVE,
    FRAME_SYMLINK, REPLY_SEND, REPLY_SKIP, XATTR_FAILED, XATTR_GONE, asks_for_file, kill_export,
    start_export,
};
pub(crate) use foreground::Foreground;
pub(crate) use gate::ChildMap;
pub(crate) use launch::{Launched, PendingLaunch, spawn, spawn_pending};
pub(crate) use namespace::NamespaceId;
pub(crate) use overlay::{
    MAX_LOWERS, overlay_work_dir, overlay_work_name, probe_overlay_mount, xattr_unsupported,
};
#[cfg(feature = "hardening")]
pub use plan::SockFilter;
// Every build has the type, and only the `hardening` feature exports it. The
// explanation of a system call reads the launch's own filters in any build.
#[cfg(not(feature = "hardening"))]
pub(crate) use plan::SockFilter;
pub(crate) use plan::{
    Arrival, Confinement, FreshFs, FsParam, IdentityPlan, JoinTarget, LaunchPlan, MS_REMOUNT,
    ManagedPlaceholders, ManagedTarget, MountAction, MountDir, MountOp, MountProfile, NestedMap,
    NestedPlan, OverlayPlan, PresentPlan, RlimitPlan, RootPlan, RunAsPlan, StdioPlan, TmpfsLimits,
    frozen_path, raw_mount_flags,
};
#[cfg(feature = "hardening")]
pub(crate) use plan::{
    HardeningPlan, LandlockNetRule, LandlockRule, ReportedFilter, SeccompReports,
};
pub(crate) use postfork::cover::{latest_cover, latest_cover_among};
#[cfg(feature = "hardening")]
pub(crate) use postfork::harden::probe_landlock_abi;
#[cfg(feature = "hardening")]
pub(crate) use postfork::landlock;
pub(crate) use postfork::process::{
    Forked, STDERR_FILENO, above_stdio, await_exit, collect_exited, exits_within, has_exited,
    is_running,
};
pub(crate) use postfork::{frame, resolve, sys};
pub(crate) use probe::Probe;
pub(crate) use procfs::probe_procfs_mount;
pub(crate) use protocol::{
    CONTROL_KILLED, CONTROL_SIGNAL, CONTROL_TERMINATE, CreatedTarget, STATUS_RECORD_LEN,
    decode_status,
};
#[cfg(test)]
pub(crate) use protocol::{STATUS_EXITED, encode_status};
pub(crate) use remove::{delete_tree, remove_tree_mapped};
#[cfg(feature = "subid")]
pub(crate) use tool::{ToolOutput, run_tool};
pub(crate) use userns::probe_userns;
