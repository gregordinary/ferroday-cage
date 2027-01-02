//! The hardening plan as the build freezes it: the Landlock rules, the compiled
//! seccomp program, and the capability set to retain, which the command stage
//! applies between the stream wiring and the exec.
//!
//! Every field of [`HardeningPlan`] is empty in a sandbox that requests no
//! hardening. [`SockFilter`] is one instruction of a compiled program, laid out
//! as the kernel's `struct sock_filter`.

#[cfg(feature = "hardening")]
use std::ffi::CString;

/// A single BPF instruction, the unit of a compiled seccomp program.
///
/// Layout-compatible with the kernel's `struct sock_filter`.
#[cfg_attr(
    feature = "hardening",
    doc = "A caller building a program with an external compiler passes a \
           `Vec<SockFilter>` through \
           [`SeccompPolicy::Program`](crate::SeccompPolicy::Program)."
)]
// Every build carries the type, since every launch that does not allow vsock
// installs `seccomp::NetworkFilter`. Only the `hardening` feature
// exports it, and only there does a caller have a program to hand the crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(C)]
pub struct SockFilter {
    /// The instruction opcode.
    pub code: u16,
    /// Jump offset when the test is true.
    pub jt: u8,
    /// Jump offset when the test is false.
    pub jf: u8,
    /// The generic argument.
    pub k: u32,
}

// The kernel reads a program as an array of these, so a layout that drifts
// from `struct sock_filter` must fail the build rather than misissue every
// instruction of every filter.
const _: () = assert!(size_of::<SockFilter>() == 8);

/// One frozen Landlock grant: an absolute path and the kernel
/// `LANDLOCK_ACCESS_FS_*` bitmask allowed beneath it. The command stage masks
/// the access to the running kernel's ABI and opens the path, a sandbox's
/// after the pivot, without following a symbolic link.
#[cfg(feature = "hardening")]
#[derive(Debug, Clone)]
pub(crate) struct LandlockRule {
    /// The grant's target: a sandbox's absolute path, resolved inside the
    /// pivoted root, or a restriction's canonical host path, which the build
    /// froze.
    pub(crate) path: CString,
    /// The unmasked `LANDLOCK_ACCESS_FS_*` rights allowed beneath the path.
    pub(crate) access: u64,
}

/// One frozen Landlock network grant: a TCP port and the kernel
/// `LANDLOCK_ACCESS_NET_*` bitmask allowed on it. The command stage masks the
/// access to the running kernel's ABI. The port is host-order and fits a
/// `u16`, so the kernel's rejection of ports above 65535 cannot arise.
#[cfg(feature = "hardening")]
#[derive(Debug, Clone)]
pub(crate) struct LandlockNetRule {
    /// The TCP port the grant governs.
    pub(crate) port: u16,
    /// The unmasked `LANDLOCK_ACCESS_NET_*` rights allowed on the port.
    pub(crate) access: u64,
}

/// The frozen hardening plan: Landlock rules, a compiled seccomp program, and
/// the capability set to retain, all applied in the command stage between the
/// stdio wiring and `execve`. Every field is empty in a sandbox that requests
/// no hardening.
#[cfg(feature = "hardening")]
#[derive(Debug, Default, Clone)]
pub(crate) struct HardeningPlan {
    /// Landlock filesystem grants; an empty list means the ruleset governs no
    /// filesystem access.
    pub(crate) landlock: Vec<LandlockRule>,
    /// The `handled_access_fs` mask the ruleset governs, masked to the kernel
    /// ABI in the child: the ABI 5 set where a grant names a file right, and
    /// `RESOLVE_UNIX` where the unix-socket restriction applies. Zero when
    /// neither does. A ruleset is built when it is non-zero, grants or none,
    /// since the unix-socket restriction needs a domain as a scope does. `REFER`
    /// alone asks for a domain and nothing else, which a restriction does where
    /// the kernel can enforce none of its defaults. Where `RESOLVE_UNIX` or
    /// `REFER` is all the kernel is left to handle, the child handles `REFER`
    /// and grants it on the root, so that the domain refuses no rename or link
    /// across directories.
    pub(crate) landlock_handled: u64,
    /// Landlock network grants; an empty list means the ruleset governs no
    /// network access. A ruleset is built when either grant list is non-empty.
    pub(crate) landlock_net: Vec<LandlockNetRule>,
    /// The `handled_access_net` mask the ruleset governs — the full modeled
    /// set, masked to the kernel ABI in the child. Zero when no network grant
    /// applies.
    pub(crate) landlock_net_handled: u64,
    /// The `LANDLOCK_SCOPE_*` flags the ruleset scopes, masked to the kernel
    /// ABI in the child. Zero when no scope applies. A ruleset is built when it
    /// is non-zero even with no grant at all, since a scope needs a domain to
    /// confine its reach to. A scope the mask would drop where nothing else
    /// bounds its reach was refused at build, so the mask only ever narrows a
    /// scope a namespace stands behind.
    pub(crate) landlock_scoped: u64,
    /// Caller-side labels naming each Landlock rule in a setup error:
    /// [`landlock`](Self::landlock)'s grants first, then
    /// [`landlock_net`](Self::landlock_net)'s, in the order the command stage
    /// adds them. Never touched by the sandbox stages.
    pub(crate) landlock_labels: Vec<String>,
    /// The compiled seccomp program, installed verbatim when present. Where
    /// the refusals are reported, this is the notifying program, which holds
    /// each refused call for the listener.
    pub(crate) seccomp: Option<Vec<SockFilter>>,
    /// The rules the seccomp program was compiled from, or `None` where there
    /// is no program or the caller handed one over precompiled. Kept for the
    /// caller's side, which says from them which rule decides a call. Never
    /// touched by the sandbox stages.
    pub(crate) seccomp_rules: Option<crate::hardening::SeccompRules>,
    /// Where the seccomp program's refusals are reported: what the listener
    /// answers each held call by. The command stage installs the filter with a
    /// listener and hands it over on the listener channel, and the caller
    /// serves it.
    pub(crate) reported: Option<ReportedFilter>,
    /// The capability bits to retain across the drop; `None` leaves the
    /// namespaced capability set untouched.
    pub(crate) keep_caps: Option<u64>,
    /// Whether to lock `SECBIT_NO_SETUID_FIXUP` before the identity switch,
    /// so a kept capability set survives it. Set only when a non-root
    /// run-as identity is combined with a capability keep set.
    pub(crate) set_securebits: bool,
}

/// The receiving end of a seccomp filter's reports.
#[cfg(feature = "hardening")]
pub(crate) type SeccompReports = crate::reports::Reports<crate::hardening::SeccompReport>;

/// What the listener of a filter whose refusals are reported answers by: the
/// policy as compiled, before its refusals became notifications, and the audit
/// architecture its calls are made under.
#[cfg(feature = "hardening")]
#[derive(Debug, Clone)]
pub(crate) struct ReportedFilter {
    /// The policy as compiled, each refusal answered with its errno.
    pub(crate) answers: std::sync::Arc<[SockFilter]>,
    /// The audit architecture the filter is compiled for, the build's own.
    pub(crate) arch: u32,
}

#[cfg(feature = "hardening")]
impl HardeningPlan {
    /// Whether the command stage has any hardening to apply.
    ///
    /// `set_securebits` is included for completeness even though it never holds
    /// alone: it is set only alongside a capability keep set, so `keep_caps`
    /// already forces a non-empty plan. Checking it keeps the invariant
    /// enforced by the code rather than by that coupling.
    ///
    /// The command stage asks it after the fork: it allocates nothing.
    pub(crate) fn is_empty(&self) -> bool {
        !self.requests_landlock()
            && self.seccomp.is_none()
            && self.keep_caps.is_none()
            && !self.set_securebits
    }

    /// Whether the plan asks anything of Landlock: a grant of either kind, a
    /// scope, the unix-socket restriction, or a domain alone. The command stage builds a
    /// ruleset where it does, and a resolved-inputs record reports the
    /// kernel's ABI where it does. It allocates nothing, and is safe after
    /// the fork.
    pub(crate) fn requests_landlock(&self) -> bool {
        !self.landlock.is_empty()
            || !self.landlock_net.is_empty()
            || self.landlock_scoped != 0
            || self.landlock_handled != 0
    }
}
