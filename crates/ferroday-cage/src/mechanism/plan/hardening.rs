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
// Every build carries the type, since every sandbox with a network namespace
// of its own installs `seccomp::NetworkFilter`. Only the `hardening` feature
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
    /// since the unix-socket restriction needs a domain as a scope does.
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
    pub(crate) fn is_empty(&self) -> bool {
        self.landlock.is_empty()
            && self.landlock_net.is_empty()
            && self.landlock_scoped == 0
            && self.landlock_handled == 0
            && self.seccomp.is_none()
            && self.keep_caps.is_none()
            && !self.set_securebits
    }

    /// Checks that the plan's Landlock grants can be enforced on a kernel at
    /// `abi`, the probed Landlock ABI, or `None` where the LSM is absent.
    ///
    /// For the restriction fallback, whose only filesystem and network boundary
    /// is Landlock: when the plan requests a grant but this host's Landlock ABI
    /// (or the absence of the LSM) leaves that grant governing nothing — every
    /// right of it masked away, as a network grant is on a kernel below ABI 4 —
    /// the command would run unconfined for that access kind. Refuse at build
    /// time rather than silently drop the confinement.
    ///
    /// The check is per access kind: a filesystem grant that survives the ABI
    /// must not paper over a network grant the same ABI masks away, or a
    /// restriction configured to "apply these filesystem grants and connect only
    /// to port 443" would enforce the filesystem side while leaving the network
    /// unrestricted. A plan with no Landlock grant passes; a cage does not call
    /// this — for its filesystem grants and for an isolated-network cage the
    /// namespace isolation remains the boundary — but see
    /// [`ensure_sandbox_enforceable`](Self::ensure_sandbox_enforceable) for
    /// what a cage must check.
    pub(crate) fn ensure_landlock_enforceable(
        &self,
        abi: Option<i32>,
    ) -> Result<(), crate::error::ConfigError> {
        if self.landlock.is_empty() && self.landlock_net.is_empty() {
            return Ok(());
        }
        let unenforceable = match abi {
            None => true,
            Some(abi) => {
                crate::hardening::fs_grant_masked_away(self.landlock_handled, abi)
                    || crate::hardening::net_grant_masked_away(self.landlock_net_handled, abi)
            }
        };
        if unenforceable {
            return Err(crate::error::ConfigError::RestrictionLandlockUnenforceable { abi });
        }
        Ok(())
    }

    /// Checks that a sandbox's Landlock requests can be enforced wherever no
    /// namespace of the sandbox stands behind them, asking `landlock_abi` for
    /// the kernel's Landlock ABI only when there is such a request.
    ///
    /// `host_network` is a sandbox under [`Network::Host`](crate::Network::Host),
    /// which has no network namespace, and `host_pids` one without a PID
    /// namespace. Each leaves Landlock the only boundary on one reach:
    ///
    /// - Under host networking, a network grant bounds the command's TCP
    ///   sockets on the host network, so a kernel that masks it away (below
    ///   ABI 4, or without the LSM) is refused with
    ///   `HostNetworkLandlockUnenforceable`. So is
    ///   [`LandlockScope::AbstractUnixSocket`](crate::LandlockScope::AbstractUnixSocket),
    ///   the only bound on the host's abstract sockets. The grant governs no
    ///   other socket: the network filter refuses MPTCP and SMC, the two others
    ///   that reach a TCP service, and UDP and every other family stay the
    ///   host's.
    /// - Without a PID namespace,
    ///   [`LandlockScope::Signal`](crate::LandlockScope::Signal) is the only
    ///   bound on signalling the host's processes.
    ///
    /// A scope refused here is `LandlockScopeUnenforceable`, on a kernel below
    /// ABI 6 or without the LSM. Anything a namespace also bounds is additive
    /// hardening, so the command stage narrows it best-effort instead: the
    /// filesystem grants, behind the swapped root; a network grant or the
    /// socket scope in a network namespace of the sandbox's own; the signal
    /// scope in a PID namespace.
    ///
    /// A network namespace stops bounding a network grant once a network stack
    /// attaches to it, which the build cannot see. `NetStack::attach` asks
    /// [`net_grant_unenforced`](Self::net_grant_unenforced) for that case.
    pub(crate) fn ensure_sandbox_enforceable(
        &self,
        host_network: bool,
        host_pids: bool,
        landlock_abi: impl FnOnce() -> Option<i32>,
    ) -> Result<(), crate::error::ConfigError> {
        use crate::mechanism::landlock::scope;

        let net_grant = host_network && !self.landlock_net.is_empty();
        let mut unbounded = 0;
        if host_network {
            unbounded |= scope::ABSTRACT_UNIX_SOCKET;
        }
        if host_pids {
            unbounded |= scope::SIGNAL;
        }
        let scoped = self.landlock_scoped & unbounded;
        if !net_grant && scoped == 0 {
            return Ok(());
        }

        let abi = landlock_abi();
        if net_grant && Self::net_grant_unenforced(self.landlock_net_handled, abi) {
            return Err(crate::error::ConfigError::HostNetworkLandlockUnenforceable { abi });
        }
        crate::hardening::ensure_scopes_enforceable(scoped, abi)
    }

    /// Whether a kernel at `abi` leaves a Landlock network grant whose handled
    /// mask is `net_handled` governing nothing: a kernel below ABI 4, which
    /// masks every network right away, or one without the LSM (`None`). A zero
    /// mask is no grant, and nothing is lost.
    ///
    /// The rule for every place a network grant is the only bound on a reach:
    /// a host-network sandbox at build
    /// ([`ensure_sandbox_enforceable`](Self::ensure_sandbox_enforceable)), and
    /// a sandbox a network stack attaches to, whose namespace the stack gives
    /// outbound TCP (`NetStack::attach`).
    pub(crate) fn net_grant_unenforced(net_handled: u64, abi: Option<i32>) -> bool {
        net_handled != 0
            && abi.is_none_or(|abi| crate::hardening::net_grant_masked_away(net_handled, abi))
    }
}
