//! Whether a kernel can enforce a Landlock request, and what becomes of one it
//! cannot.
//!
//! A right or a scope is enforced from the ABI that brought it
//! ([`fs_enforced`], [`net_enforced`], [`scope_enforced`]). A request that is
//! the only bound on its reach is refused at build on a kernel that would drop
//! it, for a restriction by [`HardeningPlan::ensure_landlock_enforceable`] and
//! for a sandbox by [`HardeningPlan::ensure_sandbox_enforceable`]; one that a
//! namespace also bounds is left to the command stage, which masks it to the
//! kernel's ABI. The unix-socket restriction is refused or dropped by whether
//! the caller named it ([`settle_resolve_unix`]). A sandbox's request is
//! lowered and held to all of it by [`settle_sandbox`].

use std::cell::LazyCell;

use super::Request;
use super::landlock::{FsAccess, LandlockScope, NetAccess};
use crate::error::ConfigError;
use crate::mechanism::HardeningPlan;
use crate::mechanism::landlock::{fs_access, fs_access_for_abi, net_access_for_abi, scope_for_abi};

/// What a sandbox is, as far as its hardening request is held to it.
pub(crate) struct Sandbox {
    /// Whether it is rooted on the host's own tree, which restricts unix
    /// sockets unless the caller says otherwise: that root leaves the host's
    /// sockets connectable through the read-only tree wherever no hide covers
    /// them.
    pub(crate) host_rootfs: bool,
    /// Whether it shares the host's network, so that no network namespace of
    /// its own stands behind a network grant or the socket scope.
    pub(crate) host_network: bool,
    /// Whether it shares the host's processes, so that no PID namespace of
    /// its own stands behind the signal scope.
    pub(crate) host_pids: bool,
    /// Whether the command switches from root inside to a non-root id.
    pub(crate) switches_from_root: bool,
}

/// Lowers a sandbox's hardening request and holds it to what `sandbox` and
/// the kernel enforce, so the command stage only replays frozen data.
///
/// `landlock_abi` answers the kernel's Landlock ABI, `None` without the LSM.
/// It is asked at most once, and only where a check needs the answer: a
/// caller confined by a syscall filter of its own issues no Landlock syscall
/// it had no use for.
pub(crate) fn settle_sandbox(
    request: &Request,
    sandbox: &Sandbox,
    landlock_abi: impl FnOnce() -> Option<i32>,
) -> Result<HardeningPlan, ConfigError> {
    let mut plan = request.lower(sandbox.host_rootfs)?;
    // A kept set-id capability would let a non-root command return
    // to the mapped uid 0 under the securebits below; refuse the
    // combination rather than ship an identity that is not a
    // boundary.
    if let Some(keep) = plan.keep_caps
        && sandbox.switches_from_root
    {
        use rustix::thread::CapabilitySet;
        for (capability, name) in [
            (CapabilitySet::SETUID, "CAP_SETUID"),
            (CapabilitySet::SETGID, "CAP_SETGID"),
            (CapabilitySet::SETPCAP, "CAP_SETPCAP"),
        ] {
            if keep & capability.bits() != 0 {
                return Err(ConfigError::SetidCapWithNonRootIdentity { capability: name });
            }
        }
    }
    // The securebits that carry a kept capability set across the
    // identity switch. An explicitly empty keep set needs them too:
    // its bounding-set narrowing runs after the switch, which would
    // otherwise have cleared the CAP_SETPCAP it requires.
    plan.set_securebits = sandbox.switches_from_root && plan.keep_caps.is_some();
    let abi = LazyCell::new(landlock_abi);
    // The unix-socket restriction is refused where the caller asked
    // for it and the kernel cannot enforce it, and dropped where it is
    // the host root's default. It comes first, as it does for a
    // restriction, so a request a kernel cannot enforce in two ways is
    // refused for the same one under either.
    settle_resolve_unix(&mut plan, request.resolve_unix() == Some(true), || *abi)?;
    // Where no namespace of the sandbox stands behind a reach (the host
    // network under host networking, the host's processes without a
    // PID namespace), a Landlock request is that reach's only boundary.
    // Refuse a build whose request this kernel cannot enforce rather
    // than run without it, the posture the restriction fallback takes
    // for its Landlock-only confinement. The ABI is probed only when
    // such a request exists.
    plan.ensure_sandbox_enforceable(sandbox.host_network, sandbox.host_pids, || *abi)?;
    Ok(plan)
}

/// Refuses the unix-socket restriction on a kernel that cannot enforce it: one
/// below Landlock ABI 9, or one without the Landlock LSM (`None`).
///
/// For a restriction a caller asked for. It is the only bound on the
/// pathname sockets a mount does not hide, so it follows the scopes'
/// precedent rather than a filesystem right's, and is refused rather than
/// narrowed away. A restriction the library turns on by default is narrowed
/// instead; see [`settle_resolve_unix`].
fn ensure_resolve_unix_enforceable(abi: Option<i32>) -> Result<(), ConfigError> {
    if fs_enforced(FsAccess::RESOLVE_UNIX, abi) {
        Ok(())
    } else {
        Err(ConfigError::LandlockResolveUnixUnenforceable { abi })
    }
}

/// Holds a plan's unix-socket restriction to what the kernel at `landlock_abi`
/// enforces: refused below ABI 9 where `named`, the caller having asked for it,
/// and otherwise dropped there, the default it is then being a default a
/// kernel too old for it does without. `landlock_abi` is asked only where the
/// plan holds the restriction.
pub(crate) fn settle_resolve_unix(
    plan: &mut HardeningPlan,
    named: bool,
    landlock_abi: impl FnOnce() -> Option<i32>,
) -> Result<(), ConfigError> {
    if plan.landlock_handled & fs_access::RESOLVE_UNIX == 0 {
        return Ok(());
    }
    let abi = landlock_abi();
    if named {
        return ensure_resolve_unix_enforceable(abi);
    }
    if !fs_enforced(FsAccess::RESOLVE_UNIX, abi) {
        // A rule left allowing nothing is kept, and skipped where the ruleset
        // is built: a rule is named in a setup error by its position.
        plan.landlock_handled &= !fs_access::RESOLVE_UNIX;
        for rule in &mut plan.landlock {
            rule.access &= !fs_access::RESOLVE_UNIX;
        }
    }
    Ok(())
}

/// Refuses the first scope in `scoped` that a kernel at `abi` cannot enforce,
/// where `abi` is `None` when the kernel offers no Landlock LSM at all.
///
/// For the scopes nothing but Landlock bounds: [`LandlockScope::Signal`]
/// without a PID namespace, [`LandlockScope::AbstractUnixSocket`] without a
/// network namespace of the sandbox's own, and every scope a restriction names.
/// Dropping one of those would leave the reach it names wide open, so the
/// build fails with [`ConfigError::LandlockScopeUnenforceable`] instead. The
/// callers pick which scopes they pass; a scope a namespace also bounds, or a
/// restriction's default, is masked by [`scope_for_abi`] rather than refused.
pub(crate) fn ensure_scopes_enforceable(scoped: u64, abi: Option<i32>) -> Result<(), ConfigError> {
    match LandlockScope::ALL
        .iter()
        .find(|scope| scoped & scope.to_landlock() != 0 && !scope_enforced(**scope, abi))
    {
        Some(scope) => Err(ConfigError::LandlockScopeUnenforceable {
            scope: scope.as_str(),
            abi,
        }),
        None => Ok(()),
    }
}

/// Whether a requested filesystem grant carrying this handled mask falls
/// entirely outside `abi`, so a ruleset built at `abi` would govern none of it.
/// A zero mask means no filesystem grant was requested, so nothing is dropped.
///
/// A mask holding any right of ABI 1 keeps it on every Landlock kernel. One
/// holding only [`FsAccess::RESOLVE_UNIX`] is masked away below ABI 9, the one
/// way this is true; a restriction settles that right first, through
/// [`settle_resolve_unix`], so the refusal names it.
fn fs_grant_masked_away(fs_handled: u64, abi: i32) -> bool {
    fs_handled != 0 && fs_handled & fs_access_for_abi(abi) == 0
}

/// Whether a requested network grant carrying this handled mask falls entirely
/// outside `abi`, so a ruleset built at `abi` would govern none of it. A zero
/// mask means no network grant was requested, so nothing is dropped.
///
/// Network rights first appear in Landlock ABI 4 (Linux 6.7), so a network
/// grant is masked away on every older kernel. The grant must be judged per
/// access kind rather than against the whole ruleset: a filesystem grant that
/// survives the same ABI must not mask this refusal, or a configured network
/// boundary would silently vanish while the filesystem side enforced.
///
/// Callers that treat a masked-away grant as a build error rather than run
/// unconfined: `HardeningPlan::ensure_landlock_enforceable` (the restriction
/// fallback) and `HardeningPlan::ensure_sandbox_enforceable` (a host-network
/// cage, whose only network boundary is Landlock).
fn net_grant_masked_away(net_handled: u64, abi: i32) -> bool {
    net_handled != 0 && net_handled & net_access_for_abi(abi) == 0
}

/// Whether a kernel at `abi` enforces every right in `access`, where `abi` is
/// `None` when the kernel offers no Landlock LSM.
///
/// A right is enforced where the ABI keeps a kernel right it stands for, so a
/// grant of it is not [masked away](fs_grant_masked_away): the base rights from
/// ABI 1, and [`FsAccess::RESOLVE_UNIX`] from ABI 9. An empty set is enforced
/// wherever Landlock is. Answers [`host::landlock_enforces_fs`] and the
/// library's own refusals alike.
///
/// [`host::landlock_enforces_fs`]: crate::host::landlock_enforces_fs
pub(crate) fn fs_enforced(access: FsAccess, abi: Option<i32>) -> bool {
    abi.is_some_and(|abi| {
        FsAccess::EACH
            .iter()
            .filter(|right| access.contains(**right))
            .all(|right| !fs_grant_masked_away(right.to_landlock(), abi))
    })
}

/// Whether a kernel at `abi` enforces every right in `access`, where `abi` is
/// `None` when the kernel offers no Landlock LSM: from ABI 4, which
/// [`net_access_for_abi`] states. An empty set is enforced wherever Landlock
/// is.
pub(crate) fn net_enforced(access: NetAccess, abi: Option<i32>) -> bool {
    abi.is_some_and(|abi| {
        NetAccess::EACH
            .iter()
            .filter(|right| access.contains(**right))
            .all(|right| !net_grant_masked_away(right.to_landlock(), abi))
    })
}

/// Whether a kernel at `abi` enforces `scope`, where `abi` is `None` when the
/// kernel offers no Landlock LSM: from ABI 6, which [`scope_for_abi`] states.
pub(crate) fn scope_enforced(scope: LandlockScope, abi: Option<i32>) -> bool {
    abi.is_some_and(|abi| scope.to_landlock() & scope_for_abi(abi) != 0)
}

impl HardeningPlan {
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
                fs_grant_masked_away(self.landlock_handled, abi)
                    || net_grant_masked_away(self.landlock_net_handled, abi)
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
        ensure_scopes_enforceable(scoped, abi)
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
        net_handled != 0 && abi.is_none_or(|abi| net_grant_masked_away(net_handled, abi))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::mechanism::landlock::{net_access, scope};

    /// A sandbox with a namespace of its own behind every reach.
    const ISOLATED: Sandbox = Sandbox {
        host_rootfs: false,
        host_network: false,
        host_pids: false,
        switches_from_root: false,
    };

    /// A sandbox's request asks for the kernel's Landlock ABI only where a
    /// check needs it, and then once, however many checks do.
    #[test]
    fn a_sandbox_s_request_asks_for_the_landlock_abi_once_and_only_where_it_must() {
        // A grant a namespace also bounds is narrowed by the command stage.
        let mut bounded = Request::default();
        bounded.grant_fs(FsAccess::READ, Path::new("/usr"));
        bounded.grant_net(NetAccess::CONNECT, 443);
        settle_sandbox(&bounded, &ISOLATED, || panic!("no check needs the ABI"))
            .expect("the request settles");

        // A network grant under the host's network and the unix-socket
        // restriction each need it.
        let mut both = Request::default();
        both.grant_net(NetAccess::CONNECT, 443);
        both.set_resolve_unix(true);
        let shared = Sandbox {
            host_network: true,
            ..ISOLATED
        };
        let asked = std::cell::Cell::new(0);
        let abi = || {
            asked.set(asked.get() + 1);
            Some(9)
        };
        settle_sandbox(&both, &shared, abi).expect("ABI 9 enforces both");
        assert_eq!(asked.get(), 1);
    }

    /// A request a kernel cannot enforce in two ways is refused for the
    /// unix-socket restriction its caller asked for, ahead of a reach no
    /// namespace bounds, as a restriction's is. Without the restriction, the
    /// reach is what is refused.
    #[test]
    fn a_sandbox_s_unix_socket_restriction_is_refused_ahead_of_an_unbounded_reach() {
        let mut net = Request::default();
        net.grant_net(NetAccess::CONNECT, 443);
        net.set_resolve_unix(true);
        let shared_network = Sandbox {
            host_network: true,
            ..ISOLATED
        };
        assert!(matches!(
            settle_sandbox(&net, &shared_network, || Some(3)),
            Err(ConfigError::LandlockResolveUnixUnenforceable { abi: Some(3) })
        ));
        net.set_resolve_unix(false);
        assert!(matches!(
            settle_sandbox(&net, &shared_network, || Some(3)),
            Err(ConfigError::HostNetworkLandlockUnenforceable { abi: Some(3) })
        ));

        let mut signal = Request::default();
        signal.set_scope([LandlockScope::Signal]);
        signal.set_resolve_unix(true);
        let shared_pids = Sandbox {
            host_pids: true,
            ..ISOLATED
        };
        assert!(matches!(
            settle_sandbox(&signal, &shared_pids, || Some(5)),
            Err(ConfigError::LandlockResolveUnixUnenforceable { abi: Some(5) })
        ));
        signal.set_resolve_unix(false);
        assert!(matches!(
            settle_sandbox(&signal, &shared_pids, || Some(5)),
            Err(ConfigError::LandlockScopeUnenforceable { abi: Some(5), .. })
        ));
    }

    /// Asked for, the restriction is refused on a kernel below ABI 9 or
    /// without Landlock; as a default, it is dropped there, and kept on ABI 9.
    #[test]
    fn the_unix_socket_restriction_is_refused_when_named_and_dropped_as_a_default() {
        assert_eq!(fs_access_for_abi(8) & fs_access::RESOLVE_UNIX, 0);
        assert_ne!(fs_access_for_abi(9) & fs_access::RESOLVE_UNIX, 0);
        let lowered = |default| {
            let mut request = Request::default();
            request.grant_fs(FsAccess::all(), Path::new("/"));
            request.lower(default).unwrap()
        };
        for abi in [None, Some(5), Some(8)] {
            assert!(
                matches!(
                    settle_resolve_unix(&mut lowered(true), true, || abi),
                    Err(ConfigError::LandlockResolveUnixUnenforceable { abi: refused }) if refused == abi
                ),
                "{abi:?}"
            );
            let mut plan = lowered(true);
            settle_resolve_unix(&mut plan, false, || abi).unwrap();
            assert_eq!(plan.landlock_handled, fs_access::ALL, "{abi:?}");
            assert_eq!(plan.landlock[0].access & fs_access::RESOLVE_UNIX, 0);
        }
        let mut plan = lowered(true);
        settle_resolve_unix(&mut plan, true, || Some(9)).unwrap();
        assert_eq!(
            plan.landlock_handled,
            fs_access::ALL | fs_access::RESOLVE_UNIX
        );
        // A plan without the restriction asks the kernel nothing.
        settle_resolve_unix(&mut lowered(false), true, || unreachable!()).unwrap();
    }

    #[test]
    fn net_grant_masked_away_reflects_the_abi() {
        // A network grant is masked away below ABI 4, but enforceable at ABI 4
        // and above.
        assert!(net_grant_masked_away(net_access::ALL, 3));
        assert!(!net_grant_masked_away(net_access::ALL, 4));
        // No network grant requested (zero mask) drops nothing.
        assert!(!net_grant_masked_away(0, 3));
        // The judgement is per access kind: a surviving filesystem grant at the
        // same ABI must not mask a dropped network grant, or a configured
        // network boundary would silently vanish (H2).
        assert!(net_grant_masked_away(net_access::ALL, 1));
    }

    #[test]
    fn fs_grant_masked_away_reflects_the_abi() {
        // A filesystem grant keeps its ABI-1 base rights, so it is never masked
        // away on any Landlock kernel.
        assert!(!fs_grant_masked_away(fs_access::ALL, 1));
        // No filesystem grant requested (zero mask) drops nothing.
        assert!(!fs_grant_masked_away(0, 1));
    }

    #[test]
    fn a_right_is_enforced_from_the_abi_that_brought_it() {
        let base = FsAccess::READ | FsAccess::WRITE | FsAccess::EXECUTE;
        assert!(fs_enforced(base, Some(1)), "the base rights are ABI 1's");
        assert!(
            !fs_enforced(base, None),
            "nothing is enforced without Landlock"
        );
        assert!(!fs_enforced(FsAccess::RESOLVE_UNIX, Some(8)));
        assert!(fs_enforced(FsAccess::RESOLVE_UNIX, Some(9)));
        assert!(
            !fs_enforced(base | FsAccess::RESOLVE_UNIX, Some(8)),
            "every right in the set"
        );
        assert!(fs_enforced(FsAccess::empty(), Some(1)));
        assert!(!fs_enforced(FsAccess::empty(), None));

        assert!(!net_enforced(NetAccess::CONNECT, Some(3)));
        assert!(net_enforced(NetAccess::all(), Some(4)));
        assert!(!net_enforced(NetAccess::BIND, None));

        for scope in LandlockScope::ALL.iter().copied() {
            assert!(!scope_enforced(scope, Some(5)), "{scope}");
            assert!(scope_enforced(scope, Some(6)), "{scope}");
            assert!(!scope_enforced(scope, None), "{scope}");
        }
    }

    /// Whether `result` refuses `scope` on a kernel that reported `abi`.
    fn refuses_scope(result: Result<(), ConfigError>, scope: &str, abi: Option<i32>) -> bool {
        matches!(
            result,
            Err(ConfigError::LandlockScopeUnenforceable { scope: refused, abi: reported })
                if refused == scope && reported == abi
        )
    }

    #[test]
    fn a_scope_is_refused_where_the_kernel_cannot_enforce_it() {
        let both = scope::SIGNAL | scope::ABSTRACT_UNIX_SOCKET;
        for abi in [Some(6), Some(9)] {
            assert!(ensure_scopes_enforceable(both, abi).is_ok());
        }
        // Below ABI 6, and with no Landlock at all, every scope is refused,
        // naming the first of them.
        for abi in [None, Some(1), Some(5)] {
            assert!(refuses_scope(
                ensure_scopes_enforceable(scope::SIGNAL, abi),
                "signal",
                abi,
            ));
            assert!(refuses_scope(
                ensure_scopes_enforceable(scope::ABSTRACT_UNIX_SOCKET, abi),
                "abstract-unix-socket",
                abi,
            ));
            assert!(ensure_scopes_enforceable(both, abi).is_err());
            // No scope asked for, nothing to refuse.
            assert!(ensure_scopes_enforceable(0, abi).is_ok());
        }
    }

    #[test]
    fn a_sandbox_refuses_the_signal_scope_only_without_a_pid_namespace() {
        let mut request = Request::default();
        request.set_scope([LandlockScope::Signal]);
        let plan = request.lower(false).unwrap();
        let unasked = || -> Option<i32> { panic!("the ABI was probed with nothing to check") };

        // Behind a PID namespace the scope is additive, so nothing is checked
        // and the ABI is never probed. Host networking does not change that.
        assert!(
            plan.ensure_sandbox_enforceable(false, false, unasked)
                .is_ok()
        );
        assert!(
            plan.ensure_sandbox_enforceable(true, false, unasked)
                .is_ok()
        );
        // Without one it is the only bound on signalling the host's processes.
        for abi in [None, Some(5)] {
            assert!(refuses_scope(
                plan.ensure_sandbox_enforceable(false, true, || abi),
                "signal",
                abi,
            ));
        }
        assert!(
            plan.ensure_sandbox_enforceable(false, true, || Some(6))
                .is_ok()
        );
    }

    #[test]
    fn a_host_network_sandbox_refuses_what_it_cannot_enforce_on_the_host_network() {
        let unasked = || -> Option<i32> { panic!("the ABI was probed with nothing to check") };

        let mut scoped = Request::default();
        scoped.set_scope([LandlockScope::AbstractUnixSocket]);
        let scoped = scoped.lower(false).unwrap();
        // In a network namespace of its own, and without a PID namespace, the
        // socket scope is additive.
        assert!(
            scoped
                .ensure_sandbox_enforceable(false, true, unasked)
                .is_ok()
        );
        for abi in [None, Some(5)] {
            assert!(refuses_scope(
                scoped.ensure_sandbox_enforceable(true, false, || abi),
                "abstract-unix-socket",
                abi,
            ));
        }
        assert!(
            scoped
                .ensure_sandbox_enforceable(true, false, || Some(6))
                .is_ok()
        );

        // A network grant needs only ABI 4, so at ABI 5 the grant passes and
        // the scope beside it is what is refused.
        let mut granted = Request::default();
        granted.grant_net(NetAccess::CONNECT, 443);
        let mut both = granted.clone();
        let granted = granted.lower(false).unwrap();
        assert!(
            granted
                .ensure_sandbox_enforceable(false, true, unasked)
                .is_ok()
        );
        for abi in [None, Some(3)] {
            assert!(matches!(
                granted.ensure_sandbox_enforceable(true, false, || abi),
                Err(ConfigError::HostNetworkLandlockUnenforceable { abi: reported })
                    if reported == abi
            ));
        }
        assert!(
            granted
                .ensure_sandbox_enforceable(true, false, || Some(4))
                .is_ok()
        );
        both.set_scope([LandlockScope::AbstractUnixSocket]);
        let both = both.lower(false).unwrap();
        assert!(refuses_scope(
            both.ensure_sandbox_enforceable(true, false, || Some(5)),
            "abstract-unix-socket",
            Some(5),
        ));
    }
}
