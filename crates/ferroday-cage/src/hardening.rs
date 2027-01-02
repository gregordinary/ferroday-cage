//! The hardening layer: opt-in Landlock filesystem and network rules, seccomp
//! syscall filters, and capability drops applied to the sandboxed command.
//!
//! Everything here is configured on the [`CageBuilder`] and takes effect only
//! when requested; the default sandbox profile is a rootless convenience, not
//! a boundary against hostile code. The public types describe *what* to
//! restrict; [`CageBuilder::build`] lowers them into the frozen plan the
//! command stage applies, after the pivot and immediately before `execve`, so
//! the restrictions bind the command and every process it starts.
//!
//! The restrictions are inherited across `execve` and apply only to the
//! command, never to the sandbox init or the supervisor. A missing kernel
//! facility is reported: a request for Landlock on a kernel without the LSM,
//! or seccomp on an architecture the compiler does not target, is a build or
//! setup error rather than a silent no-op.
//!
//! With the `serde` feature, a hardening request is part of the profile
//! format: it serializes and deserializes as the `[hardening]` table on the
//! [`CageBuilder`] profile, so a Landlock, seccomp, and capability posture is
//! a versionable, reviewable artifact like the rest of the specification.
//!
//! [`CageBuilder`]: crate::CageBuilder
//! [`CageBuilder::build`]: crate::CageBuilder::build

mod capability;
mod enforce;
mod landlock;
mod report;
mod seccomp;
#[cfg(feature = "serde")]
pub(crate) mod serde_request;

pub use capability::{Capability, ParseCapabilityError};
pub(crate) use enforce::{
    Sandbox, ensure_scopes_enforceable, fs_enforced, net_enforced, scope_enforced,
    settle_resolve_unix, settle_sandbox,
};
pub use landlock::{
    FsAccess, LandlockScope, NetAccess, ParseFsAccessError, ParseLandlockScopeError,
    ParseNetAccessError,
};
pub use report::SeccompReport;
pub use seccomp::{
    ParseSeccompArgLenError, SeccompAction, SeccompArg, SeccompArgLen, SeccompCompare,
    SeccompCompareError, SeccompPolicy, SeccompRules,
};

use std::ffi::CString;
use std::path::{Path, PathBuf};

use rustix::thread::CapabilitySet;

use crate::error::ConfigError;
use crate::mechanism::landlock::{fs_access, net_access};
use crate::mechanism::{HardeningPlan, LandlockNetRule, LandlockRule};
use seccomp::{compile_seccomp, reporting};

/// One Landlock filesystem grant, as configured on the builder.
#[derive(Debug, Clone)]
struct Grant {
    access: FsAccess,
    path: PathBuf,
}

/// One Landlock network grant, as configured on the builder: an access set
/// bound to a single TCP port.
#[derive(Debug, Clone)]
struct NetGrant {
    access: NetAccess,
    port: u16,
}

/// The capability posture: leave the namespaced set alone, or reduce it to a
/// kept few (empty for a full drop).
#[derive(Debug, Clone, Default)]
enum CapabilityPosture {
    /// Do not touch capabilities (the default).
    #[default]
    Keep,
    /// Reduce the bounding, ambient, permitted, effective, and inheritable
    /// sets to exactly these capabilities.
    Reduce(Vec<Capability>),
}

/// The hardening request accumulated on the builder, lowered by `build` into
/// the frozen [`HardeningPlan`].
///
/// One field on [`CageBuilder`] rather than several, so the builder and the
/// lowering each touch a single place.
///
/// [`CageBuilder`]: crate::CageBuilder
#[derive(Debug, Clone, Default)]
pub(crate) struct Request {
    landlock: Vec<Grant>,
    landlock_net: Vec<NetGrant>,
    /// The `LANDLOCK_SCOPE_*` flags requested, joined.
    scope: u64,
    /// The unix-socket restriction as the caller set it; `None` leaves it to
    /// the root's default.
    resolve_unix: Option<bool>,
    seccomp: Option<SeccompPolicy>,
    /// Whether the seccomp policy's refusals are reported to the caller.
    seccomp_reports: bool,
    capabilities: CapabilityPosture,
}

impl Request {
    /// Adds a Landlock grant of `access` beneath `path`.
    pub(crate) fn grant_fs(&mut self, access: FsAccess, path: &Path) {
        self.landlock.push(Grant {
            access,
            path: path.to_path_buf(),
        });
    }

    /// Adds a Landlock grant of network `access` on the TCP `port`.
    pub(crate) fn grant_net(&mut self, access: NetAccess, port: u16) {
        self.landlock_net.push(NetGrant { access, port });
    }

    /// Replaces the Landlock scopes with `scopes`.
    pub(crate) fn set_scope<I: IntoIterator<Item = LandlockScope>>(&mut self, scopes: I) {
        self.scope = LandlockScope::bits_of(scopes);
    }

    /// Sets the unix-socket restriction.
    pub(crate) fn set_resolve_unix(&mut self, restrict: bool) {
        self.resolve_unix = Some(restrict);
    }

    /// The unix-socket restriction as the caller set it, `None` where it was
    /// left to the root's default.
    pub(crate) fn resolve_unix(&self) -> Option<bool> {
        self.resolve_unix
    }

    /// Sets the seccomp policy.
    pub(crate) fn set_seccomp(&mut self, policy: SeccompPolicy) {
        self.seccomp = Some(policy);
    }

    /// Sets whether the seccomp policy's refusals are reported.
    pub(crate) fn set_seccomp_reports(&mut self, report: bool) {
        self.seccomp_reports = report;
    }

    /// Whether the request restricts nothing: no Landlock grant — filesystem
    /// or network — and no seccomp policy that denies a syscall. A seccomp
    /// policy that denies nothing (an empty `denying([])`) does not count, so a
    /// restriction whose only "confinement" is a no-op filter is caught by the
    /// empty-restriction guard rather than run unconfined. The capability
    /// posture does not count — the restriction fallback, the check's consumer,
    /// cannot express one — and neither do the Landlock scopes, which a
    /// restriction requests by default and which leave the filesystem and the
    /// network as open as they found them, nor a grant of
    /// [`FsAccess::RESOLVE_UNIX`] alone, which opens sockets and closes no
    /// file.
    pub(crate) fn is_unrestricted(&self) -> bool {
        // An empty grant counts, so that it reaches the refusal of its own.
        self.landlock
            .iter()
            .all(|grant| grant.access == FsAccess::RESOLVE_UNIX)
            && self.landlock_net.is_empty()
            && self
                .seccomp
                .as_ref()
                .is_none_or(|policy| !policy.restricts())
    }

    /// Whether the request carries no hardening at all: no Landlock grant, no
    /// seccomp policy, and the default, untouched capability posture. Unlike
    /// [`is_unrestricted`](Self::is_unrestricted), this also requires the
    /// default capability posture, so a profile that only drops capabilities
    /// still serializes its `[hardening]` table. Serde skips the field when
    /// this holds.
    #[cfg(feature = "serde")]
    pub(crate) fn has_no_hardening(&self) -> bool {
        self.landlock.is_empty()
            && self.landlock_net.is_empty()
            && self.scope == 0
            && self.resolve_unix.is_none()
            && self.seccomp.is_none()
            && !self.seccomp_reports
            && matches!(self.capabilities, CapabilityPosture::Keep)
    }

    /// Drops every capability.
    pub(crate) fn drop_all_capabilities(&mut self) {
        self.capabilities = CapabilityPosture::Reduce(Vec::new());
    }

    /// Keeps only the named capabilities, dropping the rest.
    pub(crate) fn keep_capabilities<I: IntoIterator<Item = Capability>>(&mut self, caps: I) {
        self.capabilities = CapabilityPosture::Reduce(caps.into_iter().collect());
    }

    /// The Landlock filesystem grants, in the order they were added.
    pub(crate) fn fs_grants(&self) -> impl Iterator<Item = (FsAccess, &Path)> {
        self.landlock
            .iter()
            .map(|grant| (grant.access, grant.path.as_path()))
    }

    /// The Landlock network grants, in the order they were added.
    pub(crate) fn net_grants(&self) -> impl Iterator<Item = (NetAccess, u16)> {
        self.landlock_net
            .iter()
            .map(|grant| (grant.access, grant.port))
    }

    /// The Landlock scopes requested, in [`LandlockScope::ALL`]'s order.
    pub(crate) fn scopes(&self) -> impl Iterator<Item = LandlockScope> {
        LandlockScope::ALL
            .iter()
            .copied()
            .filter(|scope| self.scope & scope.to_landlock() != 0)
    }

    /// The seccomp policy, when one is set.
    pub(crate) fn seccomp(&self) -> Option<&SeccompPolicy> {
        self.seccomp.as_ref()
    }

    /// Whether the seccomp policy's refusals are reported.
    pub(crate) fn seccomp_reports(&self) -> bool {
        self.seccomp_reports
    }

    /// The capabilities kept: `None` leaves the capability sets untouched, and
    /// an empty list drops every capability.
    pub(crate) fn kept_capabilities(&self) -> Option<&[Capability]> {
        match &self.capabilities {
            CapabilityPosture::Keep => None,
            CapabilityPosture::Reduce(caps) => Some(caps),
        }
    }

    /// The first part of this request a profile loaded under the restricted
    /// policy may not carry, as the operation
    /// [`ConfigError::ProfileOperationForbidden`] names it, or `None` where the
    /// policy admits the whole request.
    ///
    /// The hardening half of the policy
    /// [`RestrictedProfile`](crate::RestrictedProfile) lists. A restricted
    /// profile is loaded for a consumer to extend with its own trusted calls,
    /// so what decides is how a part composes with those calls: one they add to
    /// is refused, and one they replace, which only removes, is admitted.
    ///
    /// Destructured without `..`, so a field added to the request fails to
    /// compile here until it is classified, as the builder's own fields are in
    /// its restricted check.
    ///
    /// [`ConfigError::ProfileOperationForbidden`]: crate::ConfigError::ProfileOperationForbidden
    #[cfg(feature = "serde")]
    pub(crate) fn restricted_refusal(&self) -> Option<&'static str> {
        let Request {
            landlock,
            landlock_net,
            // A scope denies a reach outside the sandbox, and a seccomp policy
            // refuses syscalls; a consumer's own call replaces either.
            scope: _,
            resolve_unix,
            seccomp: _,
            // Reports refuse nothing more and open nothing: a call the policy
            // refuses is refused with the same errno. A consumer's own call
            // replaces the setting.
            seccomp_reports: _,
            capabilities,
        } = self;
        // Grants are an allow-list the builder appends to and offers no call
        // to clear, so a profile's grants would open whatever the consumer's
        // own meant to keep closed. Under a later `Network::Host`, a network
        // grant is the sandbox's only network boundary.
        if !landlock.is_empty() {
            return Some("a Landlock filesystem grant (landlock-fs)");
        }
        // Turned off, it would take the restriction away from a root that
        // applies it by default, should the consumer root the sandbox there.
        // Turned on, it only denies.
        if *resolve_unix == Some(false) {
            return Some("the unix-socket restriction turned off (resolve-unix = false)");
        }
        if !landlock_net.is_empty() {
            return Some("a Landlock network grant (landlock-net)");
        }
        // A kept set survives the switch to a non-root identity, so it would
        // hand a consumer's `run_as` command the capabilities that switch
        // exists to clear. Dropping every capability only removes.
        match capabilities {
            CapabilityPosture::Reduce(kept) if !kept.is_empty() => {
                Some("a kept capability set (keep-caps)")
            }
            CapabilityPosture::Reduce(_) | CapabilityPosture::Keep => None,
        }
    }

    /// Lowers the request into the frozen plan, compiling the seccomp policy
    /// and validating the Landlock grant paths. Called from the builders'
    /// `build`, where allocation and failure are free.
    ///
    /// `resolve_unix_default` is the unix-socket restriction the root applies
    /// where the caller left it unset. The handled filesystem rights are the
    /// ABI 5 set where a grant names a right other than
    /// [`FsAccess::RESOLVE_UNIX`], and `RESOLVE_UNIX` where the restriction
    /// applies; a grant's `RESOLVE_UNIX` is dropped where it does not, and a
    /// grant of nothing else is then refused, since it would grant nothing.
    pub(crate) fn lower(&self, resolve_unix_default: bool) -> Result<HardeningPlan, ConfigError> {
        let resolve_unix = self.resolve_unix.unwrap_or(resolve_unix_default);
        let files_handled = self
            .landlock
            .iter()
            .any(|grant| !(grant.access & !FsAccess::RESOLVE_UNIX).is_empty());
        let landlock_handled = if files_handled { fs_access::ALL } else { 0 }
            | if resolve_unix {
                fs_access::RESOLVE_UNIX
            } else {
                0
            };
        // An empty access set is a trap rather than a no-op: a grant denies
        // everything of its own kind no grant allows, while the kernel skips a
        // rule that permits nothing. A grant of `FsAccess::empty()` therefore
        // denies the entire filesystem — including the command's own binary,
        // which fails the launch at `execve` with nothing pointing at the cause
        // — and an empty network grant denies all TCP. Neither is what naming a
        // path or a port means, so both are refused here.
        //
        // Each grant also leaves a label behind, filesystem grants first and
        // network grants after them, in the order the command stage adds the
        // rules. A rule the kernel refuses is reported by its position in that
        // order, which is what names the grant in the setup error.
        let mut landlock_labels = Vec::with_capacity(self.landlock.len() + self.landlock_net.len());
        let landlock = self
            .landlock
            .iter()
            .map(|grant| {
                let subject = grant.path.display();
                if grant.access.is_empty() {
                    return Err(ConfigError::LandlockGrantEmpty {
                        grant: subject.to_string(),
                    });
                }
                let access = grant.access.to_landlock() & landlock_handled;
                if access == 0 {
                    return Err(ConfigError::ResolveUnixUnhandled {
                        grant: subject.to_string(),
                    });
                }
                landlock_labels.push(format!("{} on {subject}", grant.access));
                Ok(LandlockRule {
                    path: grant_path_cstring(&grant.path)?,
                    access,
                })
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;

        let landlock_net = self
            .landlock_net
            .iter()
            .map(|grant| {
                let subject = format!("tcp:{}", grant.port);
                if grant.access.is_empty() {
                    return Err(ConfigError::LandlockGrantEmpty { grant: subject });
                }
                landlock_labels.push(format!("{} on {subject}", grant.access));
                Ok(LandlockNetRule {
                    port: grant.port,
                    access: grant.access.to_landlock(),
                })
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;

        let compiled = match &self.seccomp {
            Some(policy) => Some(compile_seccomp(policy)?),
            None => None,
        };
        let (seccomp, reported) = match (compiled, self.seccomp_reports) {
            (compiled, false) => (compiled, None),
            (None, true) => return Err(ConfigError::SeccompReportsUnfiltered),
            (Some(answers), true) => {
                let (notifying, reported) = reporting(answers)?;
                (Some(notifying), Some(reported))
            }
        };

        let keep_caps = match &self.capabilities {
            CapabilityPosture::Keep => None,
            CapabilityPosture::Reduce(caps) => {
                let mut set = CapabilitySet::empty();
                for cap in caps {
                    set |= cap.to_set();
                }
                Some(set.bits())
            }
        };

        Ok(HardeningPlan {
            landlock,
            landlock_handled,
            landlock_net,
            landlock_net_handled: if self.landlock_net.is_empty() {
                0
            } else {
                net_access::ALL
            },
            landlock_scoped: self.scope,
            landlock_labels,
            seccomp,
            seccomp_rules: match &self.seccomp {
                Some(SeccompPolicy::Rules(rules)) => Some(rules.clone()),
                Some(SeccompPolicy::Program(_)) | None => None,
            },
            reported,
            keep_caps,
            // Whether the identity switch needs securebits is decided by
            // the builder, which alone knows the run-as identity.
            set_securebits: false,
        })
    }
}

/// Validates a Landlock grant path — absolute, ordinary components only, the
/// bare root allowed so a grant can cover a whole tree — and freezes it as a
/// `CString`.
///
/// The bare root is the one way this differs from a mount target's check: a
/// grant over `/` is a coherent request, where a mount target of `/` is not.
/// In a cage the path resolves after the pivot; in a restriction it resolves
/// against the host filesystem.
fn grant_path_cstring(path: &Path) -> Result<CString, ConfigError> {
    crate::path::absolute_components(path).map_err(|_| ConfigError::LandlockPathInvalid {
        path: path.to_path_buf(),
    })?;
    crate::command::cstring(path.as_os_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mechanism::landlock::scope;

    /// The unix-socket restriction is handled only where it is on, a grant of
    /// its right alone enrolls no file right, and such a grant where the
    /// restriction is off is refused rather than read as granting nothing.
    #[test]
    fn the_unix_socket_restriction_is_handled_only_where_it_applies() {
        let mut files = Request::default();
        files.grant_fs(FsAccess::all(), Path::new("/usr"));
        let plan = files.lower(false).unwrap();
        assert_eq!(plan.landlock_handled, fs_access::ALL);
        assert_eq!(
            plan.landlock[0].access & fs_access::RESOLVE_UNIX,
            0,
            "a grant's right is dropped where nothing handles it"
        );
        let plan = files.lower(true).unwrap();
        assert_eq!(
            plan.landlock_handled,
            fs_access::ALL | fs_access::RESOLVE_UNIX
        );

        let mut sockets = Request::default();
        sockets.grant_fs(FsAccess::RESOLVE_UNIX, Path::new("/run/egress"));
        assert!(matches!(
            sockets.lower(false),
            Err(ConfigError::ResolveUnixUnhandled { .. })
        ));
        sockets.set_resolve_unix(true);
        let plan = sockets.lower(false).unwrap();
        assert_eq!(plan.landlock_handled, fs_access::RESOLVE_UNIX);
        assert_eq!(plan.landlock[0].access, fs_access::RESOLVE_UNIX);
        assert!(sockets.is_unrestricted(), "a socket grant closes no file");

        let mut off = Request::default();
        off.set_resolve_unix(false);
        assert_eq!(off.lower(true).unwrap().landlock_handled, 0);
        assert_eq!(
            Request::default().lower(true).unwrap().landlock_handled,
            fs_access::RESOLVE_UNIX
        );
    }

    #[test]
    fn net_grants_lower_to_rules_and_the_handled_set() {
        let mut request = Request::default();
        request.grant_net(NetAccess::BIND, 8080);
        request.grant_net(NetAccess::CONNECT, 443);
        let plan = request.lower(false).unwrap();
        assert_eq!(plan.landlock_net.len(), 2);
        assert_eq!(plan.landlock_net[0].port, 8080);
        assert_eq!(plan.landlock_net[0].access, net_access::BIND_TCP);
        assert_eq!(plan.landlock_net[1].port, 443);
        assert_eq!(plan.landlock_net[1].access, net_access::CONNECT_TCP);
        // Any network grant enrolls the full modeled network set, so an
        // ungranted right is denied rather than left unrestricted.
        assert_eq!(plan.landlock_net_handled, net_access::ALL);
        // Filesystem rules and their handled set stay empty.
        assert!(plan.landlock.is_empty());
        assert_eq!(plan.landlock_handled, 0);
    }

    #[test]
    fn a_net_only_request_is_restricting() {
        let mut request = Request::default();
        request.grant_net(NetAccess::BIND, 0);
        assert!(!request.is_unrestricted());
    }

    #[test]
    fn a_no_op_seccomp_policy_does_not_save_a_restriction_from_the_empty_guard() {
        // A filter that denies nothing leaves a restriction unconfined, so it
        // must not count as a restriction.
        let mut empty = Request::default();
        empty.set_seccomp(SeccompPolicy::Rules(SeccompRules::denying([])));
        assert!(empty.is_unrestricted());
        // The curated policy, which does deny, counts.
        let mut curated = Request::default();
        curated.set_seccomp(SeccompPolicy::Rules(SeccompRules::curated()));
        assert!(!curated.is_unrestricted());
    }

    #[test]
    fn drop_all_lowers_to_empty_keep_set() {
        let mut request = Request::default();
        request.drop_all_capabilities();
        let plan = request.lower(false).unwrap();
        assert_eq!(plan.keep_caps, Some(0));
    }

    #[test]
    fn keep_list_lowers_to_named_bits() {
        let mut request = Request::default();
        request.keep_capabilities([Capability::NetBindService, Capability::Chown]);
        let plan = request.lower(false).unwrap();
        let expected = (CapabilitySet::NET_BIND_SERVICE | CapabilitySet::CHOWN).bits();
        assert_eq!(plan.keep_caps, Some(expected));
    }

    #[test]
    fn no_hardening_lowers_to_an_empty_plan() {
        let plan = Request::default().lower(false).unwrap();
        assert!(plan.landlock.is_empty());
        assert_eq!(plan.landlock_handled, 0);
        assert!(plan.landlock_net.is_empty());
        assert_eq!(plan.landlock_net_handled, 0);
        assert_eq!(plan.landlock_scoped, 0);
        assert!(plan.landlock_labels.is_empty());
        assert!(plan.seccomp.is_none());
        assert!(plan.keep_caps.is_none());
        assert!(plan.is_empty());
    }

    #[test]
    fn rule_labels_name_filesystem_grants_then_network_grants() {
        // The command stage numbers the rules in the order it adds them,
        // filesystem first, and a reported position indexes these labels.
        let mut request = Request::default();
        request.grant_net(NetAccess::CONNECT, 443);
        request.grant_fs(FsAccess::READ | FsAccess::EXECUTE, Path::new("/usr"));
        request.grant_fs(FsAccess::READ | FsAccess::WRITE, Path::new("/dev/null"));
        let plan = request.lower(false).unwrap();
        assert_eq!(
            plan.landlock_labels,
            ["rx on /usr", "rw on /dev/null", "c on tcp:443"],
        );
    }

    #[test]
    fn a_scope_alone_is_hardening_but_not_a_restriction() {
        let mut request = Request::default();
        request.set_scope([LandlockScope::Signal]);
        // A restriction asks for scopes unasked, so they cannot be what saves
        // one from the empty-restriction guard.
        assert!(request.is_unrestricted());
        let plan = request.lower(false).unwrap();
        assert_eq!(plan.landlock_scoped, scope::SIGNAL);
        assert!(!plan.is_empty());
    }
}
