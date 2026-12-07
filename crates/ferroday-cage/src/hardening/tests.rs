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
