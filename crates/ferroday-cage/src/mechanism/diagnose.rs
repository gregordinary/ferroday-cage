//! A failed launch as the caller reports it.
//!
//! A stage reports a failed setup step as numbers: the step, the errno, and the
//! index of what the step was operating on. [`setup_error`] turns them into the
//! public error, naming the subject from the plan's [`Labels`] and, where the
//! kernel's answer points at the host's configuration rather than at the
//! sandbox's, the configuration responsible.

use rustix::io::Errno;

use super::plan::LaunchPlan;
use super::protocol::SetupFailure;
use crate::error::{Error, SetupStep};
use crate::host;

/// The caller-side labels that name a failed setup step's subject.
///
/// The report record's detail index selects within whichever list the failed
/// step belongs to — the mount ops for a mount step, the resource limits for
/// the rlimit step, the Landlock rules for adding one — and the exec step has a
/// single subject rather than a list. The sandbox stages never see any of this;
/// it exists so a reported step carries the thing it was operating on.
#[derive(Clone, Copy)]
pub(super) struct Labels<'a> {
    pub(super) ops: &'a [String],
    pub(super) exec: &'a str,
    pub(super) rlimits: &'a [String],
    /// The parent the sandbox's cgroup is created beneath, where it has one.
    pub(super) cgroup_parent: Option<&'a std::path::Path>,
    #[cfg(feature = "hardening")]
    pub(super) landlock: &'a [String],
}

impl<'a> Labels<'a> {
    /// The labels a plan carries.
    pub(super) fn of(plan: &'a LaunchPlan) -> Labels<'a> {
        Labels {
            ops: &plan.op_labels,
            exec: &plan.exec_label,
            rlimits: &plan.rlimit_labels,
            cgroup_parent: plan.cgroup.as_ref().map(|cgroup| cgroup.parent.as_path()),
            #[cfg(feature = "hardening")]
            landlock: &plan.hardening.landlock_labels,
        }
    }
}

/// Resolves a report record's 1-based detail index against a label list; a
/// zero index means the step named no subject.
fn index_label(detail: u32, labels: &[String]) -> Option<String> {
    detail
        .checked_sub(1)
        .and_then(|index| labels.get(index as usize))
        .cloned()
}

/// Maps a reported setup failure onto the public error, attaching the label
/// naming what the step was operating on and identifying the host
/// configuration responsible when namespace creation itself was denied.
pub(super) fn setup_error(step: SetupStep, errno: i32, detail: u32, labels: Labels<'_>) -> Error {
    // A denied unshare is almost always a host that disables unprivileged
    // user namespaces; report it as such, with the blocking configuration
    // when the probe can identify it.
    let refusal = errno == Errno::PERM.raw_os_error() || errno == Errno::ACCESS.raw_os_error();
    if step == SetupStep::Unshare && refusal {
        return Error::UsernsUnavailable {
            blocker: host::userns_refusal(),
            source: std::io::Error::from_raw_os_error(errno),
        };
    }
    // AppArmor's restriction of unprivileged user namespaces lets the
    // namespace be created and refuses the capabilities its creator would hold
    // in it, so a launch it applies to fails past the unshare, at its first
    // step that uses one. Whether it applies to this process only a namespace
    // created to ask can say, so the probe runs here, once a refusal is known.
    if refusal && uses_a_namespace_capability(step) && host::apparmor_restricts_userns() {
        return Error::UsernsUnavailable {
            blocker: Some(host::UsernsBlocker::ApparmorRestrictsUnprivilegedUserns),
            source: std::io::Error::from_raw_os_error(errno),
        };
    }
    // Creating a namespace answers `ENOSPC` for a namespace limit and nothing
    // else: one of the per-user counts under `/proc/sys/user`, each charged at
    // every level of user namespace up to the initial one, or the nesting depth
    // of user or PID namespaces. The error names that family rather than
    // leaving a reader with "No space left on device" against a step that
    // touched no filesystem. Only these two steps create namespaces; `ENOSPC`
    // from allocating a terminal means something else, below.
    if matches!(step, SetupStep::Unshare | SetupStep::NestedUnshare)
        && errno == Errno::NOSPC.raw_os_error()
    {
        return Error::NamespaceLimitReached {
            step,
            source: std::io::Error::from_raw_os_error(errno),
        };
    }
    // The fresh session keyring is charged against the calling user's key
    // quota, and `EDQUOT` from creating it is that quota and nothing else, so
    // the error names the sysctls rather than a disk quota the step never
    // touched.
    if step == SetupStep::ReplaceSessionKeyring && errno == Errno::DQUOT.raw_os_error() {
        return Error::KeyQuotaExhausted {
            source: std::io::Error::from_raw_os_error(errno),
        };
    }
    // A procfs for the sandbox's PID namespace is refused `EPERM` where no
    // procfs already mounted is fully visible, as inside a container whose
    // runtime masks its entries. The mount table says which mounts are in the
    // way, and the error names the remedies.
    if step == SetupStep::MountProc && errno == Errno::PERM.raw_os_error() {
        return Error::ProcfsRefused {
            blocker: host::procfs_refusal(),
            source: std::io::Error::from_raw_os_error(errno),
        };
    }
    // The launch stage's move into the sandbox's cgroup is refused for the
    // reasons the cgroup's own preparation is, and is reported as one of them.
    if step == SetupStep::JoinCgroup
        && let Some(parent) = labels.cgroup_parent
        && let Some(reason) = crate::cgroup::join_refusal(Errno::from_raw_os_error(errno))
    {
        return Error::CgroupRefused {
            parent: parent.to_path_buf(),
            reason,
        };
    }
    // A task may be under one filter with a listener, and the install answers
    // `EBUSY` for that and nothing else: a filter this process runs under
    // already holds one.
    if step == SetupStep::InstallSeccompListener && errno == Errno::BUSY.raw_os_error() {
        return Error::SeccompListenerHeld {
            source: std::io::Error::from_raw_os_error(errno),
        };
    }
    // A `devpts` instance answers an open of its multiplexer with `ENOSPC` when
    // the host's pseudoterminals are spent, and has no other meaning for it.
    if step == SetupStep::AllocateTerminal && errno == Errno::NOSPC.raw_os_error() {
        return Error::TerminalsExhausted {
            source: std::io::Error::from_raw_os_error(errno),
        };
    }
    // The exec step carries no detail index — there is one command, not a list
    // — so its subject comes from the plan's own label. Every other step with a
    // subject indexes the list it belongs to.
    let detail = match step {
        SetupStep::Exec => Some(labels.exec.to_string()),
        SetupStep::SetRlimit => index_label(detail, labels.rlimits),
        #[cfg(feature = "hardening")]
        SetupStep::LandlockAddRule => index_label(detail, labels.landlock),
        _ => index_label(detail, labels.ops),
    };
    let source = std::io::Error::from_raw_os_error(errno);
    // A security module refuses a mount it mediates with `EACCES`, which a
    // step that weighs no file's permissions has no other source for, so the
    // error names the policy confining this process where one refuses.
    if errno == Errno::ACCESS.raw_os_error()
        && refused_only_by_a_security_module(step)
        && let Some(confinement) = host::confinement()
    {
        return Error::MountRefused {
            step,
            confinement,
            detail,
            source,
        };
    }
    Error::Setup {
        step,
        source,
        detail,
    }
}

/// Whether `step` uses a capability the launch stage holds over the namespaces
/// it created, at which AppArmor's restriction of unprivileged user namespaces
/// stops a launch: writing the user namespace's identity map in process, and
/// setting the hostname, bringing up the loopback interface and mounting, the
/// last through the paths [`refused_only_by_a_security_module`] lists, so that
/// a refusal there has no other source.
///
/// A restriction creates no namespace, and a further command joins its
/// sandbox's rather than creating them, so neither takes these steps.
fn uses_a_namespace_capability(step: SetupStep) -> bool {
    matches!(
        step,
        SetupStep::DenySetgroups
            | SetupStep::WriteGidMap
            | SetupStep::WriteUidMap
            | SetupStep::SetHostname
            | SetupStep::ConfigureLoopback
    ) || refused_only_by_a_security_module(step)
}

/// Whether `EACCES` from `step` can only be a security module's answer.
///
/// These steps mount, remount, unmount or pivot through descriptors the launch
/// opened and through paths it chose itself, `/` and the root it pivots into,
/// so no file's permissions are weighed. AppArmor refuses each of them with
/// `EACCES` where a profile does not allow it.
///
/// The steps that also open a path the caller named are not among them, since
/// a directory the caller cannot search answers `EACCES` there as well:
/// binding the rootfs or a host path, which opens the source; the overlay root,
/// which opens its layers; and a raw mount, whose source the kernel resolves.
/// Opening a mount target is a step of its own.
fn refused_only_by_a_security_module(step: SetupStep) -> bool {
    matches!(
        step,
        SetupStep::PrivatizeMounts
            | SetupStep::NosuidRootfs
            | SetupStep::MountEmptyRoot
            | SetupStep::MountHostRoot
            | SetupStep::MountTmpfs
            | SetupStep::MountProc
            | SetupStep::MountDevpts
            | SetupStep::RemountReadOnly
            | SetupStep::HidePath
            | SetupStep::PlaceFile
            | SetupStep::ReadOnlyPath
            | SetupStep::ReadOnlyEmptyRoot
            | SetupStep::ReadOnlyRoot
            | SetupStep::NoexecMount
            | SetupStep::HoldReadOnlyName
            | SetupStep::PivotRoot
            | SetupStep::DetachOldRoot
    )
}

impl SetupFailure {
    /// The error this failure of a launch is, `labels` naming what the step
    /// was operating on; see [`setup_error`].
    pub(super) fn into_error(self, labels: Labels<'_>) -> Error {
        setup_error(self.step, self.errno, self.detail, labels)
    }
}

pub(super) fn spawn_error(errno: Errno) -> Error {
    Error::Spawn {
        source: errno.into(),
    }
}

/// A failure collecting a running sandbox's outcome, as [`Error::Wait`].
pub(crate) fn wait_syscall_error(errno: Errno) -> Error {
    Error::Wait {
        source: errno.into(),
    }
}

/// A failure of a channel a launch holds with its own processes while it
/// starts, as [`Error::LaunchChannel`].
pub(crate) fn launch_channel_error(errno: Errno) -> Error {
    Error::LaunchChannel {
        source: errno.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Labels with nothing in them but the Landlock rules given.
    fn labels_with_rules(rules: &[String]) -> Labels<'_> {
        #[cfg(not(feature = "hardening"))]
        let _ = rules;
        Labels {
            ops: &[],
            exec: "",
            rlimits: &[],
            cgroup_parent: None,
            #[cfg(feature = "hardening")]
            landlock: rules,
        }
    }

    /// Marks the child run of the test below.
    const NO_USERNS_LEFT: &str = "FERRODAY_CAGE_TEST_DIAGNOSE_NO_USERNS_LEFT";

    /// A refused creation is not blamed on the limit, which answers `ENOSPC`.
    ///
    /// The limit is a user namespace's own, so one created for the purpose
    /// holds it at zero and runs this test binary again inside.
    #[test]
    fn a_refused_user_namespace_is_not_blamed_on_the_limit() {
        use std::process::Stdio;

        use host::UsernsBlocker::{MaxUserNamespacesBelowNesting, MaxUserNamespacesIsZero};

        if std::env::var_os(NO_USERNS_LEFT).is_some() {
            assert_eq!(host::userns_blocker(), Some(MaxUserNamespacesIsZero));
            let refused = |errno: Errno| {
                setup_error(
                    SetupStep::Unshare,
                    errno.raw_os_error(),
                    0,
                    labels_with_rules(&[]),
                )
            };
            match refused(Errno::PERM) {
                Error::UsernsUnavailable { blocker, .. } => assert!(
                    !matches!(
                        blocker,
                        Some(MaxUserNamespacesIsZero | MaxUserNamespacesBelowNesting)
                    ),
                    "{blocker:?}"
                ),
                other => panic!("expected an unavailable user namespace, got {other:?}"),
            }
            assert!(matches!(
                refused(Errno::NOSPC),
                Error::NamespaceLimitReached { .. }
            ));
            return;
        }
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let mut command = std::process::Command::new("unshare");
        command
            .args(["--user", "--map-root-user", "--", "sh", "-c"])
            .arg("echo 0 > /proc/sys/user/max_user_namespaces && exec \"$@\"")
            .arg("sh")
            .arg(std::env::current_exe().expect("the test binary has a path"))
            .args(ferroday_cage_testkit::process::rerun_args(
                &ferroday_cage_testkit::test_name!(
                    a_refused_user_namespace_is_not_blamed_on_the_limit
                ),
            ))
            .env(NO_USERNS_LEFT, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = ferroday_cage_testkit::process::run_bounded(
            &mut command,
            std::time::Duration::from_secs(60),
        );
        assert!(
            output.status.success(),
            "the rerun answered otherwise:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// `EACCES` from a mount step that weighs no file's permissions names the
    /// profile confining this process where one refuses, and from a step that
    /// opens a path the caller named stays the step's failure either way.
    ///
    /// Which of the first two outcomes a run sees is this process's
    /// confinement; `tests/apparmor.rs` runs a launch under a profile. Where
    /// AppArmor's restriction of unprivileged user namespaces applies to this
    /// process, every one of those steps is where it stops a launch, and the
    /// restriction is named instead.
    #[test]
    fn eacces_names_the_confining_profile_only_where_nothing_else_answers_it() {
        let confinement = host::confinement();
        let restricted = host::apparmor_restricts_userns();
        for step in [
            SetupStep::PrivatizeMounts,
            SetupStep::MountTmpfs,
            SetupStep::HidePath,
            SetupStep::PlaceFile,
            SetupStep::PivotRoot,
            SetupStep::DetachOldRoot,
        ] {
            match (
                setup_error(
                    step,
                    Errno::ACCESS.raw_os_error(),
                    0,
                    labels_with_rules(&[]),
                ),
                &confinement,
            ) {
                (
                    Error::UsernsUnavailable {
                        blocker: Some(host::UsernsBlocker::ApparmorRestrictsUnprivilegedUserns),
                        ..
                    },
                    _,
                ) if restricted => {}
                (
                    Error::MountRefused {
                        step: named,
                        confinement: reported,
                        ..
                    },
                    Some(confining),
                ) => {
                    assert_eq!(named, step);
                    assert_eq!(&reported, confining);
                }
                (Error::Setup { step: named, .. }, None) => assert_eq!(named, step),
                (other, _) => panic!("{step:?} under {confinement:?}: {other:?}"),
            }
        }
        for step in [
            SetupStep::BindRootfs,
            SetupStep::MountOverlayRoot,
            SetupStep::BindMount,
            SetupStep::MountRaw,
            SetupStep::OpenMountTarget,
            SetupStep::Exec,
        ] {
            assert!(
                matches!(
                    setup_error(step, Errno::ACCESS.raw_os_error(), 0, labels_with_rules(&[])),
                    Error::Setup { step: named, .. } if named == step
                ),
                "{step:?}"
            );
        }
        // An errno a security module does not answer a mount with stays the
        // step's failure.
        assert!(matches!(
            setup_error(
                SetupStep::PivotRoot,
                Errno::INVAL.raw_os_error(),
                0,
                labels_with_rules(&[])
            ),
            Error::Setup {
                step: SetupStep::PivotRoot,
                ..
            }
        ));
    }

    /// AppArmor's restriction of unprivileged user namespaces is named for a
    /// refusal at a step that uses a capability over the launch's own
    /// namespaces, where it applies to this process, and never at a step that
    /// uses none. Which of the two outcomes a refusal sees is this host's;
    /// `tests/apparmor.rs` runs a launch the restriction stops.
    #[test]
    fn the_user_namespace_restriction_is_named_only_where_it_stops_a_launch() {
        for step in [
            SetupStep::DenySetgroups,
            SetupStep::WriteGidMap,
            SetupStep::WriteUidMap,
            SetupStep::SetHostname,
            SetupStep::ConfigureLoopback,
            SetupStep::PrivatizeMounts,
            SetupStep::PivotRoot,
        ] {
            assert!(uses_a_namespace_capability(step), "{step:?}");
        }
        // The unshare has a rule of its own; a bind's source and the command
        // are the caller's to make searchable; a further command's nested
        // namespace is entered from inside the sandbox, which the restriction
        // never reached; and the rest use no capability over a namespace.
        for step in [
            SetupStep::Unshare,
            SetupStep::BindRootfs,
            SetupStep::BindMount,
            SetupStep::Exec,
            SetupStep::NestedDenySetgroups,
            SetupStep::JoinSandbox,
            SetupStep::ReplaceSessionKeyring,
            SetupStep::SetRlimit,
        ] {
            assert!(!uses_a_namespace_capability(step), "{step:?}");
        }

        let restricted = host::apparmor_restricts_userns();
        for errno in [Errno::PERM, Errno::ACCESS] {
            match (
                setup_error(
                    SetupStep::DenySetgroups,
                    errno.raw_os_error(),
                    0,
                    labels_with_rules(&[]),
                ),
                restricted,
            ) {
                (
                    Error::UsernsUnavailable {
                        blocker: Some(host::UsernsBlocker::ApparmorRestrictsUnprivilegedUserns),
                        source,
                    },
                    true,
                ) => assert_eq!(source.raw_os_error(), Some(errno.raw_os_error())),
                (
                    Error::Setup {
                        step: SetupStep::DenySetgroups,
                        ..
                    },
                    false,
                ) => {}
                (other, _) => panic!("{errno:?}, restricted {restricted}: {other:?}"),
            }
        }
        // An errno that is not a refusal stays the step's failure either way.
        assert!(matches!(
            setup_error(
                SetupStep::DenySetgroups,
                Errno::INVAL.raw_os_error(),
                0,
                labels_with_rules(&[])
            ),
            Error::Setup {
                step: SetupStep::DenySetgroups,
                ..
            }
        ));
    }

    #[test]
    fn a_refused_cgroup_join_is_reported_as_the_refusal_it_stands_for() {
        let parent = std::path::Path::new("/sys/fs/cgroup/delegated");
        let labels = || Labels {
            cgroup_parent: Some(parent),
            ..labels_with_rules(&[])
        };
        match setup_error(
            SetupStep::JoinCgroup,
            Errno::ACCESS.raw_os_error(),
            0,
            labels(),
        ) {
            Error::CgroupRefused {
                parent: reported,
                reason: crate::CgroupRefusal::CallerOutside,
            } => assert_eq!(reported, parent),
            other => panic!("{other:?}"),
        }
        // An errno no refusal names stays the setup step's failure.
        assert!(matches!(
            setup_error(
                SetupStep::JoinCgroup,
                Errno::NOMEM.raw_os_error(),
                0,
                labels()
            ),
            Error::Setup {
                step: SetupStep::JoinCgroup,
                ..
            }
        ));
    }

    #[test]
    fn a_recognized_exhaustion_keeps_the_errno_it_came_from() {
        use std::error::Error as _;

        for (step, errno) in [
            (SetupStep::Unshare, Errno::NOSPC),
            (SetupStep::NestedUnshare, Errno::NOSPC),
            (SetupStep::ReplaceSessionKeyring, Errno::DQUOT),
            (SetupStep::AllocateTerminal, Errno::NOSPC),
        ] {
            let error = setup_error(step, errno.raw_os_error(), 0, labels_with_rules(&[]));
            match &error {
                Error::NamespaceLimitReached { step: named, .. } => assert_eq!(*named, step),
                Error::KeyQuotaExhausted { .. } | Error::TerminalsExhausted { .. } => {}
                other => panic!("{step:?} is not recognized: {other:?}"),
            }
            let source = error
                .source()
                .and_then(|source| source.downcast_ref::<std::io::Error>())
                .expect("the syscall's error is the source");
            assert_eq!(source.raw_os_error(), Some(errno.raw_os_error()));
        }
    }

    #[cfg(feature = "hardening")]
    #[test]
    fn a_failed_landlock_rule_is_named_by_its_position() {
        let rules = ["rx on /usr".to_string(), "r on /etc/hostname".to_string()];
        let error = setup_error(
            SetupStep::LandlockAddRule,
            Errno::INVAL.raw_os_error(),
            2,
            labels_with_rules(&rules),
        );
        assert!(
            matches!(&error, Error::Setup { detail: Some(detail), .. } if detail == "r on /etc/hostname"),
            "{error:?}",
        );
    }
}
