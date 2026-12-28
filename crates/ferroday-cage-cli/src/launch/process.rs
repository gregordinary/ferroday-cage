//! The process a launch runs: what the flags say of it, given to a sandbox's
//! builder or a restriction's by one sequence, so a flag both kinds of launch
//! take reaches both the same way.

use std::ffi::OsString;
use std::path::PathBuf;

use ferroday_cage::limits::{Limit, Resource};
use ferroday_cage::{
    CageBuilder, CgroupLimit, FsAccess, LandlockScope, NetAccess, RestrictionBuilder,
    SeccompPolicy, Stdio,
};

use super::{passed_term, stop_with_caller};
use crate::args::ProcessArgs;

/// The settings of a process that [`CageBuilder`] and [`RestrictionBuilder`]
/// spell alike, as [`apply_process`] sets them.
///
/// It offers no reading of the tie to the caller. A sandbox's builder answers
/// whether one was stated, and a restriction's answers the tie itself, on by
/// default: read as a statement, that default would stand in for a flag
/// nobody gave.
pub(super) trait ProcessSettings: Sized {
    /// Sets the command and its arguments in place of any the builder holds.
    fn replace_command(self, command: PathBuf, args: impl Iterator<Item = OsString>) -> Self;
    /// Whether the builder holds a `TERM` already, as a profile's does.
    fn names_term(&self) -> bool;
    fn base_env(self, base: bool) -> Self;
    fn get_base_env(&self) -> bool;
    fn envs(self, vars: Vec<(OsString, OsString)>) -> Self;
    fn current_dir(self, dir: PathBuf) -> Self;
    fn stdin(self, stdin: Stdio) -> Self;
    fn rlimit(self, resource: Resource, soft: Limit, hard: Limit) -> Self;
    fn cgroup_parent(self, parent: PathBuf) -> Self;
    fn cgroup_limit(self, limit: CgroupLimit) -> Self;
    fn cgroup_required(self, required: bool) -> Self;
    fn stop_with_caller(self, stop: bool) -> Self;
    fn allow_vsock(self, allow: bool) -> Self;
    fn landlock_fs(self, access: FsAccess, path: PathBuf) -> Self;
    fn landlock_net(self, access: NetAccess, port: u16) -> Self;
    fn landlock_scope(self, scopes: Vec<LandlockScope>) -> Self;
    fn landlock_resolve_unix(self, restrict: bool) -> Self;
    fn seccomp(self, policy: SeccompPolicy) -> Self;
    fn seccomp_reports(self, reports: bool) -> Self;
}

/// Implements [`ProcessSettings`] for a builder: each setting by the builder's
/// own method of its name, and the command's replacement as given, which is
/// where the two builders differ.
macro_rules! process_settings {
    (impl for $builder:ty { $($replace_command:tt)* }) => {
        impl ProcessSettings for $builder {
            $($replace_command)*

            fn names_term(&self) -> bool {
                self.get_envs().any(|(name, _)| name == "TERM")
            }

            fn base_env(self, base: bool) -> Self {
                <$builder>::base_env(self, base)
            }

            fn get_base_env(&self) -> bool {
                <$builder>::get_base_env(self)
            }

            fn envs(self, vars: Vec<(OsString, OsString)>) -> Self {
                <$builder>::envs(self, vars)
            }

            fn current_dir(self, dir: PathBuf) -> Self {
                <$builder>::current_dir(self, dir)
            }

            fn stdin(self, stdin: Stdio) -> Self {
                <$builder>::stdin(self, stdin)
            }

            fn rlimit(self, resource: Resource, soft: Limit, hard: Limit) -> Self {
                <$builder>::rlimit(self, resource, soft, hard)
            }

            fn cgroup_parent(self, parent: PathBuf) -> Self {
                <$builder>::cgroup_parent(self, parent)
            }

            fn cgroup_limit(self, limit: CgroupLimit) -> Self {
                <$builder>::cgroup_limit(self, limit)
            }

            fn cgroup_required(self, required: bool) -> Self {
                <$builder>::cgroup_required(self, required)
            }

            fn stop_with_caller(self, stop: bool) -> Self {
                <$builder>::stop_with_caller(self, stop)
            }

            fn allow_vsock(self, allow: bool) -> Self {
                <$builder>::allow_vsock(self, allow)
            }

            fn landlock_fs(self, access: FsAccess, path: PathBuf) -> Self {
                <$builder>::landlock_fs(self, access, path)
            }

            fn landlock_net(self, access: NetAccess, port: u16) -> Self {
                <$builder>::landlock_net(self, access, port)
            }

            fn landlock_scope(self, scopes: Vec<LandlockScope>) -> Self {
                <$builder>::landlock_scope(self, scopes)
            }

            fn landlock_resolve_unix(self, restrict: bool) -> Self {
                <$builder>::landlock_resolve_unix(self, restrict)
            }

            fn seccomp(self, policy: SeccompPolicy) -> Self {
                <$builder>::seccomp(self, policy)
            }

            fn seccomp_reports(self, reports: bool) -> Self {
                <$builder>::seccomp_reports(self, reports)
            }
        }
    };
}

process_settings! {
    impl for CageBuilder {
        fn replace_command(self, command: PathBuf, args: impl Iterator<Item = OsString>) -> Self {
            // A profile's arguments go with its command.
            self.clear_args().command(command).args(args)
        }
    }
}

process_settings! {
    impl for RestrictionBuilder {
        fn replace_command(self, command: PathBuf, args: impl Iterator<Item = OsString>) -> Self {
            self.command(command).args(args)
        }
    }
}

/// Gives `builder` what the flags say of the process it runs.
///
/// `seccomp` is the policy the seccomp flags compose, over a profile's where
/// the launch takes one. `stated_tie` is the tie to `fcage`'s lifetime a
/// profile `fcage` trusts states, beneath the flag's own. `host_term` is the
/// caller's `TERM`, which is passed to the command last, and only where
/// neither the builder nor `--setenv` names one: `envs` appends and the last
/// of a name wins, so it would otherwise replace a profile's.
pub(super) fn apply_process<B: ProcessSettings>(
    mut builder: B,
    args: ProcessArgs,
    seccomp: Option<SeccompPolicy>,
    stated_tie: Option<bool>,
    host_term: Option<OsString>,
) -> B {
    // A command on the command line replaces a profile's as a unit, never
    // mixed with the profile's arguments.
    let mut command_line = args.command_line.into_iter();
    if let Some(command) = command_line.next() {
        builder = builder.replace_command(PathBuf::from(command), command_line);
    }
    if let Some(base) = args.base_env {
        builder = builder.base_env(base);
    }
    let mut env = args.setenv;
    let named = builder.names_term() || env.iter().any(|(name, _)| name == "TERM");
    if let Some(term) = passed_term(builder.get_base_env(), named, host_term) {
        env.push((OsString::from("TERM"), term));
    }
    builder = builder.envs(env);
    if let Some(chdir) = args.chdir {
        builder = builder.current_dir(chdir);
    }
    if let Some(stdin) = args.stdin {
        builder = builder.stdin(stdin);
    }
    for (resource, soft, hard) in args.rlimits {
        builder = builder.rlimit(resource, soft, hard);
    }
    if let Some(parent) = args.cgroup_parent {
        builder = builder.cgroup_parent(parent);
    }
    for limit in args.cgroup_limits {
        builder = builder.cgroup_limit(limit);
    }
    if let Some(required) = args.cgroup_required {
        builder = builder.cgroup_required(required);
    }
    builder = builder.stop_with_caller(stop_with_caller(args.stop_with_caller, stated_tie));
    if let Some(allow) = args.allow_vsock {
        builder = builder.allow_vsock(allow);
    }
    for (path, access) in args.landlock {
        builder = builder.landlock_fs(access, path);
    }
    for (port, access) in args.landlock_net {
        builder = builder.landlock_net(access, port);
    }
    if let Some(scopes) = args.landlock_scope {
        builder = builder.landlock_scope(scopes);
    }
    if let Some(restrict) = args.landlock_resolve_unix {
        builder = builder.landlock_resolve_unix(restrict);
    }
    if let Some(policy) = seccomp {
        builder = builder.seccomp(policy);
    }
    if let Some(reports) = args.seccomp_reports {
        builder = builder.seccomp_reports(reports);
    }
    builder
}

#[cfg(test)]
mod tests {
    use ferroday_cage::{Cage, Restriction};

    use super::*;

    /// The variables a builder holds, in the order it holds them.
    fn held<'a>(
        vars: impl Iterator<Item = (&'a std::ffi::OsStr, &'a std::ffi::OsStr)>,
    ) -> Vec<(String, String)> {
        vars.map(|(name, value)| {
            (
                name.to_string_lossy().into_owned(),
                value.to_string_lossy().into_owned(),
            )
        })
        .collect()
    }

    /// The flags of a process that sets `vars` and says `base_env`.
    fn flags(vars: &[(&str, &str)], base_env: Option<bool>) -> ProcessArgs {
        ProcessArgs {
            setenv: vars
                .iter()
                .map(|(name, value)| (OsString::from(name), OsString::from(value)))
                .collect(),
            base_env,
            ..ProcessArgs::default()
        }
    }

    /// The caller's `TERM` reaches a sandbox's builder and a restriction's by
    /// one rule: after `--setenv`'s variables, where nothing names one, and
    /// beneath the base environment.
    #[test]
    fn the_callers_term_is_given_to_either_builder_by_one_rule() {
        let host = || Some(OsString::from("xterm"));
        let pair = |name: &str, value: &str| (name.to_string(), value.to_string());
        for (vars, base_env, expected) in [
            // Nothing names one: it follows the variables the flags set.
            (
                &[("A", "b")][..],
                None,
                vec![pair("A", "b"), pair("TERM", "xterm")],
            ),
            // `--setenv` names one, which is the whole of it.
            (
                &[("TERM", "dumb"), ("A", "b")][..],
                None,
                vec![pair("TERM", "dumb"), pair("A", "b")],
            ),
            // Without the base environment the command gets what was named.
            (&[("A", "b")][..], Some(false), vec![pair("A", "b")]),
        ] {
            let cage = apply_process(Cage::builder(), flags(vars, base_env), None, None, host());
            assert_eq!(held(cage.get_envs()), expected, "a sandbox, {vars:?}");
            let restriction = apply_process(
                Restriction::builder(),
                flags(vars, base_env),
                None,
                None,
                host(),
            );
            assert_eq!(
                held(restriction.get_envs()),
                expected,
                "a restriction, {vars:?}"
            );
        }
        // A caller with no `TERM` passes none.
        let cage = apply_process(Cage::builder(), flags(&[], None), None, None, None);
        assert_eq!(held(cage.get_envs()), []);
        // A builder that holds one, as a profile's does, keeps it.
        let profile = Cage::builder().env("TERM", "profile");
        let cage = apply_process(profile, flags(&[("A", "b")], None), None, None, host());
        assert_eq!(
            held(cage.get_envs()),
            [pair("TERM", "profile"), pair("A", "b")]
        );
    }
}
