//! A restriction, the `--restrict` mode: the builder its flags compose,
//! `fcage` made non-dumpable before it starts, and its run to the end.

use std::process::ExitCode;

use ferroday_cage::{Restriction, RestrictionBuilder};

use super::Launch;
use super::pending::Wanted;
use super::process::apply_process;
use super::start::judge_streams;
use crate::apparmor;
use crate::args::{Joining, KILL_AFTER, Options, compose_seccomp};
use crate::events::Fault;
use crate::exit::{Diagnostic, fail, usage_error};

/// Builds and runs a restriction — the --restrict mode — mapping the outcome
/// onto the exit status exactly as the sandbox path does.
pub(super) fn run_restricted(mut options: Options) -> ExitCode {
    if let Err(code) = withhold_from_restricted_command() {
        return code;
    }
    let kill_after = options.kill_after.unwrap_or(KILL_AFTER);
    let builder = match restriction_builder(&mut options) {
        Ok(builder) => builder,
        Err(message) => return usage_error(format_args!("{message}")),
    };
    if let Err(code) = refuse_under_the_profile(&builder) {
        return code;
    }
    // As for a sandbox: each stream is judged, and one that is a file is relayed
    // rather than handed over. On a terminal, the restriction's comes from the
    // host's own /dev/ptmx, the one its command sees, so the fallback gets the
    // same interactive story a cage does.
    let streams = if options.terminal {
        None
    } else {
        match judge_streams(&builder, false) {
            Ok(judged) => Some(judged),
            Err(code) => return code,
        }
    };
    let launch = Launch {
        builder,
        beside: Wanted::default(),
        stack_settings: None,
        ask: None,
        streams,
        terminal: options.terminal,
        timeout: options.timeout,
        kill_after,
    };
    if options.print_resolved {
        return launch.print_resolved(options.json);
    }
    launch.run_unheld()
}

/// The restriction a `--restrict` launch runs: what the restriction's flags set
/// in `options`, taken out of it and given to a builder.
///
/// What the launch applies around the restriction rather than to it stays in
/// `options`: the terminal, the timeout and the delay before a kill. Split from
/// [`run_restricted`] so a test holds every flag a restriction takes to what
/// reaches its builder.
fn restriction_builder(options: &mut Options) -> Result<RestrictionBuilder, String> {
    // The seccomp flags have no profile beneath them here, so an errno joins
    // the policy the flags assembled, the curated roster among them, or with
    // none denies only what it names.
    let seccomp = compose_seccomp(
        options.seccomp.take(),
        Joining {
            errnos: std::mem::take(&mut options.seccomp_errno),
            relaxed: std::mem::take(&mut options.seccomp_relax),
        },
        None,
    )?;
    // A restriction takes no profile, so nothing states a tie beneath the
    // flag's own.
    Ok(apply_process(
        Restriction::builder(),
        std::mem::take(&mut options.process),
        seccomp,
        None,
        std::env::var_os("TERM"),
    ))
}

/// Refuses a restriction whose command the AppArmor profile `fcage` ships
/// would leave able to reach the user's other `fcage` processes, where this
/// `fcage` runs under that profile: one with no Landlock domain, which
/// [`apparmor::restriction_refusal`] explains.
///
/// The restriction is built here to read what its build resolves, and built
/// again by the launch. One this build refuses is left to the launch, which
/// reports the refusal as every launch does.
fn refuse_under_the_profile(builder: &RestrictionBuilder) -> Result<(), ExitCode> {
    if !apparmor::in_force() {
        return Ok(());
    }
    let Ok(restriction) = builder.clone().build() else {
        return Ok(());
    };
    match apparmor::restriction_refusal(&restriction.resolved_inputs().hardening) {
        None => Ok(()),
        Some(refusal) => Err(fail(Diagnostic(Fault::plain("fcage", refusal)))),
    }
}

/// Makes `fcage` non-dumpable for the rest of its life, ahead of a restricted
/// launch.
///
/// A restricted command runs beside `fcage`, as the same user and in the
/// host's user and PID namespaces. Reading another process's descriptors
/// through `/proc/<pid>/fd` is a ptrace read, which the kernel grants such a
/// process over a dumpable one, so the command could reopen whatever `fcage`
/// holds: the file a relayed stream copies, or the terminal a `--terminal` run
/// relays. A Landlock domain refuses that read on its own, and a seccomp-only
/// restriction does not. A non-dumpable process answers it only to a holder of
/// `CAP_SYS_PTRACE`.
///
/// The launch's own processes fork from `fcage` after this and inherit the
/// flag, which covers their copies of `fcage`'s descriptors as well. The
/// command's `execve` sets its own flag afresh.
///
/// A sandbox needs none of this, and its launch could not survive it. The
/// sandbox's command runs in a user namespace below `fcage`'s, and a ptrace read
/// of a process outside that namespace takes `CAP_SYS_PTRACE` in the target's.
/// And a non-dumpable process's identity map files belong to root, which
/// neither the launch stage writing its own map nor a `newuidmap` holding only
/// `CAP_SETUID` can open.
fn withhold_from_restricted_command() -> Result<(), ExitCode> {
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable).map_err(
        |errno| {
            fail(Diagnostic(Fault::doing(
                "fcage",
                "cannot withhold fcage's descriptors from a restricted command",
                &std::io::Error::from(errno),
            )))
        },
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::args::fixture::{is_flag, restriction_flags_given, run_options};

    #[test]
    fn a_restriction_applies_every_flag_it_takes() {
        // The table marks the flags a restriction takes, and the help's test
        // `a_restriction_takes_exactly_the_flags_its_help_lists` holds the parser
        // to it; this holds the launch to the same list. Each flag, given with a
        // value it accepts, changes the restriction the launch builds from the one
        // it builds without it. A flag that states the default changes nothing
        // alone, so it is held to overriding its counterpart instead: its `--no-`
        // form, or for a `--no-` flag the form without it. The five the launch
        // applies around the restriction stay in the options for it.
        let built = |flags: &[&str]| {
            let mut args = vec!["--restrict", "--landlock-ro", "/usr"];
            args.extend(flags);
            args.push("/bin/true");
            let mut options = run_options(&args);
            let builder = restriction_builder(&mut options).expect("the restriction composes");
            (format!("{builder:?}"), options)
        };
        let (without, _) = built(&[]);
        let mut unseen = Vec::new();
        for (long, args) in restriction_flags_given() {
            let (with, options) = built(&args);
            let seen = match long {
                "--terminal" => options.terminal,
                "--print-resolved" => options.print_resolved,
                "--json" => options.json,
                "--events" => options.events.is_some(),
                "--timeout" => options.timeout.is_some(),
                "--kill-after" => options.kill_after == Some(Duration::from_secs(1)),
                // Given beside the roster it needs, so held to that rather
                // than to nothing.
                "--seccomp-relax" => with != built(&["--seccomp", "curated"]).0,
                _ if with != without => true,
                long => {
                    let counterpart = match long.strip_prefix("--no-") {
                        Some(stated) => format!("--{stated}"),
                        None => format!("--no-{}", &long[2..]),
                    };
                    is_flag(&counterpart) && {
                        let (counterpart_alone, _) = built(&[&counterpart]);
                        let (overridden, _) = built(&[&counterpart, long]);
                        counterpart_alone != without && overridden == without
                    }
                }
            };
            if !seen {
                unseen.push(long);
            }
        }
        assert_eq!(
            unseen,
            Vec::<&str>::new(),
            "flags the restriction never sees"
        );
    }
}
