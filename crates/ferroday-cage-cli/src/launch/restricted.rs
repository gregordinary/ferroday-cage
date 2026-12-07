//! A restriction, the `--restrict` mode: the builder its flags compose,
//! `fcage` made non-dumpable before it starts, and its run to the end.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use ferroday_cage::{ErrorChain, Restriction, RestrictionBuilder};

use super::resolved::{Around, print_resolved_inputs};
use super::start::{
    RESTRICTION_STREAMS, judge_streams, route_streams, start, supervise, wait_with_deadline,
};
use super::{passed_term, stop_with_caller};
use crate::args::{Joining, Options, compose_seccomp};
use crate::exit::{Failure, conclude, fail, finish, usage_error};
use crate::terminal;

/// Builds and runs a restriction — the --restrict mode — mapping the outcome
/// onto the exit status exactly as the sandbox path does.
pub(super) fn run_restricted(mut options: Options) -> ExitCode {
    if let Err(code) = withhold_from_restricted_command() {
        return code;
    }
    let builder = match restriction_builder(&mut options) {
        Ok(builder) => builder,
        Err(message) => return usage_error(format_args!("{message}")),
    };
    if options.print_resolved {
        let relayed = if options.terminal {
            None
        } else {
            match judge_streams(&builder, &RESTRICTION_STREAMS, false) {
                Ok(judged) => Some(judged.relayed()),
                Err(code) => return code,
            }
        };
        let around = Around {
            terminal: options.terminal,
            timeout: options.timeout,
            kill_after: options.kill_after,
            relayed,
            forwards: &[],
            stack: None,
        };
        return print_resolved_inputs(builder, around.table(), options.json);
    }

    if options.terminal {
        // The restriction's terminal comes from the host's own /dev/ptmx, the
        // one its command sees, so the fallback gets the same interactive
        // story a cage does.
        let signals = match terminal::HeldSignals::install() {
            Ok(signals) => signals,
            Err(error) => return conclude(Err(error.into())),
        };
        let launched = start(builder, |restriction| {
            restriction.spawn_terminal(&terminal::terminal_for_caller())
        });
        let (running, pty) = match launched {
            Ok(launched) => launched,
            Err(failure) => return conclude(Err(failure)),
        };
        return conclude(
            supervise(running, |running| {
                terminal::relay(running, pty, signals, options.timeout, options.kill_after)
            })
            .map_err(Failure::from),
        );
    }

    // As for a sandbox: each stream is judged, and one that is a file is relayed
    // rather than handed over.
    let relayed = judge_streams(&builder, &RESTRICTION_STREAMS, false)
        .and_then(|judged| route_streams(builder, judged, &RESTRICTION_STREAMS));
    let (builder, relay) = match relayed {
        Ok(relayed) => relayed,
        Err(code) => return code,
    };
    let outcome = start(builder, Restriction::spawn).and_then(|running| {
        Ok(supervise(running, |running| {
            wait_with_deadline(running, options.timeout, options.kill_after)
        })?)
    });
    finish(relay, outcome)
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
    let mut builder = Restriction::builder();
    let mut command_line = std::mem::take(&mut options.process.command_line).into_iter();
    if let Some(command) = command_line.next() {
        builder = builder.command(PathBuf::from(command)).args(command_line);
    }
    if let Some(base) = options.process.base_env {
        builder = builder.base_env(base);
    }
    // Set first, so a --setenv TERM overrides it. A launch appends it instead,
    // and only where nothing names TERM, since a profile's TERM is in its
    // builder before any flag. A restriction takes no profile, so the order
    // alone settles it, and the composed environment is the same either way.
    let mut env = std::mem::take(&mut options.process.setenv);
    if let Some(term) = passed_term(builder.get_base_env(), false, std::env::var_os("TERM")) {
        env.insert(0, (OsString::from("TERM"), term));
    }
    builder = builder.envs(env);
    if let Some(chdir) = options.process.chdir.take() {
        builder = builder.current_dir(chdir);
    }
    if let Some(stdin) = options.process.stdin.take() {
        builder = builder.stdin(stdin);
    }
    for (resource, soft, hard) in std::mem::take(&mut options.process.rlimits) {
        builder = builder.rlimit(resource, soft, hard);
    }
    if let Some(parent) = options.process.cgroup_parent.take() {
        builder = builder.cgroup_parent(parent);
    }
    for limit in std::mem::take(&mut options.process.cgroup_limits) {
        builder = builder.cgroup_limit(limit);
    }
    if let Some(required) = options.process.cgroup_required {
        builder = builder.cgroup_required(required);
    }
    builder = builder.stop_with_caller(stop_with_caller(options.process.stop_with_caller, None));
    for (path, access) in std::mem::take(&mut options.process.landlock) {
        builder = builder.landlock_fs(access, path);
    }
    for (port, access) in std::mem::take(&mut options.process.landlock_net) {
        builder = builder.landlock_net(access, port);
    }
    if let Some(scopes) = options.process.landlock_scope.take() {
        builder = builder.landlock_scope(scopes);
    }
    if let Some(restrict) = options.process.landlock_resolve_unix {
        builder = builder.landlock_resolve_unix(restrict);
    }
    if let Some(policy) = seccomp {
        builder = builder.seccomp(policy);
    }
    if let Some(reports) = options.process.seccomp_reports {
        builder = builder.seccomp_reports(reports);
    }
    Ok(builder)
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
            fail(format_args!(
                "cannot withhold fcage's descriptors from a restricted command: {}",
                ErrorChain::new(&std::io::Error::from(errno)),
            ))
        },
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::args::fixture::{is_flag, parse_run, restriction_flags_given};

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
            let mut options = parse_run(&args).expect("the flags parse");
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
                "--kill-after" => options.kill_after == Duration::from_secs(1),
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
