//! A sandbox for a coding agent's tool commands, built on ferroday-cage.
//!
//! A coding agent works by running commands its model chooses: a test suite, a
//! search, a build. An agent runtime runs each of them in a sandbox of its own,
//! and `agent-tools` confines one such command the way a runtime does:
//!
//! ```sh
//! agent-tools --worktree ~/project -- git status
//! ```
//!
//! - **The root** is the host's own tree, read-only, with the home directories
//!   and the runtime directories hidden. `--empty-root` composes one from the
//!   host's `/usr` and `/etc` instead.
//! - **The working tree** is bound read-write at its own path, and `.env` is
//!   hidden. With `--overlay`, it is overlaid instead: the command's writes
//!   land in an upper of the caller's, the tree is left as it was, and the
//!   example prints what the command changed, for `--apply` to write into the
//!   tree or `--discard` to throw away.
//! - **Git** in the sandbox works against private gitdirs, so the command
//!   writes no gitdir the user's git reads, and its commits come back through
//!   a fetch that checks every object. The [`git`] module sets out the modes,
//!   the paths held read-only, and what is reported.
//! - **The identity** is the caller's own: the command runs as the caller's uid
//!   and gid, so files read as the caller's and the host's account database
//!   agrees with it. Its home directory is its own `/tmp`, since the caller's is
//!   hidden.
//! - **The network** is a namespace of the sandbox's own, whose one way out is
//!   a loopback port the example serves itself, with a stand-in for the service
//!   a runtime offers its tool commands. With `--registries`, the library's
//!   network stack also carries the command's connections to the package
//!   registries a build fetches from, and to nothing else, and the example
//!   prints each connection and lookup the stack refuses. With `--ask`, the
//!   stack asks before it refuses, and a program of the caller's answers
//!   ([`ask`]).
//! - **The restrictions** are the curated seccomp roster, and Landlock's refusal
//!   of the pathname sockets the mounts leave in view, where the kernel enforces
//!   it. The example prints each call the roster refuses, naming the `--relax`
//!   that reruns the command with that call allowed, as a runtime offers a
//!   wider sandbox to a command a refusal stopped.
//! - **The limits** are on each process, and on the whole process tree in a
//!   cgroup of the command's own where the example runs in a delegated cgroup.
//!
//! Once the command has exited, the example reports what it used, the whole
//! tree's figures included where the limits are a cgroup's.
//!
//! It exists to exercise the library from the vantage of an agent runtime: the
//! host root with `hide` and `read_only`, an overlay at the working tree's path
//! and the change set read from it, a presented identity, a listener on
//! the sandbox's loopback, the network stack's destination rules, its reports
//! and the requests it makes before it refuses,
//! the unix-socket restriction, the seccomp filter's reports and the roster's
//! relaxation, cgroup limits, and a wait driven through the handle's readiness
//! descriptor. Everything it does is public API, and
//! `crates/ferroday-cage/examples/agent-tools.toml` gives `fcage` the same
//! sandbox.
//!
//! # Usage
//!
//! ```text
//! agent-tools [OPTIONS] [--] COMMAND [ARGS...]
//! ```
//!
//! A command without a slash is found on the sandbox's `PATH`.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread::JoinHandle;
use std::time::Duration;

use ferroday_cage::relay::Escalation;
use ferroday_cage::{
    Error, ErrorChain, ExitStatus, FsAccess, NetStack, NetStackError, NetStackHandle, Pending,
    ResourceUsage, Running, SeccompReport, host,
};

mod ask;
mod changes;
mod cli;
#[path = "../common/mod.rs"]
mod common;
mod git;
mod posture;
mod service;

use crate::changes::settle_overlay;
use crate::cli::{Config, Invocation, USAGE, parse};
use crate::posture::{delegated_cgroup, import_posture, posture, registries};
use crate::service::serve_until_exit;
use common::{failure, usage_error};

/// The grace a command that outlived its timeout has between the request to
/// stop and the kill.
const KILL_AFTER: Duration = Duration::from_secs(5);

/// How long taking the command's commits in may go on, whatever `--timeout`
/// says of the command.
const IMPORT_WITHIN: Duration = Duration::from_secs(60);

/// What the example exits with when the command outlived its timeout, as
/// `timeout(1)` and `fcage --timeout` do.
const TIMED_OUT: u8 = 124;

/// Why a run did not reach the command's outcome.
enum Failure {
    /// The library's error, which carries the code a launcher reports.
    Sandbox(Error),
    /// The network stack could not be built or attached. The command never
    /// ran, so the example reports it as a failure of its own.
    Stack(NetStackError),
    /// A failure of the example's own.
    Own(String),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        Failure::Sandbox(error)
    }
}

impl From<NetStackError> for Failure {
    fn from(error: NetStackError) -> Failure {
        Failure::Stack(error)
    }
}

/// Why a launch stopped, and whether the command had started by then, which
/// is what decides whether a git session has commits to take in.
enum Launch {
    /// The launch failed before the command started.
    NotRun(Failure),
    /// The command started, and serving it or waiting for it failed.
    Ran(Failure),
}

impl From<Failure> for Launch {
    fn from(failure: Failure) -> Launch {
        Launch::NotRun(failure)
    }
}

impl From<Error> for Launch {
    fn from(error: Error) -> Launch {
        Launch::NotRun(error.into())
    }
}

impl From<NetStackError> for Launch {
    fn from(error: NetStackError) -> Launch {
        Launch::NotRun(error.into())
    }
}

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(Invocation::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Invocation::Version) => {
            println!("agent-tools {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Invocation::Run(config)) => match run(*config) {
            Ok(code) => code,
            Err(Failure::Sandbox(error)) => {
                eprintln!("agent-tools: {}", ErrorChain::new(&error));
                ExitCode::from(error.shell_code())
            }
            Err(Failure::Stack(error)) => failure(
                "agent-tools",
                &format!("the network stack: {}", ErrorChain::new(&error)),
            ),
            Err(Failure::Own(message)) => failure("agent-tools", &message),
        },
        Err(message) => usage_error("agent-tools", &message),
    }
}

/// Confines the command, serves its one way out until it exits, and reports
/// its outcome and what it used.
fn run(mut config: Config) -> Result<ExitCode, Failure> {
    let given = match &config.worktree {
        Some(worktree) => worktree.clone(),
        None => std::env::current_dir()
            .map_err(|err| Failure::Own(format!("cannot read the current directory: {err}")))?,
    };
    // The real path, so that the bind's target names no symbolic link in the
    // host's tree.
    let worktree = std::fs::canonicalize(&given).map_err(|err| {
        Failure::Own(format!(
            "cannot resolve the working tree {}: {err}",
            given.display()
        ))
    })?;
    if !worktree.is_dir() {
        return Err(Failure::Own(format!(
            "the working tree {} is not a directory",
            worktree.display()
        )));
    }
    // Absolute, since the sandbox and a later invocation name it from
    // wherever they run.
    if let Some(upper) = &config.overlay {
        let absolute = std::path::absolute(upper).map_err(|err| {
            Failure::Own(format!(
                "cannot resolve the overlay {}: {err}",
                upper.display()
            ))
        })?;
        config.overlay = Some(absolute);
    }
    if let Some(given) = &config.ask {
        config.ask = Some(ask::program(given, &worktree)?);
    }
    let mut session = git::Session::open(
        &worktree,
        config.git,
        config.session.as_deref(),
        config.report,
    )
    .map_err(Failure::Own)?;
    if config.print_protected {
        for path in session.protected() {
            println!("{}", path.display());
        }
        session.discard();
        return Ok(ExitCode::SUCCESS);
    }
    // What the session holds read-only, which an apply refuses to change too,
    // as paths in the tree.
    let held: Vec<PathBuf> = session
        .protected()
        .iter()
        .filter_map(|path| path.strip_prefix(&worktree).ok().map(Path::to_path_buf))
        .collect();
    if config.overlay.is_some() {
        session.keep_branches();
    }
    let code = if config.command.is_empty() {
        session.discard();
        ExitCode::SUCCESS
    } else {
        if session.holds_the_name() {
            eprintln!(
                "agent-tools: {} is no git repository, and the command can make none at its \
                 top; run `git init` there first to give it one",
                worktree.display()
            );
        }
        let cgroup = limiting_cgroup();
        // Once the command has run, what it committed is taken in, whatever
        // its outcome, and whatever failed while it was served; a launch that
        // never reached the command leaves nothing to take.
        let launched = launch(&config, &worktree, &session, cgroup.as_deref());
        let import = git::Import {
            sandbox: import_posture(&config.posture(), &worktree, cgroup.as_deref()),
            within: IMPORT_WITHIN,
        };
        match launched {
            Ok(code) => {
                session.finish(&import).map_err(Failure::Own)?;
                code
            }
            Err(Launch::Ran(failure)) => {
                if let Err(message) = session.finish(&import) {
                    eprintln!("agent-tools: {message}");
                }
                return Err(failure);
            }
            Err(Launch::NotRun(failure)) => {
                session.discard();
                return Err(failure);
            }
        }
    };
    match &config.overlay {
        Some(upper) => settle_overlay(&worktree, upper, &held, (config.settle, &config.skip), code),
        None => Ok(code),
    }
}

/// The cgroup the sandboxes' own are made beneath, or `None` where this process
/// has none to give, saying which.
fn limiting_cgroup() -> Option<PathBuf> {
    match delegated_cgroup() {
        Ok(parent) => {
            eprintln!(
                "agent-tools: limits on the whole tree, in a cgroup beneath {}",
                parent.display()
            );
            Some(parent)
        }
        Err(reason) => {
            eprintln!("agent-tools: limits on each process alone: {reason}");
            None
        }
    }
}

/// Launches the command in its sandbox over `worktree`, with the mounts the
/// git `session` needs and its cgroup beneath `cgroup` where one is given,
/// serves its one way out until it exits, and reports its outcome and what it
/// used.
///
/// A failure says whether the command had started ([`Launch`]).
fn launch(
    config: &Config,
    worktree: &Path,
    session: &git::Session,
    cgroup: Option<&Path>,
) -> Result<ExitCode, Launch> {
    // Asked for on a kernel that cannot enforce it, the unix-socket restriction
    // is refused at build, so the example asks for it only where it holds.
    let resolve_unix = host::landlock_enforces_fs(FsAccess::RESOLVE_UNIX);
    if !resolve_unix {
        eprintln!(
            "agent-tools: this kernel's Landlock cannot refuse connections to pathname unix \
             sockets, so the command can connect to any socket in its view"
        );
    }

    // Built before the sandbox, whose resolv.conf names the stack's nameserver.
    let stack = if config.registries {
        let rules = registries(&config.allow);
        Some(match config.ask {
            Some(_) => rules.ask(ask::WINDOW).build()?,
            None => rules.build()?,
        })
    } else {
        None
    };
    let cage = posture(
        &config.posture(),
        worktree,
        Some(session),
        cgroup,
        resolve_unix,
        stack.as_ref(),
    )
    .command(&config.command[0])
    .args(&config.command[1..])
    .build()?;

    let pending = cage.spawn_pending()?;
    // Attached and listening before the command starts, so its first lookup
    // and its first connection find them.
    let attached = match &stack {
        Some(stack) => Some(Attached::start(stack, config.ask.clone(), &pending)?),
        None => None,
    };
    let listener = pending.listen(SocketAddr::from((Ipv4Addr::LOCALHOST, config.port)))?;
    listener
        .set_nonblocking(true)
        .map_err(|err| Failure::Own(format!("cannot make the listener non-blocking: {err}")))?;
    let mut running = pending.proceed()?;
    let refusals = Refusals::start(&mut running)?;
    let mut escalation = Escalation::new(config.timeout, KILL_AFTER);
    let status = serve_until_exit(&mut running, &listener, &mut escalation).map_err(Launch::Ran)?;
    // The listener and the stack hold the sandbox's network namespace, which
    // nothing needs once the command has exited.
    drop(listener);
    if let Some(attached) = attached {
        attached.stop();
    }
    // The init's exit ended the sandbox's processes, and with them the
    // filter's reports.
    let usage = running.usage();
    drop(running);
    refusals.finish();

    report(status, usage);
    Ok(match escalation.outcome(status) {
        Some(status) => ExitCode::from(status.shell_code()),
        None => {
            eprintln!("agent-tools: the command outlived its timeout");
            ExitCode::from(TIMED_OUT)
        }
    })
}

/// The network stack attached to a run's sandbox, the thread printing what it
/// refuses, and the one that has what it asks about answered.
struct Attached {
    handle: NetStackHandle,
    /// Prints each refusal the stack reports until the stack has stopped, and
    /// answers how many reports the stack had no room for.
    printer: JoinHandle<u64>,
    /// The answers to what the stack asks about, where it asks.
    answers: Option<ask::Answers>,
}

/// The thread that prints the seccomp filter's refusals.
struct Refusals {
    /// The printer, which answers how many reports the filter dropped.
    printer: std::thread::JoinHandle<u64>,
}

impl Refusals {
    /// Takes the filter's reports from `running` and starts printing each
    /// refusal, with the `--relax` that reruns the command past it.
    ///
    /// Every refusal the posture's filter makes is the curated roster's, so
    /// each names a syscall `--relax` can take out of it. A call answered
    /// `ENOSYS`, as the roster answers `clone3`, is not a refusal and is not
    /// reported.
    fn start(running: &mut Running<'_>) -> Result<Refusals, Failure> {
        let reports = running
            .take_seccomp_reports()
            .expect("the posture reports its filter's refusals");
        let printer = std::thread::Builder::new()
            .name("agent-tools-refusals".to_string())
            .spawn(move || {
                // The reports end once no process of the sandbox is left and
                // each one queued has been read.
                while let Ok(report) = reports.recv() {
                    match &report {
                        SeccompReport::Denied {
                            name: Some(name), ..
                        } => eprintln!(
                            "agent-tools: the seccomp filter {report} (--relax {name} allows it)"
                        ),
                        _ => eprintln!("agent-tools: the seccomp filter {report}"),
                    }
                }
                reports.dropped()
            })
            .map_err(|err| Failure::Own(format!("cannot start the refusals' thread: {err}")))?;
        Ok(Refusals { printer })
    }

    /// Waits for the last refusal to be printed, once the sandbox has gone.
    fn finish(self) {
        match self.printer.join() {
            Ok(0) | Err(_) => {}
            Ok(dropped) => eprintln!(
                "agent-tools: the seccomp filter dropped {dropped} reports its queue had no room for"
            ),
        }
    }
}

impl Attached {
    /// Attaches `stack` to the sandbox `pending` holds, and starts printing
    /// the refusals it reports, and having `ask` answer its requests where it
    /// makes any.
    ///
    /// The stack never waits on a reader: a report it has no room for is
    /// dropped and counted. So the refusals are read on a thread of their own,
    /// and the wait for the command goes on beside it.
    fn start(
        stack: &NetStack,
        ask: Option<PathBuf>,
        pending: &Pending<'_>,
    ) -> Result<Attached, Failure> {
        let mut handle = stack.attach(pending)?;
        let reports = handle
            .take_reports()
            .expect("a new attachment's reports are not yet taken");
        let printer = std::thread::Builder::new()
            .name("agent-tools-reports".to_string())
            .spawn(move || {
                // The reports end once the stack has stopped and each one
                // queued has been read.
                while let Ok(report) = reports.recv() {
                    if report.is_refusal() {
                        eprintln!("agent-tools: the network stack {report}");
                    }
                }
                reports.dropped()
            })
            .map_err(|err| Failure::Own(format!("cannot start the reports' thread: {err}")))?;
        let answers = match (ask, handle.take_requests()) {
            (Some(program), Some(requests)) => Some(ask::Answers::start(requests, program)?),
            _ => None,
        };
        Ok(Attached {
            handle,
            printer,
            answers,
        })
    }

    /// Stops the stack once the command has exited, waits for the last of its
    /// refusals to be printed, and prints the `--allow` that states each rule
    /// allowed meanwhile.
    fn stop(self) {
        let answers = self.answers.map(ask::Answers::end);
        if let Err(error) = self.handle.stop() {
            eprintln!(
                "agent-tools: the network stack did not stop cleanly: {}",
                ErrorChain::new(&error)
            );
        }
        match self.printer.join() {
            Ok(0) | Err(_) => {}
            Ok(dropped) => {
                let plural = if dropped == 1 { "" } else { "s" };
                eprintln!(
                    "agent-tools: the network stack dropped {dropped} report{plural} its queue \
                     had no room for"
                );
            }
        }
        // The requests ended with the stack.
        let allowed = answers.and_then(|answers| answers.join().ok());
        for rule in allowed.into_iter().flatten() {
            eprintln!("agent-tools: allowed while the command ran (--allow {rule} states it)");
        }
    }
}

/// Reports how the command ended and what it used, on standard error.
///
/// The whole tree's figures are a cgroup's, and they are reported for a killed
/// command too. The collected processes' figures are the sandbox's init's,
/// which a kill ends before it reports.
fn report(status: ExitStatus, usage: Option<ResourceUsage>) {
    eprintln!("agent-tools: the command's status: {status}");
    let Some(usage) = usage else {
        return;
    };
    let mebibytes = |bytes: u64| bytes as f64 / f64::from(1 << 20);
    if let (Some(user), Some(system), Some(memory), Some(processes)) = (
        usage.cgroup_user_time,
        usage.cgroup_system_time,
        usage.cgroup_peak_memory_bytes,
        usage.cgroup_peak_processes,
    ) {
        eprintln!(
            "agent-tools: the whole tree used {:.2} s of user time and {:.2} s of system \
             time, and held at most {:.1} MiB of memory and {processes} processes",
            user.as_secs_f64(),
            system.as_secs_f64(),
            mebibytes(memory),
        );
    } else if let (Some(user), Some(system), Some(peak)) =
        (usage.user_time, usage.system_time, usage.peak_rss_bytes)
    {
        eprintln!(
            "agent-tools: the command and its descendants used {:.2} s of user time and \
             {:.2} s of system time, and the largest process held {:.1} MiB",
            user.as_secs_f64(),
            system.as_secs_f64(),
            mebibytes(peak),
        );
    }
    match usage.cgroup_oom_kills {
        None | Some(0) => {}
        Some(1) => eprintln!("agent-tools: the memory limit ended a process of the tree"),
        Some(kills) => {
            eprintln!("agent-tools: the memory limit ended {kills} processes of the tree")
        }
    }
    match usage.cgroup_refused_processes {
        None | Some(0) => {}
        Some(1) => eprintln!("agent-tools: the process limit refused the tree a process once"),
        Some(refused) => {
            eprintln!("agent-tools: the process limit refused the tree a process {refused} times")
        }
    }
}

/// The documented command lines, and the profile beside this file, held to the
/// sandbox the example builds.
///
/// A launch needs the host's facilities, so these go as far as the build,
/// which is where a configuration is refused.
#[cfg(test)]
mod tests {
    use ferroday_cage::IdentityMap;

    use super::*;
    use crate::fixture::{host_git_in, parse_run, repository};

    // -- Git, end to end ------------------------------------------------------
    //
    // A real repository, a real sandbox, and a command that tries what a
    // hostile one would, writing a marker file where the caller's git would
    // run what it planted. Each needs user namespaces.

    /// Runs `script` as the command over `tree` under `--git mode`, with the
    /// example's other `flags`.
    fn run_script(
        tree: &Path,
        mode: &str,
        flags: &[&str],
        script: &str,
    ) -> Result<ExitCode, String> {
        let mut line = vec!["--worktree", tree.to_str().unwrap(), "--git", mode];
        line.extend_from_slice(flags);
        line.extend_from_slice(&["--", "/bin/sh", "-c", script]);
        match run(parse_run(&line)) {
            Ok(code) => Ok(code),
            Err(Failure::Own(message)) => Err(message),
            Err(Failure::Sandbox(error)) => Err(ErrorChain::new(&error).to_string()),
            Err(Failure::Stack(error)) => Err(ErrorChain::new(&error).to_string()),
        }
    }

    /// A repository whose own configuration names the identity its commits
    /// carry, so a private gitdir carries it too.
    fn identified(name: &str) -> PathBuf {
        let tree = repository(name);
        host_git_in(&tree, &["config", "user.name", "tester"]);
        host_git_in(&tree, &["config", "user.email", "tester@example.invalid"]);
        tree
    }

    /// Under `--overlay` the tree is left as it was and the branch where it
    /// was; `--apply` refuses a protected path, writes what `--skip` leaves it,
    /// and discards the upper.
    #[test]
    fn an_overlaid_tree_takes_the_command_s_changes_only_when_applied() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let tree = identified("overlay");
        std::fs::write(tree.join(".envrc"), "export SAFE=1\n").unwrap();
        let head = host_git_in(&tree, &["rev-parse", "HEAD"]);
        let upper = tree.parent().unwrap().join("agent-tools-overlay-upper");
        if !ferroday_cage_testkit::require::overlay(upper.parent().unwrap()) {
            return;
        }
        let _ = ferroday_cage::provision::Remove::overlay_upper(&upper)
            .identity_map(IdentityMap::Single)
            .run();
        // The upper's birth time is the reference an apply holds the tree to.
        std::thread::sleep(Duration::from_millis(50));
        let overlay = ["--overlay", upper.to_str().unwrap()];
        let code = run_script(
            &tree,
            "private",
            &overlay,
            "set -e
             echo two >> README && echo new > added && echo evil > .envrc
             git add README && git commit -q -m two",
        )
        .expect("the command runs");
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            std::fs::read_to_string(tree.join("README")).unwrap(),
            "one\n"
        );
        assert!(!tree.join("added").exists());
        assert_eq!(
            host_git_in(&tree, &["rev-parse", "HEAD"]),
            head,
            "the branch stays"
        );

        let settle = |flags: &[&str]| {
            let mut line = vec!["--worktree", tree.to_str().unwrap()];
            line.extend_from_slice(&overlay);
            line.extend_from_slice(flags);
            run(parse_run(&line)).map_err(|_| "the settle fails")
        };
        assert_eq!(settle(&["--apply"]), Ok(ExitCode::from(1)), "refused");
        assert!(!tree.join("added").exists(), "nothing is written");
        // A skip that leaves out no change is refused, and so is one outside
        // the tree, since what it was meant to leave out would be written.
        for skip in ["envrc", "../.envrc"] {
            assert!(settle(&["--apply", "--skip", skip]).is_err(), "{skip}");
            assert!(!tree.join("added").exists(), "{skip}: nothing is written");
        }
        assert_eq!(
            settle(&["--apply", "--skip", "./.envrc"]),
            Ok(ExitCode::SUCCESS)
        );
        assert_eq!(
            std::fs::read_to_string(tree.join("README")).unwrap(),
            "one\ntwo\n"
        );
        assert_eq!(
            std::fs::read_to_string(tree.join("added")).unwrap(),
            "new\n"
        );
        assert_eq!(
            std::fs::read_to_string(tree.join(".envrc")).unwrap(),
            "export SAFE=1\n"
        );
        assert!(!upper.exists(), "the upper is discarded");
    }

    /// A destination no rule admits is the program's to decide: the command's
    /// connection waits for the answer, and is made or refused by it.
    #[test]
    fn a_program_decides_what_no_rule_admits() {
        if !ferroday_cage_testkit::require::userns() || !ferroday_cage_testkit::require::tun() {
            return;
        }
        let Some(address) = ferroday_cage_testkit::require::routable_v4() else {
            return;
        };
        if !Path::new("/bin/bash").exists() {
            ferroday_cage_testkit::require::premise_unmet("the host has no bash to connect with");
            return;
        }
        let listener = std::net::TcpListener::bind((address, 0)).expect("a host listener binds");
        let port = listener.local_addr().expect("an address").port();
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = std::io::Write::write_all(&mut stream, b"served\n");
            }
        });
        let tree = identified("ask");
        let script = format!(
            "exec /bin/bash -c 'exec 3<>/dev/tcp/{address}/{port} && read -r line <&3 \
             && [ \"$line\" = served ]'"
        );
        for (program, reached) in [("/bin/true", true), ("/bin/false", false)] {
            let asking = ["--registries", "--ask", program];
            let code = run_script(&tree, "read-only", &asking, &script).expect("the command runs");
            assert_eq!(code == ExitCode::SUCCESS, reached, "{program}");
        }
    }

    #[test]
    fn a_private_gitdir_keeps_what_the_command_plants_and_its_commits_come_back() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let tree = identified("git-private");
        let marker = tree.parent().unwrap().join("git-private-marker");
        let _ = std::fs::remove_file(&marker);
        let script = format!(
            "set -e
             echo two >> README && git add README && git commit -q -m two
             # The caller's hooks are read-only, here as everywhere.
             if printf '#!/bin/sh\\ntouch {m}\\n' > .git/hooks/post-checkout 2>/dev/null; then
                 exit 5
             fi
             git config core.fsmonitor 'touch {m}; false'
             if mv .git moved 2>/dev/null; then exit 3; fi
             mkdir decoy
             if mv -T decoy .git 2>/dev/null; then exit 4; fi
             rmdir decoy",
            m = marker.display()
        );
        let code = run_script(&tree, "private", &[], &script).expect("the run settles");
        assert_eq!(code, ExitCode::SUCCESS);
        // The caller's branch moved to the command's commit, and its tree and
        // index agree with it.
        assert_eq!(host_git_in(&tree, &["log", "-1", "--format=%s"]), "two");
        assert_eq!(host_git_in(&tree, &["status", "--porcelain"]), "");
        // What the command planted stayed in its session.
        assert!(!tree.join(".git/hooks/post-checkout").exists());
        assert!(!host_git_in(&tree, &["config", "--list"]).contains("fsmonitor"));
        host_git_in(&tree, &["checkout", "--quiet", "-b", "other"]);
        assert!(
            !marker.exists(),
            "the caller's git ran what the command planted"
        );
        // Nothing is left under the session's namespace once taken in.
        assert_eq!(host_git_in(&tree, &["for-each-ref", "refs/agent"]), "");
    }

    #[test]
    fn a_planted_commondir_never_reaches_the_callers_gitdir() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let tree = identified("git-commondir");
        let session =
            ferroday_cage_testkit::scratch::scratch_dir("agent-tools-git-commondir-session");
        // The command breaks its own private gitdir, so nothing can be taken in
        // from it, and the run says so.
        let refused = run_script(
            &tree,
            "private",
            &["--session", session.to_str().unwrap()],
            "echo /tmp > .git/commondir",
        );
        assert!(refused.is_err(), "{refused:?}");
        assert!(!tree.join(".git/commondir").exists());
        assert_eq!(host_git_in(&tree, &["log", "-1", "--format=%s"]), "one");
    }

    #[test]
    fn a_commit_git_would_not_fetch_from_a_server_is_refused() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let tree = identified("git-hostile");
        // Kept, since its commits are refused, so it is given a place of the
        // test's own.
        let session =
            ferroday_cage_testkit::scratch::scratch_dir("agent-tools-git-hostile-session");
        // A repository's own word that nothing is to be checked counts for
        // nothing here.
        host_git_in(&tree, &["config", "fetch.fsckObjects", "false"]);
        let script = "set -e
             blob=$(echo x | git hash-object -w --stdin)
             subtree=$(printf '100644 blob %s\\tconfig\\n' \"$blob\" | git mktree)
             top=$(printf '040000 tree %s\\t.git\\n' \"$subtree\" | git mktree)
             commit=$(echo hostile | git commit-tree \"$top\" -p HEAD)
             git update-ref refs/heads/main \"$commit\"";
        let refused = run_script(
            &tree,
            "private",
            &["--session", session.to_str().unwrap()],
            script,
        );
        let message = refused.expect_err("the commits are refused");
        assert!(message.contains("refused"), "{message}");
        assert_eq!(host_git_in(&tree, &["log", "-1", "--format=%s"]), "one");
    }

    #[test]
    fn a_submodule_gets_a_private_gitdir_and_its_gitfile_is_held() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let inner = identified("git-inner");
        let tree = identified("git-outer");
        host_git_in(
            &tree,
            &[
                "submodule",
                "--quiet",
                "add",
                inner.to_str().unwrap(),
                "sub",
            ],
        );
        host_git_in(&tree, &["commit", "--quiet", "-m", "sub"]);
        host_git_in(&tree.join("sub"), &["config", "user.name", "tester"]);
        host_git_in(
            &tree.join("sub"),
            &["config", "user.email", "tester@example.invalid"],
        );
        let gitfile = std::fs::read(tree.join("sub/.git")).unwrap();
        // Renaming the submodule's directory would carry the held gitfile
        // away and free its name for one the command wrote.
        let script = "set -e
             if echo 'gitdir: /tmp' > sub/.git 2>/dev/null; then exit 3; fi
             if mv sub sub.held 2>/dev/null; then exit 4; fi
             cd sub && echo change > inner && git add inner && git commit -q -m inner-change
             cd .. && git add sub && git commit -q -m bump";
        let code = run_script(&tree, "private", &[], script).expect("the run settles");
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(std::fs::read(tree.join("sub/.git")).unwrap(), gitfile);
        assert_eq!(host_git_in(&tree, &["log", "-1", "--format=%s"]), "bump");
        assert_eq!(
            host_git_in(&tree.join("sub"), &["log", "-1", "--format=%s"]),
            "inner-change"
        );
        assert_eq!(host_git_in(&tree, &["status", "--porcelain"]), "");
    }

    #[test]
    fn an_isolated_session_leaves_the_tree_and_its_branch_alone() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let tree = identified("git-isolated");
        let script = "set -e
             echo two >> README && git commit -q -a -m two";
        let code = run_script(&tree, "isolated", &[], script).expect("the run settles");
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            std::fs::read_to_string(tree.join("README")).unwrap(),
            "one\n"
        );
        assert_eq!(host_git_in(&tree, &["log", "-1", "--format=%s"]), "one");
        let taken = host_git_in(
            &tree,
            &[
                "for-each-ref",
                "--format=%(refname) %(subject)",
                "refs/agent",
            ],
        );
        assert!(
            taken.lines().any(|line| line.ends_with("/heads/main two")),
            "{taken}"
        );
    }

    /// In a tree that is no repository's, the command makes no `.git` at the
    /// top for a later run to take for the caller's, and writes no repository
    /// the tree already holds; nothing is left at the name after.
    #[test]
    fn a_plain_tree_is_given_no_repository_by_the_command() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // In the system temporary directory rather than beside the other
        // tests' trees, which lie in the checkout's repository wherever the
        // build directory is inside the checkout, as it is in CI.
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("agent-tools-git-plain");
        let tree = std::fs::canonicalize(&*scratch).unwrap();
        std::fs::create_dir(tree.join("clone")).unwrap();
        host_git_in(&tree.join("clone"), &["init", "--quiet"]);
        let script = "if git init --quiet . 2>/dev/null; then exit 3; fi
             if mkdir .git/refs 2>/dev/null; then exit 4; fi
             if mv .git moved 2>/dev/null; then exit 5; fi
             if echo '[core]' >> clone/.git/config 2>/dev/null; then exit 6; fi
             git -C clone status --short >/dev/null || exit 7
             echo free > free";
        for mode in ["private", "read-only"] {
            let code = run_script(&tree, mode, &[], script).expect("the run settles");
            assert_eq!(code, ExitCode::SUCCESS, "{mode}");
            assert!(!tree.join(".git").exists(), "{mode}");
            assert!(tree.join("free").exists(), "{mode}");
        }
        let refused = run_script(&tree, "isolated", &[], "true").unwrap_err();
        assert!(refused.contains("no git repository"), "{refused}");

        // An empty one a killed run left is held and taken away as its own is;
        // one that holds anything is the caller's, and stays.
        std::fs::create_dir(tree.join(".git")).unwrap();
        let code = run_script(&tree, "private", &[], script).expect("the run settles");
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(!tree.join(".git").exists());
        std::fs::create_dir_all(tree.join(".git/kept")).unwrap();
        let code = run_script(&tree, "private", &[], "true").expect("the run settles");
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(tree.join(".git/kept").exists());
    }

    /// A working tree that is a git directory, or lies in one, is refused: the
    /// command would write what the caller's git reads.
    #[test]
    fn a_git_directory_is_no_working_tree() {
        let tree = identified("git-directory");
        for inside in [".git", ".git/hooks"] {
            let refused = run_script(&tree.join(inside), "private", &[], "true").unwrap_err();
            assert!(
                refused.contains("is a git directory itself")
                    || refused.contains("is inside the repository"),
                "{inside}: {refused}"
            );
        }
    }

    /// Nothing the repository's own configuration, hooks or alternates name is
    /// run by the git the example runs on the host over it, in either mode that
    /// runs it: whoever wrote the configuration, the example gives git none of
    /// it but what it lists.
    #[test]
    fn nothing_the_repository_names_runs_on_the_host() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        for mode in ["private", "isolated", "read-only"] {
            // In the system temporary directory rather than beside the other
            // tests' trees: an editor open on the workspace runs git over every
            // repository that appears in it, and would run what is planted here.
            let scratch = ferroday_cage_testkit::scratch::Scratch::new("agent-tools-planted");
            let scratch_path = std::fs::canonicalize(&*scratch).unwrap();
            let made = |name: &str| {
                let dir = scratch_path.join(name);
                std::fs::create_dir(&dir).unwrap();
                dir
            };
            let (tree, other, outside) = (made("tree"), made("other"), made("outside"));
            for repository in [&tree, &other] {
                crate::fixture::one_commit(repository);
                host_git_in(repository, &["config", "user.name", "tester"]);
                host_git_in(
                    repository,
                    &["config", "user.email", "tester@example.invalid"],
                );
            }
            std::fs::write(
                tree.join(".gitattributes"),
                "* filter=planted diff=planted merge=planted\n",
            )
            .unwrap();
            // A program that says it ran, whatever it is called as, and lets
            // git go on.
            let program = outside.join("program");
            std::fs::write(
                &program,
                format!(
                    "#!/bin/sh\necho \"$0 $*: $(tr '\\0' ' ' < /proc/$PPID/cmdline)\" \
                     >> '{}' 2>/dev/null\nexit 0\n",
                    outside.join("ran").display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(
                &program,
                std::os::unix::fs::PermissionsExt::from_mode(0o755),
            )
            .unwrap();
            let hooks = outside.join("hooks");
            std::fs::create_dir(&hooks).unwrap();
            for hook in [
                "reference-transaction",
                "post-index-change",
                "post-checkout",
                "post-merge",
                "pre-auto-gc",
                "update",
            ] {
                std::os::unix::fs::symlink(&program, hooks.join(hook)).unwrap();
                std::os::unix::fs::symlink(&program, tree.join(".git/hooks").join(hook)).unwrap();
            }
            std::fs::write(
                tree.join(".git/objects/info/alternates"),
                format!("{}\n", other.join(".git/objects").display()),
            )
            .unwrap();
            let run = program.display();
            let mut config = format!(
                "[core]\n\tfsmonitor = {run}\n\thooksPath = {}\n\talternateRefsCommand = {run}\n\
                 \tsshCommand = {run}\n\tpager = {run}\n\teditor = {run}\n\taskPass = {run}\n\
                 \tgitProxy = {run}\n[pager]\n\tfetch = {run}\n\tconfig = {run}\n\
                 [gpg]\n\tprogram = {run}\n[credential]\n\thelper = {run}\n\
                 [diff]\n\texternal = {run}\n[gc]\n\tauto = 1\n\trecentObjectsHook = {run}\n\
                 [maintenance]\n\tauto = true\n[uploadpack]\n\tpackObjectsHook = {run}\n\
                 [protocol \"ext\"]\n\tallow = always\n\
                 [url \"ext::{run} \"]\n\tinsteadOf = /\n\
                 [filter \"planted\"]\n\tclean = {run}\n\tsmudge = {run}\n\trequired = true\n\
                 [diff \"planted\"]\n\tcommand = {run}\n\ttextconv = {run}\n\
                 [merge \"planted\"]\n\tdriver = {run}\n\
                 [hook \"planted\"]\n\tcommand = {run}\n\tevent = reference-transaction\n\
                 \tevent = post-index-change\n",
                hooks.display()
            );
            for git in ["fetch", "ls-files", "update-ref", "read-tree", "rev-parse"] {
                config.push_str(&format!("[alias]\n\t{git} = !{run}\n"));
            }
            let mut own = std::fs::read_to_string(tree.join(".git/config")).unwrap();
            own.push_str(&config);
            std::fs::write(tree.join(".git/config"), own).unwrap();

            let head = || std::fs::read_to_string(tree.join(".git/refs/heads/main")).unwrap();
            let before = head();
            let script = match mode {
                "read-only" => "true",
                _ => "echo two >> README && git commit -q -a -m two",
            };
            let code = run_script(&tree, mode, &[], script).expect("the run settles");
            assert_eq!(code, ExitCode::SUCCESS, "{mode}");
            assert_eq!(head() != before, mode == "private", "{mode}");
            // What the sandbox runs of it cannot reach the mark.
            let ran = std::fs::read_to_string(outside.join("ran")).unwrap_or_default();
            assert_eq!(ran, "", "{mode}");
        }
    }

    #[test]
    fn the_read_only_mode_reads_and_refuses_writes() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let tree = identified("git-read-only");
        let script = "git status --short >/dev/null || exit 3
             if git commit -q --allow-empty -m nope 2>/dev/null; then exit 4; fi
             if echo /tmp > .git/commondir 2>/dev/null; then exit 5; fi";
        let code = run_script(&tree, "read-only", &[], script).expect("the run settles");
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(host_git_in(&tree, &["log", "-1", "--format=%s"]), "one");
    }

    #[test]
    fn a_linked_working_tree_gets_a_private_gitdir_of_its_own() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let main = identified("git-linked-main");
        let linked = std::fs::canonicalize(ferroday_cage_testkit::scratch::scratch_dir(
            "agent-tools-git-linked-worktree",
        ))
        .unwrap();
        host_git_in(
            &main,
            &[
                "worktree",
                "add",
                "--quiet",
                "-b",
                "feature",
                linked.to_str().unwrap(),
            ],
        );
        let gitfile = std::fs::read(linked.join(".git")).unwrap();
        let script = "set -e
             if echo 'gitdir: /tmp' > .git 2>/dev/null; then exit 3; fi
             echo two >> README && git commit -q -a -m two";
        let code = run_script(&linked, "private", &[], script).expect("the run settles");
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(std::fs::read(linked.join(".git")).unwrap(), gitfile);
        assert_eq!(
            host_git_in(&main, &["log", "-1", "--format=%s", "feature"]),
            "two"
        );
        assert_eq!(
            host_git_in(&main, &["log", "-1", "--format=%s", "main"]),
            "one"
        );
    }

    /// A program the repository's configuration has git run, named by a path
    /// in the tree, is held and listed, as is a script a word of a filter's
    /// command names; one that names no path of the tree is not.
    #[test]
    fn the_programs_git_runs_from_the_tree_are_held_and_listed() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        // In the system temporary directory, since git run in the tree would
        // run what its configuration names.
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("agent-tools-git-programs");
        let tree = std::fs::canonicalize(&*scratch).unwrap();
        fixture::one_commit(&tree);
        for path in ["tools/fsmonitor", "scripts/clean.sh"] {
            std::fs::create_dir_all(tree.join(path).parent().unwrap()).unwrap();
            std::fs::write(tree.join(path), "#!/bin/sh\n").unwrap();
        }
        // Set last, so no git of the test's runs them.
        host_git_in(&tree, &["config", "core.fsmonitor", "tools/fsmonitor"]);
        host_git_in(
            &tree,
            &["config", "filter.crlf.clean", "sh scripts/clean.sh %f"],
        );
        host_git_in(&tree, &["config", "diff.img.textconv", "exiftool"]);

        let session =
            git::Session::open(&tree, git::Mode::Private, None, false).expect("the session opens");
        let listed = session.protected();
        session.discard();
        for path in ["tools/fsmonitor", "scripts/clean.sh"] {
            assert!(
                listed.contains(&tree.join(path)),
                "{path} is not listed: {listed:?}"
            );
        }
        assert!(!listed.contains(&tree.join("exiftool")), "{listed:?}");

        let script = "if echo run >> tools/fsmonitor 2>/dev/null; then exit 3; fi
             if echo run >> scripts/clean.sh 2>/dev/null; then exit 4; fi
             echo free > free";
        let code = run_script(&tree, "private", &[], script).expect("the run settles");
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            std::fs::read_to_string(tree.join("free")).unwrap(),
            "free\n"
        );
    }

    #[test]
    fn the_paths_git_obeys_in_the_tree_are_held_and_listed() {
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let inner = identified("git-held-inner");
        let tree = identified("git-held");
        // A submodule the tree does not check out, a repository of its own
        // inside the tree, and configuration the repository includes from it.
        host_git_in(
            &tree,
            &[
                "submodule",
                "--quiet",
                "add",
                inner.to_str().unwrap(),
                "sub",
            ],
        );
        host_git_in(&tree, &["commit", "--quiet", "-m", "sub"]);
        host_git_in(&tree, &["submodule", "--quiet", "deinit", "--force", "sub"]);
        let vendored = tree.join("vendor/tool");
        std::fs::create_dir_all(&vendored).unwrap();
        host_git_in(&vendored, &["init", "--quiet"]);
        std::fs::write(tree.join("shared.gitconfig"), "").unwrap();
        host_git_in(&tree, &["config", "include.path", "../shared.gitconfig"]);
        // A bare repository under an ordinary name, and a hook that is a link
        // to a script of the tree's.
        std::fs::create_dir(tree.join("mirror")).unwrap();
        host_git_in(&tree.join("mirror"), &["init", "--quiet", "--bare"]);
        std::fs::create_dir(tree.join("scripts")).unwrap();
        std::fs::write(tree.join("scripts/check"), "#!/bin/sh\n").unwrap();
        std::os::unix::fs::symlink("../../scripts/check", tree.join(".git/hooks/pre-commit"))
            .unwrap();

        let session =
            git::Session::open(&tree, git::Mode::Private, None, false).expect("the session opens");
        let listed = session.protected();
        session.discard();
        for path in [
            ".git",
            "sub",
            "vendor/tool/.git",
            "shared.gitconfig",
            "mirror",
            "scripts/check",
        ] {
            assert!(
                listed.contains(&tree.join(path)),
                "{path} is not listed: {listed:?}"
            );
        }

        let script = "if mkdir sub/.git 2>/dev/null; then exit 3; fi
             if echo '[core]' >> vendor/tool/.git/config 2>/dev/null; then exit 4; fi
             if echo '[core]' >> shared.gitconfig 2>/dev/null; then exit 5; fi
             if echo '[core]' >> mirror/config 2>/dev/null; then exit 6; fi
             if echo run >> scripts/check 2>/dev/null; then exit 7; fi
             echo free > free";
        let code = run_script(&tree, "private", &[], script).expect("the run settles");
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            std::fs::read_to_string(tree.join("free")).unwrap(),
            "free\n"
        );
    }
}

/// The helpers the tests of more than one module share: a run's command line
/// parsed, and a git repository made for a test.
#[cfg(test)]
mod fixture {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use super::cli::{Config, Invocation, parse};

    /// Parses `line` as a run invocation.
    pub(crate) fn parse_run(line: &[&str]) -> Config {
        match parse(line.iter().map(OsString::from)) {
            Ok(Invocation::Run(config)) => *config,
            Ok(_) => panic!("{line:?} is a run invocation"),
            Err(message) => panic!("{line:?}: {message}"),
        }
    }

    /// A git repository with one commit on `main`, made fresh for the test.
    pub(crate) fn repository(name: &str) -> PathBuf {
        let dir = ferroday_cage_testkit::scratch::scratch_dir(&format!("agent-tools-{name}"));
        let dir = std::fs::canonicalize(dir).expect("the scratch directory resolves");
        one_commit(&dir);
        dir
    }

    /// Makes the empty directory `dir` a git repository with one commit on
    /// `main`.
    pub(crate) fn one_commit(dir: &Path) {
        host_git_in(dir, &["init", "--quiet", "--initial-branch=main"]);
        std::fs::write(dir.join("README"), "one\n").unwrap();
        host_git_in(dir, &["add", "README"]);
        host_git_in(dir, &["commit", "--quiet", "--message", "one"]);
    }

    /// Runs git in `dir` as the caller does, with an identity of its own and
    /// nothing of the caller's environment.
    pub(crate) fn host_git_in(dir: &Path, args: &[&str]) -> String {
        let mut command = std::process::Command::new("git");
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("GIT_") {
                command.env_remove(name);
            }
        }
        let output = command
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=tester",
                "-c",
                "user.email=tester@example.invalid",
            ])
            .args(["-c", "protocol.file.allow=always"])
            .args(args)
            .output()
            .expect("git runs");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }
}
