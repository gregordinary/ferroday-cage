//! A launch from the command line: the sandbox or restriction the flags
//! build, its standard streams, a terminal or a session to serve, the
//! network stack beside it, and the wait for its end.

mod pending;
mod process;
mod resolved;
mod restricted;
mod start;

pub(crate) use pending::DNS_PORT;

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use ferroday_cage::provision::Provisioned;
use ferroday_cage::relay::Signals;
use ferroday_cage::{
    Cage, CageBuilder, ConfigError, Error, Mount, NetStackBuilder, Network, Overlay, Stdio,
};

use crate::args::{CapsChoice, Joining, KILL_AFTER, Options, compose_seccomp};
use crate::events::{EndReason, Event, Fault};
use crate::exit::{Diagnostic, Failure, fail, usage_error};
use crate::netstack::{LearnFile, Learner, unbounded};
use crate::profile::{Profile, load_profiles, load_profiles_for_another_root};
use crate::provisioning::{provision, provisioner};
use crate::{netstack, output, session, streams};
use pending::{
    Beside, Wanted, netstack_builder, resolve_through_the_stack, run_pending, unwritten_code,
};
use process::apply_process;
use restricted::run_restricted;
use start::{Launcher, judge_streams, run_on_a_terminal, run_plainly, start};

/// The tie to `fcage`'s lifetime a launch runs with: the command line's, else
/// the one a profile `fcage` trusts states, else on.
///
/// The tie is on by default here, unlike in the library: `fcage` waits for the
/// command and exits with it, so a sandbox that outlived the process is never
/// what a shell or a supervisor meant. Without it a SIGTERM to `fcage` —
/// `timeout(1)` is the everyday source — kills the waiter and orphans the
/// sandbox.
///
/// A default is not a setting, though, so it is applied only where nothing else
/// answers. Seeding the option with it would make every run state the tie, and
/// a profile's `stop-with-caller = false` would be overridden by a value its
/// author never wrote, leaving a documented profile key unreachable through
/// `fcage`. A restricted profile states none, since the library's restricted
/// policy refuses the key.
fn stop_with_caller(flag: Option<bool>, profile: Option<bool>) -> bool {
    flag.or(profile).unwrap_or(true)
}

/// Provisions the root filesystem where the run asks for one, then builds and
/// runs the sandbox, mapping the outcome onto the exit status.
///
/// What `fcage` can refuse a launch for without its root filesystem is settled
/// before a provisioner runs: the provisioner's own configuration, the
/// profile and its agreement with the flags, the network stack's
/// configuration, the standard streams, and what a build of the sandbox would
/// refuse whatever its root holds. A mistake in any of them is then reported at
/// once rather than after a bootstrap that took minutes, and a refused run
/// provisions nothing.
pub(crate) fn run(options: Options) -> ExitCode {
    // First of all, so the run says everything of its own there.
    if let Err(code) = open_event_stream(options.events.as_deref()) {
        return code;
    }
    if options.restrict {
        return run_restricted(options);
    }
    let mut provisioner = match provisioner(&options) {
        Ok(provisioner) => provisioner,
        Err(code) => return code,
    };
    let rootfs = options.rootfs.clone();

    // A provisioning run with no command and no profile provisions and exits.
    if options.process.command_line.is_empty()
        && options.profiles.is_empty()
        && options.serve.is_none()
    {
        let rootfs = rootfs.as_deref().expect("checked at parse time");
        let provisioner = provisioner.as_mut().expect("checked at parse time");
        return match provision(rootfs, provisioner) {
            // The one place reuse is worth saying out loud. Everywhere else the
            // flag is a standing instruction and silence is the point -- it can
            // sit in an invocation forever and cost nothing once the tree is
            // there. But a run whose whole purpose was to provision, and which
            // provisioned nothing, exits 0 having done nothing at all, and an
            // empty directory the caller just created is indistinguishable from
            // a finished rootfs.
            Ok(Provisioned::Existing) => {
                output::report(format_args!(
                    "fcage: {} already exists, so nothing was provisioned; remove it first to \
                     provision again",
                    rootfs.display(),
                ));
                ExitCode::SUCCESS
            }
            Ok(_) => ExitCode::SUCCESS,
            Err(code) => code,
        };
    }

    let print_resolved = options.print_resolved;
    let json = options.json;
    let serve = options.serve.clone();
    let until_closed = options.serve_until_closed.clone();
    let launch = match Launch::prepare(options) {
        Ok(launch) => launch,
        Err(code) => return code,
    };
    if print_resolved {
        // A build resolves over its root, so one still to be provisioned
        // leaves nothing to resolve over.
        if provisioner.is_some()
            && let Some(rootfs) = &rootfs
            && matches!(rootfs.try_exists(), Ok(false))
        {
            return fail(format_args!(
                "--print-resolved resolves the launch over its root filesystem, and {} is not \
                 provisioned yet; provision it first, with a run that names no command",
                rootfs.display(),
            ));
        }
        return launch.print_resolved(json);
    }
    // A session's input is opened, and each socket's path checked, before
    // anything is provisioned or started, so one the run cannot use costs
    // nothing. The socket itself is bound once the root filesystem is there:
    // a signal ends a provisioning run as it ends any process, and what had
    // been bound by then would be left behind.
    let session = match serve {
        Some(path) => match Serving::check(path, until_closed.as_deref()) {
            Ok(serving) => Some(serving),
            Err(code) => return code,
        },
        None => None,
    };
    if let Some(path) = &launch.ask
        && let Err(fault) = session::Place::check(ASK_FLAG, path)
    {
        return fail(Diagnostic(fault));
    }
    if let Some(provisioner) = provisioner.as_mut() {
        let rootfs = rootfs.as_deref().expect("checked at parse time");
        if let Err(code) = provision(rootfs, provisioner) {
            return code;
        }
    }
    match session {
        Some(serving) => launch.serve(serving),
        None => launch.run(),
    }
}

/// Opens the run's event stream at `path`, where `--events` names one, so the
/// run says everything of its own there. A stream that cannot be opened is
/// said on standard error, as nothing else is, and ends the run with
/// [`FAILED`].
///
/// [`FAILED`]: crate::exit::FAILED
pub(crate) fn open_event_stream(path: Option<&Path>) -> Result<(), ExitCode> {
    let Some(path) = path else {
        return Ok(());
    };
    output::open_events(path).map_err(|error| {
        let unread = match error.raw_os_error() {
            Some(errno) if errno == rustix::io::Errno::NXIO.raw_os_error() => {
                " (nothing reads it: a pipe needs its reader open, and a socket cannot be \
                 opened by name)"
            }
            _ => "",
        };
        fail(Diagnostic(Fault::doing(
            "fcage",
            format_args!("opening {} for the run's events{unread}", path.display()),
            &error,
        )))
    })
}

/// The flag that names the socket whose clients answer the network stack's
/// requests, as a refusal of its path names it.
const ASK_FLAG: &str = "--netstack-ask";

/// What `--serve` settles before the root filesystem is provisioned: the
/// socket's path, and the input whose end ends the session, where
/// `--serve-until-closed` names one.
struct Serving {
    path: PathBuf,
    until_closed: Option<std::fs::File>,
}

impl Serving {
    /// Opens `until_closed` and checks that the session's socket can go at
    /// `path`, refusing what either refuses with [`FAILED`].
    ///
    /// [`FAILED`]: crate::exit::FAILED
    fn check(path: PathBuf, until_closed: Option<&Path>) -> Result<Serving, ExitCode> {
        let until_closed = until_closed
            .map(|input| {
                session::open_until_closed(input).map_err(|error| {
                    fail(Diagnostic(Fault::doing(
                        "fcage",
                        format_args!("opening {} for --serve-until-closed", input.display()),
                        &error,
                    )))
                })
            })
            .transpose()?;
        session::Place::check("--serve", &path).map_err(|fault| fail(Diagnostic(fault)))?;
        Ok(Serving { path, until_closed })
    }
}

/// A launch composed and checked: a sandbox's, waiting only for its root
/// filesystem, or a restriction's.
struct Launch<B> {
    builder: B,
    /// What starts beside the sandbox: the native network stack, for a
    /// `--netstack` run, and the `--forward-loopback` listeners. Nothing, for
    /// a restriction.
    beside: Wanted,
    /// The settings that stack was built from, which `--print-resolved`
    /// prints.
    stack_settings: Option<NetStackBuilder>,
    /// Where the socket goes whose clients answer the stack's requests, where
    /// the stack asks.
    ask: Option<PathBuf>,
    /// The standard streams the launch hands over, judged, or `None` where a
    /// pseudoterminal of the launch's own replaces all three.
    streams: Option<streams::Judged>,
    terminal: bool,
    timeout: Option<Duration>,
    kill_after: Duration,
}

impl<B: Launcher> Launch<B> {
    /// Runs a launch nothing holds at the pending seam: on a pseudoterminal of
    /// its own where none of `fcage`'s streams is judged, and plainly
    /// otherwise.
    fn run_unheld(self) -> ExitCode {
        match self.streams {
            None => run_on_a_terminal(self.builder, self.timeout, self.kill_after),
            Some(judged) => run_plainly(self.builder, judged, self.timeout, self.kill_after),
        }
    }
}

impl Launch<CageBuilder> {
    /// Composes the launch `options` describe, and refuses whatever the launch
    /// would refuse that does not need the root filesystem to exist.
    ///
    /// The builder only records settings, so composing it before the root is
    /// provisioned changes nothing it does. What is checked here is what would
    /// otherwise surface after a bootstrap: the stack's configuration, the
    /// profile, the profile against the flags, the standard streams, and what
    /// [`settle_without_root`] finds of the rest.
    fn prepare(options: Options) -> Result<Launch<CageBuilder>, ExitCode> {
        let made = made_by_provisioning(&options);
        let another_root =
            options.rootfs.is_some() || options.empty_rootfs || !options.overlay_lowers.is_empty();
        let loaded = if another_root {
            load_profiles_for_another_root(&options.profiles, options.profile_restricted)
        } else {
            load_profiles(&options.profiles, options.profile_restricted)
        };
        let Profile {
            mut builder,
            stack: profile_stack,
            format: profile_format,
        } = loaded.map_err(fail)?;
        let stated = builder.get_stop_with_caller();

        // The stack is built before the sandbox is, so a configuration it
        // refuses -- a prefix outside its range, an MTU below the floor IPv6
        // raises, an interface name the kernel would not take, both protocols
        // turned off -- is reported without a sandbox having been created and
        // torn down for it. Building it starts nothing: the pump thread is
        // `attach`'s, and the relay's signal mask has to be in place before it
        // exists. What the run writes of its reports, and which ports the
        // kernel chose, are read from the stack's settings first.
        let mut ruled = false;
        let mut asks = None;
        let mut publications = Vec::new();
        let mut stack_settings = None;
        let mut learning = None;
        let stack = if options.netstack {
            let mut composed = netstack_builder(&options, profile_stack.unwrap_or_default());
            if let Some(path) = &options.netstack_learn {
                let file = LearnFile::check(path).map_err(fail)?;
                // The parse refuses --netstack-allow beside it, so these are
                // the profile's.
                if !composed.get_allow().is_empty() {
                    output::say(format_args!(
                        "fcage: --netstack-learn sets aside the allow rules in the profile's \
                         {}: this run is held to none",
                        profile_format.netstack(),
                    ))
                    .map_err(|output::ReaderGone| Failure::ReaderGone.report())?;
                }
                composed = unbounded(&composed).map_err(fail)?;
                learning = Some((Learner::new(&composed).map_err(fail)?, file));
            }
            ruled = !composed.get_allow().is_empty()
                || !composed.get_deny().is_empty()
                || composed.get_ask().is_some();
            asks = composed.get_ask();
            publications = composed.get_publications().collect();
            stack_settings = Some(composed.clone());
            Some(composed.build().map_err(fail)?)
        } else {
            // A profile's destination rules bound only the stack's flows. On
            // a network of the sandbox's own, without the stack, the command
            // reaches nothing past its loopback, so leaving them unused costs
            // nothing but a note. On the host's network it reaches whatever
            // the host does, and no rule would hold.
            let holds_rules = profile_stack
                .as_ref()
                .is_some_and(|stack| !stack.get_allow().is_empty() || !stack.get_deny().is_empty());
            if holds_rules {
                let refusal = match (options.network, builder.get_network()) {
                    (Some(Network::Host), _) => Some(format!(
                        "--share-net cannot be used with a profile whose {} holds destination \
                         rules: no rule holds on the host's network",
                        profile_format.netstack(),
                    )),
                    (None, Network::Host) => Some(format!(
                        "a profile that sets network = \"host\" cannot hold destination rules \
                         in its {}: no rule holds on the host's network",
                        profile_format.netstack(),
                    )),
                    _ => None,
                };
                if let Some(refusal) = refusal {
                    return Err(usage_error(format_args!("{refusal}")));
                }
            }
            if profile_stack.is_some() {
                output::say(format_args!(
                    "fcage: the profile's {} is not used: no --netstack attaches the stack it \
                     configures",
                    profile_format.netstack(),
                ))
                .map_err(|output::ReaderGone| Failure::ReaderGone.report())?;
            }
            None
        };
        // The parse-time guards reject --netstack with --share-net or
        // --deny-net, but a profile can request either network without any CLI
        // network flag, leaving those checks blind. Reconcile against the
        // loaded profile: a stack attached to a host-network sandbox cannot
        // work, one attached to a sandbox denied the network would give it
        // one, and a forward listens on a loopback only an isolated network
        // brings up. The usage errors belong here.
        let profile_network = match (options.network, builder.get_network()) {
            (None, Network::Host) => Some("host"),
            (None, Network::None) => Some("none"),
            _ => None,
        };
        if let Some(network) = profile_network {
            for (given, flag) in [
                (options.netstack, "--netstack"),
                (!options.forwards.is_empty(), "--forward-loopback"),
            ] {
                if given {
                    return Err(usage_error(format_args!(
                        "{flag} cannot be used with a profile that sets network = \"{network}\""
                    )));
                }
            }
        }

        // The same of what `--serve` refuses on the command line: a profile can
        // share the PID namespace, and state the command and its streams, and
        // the parse saw only the flags.
        if options.serve.is_some()
            && let Some((setting, why)) = beside_a_session(&builder, options.pid_namespace)
        {
            return Err(usage_error(format_args!(
                "--serve cannot be used with a profile that sets {setting}: {why}"
            )));
        }

        // The seccomp flags against the profile's own policy, which is known
        // only now. A conflict between the two is the usage error it is.
        let seccomp = compose_seccomp(
            options.seccomp,
            Joining {
                errnos: options.seccomp_errno,
                relaxed: options.seccomp_relax,
            },
            builder.get_seccomp(),
        )
        .map_err(|message| usage_error(format_args!("{message}")))?;

        // A restricted profile names no root but an empty one, which the
        // restricted policy admits: a directory of the host's is the caller's
        // to give, on the command line.
        let rooted_by_flags = another_root || options.host_rootfs;
        if options.profile_restricted && !rooted_by_flags && !builder.get_empty_rootfs() {
            return Err(usage_error(format_args!(
                "--restricted-profile takes the sandbox's root from the command line, since a \
                 restricted profile names none: give --rootfs, --empty-rootfs, --host-rootfs or \
                 --overlay-lower"
            )));
        }
        if let Some(rootfs) = options.rootfs {
            builder = builder.rootfs(rootfs);
        }
        if options.empty_rootfs {
            builder = builder.empty_rootfs();
        }
        if options.host_rootfs {
            builder = builder.host_rootfs();
        }
        for path in options.reveal {
            builder = builder.reveal(path);
        }
        // An overlay root, when the run named one. Parse-time validation has
        // already established that a lower and an upper are both present and
        // that no --rootfs competes with them.
        if !options.overlay_lowers.is_empty() {
            let mut overlay = Overlay::new();
            for lower in options.overlay_lowers {
                overlay = overlay.lower(lower);
            }
            if let Some(upper) = options.overlay_upper {
                overlay = overlay.upper(upper);
            }
            if let Some(work) = options.overlay_work {
                overlay = overlay.work(work);
            }
            builder = builder.overlay(overlay);
        }
        // What the flags say of the process, which a restriction takes too,
        // over the tie the profile states.
        builder = apply_process(
            builder,
            options.process,
            seccomp,
            stated,
            std::env::var_os("TERM"),
        );
        // One sequence, so a `--raw-mount` written between two `--bind` flags
        // is applied between them.
        builder = builder.mounts(options.mounts);
        if let Some(map) = options.identity_map {
            builder = builder.identity_map(map);
        }
        if let Some(identity) = options.run_as {
            builder = builder.run_as(identity);
        }
        if let Some(identity) = options.present_as {
            builder = builder.present_as(identity);
        }
        if let Some(enabled) = options.path_lookup {
            builder = builder.path_lookup(enabled);
        }
        if let Some(read_only) = options.read_only_rootfs {
            builder = builder.read_only_rootfs(read_only);
        }
        if let Some(noexec) = options.noexec_writable {
            builder = builder.noexec_writable(noexec);
        }
        if let Some(hostname) = options.hostname {
            builder = builder.hostname(hostname);
        }
        if let Some(network) = options.network {
            builder = builder.network(network);
        }
        if let Some(isolate) = options.pid_namespace {
            builder = builder.pid_namespace(isolate);
        }
        if let Some(mount) = options.mount_proc {
            builder = builder.mount_proc(mount);
        }
        if let Some(mount) = options.mount_dev {
            builder = builder.mount_dev(mount);
        }
        if let Some(mount) = options.mount_tmp {
            builder = builder.mount_tmp(mount);
        }
        if let Some(bytes) = options.tmp_size {
            builder = builder.tmp_size(bytes);
        }
        if let Some(bytes) = options.shm_size {
            builder = builder.shm_size(bytes);
        }
        if let Some(bind) = options.resolv_conf {
            builder = builder.resolv_conf(bind);
        }
        if !options.nameservers.is_empty() {
            builder = builder.nameservers(options.nameservers.iter().copied());
        }
        if let Some(wait) = options.resolver_wait {
            builder = builder.resolver_wait(wait);
        }
        if let Some(managed) = options.managed_mounts {
            builder = builder.managed_mounts(managed);
        }
        if let Some(filter) = options.mount_filter {
            builder = builder.mount_filter(filter);
        }
        match options.caps {
            Some(CapsChoice::DropAll) => builder = builder.drop_all_capabilities(),
            Some(CapsChoice::Keep(caps)) => builder = builder.keep_capabilities(caps),
            None => {}
        }

        if let Some(stack) = &stack {
            builder = resolve_through_the_stack(builder, stack, asks);
        }

        if let Some(made) = &made {
            settle_without_root(&builder, made).map_err(|error| Failure::Cage(error).report())?;
        }

        // Every launch hands the sandbox `fcage`'s own standard streams, unless
        // a terminal replaces all three, so each is judged now and any that is a
        // file is relayed once the launch starts. A terminal without the
        // network stack is driven by the library's terminal launch, which
        // takes no stream of `fcage`'s at all. A launch held at the pending
        // seam, for the stack or a forward, takes the streams in either case.
        // A session's sandbox takes none of `fcage`'s streams: its init runs on
        // none, and each exec names its own.
        let streams = if options.serve.is_some()
            || (options.terminal && stack.is_none() && options.forwards.is_empty())
        {
            None
        } else {
            Some(judge_streams(&builder, options.terminal)?)
        };

        Ok(Launch {
            builder,
            beside: Wanted {
                stack,
                shown: netstack::Shown::of(options.netstack_log, ruled),
                learning,
                asking: None,
                publications,
                forwards: options.forwards,
                session_reports: options.serve.is_some(),
            },
            stack_settings,
            ask: options.netstack_ask,
            streams,
            terminal: options.terminal,
            timeout: options.timeout,
            kill_after: options.kill_after.unwrap_or(KILL_AFTER),
        })
    }

    /// Binds the socket whose clients answer the stack's requests, where the
    /// stack asks. Called before anything of the launch's starts a thread, as a
    /// [bind](session::Place::bind) must be.
    fn place_the_ask_socket(&mut self) -> Result<(), ExitCode> {
        let Some(path) = &self.ask else {
            return Ok(());
        };
        let placed = session::Place::check(ASK_FLAG, path).and_then(session::Place::bind);
        self.beside.asking = Some(placed.map_err(|fault| fail(Diagnostic(fault)))?);
        Ok(())
    }

    /// Starts the launch's stream relays, builds the sandbox, and runs it:
    /// held at the pending seam while what runs beside it starts, where
    /// anything does.
    fn run(mut self) -> ExitCode {
        if let Err(code) = self.place_the_ask_socket() {
            return code;
        }
        // A launch held at the pending seam takes `fcage`'s streams, on a
        // terminal of its own or not, so they were judged.
        if self.beside.holds()
            && let Some(judged) = self.streams.take()
        {
            return run_pending(
                self.builder,
                judged,
                self.beside,
                self.terminal,
                self.timeout,
                self.kill_after,
            );
        }
        self.run_unheld()
    }

    /// Binds the session's socket, starts the sandbox with no command, attaches
    /// what a launch attaches, and serves further commands in it on the socket
    /// until the session ends: `--serve`.
    ///
    /// Says `serving` once the sandbox stands, which is the session's
    /// readiness, and `ended` last, once the sandbox has ended and the socket
    /// is gone. A session that ended as asked exits 0, and one whose sandbox
    /// ended on its own exits as its init did.
    fn serve(mut self, serving: Serving) -> ExitCode {
        let Serving { path, until_closed } = serving;
        // Blocked before any thread of the run's exists, so each inherits the
        // mask, and before the socket is bound, so a signal that ends the
        // session reaches the session's poll rather than ending `fcage` with
        // the socket left behind.
        let signals = match Signals::install() {
            Ok(signals) => signals,
            Err(error) => return fail(error),
        };
        let mut socket =
            match session::Place::check("--serve", &path).and_then(session::Place::bind) {
                Ok(socket) => socket,
                Err(fault) => return fail(Diagnostic(fault)),
            };
        if let Err(code) = self.place_the_ask_socket() {
            return code;
        }
        let Launch {
            builder,
            beside,
            kill_after,
            ..
        } = self;
        let path_lookup = builder.get_path_lookup();
        let pending = match start(builder, Cage::start_pending) {
            Ok(pending) => pending,
            Err(failure) => return failure.report(),
        };
        let (mut sandbox, beside) = match Beside::release(pending, beside) {
            Ok(released) => released,
            Err(failure) => return failure.report(),
        };
        let listener = socket
            .take_listener()
            .expect("a socket just bound holds its listener");
        // Said once the session is about to serve: a program waiting for this
        // connects and is served. A reader that has gone is told nothing more, so the
        // session ends before it serves anyone.
        if output::say_event(&Event::serving(socket.path(), sandbox.pid())).is_err() {
            drop(listener);
            let _ = sandbox.kill();
            let _ = sandbox.wait();
            beside.abandon();
            return Failure::ReaderGone.report();
        }
        // The session's own reports, a refused connection among them, go
        // through the run's reports thread as the forwards' do, so the session
        // never waits on their reader. The release started that thread for
        // them. The reporter is taken only now: the thread finishes once every
        // reporter of it is gone, and each way out above stops it.
        let reporter = beside
            .reporter()
            .expect("a release for a session's reports starts their thread");
        let session = session::Session::new(
            sandbox,
            listener,
            &signals,
            until_closed,
            reporter,
            kill_after,
            path_lookup,
        );
        let outcome = session.run();
        let stopped = beside.stop();
        // The socket goes before the session says it ended, so a program that
        // reads `ended` finds the path free.
        drop(socket);
        let unwritten = stopped.settle(outcome.is_ok());
        let code = match outcome {
            Ok(reason) => {
                let code = match reason {
                    EndReason::SandboxEnded(status) => status.shell_code(),
                    EndReason::Stop | EndReason::Signal(_) | EndReason::Closed => 0,
                };
                output::report_event(&Event::ended(reason, code));
                ExitCode::from(code)
            }
            Err(fault) => fail(Diagnostic(fault)),
        };
        unwritten_code(unwritten).unwrap_or(code)
    }
}

/// What a profile states that `--serve` leaves nothing to state, and why, as
/// the refusal names them, or `None` where `builder`, loaded from the profile
/// alone, states nothing of the kind.
///
/// The parse refuses the same on the command line. `isolated` is what the
/// flags say of the PID namespace, which wins over the profile's.
///
/// A stream a profile states as `inherit` reads as one it does not state, so
/// it is not refused: the disposition is the default.
fn beside_a_session(
    builder: &CageBuilder,
    isolated: Option<bool>,
) -> Option<(&'static str, &'static str)> {
    let streams = "each exec request states its own streams";
    [
        (
            isolated.is_none() && !builder.get_pid_namespace(),
            "pid-namespace = false",
            "a session's sandbox is held by an init of its own",
        ),
        (
            builder.get_command().is_some(),
            "command",
            "each exec request names its own",
        ),
        (
            !builder.get_args().is_empty(),
            "args",
            "each exec request names its own",
        ),
        (
            !matches!(builder.get_stdin(), Stdio::Inherit),
            "stdin",
            streams,
        ),
        (
            !matches!(builder.get_stdout(), Stdio::Inherit),
            "stdout",
            streams,
        ),
        (
            !matches!(builder.get_stderr(), Stdio::Inherit),
            "stderr",
            streams,
        ),
    ]
    .into_iter()
    .find_map(|(stated, setting, why)| stated.then_some((setting, why)))
}

/// The host's paths a run makes before its launch is built: the root
/// filesystem it provisions and the cache the provisioner keeps, or `None` for
/// a run that provisions nothing.
fn made_by_provisioning(options: &Options) -> Option<Vec<PathBuf>> {
    let provisions = options.provision_tar.is_some()
        || options.provision_debian.is_some()
        || options.provision_alpine.is_some()
        || options.provision_gentoo.is_some();
    provisions.then(|| {
        [
            &options.rootfs,
            &options.debian.cache_dir,
            &options.alpine.cache_dir,
            &options.gentoo_cache,
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect()
    })
}

/// Refuses what a build of `builder` would refuse whatever its root holds,
/// before the root is provisioned.
///
/// The rules are the library's. A build reads its root only to open it, so one
/// of the same launch over an empty root is refused for everything else exactly
/// where the real build would be: the command, a resource limit, a toggle that
/// contradicts another, an identity, a bind's source. An empty root creates
/// nothing on the host, so building one has no effect outside this process.
///
/// A bind whose source lies within `made`, what the provisioning run makes, is
/// left to the real build, and so is everything past the command for a launch
/// that mounts an overlay at a path: a build makes the overlay's upper and work
/// directories, which a run that then fails to provision would leave behind.
fn settle_without_root(builder: &CageBuilder, made: &[PathBuf]) -> Result<(), Error> {
    let overlaid = builder
        .get_mounts()
        .iter()
        .any(|mount| matches!(mount, Mount::Overlay(_)));
    if overlaid {
        return settle_command(builder);
    }
    match builder.clone().empty_rootfs().build() {
        Err(Error::Config(ConfigError::BindSourceUnusable { path, .. }))
            if made.iter().any(|made| lies_beneath(&path, made)) =>
        {
            Ok(())
        }
        settled => settled.map(drop),
    }
}

/// Whether `path` is `directory` or lies beneath it, as the two are written:
/// each made absolute against the working directory, with `.` dropped and each
/// `..` taking back the name before it.
///
/// A second answer to `provision::containment::lies_within`, which compares
/// device and inode up through `..`: here neither path need exist yet, since
/// the run has not made its root or its cache. The answer decides only whether
/// a bind source's refusal waits for the real build, which then judges the
/// path the kernel resolves. Where a link on either path leads elsewhere, the
/// names misjudge it: a source left to the real build is refused there, after
/// the provisioning, and a source refused here would need naming without the
/// link.
fn lies_beneath(path: &Path, directory: &Path) -> bool {
    match (by_name(path), by_name(directory)) {
        (Some(path), Some(directory)) => path.starts_with(directory),
        _ => false,
    }
}

/// `path` made absolute against the working directory, with `.` dropped and
/// each `..` taking back the name before it, or `None` where the working
/// directory cannot be read. [`lies_beneath`] says why by name.
fn by_name(path: &Path) -> Option<PathBuf> {
    let mut named = PathBuf::new();
    for component in std::path::absolute(path).ok()?.components() {
        match component {
            Component::ParentDir => {
                named.pop();
            }
            Component::CurDir => {}
            component => named.push(component),
        }
    }
    Some(named)
}

/// [`settle_without_root`], of the command alone: an absolute path, or a bare
/// name that path lookup finds a `PATH` entry to search.
fn settle_command(builder: &CageBuilder) -> Result<(), Error> {
    let Some(command) = builder.get_command() else {
        return Ok(());
    };
    Cage::builder()
        .empty_rootfs()
        .command(command)
        .args(builder.get_args())
        .base_env(builder.get_base_env())
        .envs(builder.get_envs())
        .path_lookup(builder.get_path_lookup())
        .build()
        .map(drop)
}

/// The host's `TERM`, where a launch passes it to the command.
///
/// It passes through so an interactive command works at a prompt, as a
/// fallback beneath the base environment: `named` says a profile or `--setenv`
/// gives TERM a value of its own, which wins. A run without the base
/// environment asked for exactly the variables it names, so it gets none, and
/// a run meant to be hermetic does not vary with the caller's terminal.
fn passed_term(base_env: bool, named: bool, host: Option<OsString>) -> Option<OsString> {
    host.filter(|_| base_env && !named)
}

/// Helpers the unit tests of the launch, and of the flags that configure it,
/// share: the stack the `--netstack-*` flags compose.
#[cfg(test)]
pub(crate) mod fixture {
    pub(crate) use super::pending::fixture::flags_stack;
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use ferroday_cage::{DestinationRule, SeccompRules};

    use super::*;
    use crate::args::fixture::{parse_error, rules_of, run_options, sysno};
    use crate::exit::FAILED;

    #[test]
    fn the_sandbox_is_tied_to_fcage_unless_the_run_says_otherwise() {
        // fcage waits for the command and exits with it, so a sandbox that
        // outlived the process is never what was meant: a SIGTERM to fcage —
        // `timeout(1)` is the everyday source — would otherwise orphan it.
        //
        // The parse records only what the command line said, so that a profile
        // can be the thing that answers; the default is applied where the
        // profile is known.
        let options = run_options(&["--rootfs", "/srv/alpine", "/bin/true"]);
        assert_eq!(options.process.stop_with_caller, None);
        assert!(stop_with_caller(options.process.stop_with_caller, None));
        let options = run_options(&[
            "--rootfs",
            "/srv/alpine",
            "--no-stop-with-caller",
            "/bin/true",
        ]);
        assert_eq!(options.process.stop_with_caller, Some(false));
        assert!(!stop_with_caller(options.process.stop_with_caller, None));
    }

    #[test]
    fn a_profiles_caller_tie_is_reachable_through_fcage() {
        // A default is not a setting. Seeding the option with fcage's own made
        // every run state the tie, so a profile's `stop-with-caller = false`
        // was overridden by a value its author never wrote and the documented
        // key could not be reached through fcage at all.
        assert!(!stop_with_caller(None, Some(false)));
        // A flag still wins over the profile, in both directions.
        assert!(!stop_with_caller(Some(false), Some(true)));
        assert!(stop_with_caller(Some(true), Some(false)));

        // The builder holds whether the profile stated the tie, which is what
        // tells "the profile said so" from "nothing said".
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-tie");
        let stated = dir.join("stated.toml");
        std::fs::write(
            &stated,
            "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\nstop-with-caller = false\n",
        )
        .expect("the profile is written");
        let loaded = load_profiles(&[&stated], false).expect("the profile loads");
        assert_eq!(loaded.builder.get_stop_with_caller(), Some(false));

        let silent = dir.join("silent.toml");
        std::fs::write(&silent, "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\n")
            .expect("the profile is written");
        let loaded = load_profiles(&[&silent], false).expect("the profile loads");
        assert_eq!(loaded.builder.get_stop_with_caller(), None);
    }

    #[test]
    fn a_flag_says_whether_the_root_is_read_only_over_a_profile() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-read-only-rootfs");
        let profile = dir.join("read-only.toml");
        std::fs::write(
            &profile,
            "command = \"/bin/true\"\nrootfs = \"/tmp\"\nread-only-rootfs = true\n",
        )
        .expect("the profile is written");
        let profile = profile.to_str().expect("a UTF-8 scratch path");
        let read_only = |args: &[&str]| {
            Launch::prepare(*run_options(args))
                .unwrap_or_else(|_| panic!("{args:?} composes"))
                .builder
                .get_read_only_rootfs()
        };
        assert!(read_only(&["--profile", profile]));
        assert!(!read_only(&["--profile", profile, "--no-read-only-rootfs"]));
        let given = ["--rootfs", "/tmp", "--read-only-rootfs", "/bin/true"];
        assert!(read_only(&given));
        assert!(!read_only(&["--rootfs", "/tmp", "/bin/true"]));
    }

    #[test]
    fn a_flags_root_takes_a_profiles_reveal_with_the_hosts_root() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-reveal-another-root");
        let profile = dir.join("host.toml");
        std::fs::write(
            &profile,
            "command = \"/bin/true\"\nhost-rootfs = true\nreveal = [\"/run\"]\n",
        )
        .expect("the profile is written");
        let profile = profile.to_str().expect("a UTF-8 scratch path");
        let [lower, upper, work] = ["lower", "upper", "work"].map(|name| {
            let made = dir.join(name);
            std::fs::create_dir(&made).expect("the directory is made");
            made.to_str().expect("a UTF-8 scratch path").to_string()
        });
        let built = |args: &[&str]| {
            Launch::prepare(*run_options(&[&["--profile", profile], args].concat()))
                .unwrap_or_else(|_| panic!("{args:?} composes"))
                .builder
                .build()
        };
        let another: [&[&str]; 3] = [
            &["--rootfs", "/tmp"],
            &["--empty-rootfs"],
            &[
                "--overlay-lower",
                &lower,
                "--overlay-upper",
                &upper,
                "--overlay-work",
                &work,
            ],
        ];
        for root in another {
            built(root).unwrap_or_else(|err| panic!("{root:?}: {err}"));
        }
        // The host's root, named again, keeps it.
        for root in [&["--host-rootfs"] as &[&str], &[]] {
            let kept = Launch::prepare(*run_options(&[&["--profile", profile], root].concat()))
                .unwrap_or_else(|_| panic!("{root:?} composes"))
                .builder;
            assert_eq!(kept.get_reveal(), [Path::new("/run")], "{root:?}");
        }
    }

    #[test]
    fn a_flag_says_whether_writable_mounts_run_nothing_over_a_profile() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-noexec-writable");
        let profile = dir.join("noexec.toml");
        std::fs::write(
            &profile,
            "command = \"/bin/true\"\nempty-rootfs = true\nnoexec-writable = true\n",
        )
        .expect("the profile is written");
        let profile = profile.to_str().expect("a UTF-8 scratch path");
        let noexec = |args: &[&str]| {
            Launch::prepare(*run_options(args))
                .unwrap_or_else(|_| panic!("{args:?} composes"))
                .builder
                .get_noexec_writable()
        };
        assert!(noexec(&["--profile", profile]));
        assert!(!noexec(&["--profile", profile, "--no-noexec-writable"]));
        assert!(noexec(&[
            "--empty-rootfs",
            "--noexec-writable",
            "/bin/true"
        ]));
        assert!(!noexec(&["--empty-rootfs", "/bin/true"]));
    }

    #[test]
    fn a_restricted_profile_cannot_untie_the_sandbox_from_fcage() {
        // How long the command a restricted profile confines may outlive fcage
        // is the caller's to decide: `timeout 60 fcage --restricted-profile`
        // must bound the command, so the library's restricted policy refuses a
        // profile that states the tie, and the caller states it instead.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-restricted-tie");
        let untied = dir.join("untied.toml");
        std::fs::write(
            &untied,
            "command = \"/bin/true\"\nstop-with-caller = false\n",
        )
        .expect("the profile is written");
        let untied = untied.to_str().expect("a UTF-8 scratch path");
        let Err(Fault {
            message: refusal, ..
        }) = load_profiles(&[untied], true)
        else {
            panic!("a restricted profile stated the tie");
        };
        assert!(refusal.contains("stop-with-caller"), "{refusal}");
        let silent = dir.join("silent.toml");
        std::fs::write(&silent, "command = \"/bin/true\"\n").expect("the profile is written");
        let silent = silent.to_str().expect("a UTF-8 scratch path");
        let tie = |args: &[&str]| {
            Launch::prepare(*run_options(&[args, &["--rootfs", "/tmp"]].concat()))
                .unwrap_or_else(|_| panic!("{args:?} composes"))
                .builder
                .get_stop_with_caller()
        };
        assert_eq!(tie(&["--restricted-profile", silent]), Some(true));
        // The caller can untie it, and a trusted profile can.
        assert_eq!(
            tie(&["--restricted-profile", silent, "--no-stop-with-caller"]),
            Some(false)
        );
        assert_eq!(tie(&["--profile", untied]), Some(false));
    }

    #[test]
    fn a_launch_holds_a_restricted_profile_to_what_it_may_configure() {
        // A launch loads a --restricted-profile as restricted: a setting the
        // restricted policy refuses, or a network stack's, refuses the launch,
        // where the same profile under --profile composes.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-restricted-launch");
        let profile = dir.join("profile.toml");
        let path = profile.to_str().expect("a UTF-8 scratch path");
        let prepared = |args: &[&str]| Launch::prepare(*run_options(args)).is_ok();
        for table in [
            "[hardening]\nkeep-caps = [\"dac-override\"]\n",
            "[netstack]\nallow = [\"example.com:443\"]\n",
            "rootfs = \"/tmp\"\n",
        ] {
            std::fs::write(&profile, format!("command = \"/bin/true\"\n{table}"))
                .expect("the profile is written");
            assert!(
                !prepared(&["--restricted-profile", path, "--rootfs", "/tmp"]),
                "{table}"
            );
            assert!(
                prepared(&["--profile", path, "--rootfs", "/tmp"]),
                "{table}"
            );
        }
    }

    #[test]
    fn a_restricted_profile_takes_its_root_from_the_command_line() {
        // A restricted profile names no root of the host's, so a launch of one
        // is given its root by the caller, or by the profile's empty root.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-restricted-root");
        let profile = dir.join("profile.toml");
        let path = profile.to_str().expect("a UTF-8 scratch path");
        let prepared = |args: &[&str]| Launch::prepare(*run_options(args)).is_ok();
        std::fs::write(&profile, "command = \"/bin/true\"\n").expect("the profile is written");
        assert!(!prepared(&["--restricted-profile", path]));
        assert!(prepared(&[
            "--restricted-profile",
            path,
            "--rootfs",
            "/tmp"
        ]));
        assert!(prepared(&["--restricted-profile", path, "--empty-rootfs"]));
        std::fs::write(&profile, "command = \"/bin/true\"\nempty-rootfs = true\n")
            .expect("the profile is written");
        assert!(prepared(&["--restricted-profile", path]));
    }

    #[test]
    fn a_command_on_the_command_line_replaces_the_profiles_as_a_unit() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-command");
        let profile = dir.join("profile.toml");
        std::fs::write(
            &profile,
            "rootfs = \"/tmp\"\ncommand = \"/bin/sh\"\nargs = [\"-c\", \"exit 3\"]\n",
        )
        .expect("the profile is written");
        let profile = profile.to_str().expect("a UTF-8 scratch path");
        let prepared = |args: &[&str]| {
            Launch::prepare(*run_options(args)).unwrap_or_else(|_| panic!("{args:?} composes"))
        };
        // The profile's own command keeps its arguments.
        let launch = prepared(&["--profile", profile]);
        assert_eq!(launch.builder.get_command(), Some(Path::new("/bin/sh")));
        assert_eq!(launch.builder.get_args(), ["-c", "exit 3"]);
        // One on the command line takes none of them.
        let launch = prepared(&["--profile", profile, "/bin/echo", "hello"]);
        assert_eq!(launch.builder.get_command(), Some(Path::new("/bin/echo")));
        assert_eq!(launch.builder.get_args(), ["hello"]);
        let launch = prepared(&["--profile", profile, "/bin/true"]);
        assert!(launch.builder.get_args().is_empty());
    }

    #[test]
    fn a_profile_s_netstack_table_configures_the_stack_netstack_attaches() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-netstack");
        let profile = dir.join("profile.toml");
        std::fs::write(
            &profile,
            "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\n\n\
             [netstack]\nipv6 = false\nmtu = 1400\nhost-loopback = true\n\
             allow = [\"example.com:443\"]\n\n\
             [[netstack.publish]]\nhost = \"127.0.0.1:0\"\nguest-port = 80\n",
        )
        .expect("the profile is written");
        let loaded = load_profiles(&[&profile], false).expect("the profile loads");
        let table = loaded.stack.expect("the profile configures a stack");
        assert_eq!(table.get_allow(), ["example.com:443".parse().unwrap()]);

        // The flags compose with the table as with the rest of a profile: the
        // lists extend it, the counterparts turn its toggles either way, and a
        // value replaces its value.
        let options = run_options(&[
            "--profile",
            "/p.toml",
            "--netstack",
            "--netstack-allow",
            "pypi.org:443",
            "--netstack-publish",
            "8080",
            "8080",
            "--netstack-ipv6",
            "--netstack-no-host-loopback",
            "--netstack-mtu",
            "1300",
            "/bin/true",
        ]);
        let composed = netstack_builder(&options, table.clone());
        assert_eq!(
            composed.get_allow(),
            [
                "example.com:443".parse::<DestinationRule>().unwrap(),
                "pypi.org:443".parse().unwrap(),
            ]
        );
        assert_eq!(
            composed.get_publications().collect::<Vec<_>>(),
            [
                ("127.0.0.1:0".parse().unwrap(), 80),
                ("127.0.0.1:8080".parse().unwrap(), 8080),
            ]
        );
        assert!(composed.get_ipv6());
        assert!(!composed.get_host_loopback());
        assert_eq!(composed.get_mtu(), 1300);
        // A flag that says nothing of a setting leaves the table's.
        let quiet = run_options(&["--profile", "/p.toml", "--netstack", "/bin/true"]);
        let kept = netstack_builder(&quiet, table);
        assert!(!kept.get_ipv6() && kept.get_host_loopback());
        assert_eq!(kept.get_mtu(), 1400);

        // A launch attaches the stack the table configures, writes the
        // refusals its rules make, and knows its publications, to say which
        // port the kernel chose.
        let profile = profile.to_str().expect("a UTF-8 scratch path");
        let prepared = |args: &[&str]| {
            Launch::prepare(*run_options(args)).unwrap_or_else(|_| panic!("{args:?} composes"))
        };
        let launch = prepared(&["--profile", profile, "--netstack"]);
        assert!(launch.beside.stack.is_some());
        assert_eq!(launch.beside.shown, netstack::Shown::Refusals);
        assert_eq!(
            launch.beside.publications,
            [("127.0.0.1:0".parse::<SocketAddr>().unwrap(), 80)]
        );
        // Without --netstack the table configures nothing that is attached.
        let launch = prepared(&["--profile", profile]);
        assert!(launch.beside.stack.is_none());
        assert!(launch.beside.publications.is_empty());
    }

    #[test]
    fn a_json_profile_says_only_what_a_toml_one_can() {
        // A key stated twice, a null, and an integer past i64 each have no
        // TOML spelling, and are refused rather than read one way or another.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-json-profile-refusals");
        let profile = dir.join("profile.json");
        for (document, refused) in [
            (
                r#"{"rootfs": "/tmp", "rootfs": "/srv"}"#,
                "duplicate key: `rootfs`",
            ),
            (
                r#"{"rootfs": "/tmp", "netstack": {"mtu": 1400, "mtu": 1500}}"#,
                "duplicate key: `mtu`",
            ),
            (r#"{"rootfs": null}"#, "null"),
            (
                r#"{"rootfs": "/tmp", "rlimit": {"open-files": 18446744073709551615}}"#,
                "too large",
            ),
            (r#"{"rootfs": "/tmp",}"#, "trailing comma"),
        ] {
            std::fs::write(&profile, document).expect("the profile is written");
            let Err(crate::events::Fault { message: error, .. }) =
                load_profiles(&[&profile], false)
            else {
                panic!("{document} loaded");
            };
            assert!(error.contains("as JSON"), "{error}");
            assert!(error.contains(refused), "{document}: {error}");
        }

        // The stack's settings are named as JSON names them.
        std::fs::write(
            &profile,
            r#"{"rootfs": "/tmp", "netstack": {"gateway": "10.0.2.1"}}"#,
        )
        .expect("the profile is written");
        let Err(crate::events::Fault { message: error, .. }) = load_profiles(&[&profile], false)
        else {
            panic!("an unknown stack setting loaded");
        };
        assert!(error.contains("in its \"netstack\" member"), "{error}");
        assert!(error.contains("gateway"), "{error}");
        std::fs::write(&profile, r#"{"rootfs": "/tmp", "netstack": {}}"#)
            .expect("the profile is written");
        let Err(crate::events::Fault { message: error, .. }) = load_profiles(&[&profile], true)
        else {
            panic!("--restricted-profile accepted a stack");
        };
        assert!(error.contains("\"netstack\" member is refused"), "{error}");

        // And a JSON profile reaches the launch as its TOML twin does.
        std::fs::write(
            &profile,
            r#"{"rootfs": "/tmp", "command": "/bin/sh", "args": ["-c", "exit 3"],
                "netstack": {"allow": ["example.com:443"]}}"#,
        )
        .expect("the profile is written");
        let profile = profile.to_str().expect("a UTF-8 scratch path");
        let launch = Launch::prepare(*run_options(&["--profile", profile, "--netstack"]))
            .unwrap_or_else(|_| panic!("the JSON profile composes"));
        assert_eq!(launch.builder.get_command(), Some(Path::new("/bin/sh")));
        assert_eq!(launch.builder.get_args(), ["-c", "exit 3"]);
        assert!(launch.beside.stack.is_some());
    }

    /// A path is beneath a directory by name, its `..` taking back the name
    /// before it, so one that climbs out of the directory is not beneath it.
    #[test]
    fn a_path_lies_beneath_a_directory_by_its_names() {
        let beneath =
            |path: &str, directory: &str| lies_beneath(Path::new(path), Path::new(directory));
        assert!(beneath("/roots/a", "/roots/a"));
        assert!(beneath("/roots/a/srv", "/roots/a"));
        assert!(beneath("/roots/a/b/../srv", "/roots/a"));
        assert!(beneath("/roots/./a/srv", "/roots/a/."));
        assert!(!beneath("/roots/a/../b", "/roots/a"));
        assert!(!beneath("/roots/a/../../..", "/roots/a"));
        assert!(!beneath("/roots/ab", "/roots/a"));
        let here = std::env::current_dir().expect("the working directory is readable");
        assert!(lies_beneath(Path::new("srv"), &here));
        assert!(!lies_beneath(Path::new("../srv"), &here));
    }

    #[test]
    fn a_launch_is_checked_before_its_root_is_provisioned() {
        // A typo in a profile, a stack configuration the stack refuses, or a
        // command no build would run, is reported before a provisioner spends
        // minutes on a root the launch then cannot use, and the root is not
        // provisioned at all.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-checked-first");
        let tarball = dir.join("root.tar");
        std::fs::write(
            &tarball,
            ferroday_cage_testkit::tar::Tar::new()
                .dir("etc", 0o755)
                .file("etc/hostname", 0o644, b"root\n")
                .finish(),
        )
        .expect("the tarball is written");
        let profile = dir.join("typo.toml");
        std::fs::write(&profile, "rootfs = \"/tmp\"\nnot-a-key = 1\n")
            .expect("the profile is written");
        let path = |path: &Path| path.to_str().expect("a UTF-8 scratch path").to_string();
        for (case, extra, command) in [
            (
                "profile",
                vec!["--profile".to_string(), path(&profile)],
                "/bin/true",
            ),
            (
                "stack",
                vec![
                    "--netstack".to_string(),
                    "--netstack-no-ipv4".to_string(),
                    "--netstack-no-ipv6".to_string(),
                ],
                "/bin/true",
            ),
            ("relative command", Vec::new(), "bin/true"),
            (
                "unsearchable name",
                vec!["--path-lookup".to_string(), "--no-base-env".to_string()],
                "true",
            ),
            (
                "limit",
                vec!["--rlimit".to_string(), "open-files=20:10".to_string()],
                "/bin/true",
            ),
            (
                "contradiction",
                vec!["--no-managed-mounts".to_string(), "--dev".to_string()],
                "/bin/true",
            ),
            (
                "bind source",
                vec![
                    "--bind".to_string(),
                    path(&dir.join("no-such-source")),
                    "/mnt".to_string(),
                ],
                "/bin/true",
            ),
        ] {
            let rootfs = dir.join(case);
            let mut args = vec![
                "--rootfs".to_string(),
                path(&rootfs),
                "--provision-tar".to_string(),
                path(&tarball),
            ];
            args.extend(extra);
            args.push(command.to_string());
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            assert_eq!(run(*run_options(&args)), ExitCode::from(FAILED), "{case}");
            assert!(
                !rootfs.exists(),
                "{case}: the root was provisioned for a launch that was refused",
            );
        }
    }

    #[test]
    fn what_a_run_makes_before_its_launch_is_not_missed_before_it() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-made-first");
        let rootfs = dir.join("root");
        let cache = dir.join("cache");
        let prepared = |source: &Path| {
            let path = |path: &Path| path.to_str().expect("a UTF-8 scratch path").to_string();
            let args = [
                "--rootfs",
                &path(&rootfs),
                "--provision-alpine",
                "v3.23",
                "--alpine-cache",
                &path(&cache),
                "--bind",
                &path(source),
                "/mnt",
                "/bin/true",
            ];
            Launch::prepare(*run_options(&args)).map(drop)
        };
        assert_eq!(prepared(&rootfs.join("etc")), Ok(()));
        assert_eq!(prepared(&cache), Ok(()));
        assert_eq!(prepared(&dir.join("other")), Err(ExitCode::from(FAILED)));
    }

    #[test]
    fn the_host_term_passes_only_beneath_the_base_environment() {
        let term = || Some(OsString::from("xterm-256color"));
        assert_eq!(passed_term(true, false, term()), term());
        // A profile's or --setenv's own TERM wins.
        assert_eq!(passed_term(true, true, term()), None);
        // --no-base-env asks for exactly the variables the run names, so a
        // hermetic run does not vary with the caller's terminal.
        assert_eq!(passed_term(false, false, term()), None);
        assert_eq!(passed_term(true, false, None), None);
    }

    #[test]
    fn a_launch_beside_a_profile_keeps_its_seccomp_list_under_an_errno() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-profile-seccomp");
        let profile = dir.join("strict.toml");
        std::fs::write(
            &profile,
            "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\n\n\
             [hardening.seccomp]\nallow = [\"read\", \"write\", \"execve\"]\n",
        )
        .expect("the profile is written");
        let options = run_options(&[
            "--profile",
            profile.to_str().expect("a UTF-8 scratch path"),
            "--seccomp-errno",
            "clone3=ENOSYS",
        ]);
        let launch = Launch::prepare(*options).unwrap_or_else(|_| panic!("the launch composes"));
        let joined = launch.builder.get_seccomp().cloned();
        assert_eq!(
            rules_of(joined),
            format!(
                "{:?}",
                SeccompRules::allowing([sysno("read"), sysno("write"), sysno("execve")])
                    .errno_for(sysno("clone3"), 38)
            ),
        );
    }

    #[test]
    fn a_stack_or_a_forward_is_refused_where_the_network_is_denied() {
        // Attached to a sandbox denied the network, the stack would give it
        // one, carrying whatever no rule refuses.
        let err = parse_error(&["--rootfs", "/r", "--deny-net", "--netstack", "/bin/true"]);
        assert!(
            err.contains("--netstack cannot be used with --deny-net"),
            "{err}"
        );
        // A profile denies it as surely as the flag does.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-denied-network");
        let profile = dir.join("none.toml");
        std::fs::write(&profile, "rootfs = \"/tmp\"\nnetwork = \"none\"\n")
            .expect("the profile is written");
        let profile = profile.to_str().expect("a UTF-8 scratch path");
        let prepared = |args: &[&str]| Launch::prepare(*run_options(args)).is_ok();
        assert!(prepared(&["--profile", profile, "/bin/true"]));
        assert!(!prepared(&[
            "--profile",
            profile,
            "--netstack",
            "/bin/true"
        ]));
        assert!(!prepared(&[
            "--profile",
            profile,
            "--forward-loopback",
            "80",
            "/run/s.sock",
            "/bin/true"
        ]));
        // The command line's network is the one the launch has.
        assert!(prepared(&[
            "--profile",
            profile,
            "--isolate-net",
            "--netstack",
            "/bin/true"
        ]));
    }

    #[test]
    fn a_profiles_rules_are_refused_where_the_network_is_the_hosts() {
        // Without the stack a profile's rules bound nothing. On a network of
        // the sandbox's own the command reaches nothing past its loopback, so
        // they go unused with a note; on the host's it reaches whatever the
        // host does.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-rules-on-the-host-network");
        let profile = |name: &str, text: &str| {
            let path = dir.join(name);
            std::fs::write(&path, text).expect("the profile is written");
            path.to_str().expect("a UTF-8 scratch path").to_string()
        };
        let allowing = profile(
            "allowing.toml",
            "rootfs = \"/tmp\"\n[netstack]\nallow = [\"example.com:443\"]\n",
        );
        let denying = profile(
            "denying.toml",
            "rootfs = \"/tmp\"\n[netstack]\ndeny = [\"192.0.2.0/24\"]\n",
        );
        let hosted = profile(
            "hosted.toml",
            "rootfs = \"/tmp\"\nnetwork = \"host\"\n[netstack]\ndeny = [\"192.0.2.0/24\"]\n",
        );
        let unruled = profile(
            "unruled.toml",
            "rootfs = \"/tmp\"\n[netstack]\nmtu = 1400\n",
        );
        let prepared = |args: &[&str]| Launch::prepare(*run_options(args)).is_ok();
        for ruled in [&allowing, &denying] {
            assert!(prepared(&["--profile", ruled, "/bin/true"]), "{ruled}");
            assert!(
                !prepared(&["--profile", ruled, "--share-net", "/bin/true"]),
                "{ruled}"
            );
        }
        assert!(!prepared(&["--profile", &hosted, "/bin/true"]));
        // The command line's network is the one the launch has.
        assert!(prepared(&[
            "--profile",
            &hosted,
            "--isolate-net",
            "/bin/true"
        ]));
        // A table that holds no rule bounds nothing on any network.
        assert!(prepared(&[
            "--profile",
            &unruled,
            "--share-net",
            "/bin/true"
        ]));
    }
}
