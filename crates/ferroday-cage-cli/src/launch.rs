//! A launch from the command line: the sandbox or restriction the flags
//! build, its standard streams, a terminal or a session to serve, the
//! network stack beside it, and the wait for its end.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use ferroday_cage::provision::Provisioned;
use ferroday_cage::relay::{Escalation, Signals};
use ferroday_cage::{
    Cage, CageBuilder, Error, ErrorChain, NetStack, NetStackBuilder, NetStackError, NetStackHandle,
    Network, Overlay, Pending, ResolvedCgroup, ResolvedInputs, Restriction, RestrictionBuilder,
    Running, Stdio,
};

use crate::args::{CapsChoice, Joining, Options, compose_seccomp};
use crate::events::{EndReason, Event};
use crate::exit::{
    Diagnostic, Ended, Failure, conclude, fail, finish, settle, settled_code, usage_error,
};
use crate::profile::{NETSTACK_TABLE, Profile, ProfileFormat, load_profile};
use crate::provisioning::{provision, provisioner};
use crate::{forward, netstack, output, seccomp, session, streams, terminal};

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
/// `fcage`.
///
/// A restricted profile is not among what answers: the caller passes `None`
/// for it. How long the command it confines may outlive `fcage` is the
/// caller's to decide, and a `timeout 60 fcage --restricted-profile` would
/// otherwise bound nothing.
fn stop_with_caller(flag: Option<bool>, profile: Option<bool>) -> bool {
    flag.or(profile).unwrap_or(true)
}

/// Provisions the root filesystem where the run asks for one, then builds and
/// runs the sandbox, mapping the outcome onto the exit status.
///
/// What `fcage` can refuse a launch for without its root filesystem is settled
/// before a provisioner runs: the provisioner's own configuration, the
/// profile and its agreement with the flags, the network stack's
/// configuration, the standard streams, and the command. A mistake in any of
/// them is then reported at once rather than after a bootstrap that took
/// minutes, and a refused run provisions nothing. The rest of the sandbox's
/// configuration is checked when the sandbox is built, over the root the
/// provisioner published.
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
    if options.command_line.is_empty() && options.profile.is_none() && options.serve.is_none() {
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
        let around = Around {
            terminal: launch.terminal,
            timeout: launch.timeout,
            kill_after: launch.kill_after,
            relayed: launch.streams.as_ref().map(streams::Judged::relayed),
            forwards: &launch.forwards,
            stack: launch.stack_settings.as_ref(),
        };
        let added = around.table();
        return print_resolved_inputs(launch.builder, added, json);
    }
    // A session's socket is placed before anything is provisioned or started,
    // so a path it refuses costs nothing, and the input that ends it is
    // opened first, so a path that cannot be read leaves no socket behind.
    let session = match serve {
        Some(path) => match Serving::place(&path, until_closed.as_deref()) {
            Ok(serving) => Some(serving),
            Err(code) => return code,
        },
        None => None,
    };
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
        fail(format_args!(
            "opening {} for the run's events{unread}: {}",
            path.display(),
            ErrorChain::new(&error)
        ))
    })
}

/// What `--serve` places before the sandbox starts: the socket, and the input
/// whose end ends the session, where `--serve-until-closed` names one.
struct Serving {
    socket: session::Socket,
    until_closed: Option<std::fs::File>,
}

impl Serving {
    /// Opens `until_closed` and binds the socket at `path`, refusing what
    /// either refuses with [`FAILED`].
    ///
    /// [`FAILED`]: crate::exit::FAILED
    fn place(path: &Path, until_closed: Option<&Path>) -> Result<Serving, ExitCode> {
        let until_closed = until_closed
            .map(|input| {
                session::open_until_closed(input).map_err(|error| {
                    fail(format_args!(
                        "opening {} for --serve-until-closed: {}",
                        input.display(),
                        ErrorChain::new(&error)
                    ))
                })
            })
            .transpose()?;
        let socket = session::Socket::bind(path).map_err(|fault| fail(Diagnostic(fault)))?;
        Ok(Serving {
            socket,
            until_closed,
        })
    }
}

/// A sandbox launch composed and checked, waiting only for its root
/// filesystem.
struct Launch {
    builder: CageBuilder,
    /// The native network stack, for a `--netstack` run.
    stack: Option<NetStack>,
    /// The settings that stack was built from, which `--print-resolved`
    /// prints.
    stack_settings: Option<NetStackBuilder>,
    /// Which of the stack's reports the run writes, where it writes any.
    shown: Option<netstack::Shown>,
    /// The standard streams the launch hands over, judged, or `None` where a
    /// pseudoterminal of the sandbox's own replaces all three.
    streams: Option<streams::Judged>,
    terminal: bool,
    timeout: Option<Duration>,
    kill_after: Duration,
    publications: Vec<(SocketAddr, u16)>,
    /// The `--forward-loopback` listeners and their targets.
    forwards: Vec<(SocketAddr, forward::Target)>,
}

impl Launch {
    /// Composes the launch `options` describe, and refuses whatever the launch
    /// would refuse that does not need the root filesystem to exist.
    ///
    /// The builder only records settings, so composing it before the root is
    /// provisioned changes nothing it does. What is checked here is what would
    /// otherwise surface after a bootstrap: the stack's configuration, the
    /// profile, the profile against the flags, the standard streams, and the
    /// command.
    fn prepare(options: Options) -> Result<Launch, ExitCode> {
        let Profile {
            mut builder,
            stack: profile_stack,
            format: profile_format,
        } = match &options.profile {
            Some(path) => load_profile(path, options.profile_restricted).map_err(fail)?,
            None => Profile {
                builder: Cage::builder(),
                stack: None,
                format: ProfileFormat::Toml,
            },
        };

        // The stack is built before the sandbox is, so a configuration it
        // refuses -- a prefix outside its range, an MTU below the floor IPv6
        // raises, an interface name the kernel would not take, both protocols
        // turned off -- is reported without a sandbox having been created and
        // torn down for it. Building it starts nothing: the pump thread is
        // `attach`'s, and the relay's signal mask has to be in place before it
        // exists. What the run writes of its reports, and which ports the
        // kernel chose, are read from the stack's settings first.
        let mut ruled = false;
        let mut publications = Vec::new();
        let mut stack_settings = None;
        let stack = if options.netstack {
            let composed = netstack_builder(&options, profile_stack.unwrap_or_default());
            ruled = !composed.get_allow().is_empty() || !composed.get_deny().is_empty();
            publications = composed.get_publications().collect();
            stack_settings = Some(composed.clone());
            Some(composed.build().map_err(fail)?)
        } else {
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
        // What the profile asked for, read before any flag is applied over it.
        let profile_sets_term = builder.get_envs().any(|(name, _)| name == "TERM");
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
        // A command on the command line replaces a profile's as a unit, never
        // mixed with the profile's arguments.
        let mut command_line = options.command_line.into_iter();
        if let Some(command) = command_line.next() {
            builder = builder
                .clear_args()
                .command(PathBuf::from(command))
                .args(command_line);
        }
        if let Some(base) = options.base_env {
            builder = builder.base_env(base);
        }
        // Since `envs` appends (last-wins), adding the host TERM
        // unconditionally would override the profile's, so it is added only
        // when neither the profile nor --setenv sets TERM.
        let mut env = options.setenv;
        let setenv_sets_term = env.iter().any(|(key, _)| key.to_str() == Some("TERM"));
        if let Some(term) = passed_term(
            builder.get_base_env(),
            profile_sets_term || setenv_sets_term,
            std::env::var_os("TERM"),
        ) {
            env.push((OsString::from("TERM"), term));
        }
        builder = builder.envs(env);
        // One sequence, so a `--raw-mount` written between two `--bind` flags
        // is applied between them.
        builder = builder.mounts(options.mounts);
        for (resource, soft, hard) in options.rlimits {
            builder = builder.rlimit(resource, soft, hard);
        }
        if let Some(parent) = options.cgroup_parent {
            builder = builder.cgroup_parent(parent);
        }
        for limit in options.cgroup_limits {
            builder = builder.cgroup_limit(limit);
        }
        if let Some(required) = options.cgroup_required {
            builder = builder.cgroup_required(required);
        }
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
        if let Some(hostname) = options.hostname {
            builder = builder.hostname(hostname);
        }
        if let Some(chdir) = options.chdir {
            builder = builder.current_dir(chdir);
        }
        if let Some(stdin) = options.stdin {
            builder = builder.stdin(stdin);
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
        if let Some(bind) = options.resolv_conf {
            builder = builder.resolv_conf(bind);
        }
        if !options.nameservers.is_empty() {
            builder = builder.nameservers(options.nameservers.iter().copied());
        }
        if let Some(managed) = options.managed_mounts {
            builder = builder.managed_mounts(managed);
        }
        let stated = builder
            .get_stop_with_caller()
            .filter(|_| !options.profile_restricted);
        builder = builder.stop_with_caller(stop_with_caller(options.stop_with_caller, stated));
        for (path, access) in options.landlock {
            builder = builder.landlock_fs(access, path);
        }
        for (port, access) in options.landlock_net {
            builder = builder.landlock_net(access, port);
        }
        if let Some(scopes) = options.landlock_scope {
            builder = builder.landlock_scope(scopes);
        }
        if let Some(restrict) = options.landlock_resolve_unix {
            builder = builder.landlock_resolve_unix(restrict);
        }
        if let Some(policy) = seccomp {
            builder = builder.seccomp(policy);
        }
        if let Some(reports) = options.seccomp_reports {
            builder = builder.seccomp_reports(reports);
        }
        match options.caps {
            Some(CapsChoice::DropAll) => builder = builder.drop_all_capabilities(),
            Some(CapsChoice::Keep(caps)) => builder = builder.keep_capabilities(caps),
            None => {}
        }

        if let Some(stack) = &stack {
            builder = name_the_stacks_nameserver(builder, stack);
        }

        settle_command(&builder).map_err(|error| Failure::Cage(error).report())?;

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
            Some(judge_streams(&builder, &CAGE_STREAMS, options.terminal)?)
        };

        Ok(Launch {
            builder,
            stack,
            stack_settings,
            shown: netstack::Shown::of(options.netstack_log, ruled),
            streams,
            terminal: options.terminal,
            timeout: options.timeout,
            kill_after: options.kill_after,
            publications,
            forwards: options.forwards,
        })
    }

    /// Starts the launch's stream relays, builds the sandbox, and runs it.
    fn run(self) -> ExitCode {
        let Launch {
            builder,
            stack,
            stack_settings: _,
            shown,
            streams,
            terminal,
            timeout,
            kill_after,
            publications,
            forwards,
        } = self;
        let Some(judged) = streams else {
            return run_on_a_terminal(builder, timeout, kill_after);
        };
        let (builder, relay) = match route_streams(builder, judged, &CAGE_STREAMS) {
            Ok(routed) => routed,
            Err(code) => return code,
        };
        if stack.is_some() || !forwards.is_empty() {
            return run_pending(
                builder,
                stack,
                shown,
                &publications,
                forwards,
                terminal,
                timeout,
                kill_after,
                relay,
            );
        }
        let outcome = start(builder, Cage::spawn).and_then(|running| {
            Ok(supervise(running, |running| {
                wait_with_deadline(running, timeout, kill_after)
            })?)
        });
        finish(relay, outcome)
    }

    /// Starts the sandbox with no command, attaches what a launch attaches,
    /// and serves further commands in it on the socket `serving` placed until
    /// the session ends: `--serve`.
    ///
    /// Says `serving` once the socket listens, which is the session's
    /// readiness, and `ended` last, once the sandbox has ended and the socket
    /// is gone. A session that ended as asked exits 0, and one whose sandbox
    /// ended on its own exits as its init did.
    fn serve(self, serving: Serving) -> ExitCode {
        let Launch {
            builder,
            stack,
            shown,
            kill_after,
            publications,
            forwards,
            ..
        } = self;
        let Serving {
            mut socket,
            until_closed,
        } = serving;
        // Blocked before any thread of the run's exists, so each inherits the
        // mask and a signal that ends the session reaches the session's poll
        // rather than ending `fcage` with the socket left behind.
        let signals = match Signals::install() {
            Ok(signals) => signals,
            Err(error) => return fail(error),
        };
        let path_lookup = builder.get_path_lookup();
        let pending = match start(builder, Cage::start_pending) {
            Ok(pending) => pending,
            Err(failure) => return failure.report(),
        };
        let handle = match stack.map(|stack| stack.attach(&pending)).transpose() {
            Ok(handle) => handle,
            Err(error) => return fail(error),
        };
        let mut beside = Beside {
            handle,
            ..Beside::default()
        };
        // The session's own reports, a refused connection among them, go
        // through the run's reports thread as the forwards' do, so the session
        // never waits on their reader.
        let reporter = beside
            .start_forwards_and_reports(&pending, forwards, shown)
            .and_then(|()| beside.reporter());
        let reporter = match reporter {
            Ok(reporter) => reporter,
            Err(failure) => {
                drop(pending);
                let _ = beside.stop();
                return failure.report();
            }
        };
        let published = beside
            .handle
            .as_ref()
            .map_or_else(Vec::new, |handle| handle.published().to_vec());
        for ((requested, guest_port), bound) in publications.iter().zip(published) {
            if output::say_event(&Event::published(*guest_port, bound, requested.port() == 0))
                .is_err()
            {
                drop(pending);
                let _ = beside.stop();
                return Failure::ReaderGone.report();
            }
        }
        let mut sandbox = match pending.proceed() {
            Ok(sandbox) => sandbox,
            Err(error) => {
                let _ = beside.stop();
                return Failure::from(error).report();
            }
        };
        let listener = match socket.listen() {
            Ok(listener) => listener,
            Err(error) => {
                let _ = sandbox.kill();
                let _ = sandbox.wait();
                let _ = beside.stop();
                return fail(format_args!(
                    "listening on {}: {}",
                    socket.path().display(),
                    ErrorChain::new(&error)
                ));
            }
        };
        // Said once the socket listens: a program waiting for this connects
        // and is served. A reader that has gone is told nothing more, so the
        // session ends before it serves anyone.
        if output::say_event(&Event::serving(socket.path(), sandbox.pid())).is_err() {
            drop(listener);
            let _ = sandbox.kill();
            let _ = sandbox.wait();
            let _ = beside.stop();
            return Failure::ReaderGone.report();
        }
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
        if let Err(error) = stopped {
            output::report(format_args!(
                "fcage: the network stack did not stop cleanly: {}",
                ErrorChain::new(&error)
            ));
        }
        match outcome {
            Ok(reason) => {
                let code = match reason {
                    EndReason::SandboxEnded(status) => status.shell_code(),
                    EndReason::Stop | EndReason::Signal(_) | EndReason::Closed => 0,
                };
                output::report_event(&Event::ended(reason, code));
                ExitCode::from(code)
            }
            Err(fault) => fail(Diagnostic(fault)),
        }
    }
}

/// A launch builder as [`start`] drives one: [`CageBuilder`] or
/// [`RestrictionBuilder`], built, and asked what the build records.
trait Launcher {
    /// What the builder builds: a [`Cage`] or a [`Restriction`].
    type Built;

    /// Builds the launch.
    fn build(self) -> Result<Self::Built, Error>;

    /// What the build resolved its inputs to.
    fn resolved_inputs(built: &Self::Built) -> ResolvedInputs;
}

impl Launcher for CageBuilder {
    type Built = Cage;

    fn build(self) -> Result<Cage, Error> {
        CageBuilder::build(self)
    }

    fn resolved_inputs(built: &Cage) -> ResolvedInputs {
        built.resolved_inputs()
    }
}

impl Launcher for RestrictionBuilder {
    type Built = Restriction;

    fn build(self) -> Result<Restriction, Error> {
        RestrictionBuilder::build(self)
    }

    fn resolved_inputs(built: &Restriction) -> ResolvedInputs {
        built.resolved_inputs()
    }
}

/// Builds a launch and prints the inputs it resolves to, as TOML, without
/// starting it: `--print-resolved`.
///
/// With `json`, the same document is printed as JSON: the inputs' tables are
/// rendered through TOML's, so its keys are the TOML document's, and `around`
/// is its `fcage` member.
fn print_resolved_inputs<B: Launcher>(builder: B, around: toml::Table, json: bool) -> ExitCode {
    let built = match builder.build() {
        Ok(built) => built,
        Err(error) => return fail(error),
    };
    if json {
        let mut document = match toml::Table::try_from(B::resolved_inputs(&built)) {
            Ok(document) => document,
            Err(err) => return fail(format!("cannot render the resolved inputs: {err}")),
        };
        document.insert("fcage".to_string(), around.into());
        return output::print_json("the resolved inputs", &document);
    }
    let mut fcage = toml::Table::new();
    fcage.insert("fcage".to_string(), around.into());
    let rendered = toml::to_string(&B::resolved_inputs(&built))
        .and_then(|inputs| Ok(format!("{inputs}\n{}", toml::to_string(&fcage)?)));
    let text = match rendered {
        Ok(text) => text,
        Err(err) => return fail(format!("cannot render the resolved inputs: {err}")),
    };
    output::print_stdout("the resolved inputs", |out| out.write_all(text.as_bytes()))
}

/// What `fcage` adds around the sandbox or the restriction a run builds,
/// which the library's resolved inputs cannot record: `--print-resolved`
/// prints it as an `[fcage]` table after them.
struct Around<'a> {
    terminal: bool,
    timeout: Option<Duration>,
    kill_after: Duration,
    /// The standard streams relayed through a pipe of `fcage`'s, where they
    /// were judged: a terminal of the sandbox's own replaces all three.
    relayed: Option<Vec<&'static str>>,
    forwards: &'a [(SocketAddr, forward::Target)],
    /// The network stack's settings, in a profile's `[netstack]` format.
    stack: Option<&'a NetStackBuilder>,
}

impl Around<'_> {
    /// The `[fcage]` table: the terminal, the timeout and the grace before
    /// the kill, the relayed streams, each forward's listener and target, and
    /// the network stack's settings as a table of their own, its rules and
    /// publications among them.
    fn table(&self) -> toml::Table {
        let mut table = toml::Table::new();
        table.insert("terminal".to_string(), self.terminal.into());
        if let Some(timeout) = self.timeout {
            table.insert("timeout".to_string(), timeout.as_secs_f64().into());
            table.insert(
                "kill-after".to_string(),
                self.kill_after.as_secs_f64().into(),
            );
        }
        if let Some(relayed) = &self.relayed {
            let relayed: toml::value::Array = relayed.iter().map(|&name| name.into()).collect();
            table.insert("relayed".to_string(), relayed.into());
        }
        let forwards: toml::value::Array = self
            .forwards
            .iter()
            .map(|(listen, target)| {
                let mut forward = toml::Table::new();
                forward.insert("listen".to_string(), listen.to_string().into());
                forward.insert("target".to_string(), target.to_string().into());
                forward.into()
            })
            .collect();
        table.insert("forwards".to_string(), forwards.into());
        if let Some(stack) = self.stack
            && let Ok(toml::Value::Table(stack)) = toml::Value::try_from(stack)
        {
            table.insert(NETSTACK_TABLE.to_string(), stack.into());
        }
        table
    }
}

/// Builds a launch, says on standard error what the build leaves unapplied,
/// and starts it with `spawn`.
///
/// Every launch `fcage` makes passes through here, whichever builder it is and
/// however it starts: plain, on a terminal, or held at the pending seam. What a
/// build records as unapplied is therefore said on every path, rather than on
/// the paths that remember to say it. A reader of the notice that has gone
/// stops the launch before anything is started.
fn start<B: Launcher, T>(
    builder: B,
    spawn: impl FnOnce(&B::Built) -> Result<T, Error>,
) -> Result<T, Failure> {
    let built = builder.build()?;
    say_unapplied_cgroup(&B::resolved_inputs(&built))
        .map_err(|output::ReaderGone| Failure::ReaderGone)?;
    Ok(spawn(&built)?)
}

/// Refuses the command `builder` would run where its build would, without the
/// root filesystem the build needs.
///
/// The command's rule is the library's: an absolute path, or a bare name that
/// path lookup finds a `PATH` entry to search. It asks nothing of the root, and
/// a build checks it before it reads one, so a launch of this command alone over
/// an empty root, under the same environment and lookup, is refused for it
/// exactly where the real build would be. An empty root creates nothing on the
/// host, so building one has no effect outside this process.
fn settle_command(builder: &CageBuilder) -> Result<(), Error> {
    let Some(command) = builder.get_command() else {
        // No command at all is the build's own refusal, which it makes the same
        // way here.
        return Cage::builder().empty_rootfs().build().map(drop);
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

/// A launch builder's three standard-stream settings, in stream order: the
/// getter that reads each and the setter that replaces it.
///
/// [`CageBuilder`] and [`RestrictionBuilder`] spell the three alike, so one
/// wiring serves both.
struct StreamSettings<B> {
    /// Each stream's disposition as the builder holds it.
    get: [fn(&B) -> &Stdio; 3],
    /// Each stream's setter.
    set: [fn(B, Stdio) -> B; 3],
}

/// [`CageBuilder`]'s three standard-stream settings.
const CAGE_STREAMS: StreamSettings<CageBuilder> = StreamSettings {
    get: [
        CageBuilder::get_stdin,
        CageBuilder::get_stdout,
        CageBuilder::get_stderr,
    ],
    set: [CageBuilder::stdin, CageBuilder::stdout, CageBuilder::stderr],
};

/// [`RestrictionBuilder`]'s three standard-stream settings.
const RESTRICTION_STREAMS: StreamSettings<RestrictionBuilder> = StreamSettings {
    get: [
        RestrictionBuilder::get_stdin,
        RestrictionBuilder::get_stdout,
        RestrictionBuilder::get_stderr,
    ],
    set: [
        RestrictionBuilder::stdin,
        RestrictionBuilder::stdout,
        RestrictionBuilder::stderr,
    ],
};

/// Judges `fcage`'s standard streams for a launch, starting nothing.
///
/// A stream the builder leaves inherited is handed over as `fcage` holds it,
/// unless `terminal` says a pseudoterminal replaces all three. The builder is
/// asked rather than the flags, so a profile's stream settings count exactly as
/// `--stdin` does. A refused stream is reported here and ends the run with
/// [`FAILED`] before anything is provisioned or launched.
///
/// [`FAILED`]: crate::exit::FAILED
fn judge_streams<B>(
    builder: &B,
    streams: &StreamSettings<B>,
    terminal: bool,
) -> Result<streams::Judged, ExitCode> {
    let inherited = if terminal {
        [false; 3]
    } else {
        streams
            .get
            .map(|get| matches!(get(builder), Stdio::Inherit))
    };
    streams::Judged::streams(inherited).map_err(fail)
}

/// Starts the relays a judgement calls for, and routes each relayed stream of
/// `builder` through its relay. A relay that cannot start is reported here and
/// ends the run with [`FAILED`] before anything is launched.
///
/// [`FAILED`]: crate::exit::FAILED
fn route_streams<B>(
    builder: B,
    judged: streams::Judged,
    streams: &StreamSettings<B>,
) -> Result<(B, streams::StreamRelay), ExitCode> {
    let mut relay = judged.start().map_err(fail)?;
    let mut builder = builder;
    for (replacement, set) in relay.take_replacements().into_iter().zip(streams.set) {
        if let Some(fd) = replacement {
            builder = set(builder, Stdio::from_fd(fd));
        }
    }
    Ok((builder, relay))
}

/// Runs a sandbox on a pseudoterminal of its own and relays the caller's
/// terminal to it.
///
/// The signals the relay reads are blocked first, before anything else the run
/// may start, so no thread of this process is left able to take one; raw mode is
/// entered last, inside the relay, so every failure up to that point leaves the
/// caller's terminal untouched.
fn run_on_a_terminal(
    builder: CageBuilder,
    timeout: Option<Duration>,
    kill_after: Duration,
) -> ExitCode {
    let signals = match terminal::HeldSignals::install() {
        Ok(signals) => signals,
        Err(error) => return conclude(Err(error.into())),
    };
    let launched = start(builder, |cage| {
        cage.spawn_terminal(&terminal::terminal_for_caller())
    });
    let (running, pty) = match launched {
        Ok(launched) => launched,
        Err(failure) => return conclude(Err(failure)),
    };
    conclude(
        supervise(running, |running| {
            terminal::relay(running, pty, signals, timeout, kill_after)
        })
        .map_err(Failure::from),
    )
}

/// Composes the native network stack a `--netstack` run attaches: the
/// `--netstack-*` flags over `base`, the stack a profile's `[netstack]` table
/// configures or the library's defaults.
///
/// As every flag composes with a profile, the rules, the loopback ports and the
/// publications extend the table's lists, and each other flag replaces the
/// setting it names.
fn netstack_builder(options: &Options, base: NetStackBuilder) -> NetStackBuilder {
    let mut stack = base;
    if let Some(enabled) = options.netstack_ipv4 {
        stack = stack.ipv4(enabled);
    }
    if let Some(enabled) = options.netstack_ipv6 {
        stack = stack.ipv6(enabled);
    }
    if let Some(enabled) = options.netstack_host_loopback {
        stack = stack.host_loopback(enabled);
    }
    if let Some(enabled) = options.netstack_nameserver {
        stack = stack.nameserver(enabled);
    }
    if let Some(upstream) = options.netstack_upstream {
        stack = stack.upstream(upstream);
    }
    for port in &options.netstack_host_ports {
        stack = stack.host_loopback_port(*port);
    }
    for (host, guest_port) in &options.netstack_publish {
        stack = stack.publish(*host, *guest_port);
    }
    for rule in &options.netstack_allow {
        stack = stack.allow(rule.clone());
    }
    for rule in &options.netstack_deny {
        stack = stack.deny(rule.clone());
    }
    if let Some((network, prefix_len)) = options.netstack_cidr {
        stack = stack.ipv4_cidr(network, prefix_len);
    }
    if let Some((network, prefix_len)) = options.netstack_cidr6 {
        stack = stack.ipv6_cidr(network, prefix_len);
    }
    if let Some(name) = &options.netstack_interface {
        stack = stack.interface(name);
    }
    if let Some(mtu) = options.netstack_mtu {
        stack = stack.mtu(mtu);
    }
    stack
}

/// Builds and runs a sandbox held at the pending seam: build, hold the command,
/// attach the native network stack and make the `--forward-loopback`
/// listeners, then release it, so the network and the listeners are up before
/// the command's first instruction.
///
/// `shown` is which of the stack's reports the run writes, where it writes any.
#[expect(
    clippy::too_many_arguments,
    reason = "the parts of one launch, each a field of `Launch`, which hands them over whole"
)]
fn run_pending(
    builder: CageBuilder,
    stack: Option<NetStack>,
    shown: Option<netstack::Shown>,
    publications: &[(SocketAddr, u16)],
    forwards: Vec<(SocketAddr, forward::Target)>,
    terminal: bool,
    timeout: Option<Duration>,
    kill_after: Duration,
    relay: streams::StreamRelay,
) -> ExitCode {
    // Blocked before the stack's own thread and the forwards' exist, so those
    // threads inherit the mask and no process-directed signal can be delivered
    // behind the relay's back. Nothing is allocated for a run without a
    // terminal.
    let signals = if terminal {
        match terminal::HeldSignals::install() {
            Ok(signals) => Some(signals),
            Err(error) => return finish(relay, Err(error.into())),
        }
    } else {
        None
    };
    // Hold the command at the gate, attach the stack to the sandbox's
    // namespace and make the listeners on its loopback, then release the
    // command. A failure drops the pending launch, which tears the sandbox
    // down.
    //
    // With a terminal, the primary comes back here rather than out of
    // `proceed`: the sandbox allocates the pseudoterminal and sends its primary
    // before the command reaches the gate, so the stack is attached with the
    // primary already in hand.
    let held = start(builder, |cage| {
        if terminal {
            cage.spawn_pending_terminal(&terminal::terminal_for_caller())
                .map(|(pending, pty)| (pending, Some(pty)))
        } else {
            cage.spawn_pending().map(|pending| (pending, None))
        }
    });
    let (pending, pty) = match held {
        Ok(held) => held,
        Err(failure) => return finish(relay, Err(failure)),
    };
    let handle = match stack.map(|stack| stack.attach(&pending)).transpose() {
        Ok(handle) => handle,
        Err(error) => return finish(relay, Err(Failure::Fcage(error.into()))),
    };
    let mut beside = Beside {
        handle,
        ..Beside::default()
    };
    if let Err(failure) = beside.start_forwards_and_reports(&pending, forwards, shown) {
        drop(pending);
        let _ = beside.stop();
        return finish(relay, Err(failure));
    }
    // A publication that left the port to the kernel is useless until the
    // caller knows which one it got, so standard error says that one; an event
    // stream says every one. Said before the command is released, and before a
    // terminal session takes the caller's terminal into raw mode. A reader
    // that has gone is told nothing, so the command is not released: dropping
    // the pending launch tears the sandbox down, and the stack stops with it.
    let published = beside
        .handle
        .as_ref()
        .map_or_else(Vec::new, |handle| handle.published().to_vec());
    for ((requested, guest_port), bound) in publications.iter().zip(published) {
        if output::say_event(&Event::published(*guest_port, bound, requested.port() == 0)).is_err()
        {
            drop(pending);
            // A stack that does not stop cleanly has nowhere left to say so.
            let _ = beside.stop();
            return finish(relay, Err(Failure::ReaderGone));
        }
    }
    let running = match pending.proceed() {
        Ok(running) => running,
        Err(error) => {
            let _ = beside.stop();
            return finish(relay, Err(error.into()));
        }
    };

    // The relay when a terminal was allocated, the plain wait otherwise. Both
    // return the same outcome; only the driving differs.
    let outcome = supervise(running, |running| match (pty, signals) {
        (Some(pty), Some(signals)) => {
            terminal::relay(running, pty, signals, timeout, kill_after).map_err(Failure::from)
        }
        _ => wait_with_deadline(running, timeout, kill_after).map_err(Failure::from),
    });
    let stopped = beside.stop();
    let undelivered = settle(relay);
    // Printed after the stream relays have delivered the command's output, so
    // it lands after that output, and after the terminal relay has restored the
    // caller's terminal, so it is not stair-stepped.
    if let Err(error) = stopped {
        output::report(format_args!(
            "fcage: the network stack did not stop cleanly: {}",
            ErrorChain::new(&error)
        ));
    }
    settled_code(outcome, &undelivered)
}

/// What a run held at the pending seam starts beside the sandbox: the native
/// network stack, the forwards, and the threads that write their reports.
#[derive(Default)]
struct Beside {
    /// The attached stack.
    handle: Option<NetStackHandle>,
    /// The `--forward-loopback` forwards.
    forwards: Option<forward::Forwards>,
    /// The thread handing on the stack's reports, where the run writes any.
    stack_reports: Option<netstack::StackReports>,
    /// The thread every report of the run's goes through to standard error,
    /// where the run writes any.
    reports: Option<output::Reports>,
}

impl Beside {
    /// Starts the forwards `wanted` names and the reporting the run asks for:
    /// the stack's reports `shown` selects, and the thread both write through.
    ///
    /// A failure is the run's, and leaves what had started for
    /// [`stop`](Self::stop).
    fn start_forwards_and_reports(
        &mut self,
        pending: &Pending<'_>,
        wanted: Vec<(SocketAddr, forward::Target)>,
        shown: Option<netstack::Shown>,
    ) -> Result<(), Failure> {
        let shown = shown.filter(|_| self.handle.is_some());
        if wanted.is_empty() && shown.is_none() {
            return Ok(());
        }
        let reporter = self.reporter()?;
        if let (Some(shown), Some(handle)) = (shown, self.handle.as_mut()) {
            let taken = handle
                .take_reports()
                .expect("a handle just attached still holds its reports");
            let started =
                netstack::StackReports::start(taken, shown, reporter.clone()).map_err(|err| {
                    Failure::Fcage(
                        format!(
                            "starting the thread that writes the network stack's reports: {}",
                            ErrorChain::new(&err)
                        )
                        .into(),
                    )
                })?;
            self.stack_reports = Some(started);
        }
        if !wanted.is_empty() {
            self.forwards = Some(forward::Forwards::start(pending, wanted, &reporter)?);
        }
        Ok(())
    }

    /// A reporter writing through the run's reports thread, which this starts
    /// where nothing has yet.
    fn reporter(&mut self) -> Result<output::Reporter, Failure> {
        if let Some(reports) = &self.reports {
            return Ok(reports.reporter());
        }
        let reports = output::Reports::start().map_err(|err| {
            Failure::Fcage(
                format!(
                    "starting the thread that writes the run's reports: {}",
                    ErrorChain::new(&err)
                )
                .into(),
            )
        })?;
        Ok(self.reports.insert(reports).reporter())
    }

    /// Stops what started, once the sandbox is gone or was never released: the
    /// forwards first, since nothing reaches their listeners without the
    /// sandbox, then the stack, and then the reports, once every report of
    /// both is written. So `fcage`'s own last lines follow them.
    ///
    /// A stack that does not stop cleanly is returned rather than reported: it
    /// loses no data, so it is a warning rather than the run's outcome, for the
    /// caller to print once the stream relays have delivered the command's
    /// output.
    fn stop(self) -> Result<(), NetStackError> {
        if let Some(forwards) = self.forwards {
            forwards.stop();
        }
        let stopped = self.handle.map(NetStackHandle::stop).transpose();
        if let Some(stack_reports) = self.stack_reports {
            stack_reports.finish();
        }
        if let Some(reports) = self.reports {
            reports.finish();
        }
        stopped.map(|_| ())
    }
}

/// Names the native stack's nameserver in the sandbox's `resolv.conf`, so the
/// sandbox resolves through the stack.
///
/// Nothing is named where the run opts out of the managed `resolv.conf`, names
/// nameservers of its own, or mounts something of its own at the file.
/// `--no-managed-mounts` opts out as surely as `--no-resolv-conf` does: its
/// promise is that the sandbox carries exactly the mounts the command line
/// names, and this would be one it does not. The builder is asked rather than
/// the flags, so a profile setting either toggle, or naming nameservers,
/// governs this as the matching flag does; all of them are applied first. A
/// stack whose nameserver is off names none, and the sandbox keeps the
/// `resolv.conf` its root ships.
fn name_the_stacks_nameserver(builder: CageBuilder, stack: &NetStack) -> CageBuilder {
    if builder.get_nameservers().is_empty() && builder.get_resolv_conf() {
        builder.nameservers(stack.nameservers())
    } else {
        builder
    }
}

/// The port a `resolv.conf` nameserver is queried on: `resolv.conf` names no
/// port, and the resolver always asks 53.
pub(crate) const DNS_PORT: u16 = 53;

/// Builds and runs a restriction — the --restrict mode — mapping the outcome
/// onto the exit status exactly as the sandbox path does.
fn run_restricted(mut options: Options) -> ExitCode {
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
    let mut command_line = std::mem::take(&mut options.command_line).into_iter();
    if let Some(command) = command_line.next() {
        builder = builder.command(PathBuf::from(command)).args(command_line);
    }
    if let Some(base) = options.base_env {
        builder = builder.base_env(base);
    }
    // Set first, so a --setenv TERM overrides it. A launch appends it instead,
    // and only where nothing names TERM, since a profile's TERM is in its
    // builder before any flag. A restriction takes no profile, so the order
    // alone settles it, and the composed environment is the same either way.
    let mut env = std::mem::take(&mut options.setenv);
    if let Some(term) = passed_term(builder.get_base_env(), false, std::env::var_os("TERM")) {
        env.insert(0, (OsString::from("TERM"), term));
    }
    builder = builder.envs(env);
    if let Some(chdir) = options.chdir.take() {
        builder = builder.current_dir(chdir);
    }
    if let Some(stdin) = options.stdin.take() {
        builder = builder.stdin(stdin);
    }
    for (resource, soft, hard) in std::mem::take(&mut options.rlimits) {
        builder = builder.rlimit(resource, soft, hard);
    }
    if let Some(parent) = options.cgroup_parent.take() {
        builder = builder.cgroup_parent(parent);
    }
    for limit in std::mem::take(&mut options.cgroup_limits) {
        builder = builder.cgroup_limit(limit);
    }
    if let Some(required) = options.cgroup_required {
        builder = builder.cgroup_required(required);
    }
    builder = builder.stop_with_caller(stop_with_caller(options.stop_with_caller, None));
    for (path, access) in std::mem::take(&mut options.landlock) {
        builder = builder.landlock_fs(access, path);
    }
    for (port, access) in std::mem::take(&mut options.landlock_net) {
        builder = builder.landlock_net(access, port);
    }
    if let Some(scopes) = options.landlock_scope.take() {
        builder = builder.landlock_scope(scopes);
    }
    if let Some(restrict) = options.landlock_resolve_unix {
        builder = builder.landlock_resolve_unix(restrict);
    }
    if let Some(policy) = seccomp {
        builder = builder.seccomp(policy);
    }
    if let Some(reports) = options.seccomp_reports {
        builder = builder.seccomp_reports(reports);
    }
    Ok(builder)
}

/// Says on standard error that the cgroup limits are not applied, where the
/// launch runs without them: they are not required, and no parent is named to
/// apply them beneath.
///
/// The record a build resolves to reports the limits as unapplied; this is
/// where a reader of `fcage`'s output learns it. [`start`] says it for every
/// launch.
fn say_unapplied_cgroup(inputs: &ResolvedInputs) -> Result<(), output::ReaderGone> {
    match &inputs.cgroup {
        Some(ResolvedCgroup::NotApplied { .. }) => output::say(format_args!(
            "fcage: the cgroup limits are not applied: they are not required, and no \
             --cgroup-parent names a parent to apply them beneath"
        )),
        _ => Ok(()),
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
            fail(format_args!(
                "cannot withhold fcage's descriptors from a restricted command: {}",
                ErrorChain::new(&std::io::Error::from(errno)),
            ))
        },
    )
}

/// Waits a released command out through `wait`: says that it started, and
/// writes the seccomp filter's refusals while `wait` runs.
fn supervise<'obs, T>(running: Running<'obs>, wait: impl FnOnce(Running<'obs>) -> T) -> T {
    output::report_event(&Event::started(running.pid()));
    seccomp::writing_refusals(running, wait)
}

/// Waits a launch out under the optional deadline, escalating as
/// [`Escalation`] says. An [`Ended`] with no status means the deadline fired.
///
/// The blocking half of the two waits `fcage` has; the terminal relay drives
/// the same escalation from its poll loop.
fn wait_with_deadline(
    mut running: Running<'_>,
    timeout: Option<Duration>,
    kill_after: Duration,
) -> Result<Ended, Error> {
    let mut escalation = Escalation::new(timeout, kill_after);
    let status = loop {
        // No deadline left: either none was asked for, or the escalation has
        // run its course and only the outcome is outstanding.
        let Some(deadline) = escalation.deadline() else {
            break running.wait()?;
        };
        match running.wait_deadline(deadline)? {
            Some(status) => break status,
            None => escalation.expire(&mut running)?,
        }
    };
    Ok(Ended {
        status: escalation.outcome(status),
        usage: running.usage(),
    })
}

/// Helpers the unit tests of the launch, and of the flags that configure it,
/// share: the stack the `--netstack-*` flags compose.
#[cfg(test)]
pub(crate) mod fixture {
    use ferroday_cage::{NetStack, NetStackError};

    use super::netstack_builder;
    use crate::args::Options;

    /// The stack the `--netstack-*` flags in `options` compose with no
    /// profile beneath them.
    pub(crate) fn flags_stack(options: &Options) -> Result<NetStack, NetStackError> {
        netstack_builder(options, NetStack::builder()).build()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use ferroday_cage::{DestinationRule, SeccompRules};

    use super::fixture::flags_stack;
    use super::*;
    use crate::args::fixture::{
        is_flag, parse_error, parse_run, restriction_flags_given, rules_of, run_options, sysno,
    };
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
        let options = parse_run(&["--rootfs", "/srv/alpine", "/bin/true"]).expect("it parses");
        assert_eq!(options.stop_with_caller, None);
        assert!(stop_with_caller(options.stop_with_caller, None));
        let options = parse_run(&[
            "--rootfs",
            "/srv/alpine",
            "--no-stop-with-caller",
            "/bin/true",
        ])
        .expect("it parses");
        assert_eq!(options.stop_with_caller, Some(false));
        assert!(!stop_with_caller(options.stop_with_caller, None));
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
        let loaded = load_profile(&stated, false).expect("the profile loads");
        assert_eq!(loaded.builder.get_stop_with_caller(), Some(false));

        let silent = dir.join("silent.toml");
        std::fs::write(&silent, "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\n")
            .expect("the profile is written");
        let loaded = load_profile(&silent, false).expect("the profile loads");
        assert_eq!(loaded.builder.get_stop_with_caller(), None);
    }

    #[test]
    fn a_restricted_profile_cannot_untie_the_sandbox_from_fcage() {
        // How long the command a restricted profile confines may outlive fcage
        // is the caller's to decide: `timeout 60 fcage --restricted-profile`
        // must bound the command, whatever the profile states.
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-restricted-tie");
        let profile = dir.join("untied.toml");
        std::fs::write(
            &profile,
            "rootfs = \"/tmp\"\ncommand = \"/bin/true\"\nstop-with-caller = false\n",
        )
        .expect("the profile is written");
        let profile = profile.to_str().expect("a UTF-8 scratch path");
        let tie = |args: &[&str]| {
            Launch::prepare(*run_options(args))
                .unwrap_or_else(|_| panic!("{args:?} composes"))
                .builder
                .get_stop_with_caller()
        };
        assert_eq!(tie(&["--restricted-profile", profile]), Some(true));
        // The caller can untie it, and a trusted profile can.
        assert_eq!(
            tie(&["--restricted-profile", profile, "--no-stop-with-caller"]),
            Some(false)
        );
        assert_eq!(tie(&["--profile", profile]), Some(false));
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
        let loaded = load_profile(&profile, false).expect("the profile loads");
        let table = loaded.stack.expect("the profile configures a stack");
        assert_eq!(table.get_allow(), ["example.com:443".parse().unwrap()]);

        // The flags compose with the table as with the rest of a profile: the
        // lists extend it, the counterparts turn its toggles either way, and a
        // value replaces its value.
        let options = parse_run(&[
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
        ])
        .expect("a valid command line");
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
        let quiet = parse_run(&["--profile", "/p.toml", "--netstack", "/bin/true"])
            .expect("a valid command line");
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
        assert!(launch.stack.is_some());
        assert_eq!(launch.shown, Some(netstack::Shown::Refusals));
        assert_eq!(
            launch.publications,
            [("127.0.0.1:0".parse::<SocketAddr>().unwrap(), 80)]
        );
        // Without --netstack the table configures nothing that is attached.
        let launch = prepared(&["--profile", profile]);
        assert!(launch.stack.is_none());
        assert!(launch.publications.is_empty());
    }

    #[test]
    fn each_netstack_toggle_turns_a_profile_s_setting_either_way() {
        let compose = |base: NetStackBuilder, flags: &[&str]| {
            let line: Vec<&str> = ["--rootfs", "/r", "--netstack"]
                .iter()
                .chain(flags)
                .chain(&["/bin/true"])
                .copied()
                .collect();
            netstack_builder(&parse_run(&line).expect("a valid command line"), base)
        };
        let off = || {
            NetStack::builder()
                .ipv4(false)
                .ipv6(false)
                .nameserver(false)
        };
        let on = compose(
            off(),
            &[
                "--netstack-ipv4",
                "--netstack-ipv6",
                "--netstack-nameserver",
            ],
        );
        assert!(on.get_ipv4() && on.get_ipv6() && on.get_nameserver());
        let mapped = NetStack::builder().host_loopback(true);
        assert!(!compose(mapped, &["--netstack-no-host-loopback"]).get_host_loopback());
        // The last of a pair is the one that holds, as for every toggle.
        let last = compose(
            NetStack::builder(),
            &["--netstack-no-nameserver", "--netstack-nameserver"],
        );
        assert!(last.get_nameserver());
        let last = compose(
            NetStack::builder(),
            &["--netstack-ipv4", "--netstack-no-ipv4"],
        );
        assert!(!last.get_ipv4());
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
            let Err(error) = load_profile(&profile, false) else {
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
        let Err(error) = load_profile(&profile, false) else {
            panic!("an unknown stack setting loaded");
        };
        assert!(error.contains("in its \"netstack\" member"), "{error}");
        assert!(error.contains("gateway"), "{error}");
        std::fs::write(&profile, r#"{"rootfs": "/tmp", "netstack": {}}"#)
            .expect("the profile is written");
        let Err(error) = load_profile(&profile, true) else {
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
        assert!(launch.stack.is_some());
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
    fn every_netstack_setting_the_library_offers_has_a_flag_that_reaches_it() {
        // The stack the flags describe is composed by `netstack_builder`, so
        // reading its settings back is what proves a flag reaches the builder
        // rather than only reaching `Options`.
        let options = parse_run(&[
            "--rootfs",
            "/r",
            "--netstack",
            "--netstack-cidr",
            "192.168.5.0/24",
            "--netstack-cidr6",
            "fd11:2233::/64",
            "--netstack-no-ipv6",
            "--netstack-interface",
            "eth9",
            "--netstack-mtu",
            "1400",
            "/bin/true",
        ])
        .expect("a valid command line");
        assert_eq!(
            options.netstack_cidr6,
            Some(("fd11:2233::".parse::<Ipv6Addr>().unwrap(), 64))
        );
        let composed = netstack_builder(&options, NetStack::builder());
        assert_eq!(
            composed.get_ipv4_cidr(),
            (Ipv4Addr::new(192, 168, 5, 0), 24)
        );
        assert_eq!(
            composed.get_ipv6_cidr(),
            ("fd11:2233::".parse::<Ipv6Addr>().unwrap(), 64)
        );
        assert!(composed.get_ipv4());
        assert!(!composed.get_ipv6());
        assert_eq!(composed.get_interface(), "eth9");
        assert_eq!(composed.get_mtu(), 1400);
        composed.build().expect("the settings compose a stack");

        // Both protocols off is the one combination the flags can name and the
        // stack has no answer for, and it is the library that says so.
        let neither = parse_run(&[
            "--rootfs",
            "/r",
            "--netstack",
            "--netstack-no-ipv4",
            "--netstack-no-ipv6",
            "/bin/true",
        ])
        .expect("a valid command line");
        assert!(flags_stack(&neither).is_err());
    }

    #[test]
    fn netstack_names_the_stacks_nameserver_unless_the_run_says_otherwise() {
        let stack = NetStack::default();
        let named = |builder: CageBuilder| {
            name_the_stacks_nameserver(builder, &stack)
                .get_nameservers()
                .to_vec()
        };
        let base = || Cage::builder().rootfs("/r").command("/bin/true");
        assert_eq!(named(base()), stack.nameservers());
        assert_eq!(
            named(Cage::builder().host_rootfs().command("/bin/true")),
            stack.nameservers(),
            "the host's own root takes the file too",
        );
        assert!(named(base().resolv_conf(false)).is_empty());
        assert!(named(base().managed_mounts(false)).is_empty());
        assert!(named(base().bind_ro("/etc/hosts", "/etc/resolv.conf")).is_empty());
        let own = [IpAddr::from([192, 0, 2, 53])];
        assert_eq!(named(base().nameservers(own)), own, "the run's own stand");
        let off = NetStack::builder()
            .nameserver(false)
            .build()
            .expect("a stack without a nameserver");
        assert!(
            name_the_stacks_nameserver(base(), &off)
                .get_nameservers()
                .is_empty()
        );
    }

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
