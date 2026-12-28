//! A sandbox held at the pending seam while what runs beside it starts: the
//! native network stack the flags compose over a profile's, the nameserver it
//! names in the sandbox's `resolv.conf`, and the `--forward-loopback`
//! listeners.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use ferroday_cage::{
    CageBuilder, ErrorChain, NetStack, NetStackBuilder, NetStackError, NetStackHandle, Pending,
    Running,
};

use super::start::{route_streams, start, supervise, wait_with_deadline};
use crate::args::Options;
use crate::events::{Event, Fault};
use crate::exit::{Failure, fail, finish, settle, settled_code};
use crate::netstack::{Asking, LearnFile, Learner};
use crate::{forward, netstack, output, session, streams, terminal};

/// How long the stack waits for an answer under `--netstack-ask`, where
/// `--netstack-ask-timeout` does not say: about as long as glibc's resolver and
/// Go's can be told to wait for one.
const ASK_TIMEOUT: Duration = Duration::from_secs(120);

/// Written out as 120 in the flag's help.
const _: () = assert!(ASK_TIMEOUT.as_secs() == 120);

/// Composes the native network stack a `--netstack` run attaches: the
/// `--netstack-*` flags over `base`, the stack a profile's `[netstack]` table
/// configures or the library's defaults.
///
/// As every flag composes with a profile, the rules, the loopback ports and the
/// publications extend the table's lists, and each other flag replaces the
/// setting it names.
pub(super) fn netstack_builder(options: &Options, base: NetStackBuilder) -> NetStackBuilder {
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
    if let Some(enabled) = options.netstack_report_servers {
        stack = stack.report_servers(enabled);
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
    if let Some(subnet) = options.netstack_cidr {
        stack = stack.ipv4_cidr(subnet);
    }
    if let Some(subnet) = options.netstack_cidr6 {
        stack = stack.ipv6_cidr(subnet);
    }
    // Only the flag has it ask: a profile that states it is refused.
    if options.netstack_ask.is_some() {
        stack = stack.ask(options.netstack_ask_timeout.unwrap_or(ASK_TIMEOUT));
    }
    if let Some(name) = &options.netstack_interface {
        stack = stack.interface(name);
    }
    if let Some(mtu) = options.netstack_mtu {
        stack = stack.mtu(mtu);
    }
    stack
}

/// Builds and runs a sandbox held at the pending seam, on the standard streams
/// `judged` says it takes: build, hold the command, start what `wanted` asks
/// for beside it, then release it, so the network and the listeners are up
/// before the command's first instruction.
pub(super) fn run_pending(
    builder: CageBuilder,
    judged: streams::Judged,
    wanted: Wanted,
    terminal: bool,
    timeout: Option<Duration>,
    kill_after: Duration,
) -> ExitCode {
    let (builder, relay) = match route_streams(builder, judged) {
        Ok(routed) => routed,
        Err(code) => return code,
    };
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
    // Hold the command at the gate, start what runs beside the sandbox, then
    // release the command.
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
    let (running, beside) = match Beside::release(pending, wanted) {
        Ok(released) => released,
        Err(failure) => return finish(relay, Err(failure)),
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
    // Said after the stream relays have delivered the command's output, so it
    // lands after that output, and after the terminal relay has restored the
    // caller's terminal, so it is not stair-stepped.
    let unwritten = stopped.settle(outcome.is_ok());
    let code = settled_code(outcome, &undelivered);
    unwritten_code(unwritten).unwrap_or(code)
}

/// Says that the file `--netstack-learn` names could not be written, where
/// `unwritten`, what [`Stopped::settle`] returned, says so, and answers the
/// status the run then exits with, whatever its command's was.
///
/// Said after the outcome, as a relay's failure is, so the last thing a run
/// says is what decides its status.
pub(super) fn unwritten_code(unwritten: Result<(), Fault>) -> Option<ExitCode> {
    unwritten.err().map(fail)
}

/// What a launch starts beside its sandbox, which holds the sandbox at the
/// pending seam until it has: the native network stack, the ports it
/// publishes, the forwards, and the reporting the run asks for.
#[derive(Default)]
pub(super) struct Wanted {
    /// The native network stack, built and not yet attached.
    pub(super) stack: Option<NetStack>,
    /// Which of the stack's reports the run writes, where it writes any.
    pub(super) shown: Option<netstack::Shown>,
    /// What learns from the stack's reports, and where what it learns goes,
    /// where the run learns.
    pub(super) learning: Option<(Learner, LearnFile)>,
    /// The bound socket whose clients answer the stack's requests, where the
    /// stack asks. A launch binds it as it starts, since the bind sets a
    /// process-wide umask and so comes before any thread.
    pub(super) asking: Option<session::Socket>,
    /// The stack's publications as requested, each a host address and the
    /// sandbox's port behind it.
    pub(super) publications: Vec<(SocketAddr, u16)>,
    /// The `--forward-loopback` listeners and their targets.
    pub(super) forwards: Vec<(SocketAddr, forward::Target)>,
    /// Whether a session's own reports go through the run's reports thread
    /// too, which then starts whatever else asks for it.
    pub(super) session_reports: bool,
}

impl Wanted {
    /// Whether anything starts beside the sandbox, so that a launch holds it
    /// at the pending seam.
    pub(super) fn holds(&self) -> bool {
        self.stack.is_some() || !self.forwards.is_empty()
    }
}

/// What runs beside a sandbox released from the pending seam: the native
/// network stack, the forwards, and the threads that write their reports.
#[derive(Default)]
pub(super) struct Beside {
    /// The attached stack.
    handle: Option<NetStackHandle>,
    /// The `--forward-loopback` forwards.
    forwards: Option<forward::Forwards>,
    /// The thread handing on the stack's reports, where the run writes any or
    /// learns from them.
    stack_reports: Option<netstack::StackReports>,
    /// Where what the run learns goes, where it learns.
    learned: Option<LearnFile>,
    /// What puts the stack's requests to the clients that answer them, where
    /// the stack asks.
    asking: Option<Asking>,
    /// The thread every report of the run's goes through to standard error,
    /// where the run writes any.
    reports: Option<output::Reports>,
}

impl Beside {
    /// Starts what `wanted` asks for beside the sandbox `pending` holds, says
    /// the port each publication got, and releases the sandbox, so the network
    /// and the listeners are up before its first instruction.
    ///
    /// A failure is the run's. The sandbox is torn down first, by dropping
    /// `pending`, and what had started beside it is then stopped.
    pub(super) fn release<'obs>(
        pending: Pending<'obs>,
        wanted: Wanted,
    ) -> Result<(Running<'obs>, Beside), Failure> {
        let mut beside = Beside::default();
        if let Err(failure) = beside.attach(&pending, wanted) {
            drop(pending);
            beside.abandon();
            return Err(failure);
        }
        match pending.proceed() {
            Ok(running) => Ok((running, beside)),
            Err(error) => {
                beside.abandon();
                Err(error.into())
            }
        }
    }

    /// [`release`](Self::release)'s steps before the release: attaches the
    /// stack to the sandbox's namespace, starts the forwards on its loopback
    /// and the reporting the run asks for, and says each publication.
    ///
    /// A failure leaves what had started for [`abandon`](Self::abandon).
    fn attach(&mut self, pending: &Pending<'_>, wanted: Wanted) -> Result<(), Failure> {
        let Wanted {
            stack,
            shown,
            learning,
            asking,
            publications,
            forwards,
            session_reports,
        } = wanted;
        self.handle = stack
            .map(|stack| stack.attach(pending))
            .transpose()
            .map_err(|error| Failure::Fcage(error.into()))?;
        self.start_forwards_and_reports(pending, forwards, shown, learning)?;
        if session_reports {
            self.start_reports()?;
        }
        if let Some(socket) = asking {
            self.start_asking(socket)?;
        }
        // A publication that left the port to the kernel is useless until the
        // caller knows which one it got, so standard error says that one; an
        // event stream says every one. Said before the sandbox is released,
        // and so before a terminal session takes the caller's terminal into
        // raw mode. A reader that has gone is told nothing, so the sandbox is
        // not released.
        let published = self
            .handle
            .as_ref()
            .map_or_else(Vec::new, |handle| handle.published().to_vec());
        for ((requested, guest_port), bound) in publications.iter().zip(published) {
            output::say_event(&Event::published(*guest_port, bound, requested.port() == 0))
                .map_err(|output::ReaderGone| Failure::ReaderGone)?;
        }
        Ok(())
    }

    /// Starts the forwards `wanted` names and the reporting the run asks for:
    /// the stack's reports `shown` selects, what learns from them, and the
    /// thread both write through.
    ///
    /// A failure is the run's, and leaves what had started for
    /// [`abandon`](Self::abandon).
    fn start_forwards_and_reports(
        &mut self,
        pending: &Pending<'_>,
        wanted: Vec<(SocketAddr, forward::Target)>,
        shown: Option<netstack::Shown>,
        learning: Option<(Learner, LearnFile)>,
    ) -> Result<(), Failure> {
        let read = self.handle.is_some() && (shown.is_some() || learning.is_some());
        if wanted.is_empty() && !read {
            return Ok(());
        }
        let reporter = self.start_reports()?;
        if let Some(handle) = self.handle.as_mut().filter(|_| read) {
            let (learner, file) = learning.unzip();
            self.learned = file;
            let taken = handle
                .take_reports()
                .expect("a handle just attached still holds its reports");
            let started = netstack::StackReports::start(taken, shown, learner, reporter.clone())
                .map_err(|err| {
                    Failure::Fcage(
                        Fault::doing(
                            "fcage",
                            "starting the thread that reads the network stack's reports",
                            &err,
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

    /// Starts putting the stack's requests to the clients of `socket`, and says
    /// where they are asked.
    ///
    /// Said before the sandbox is released, so a program that waits for it is
    /// connected before the sandbox can ask. A reader that has gone is told
    /// nothing, so the sandbox is not released.
    fn start_asking(&mut self, socket: session::Socket) -> Result<(), Failure> {
        let said = Event::asking(socket.path());
        let reporter = self.start_reports()?;
        let requests = self
            .handle
            .as_mut()
            .and_then(NetStackHandle::take_requests)
            .expect("a run that asks attaches a stack that does");
        let started = Asking::start(requests, socket, reporter).map_err(|err| {
            Failure::Fcage(
                Fault::doing(
                    "fcage",
                    "starting the threads that put the network stack's requests",
                    &err,
                )
                .into(),
            )
        })?;
        self.asking = Some(started);
        output::say_event(&said).map_err(|output::ReaderGone| Failure::ReaderGone)
    }

    /// A reporter writing through the run's reports thread, which this starts
    /// where nothing has yet.
    fn start_reports(&mut self) -> Result<output::Reporter, Failure> {
        if let Some(reports) = &self.reports {
            return Ok(reports.reporter());
        }
        let reports = output::Reports::start().map_err(|err| {
            Failure::Fcage(
                Fault::doing(
                    "fcage",
                    "starting the thread that writes the run's reports",
                    &err,
                )
                .into(),
            )
        })?;
        Ok(self.reports.insert(reports).reporter())
    }

    /// A reporter writing through the run's reports thread, where one runs:
    /// always where the release was asked for a session's reports.
    pub(super) fn reporter(&self) -> Option<output::Reporter> {
        self.reports.as_ref().map(output::Reports::reporter)
    }

    /// Stops what started, once the sandbox is gone or was never released: the
    /// forwards first, since nothing reaches their listeners without the
    /// sandbox, then the stack, which ends its requests and so what puts them to
    /// the clients, and then the reports, once every report of them all is
    /// written. So `fcage`'s own last lines follow them.
    ///
    /// What is left to say and to write comes back rather than being done here,
    /// for the caller to [`settle`](Stopped::settle) once the stream relays have
    /// delivered the command's output.
    pub(super) fn stop(self) -> Stopped {
        if let Some(forwards) = self.forwards {
            forwards.stop();
        }
        let stopped = self.handle.map(NetStackHandle::stop).transpose();
        let learner = self.stack_reports.and_then(netstack::StackReports::finish);
        let granted = self.asking.map(Asking::finish).unwrap_or_default();
        if let Some(reports) = self.reports {
            reports.finish();
        }
        Stopped {
            stack: stopped.map(|_| ()),
            learned: self.learned.map(|file| (file, learner)),
            granted,
        }
    }

    /// Stops what started, where the run fails before its sandbox is released
    /// or before it serves. The run's own failure is what it says, so a stack
    /// that does not stop cleanly has nowhere left to say so.
    pub(super) fn abandon(self) {
        let _ = self.stop();
    }
}

/// What [`Beside::stop`] leaves to say, and to write, once the run's own output
/// is delivered.
#[must_use = "what the run learned is written by settling it"]
pub(super) struct Stopped {
    /// Whether the network stack stopped cleanly.
    stack: Result<(), NetStackError>,
    /// Where what the run learned goes, and what learned it, where the run
    /// learns.
    learned: Option<(LearnFile, Option<Learner>)>,
    /// The rules the answers to the stack's requests allowed.
    granted: Vec<String>,
}

impl Stopped {
    /// Says that the network stack did not stop cleanly, where it did not, and
    /// what the answers to its requests allowed, where they allowed anything,
    /// and writes what the run learned, where it learns and `ran` says its
    /// command did.
    ///
    /// The first is a warning, since the stack loses no data, and so is a list
    /// that leaves something out, which admits less than the run reached. A
    /// file that cannot be written is the failure returned.
    pub(super) fn settle(self, ran: bool) -> Result<(), Fault> {
        if let Err(error) = &self.stack {
            output::report(format_args!(
                "fcage: the network stack did not stop cleanly: {}",
                ErrorChain::new(error)
            ));
        }
        if !self.granted.is_empty() {
            output::report_event(&Event::granted(self.granted));
        }
        let Some((file, learner)) = self.learned.filter(|_| ran) else {
            return Ok(());
        };
        let path = file.path().display();
        let learner = learner.ok_or_else(|| {
            let lost = "the thread that reads the network stack's reports failed";
            Fault::plain("fcage", format!("nothing is written to {path}: {lost}"))
        })?;
        let learned = learner.learned(self.stack.is_ok());
        file.write(&learned.text)?;
        if !learned.missing.is_empty() {
            output::report(format_args!(
                "fcage: the rules in {path} are incomplete: {}",
                learned.missing.join("; ")
            ));
        }
        Ok(())
    }
}

/// Names the native stack's nameserver in the sandbox's `resolv.conf`, so the
/// sandbox resolves through the stack, and has its resolver wait `asks`, how
/// long the stack waits for an answer where it asks.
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
///
/// A wait the run states stands. The stack's goes to whichever nameservers are
/// named, since a question for another's is held as any flow is. So `asks` is
/// the setting itself, and not [`NetStack::resolver_wait`], which answers for
/// the stack's own nameserver alone.
pub(super) fn resolve_through_the_stack(
    mut builder: CageBuilder,
    stack: &NetStack,
    asks: Option<Duration>,
) -> CageBuilder {
    if builder.get_nameservers().is_empty() && builder.get_resolv_conf() {
        builder = builder.nameservers(stack.nameservers());
    }
    if builder.get_resolver_wait().is_none() && !builder.get_nameservers().is_empty() {
        builder = builder.resolver_wait(asks);
    }
    builder
}

/// The port a `resolv.conf` nameserver is queried on: `resolv.conf` names no
/// port, and the resolver always asks 53.
pub(crate) const DNS_PORT: u16 = 53;

/// Helpers the unit tests of the native stack a launch attaches, and of the
/// flags that configure it, share: the stack the `--netstack-*` flags compose.
#[cfg(test)]
pub(super) mod fixture {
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
    use std::net::IpAddr;

    use ferroday_cage::Cage;

    use super::fixture::flags_stack;
    use super::*;
    use crate::args::fixture::run_options;

    #[test]
    fn each_netstack_toggle_turns_a_profile_s_setting_either_way() {
        let compose = |base: NetStackBuilder, flags: &[&str]| {
            let line: Vec<&str> = ["--rootfs", "/r", "--netstack"]
                .iter()
                .chain(flags)
                .chain(&["/bin/true"])
                .copied()
                .collect();
            netstack_builder(&run_options(&line), base)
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
        let log = "--netstack-log";
        let reporting = compose(NetStack::builder(), &[log, "--netstack-report-servers"]);
        assert!(reporting.get_report_servers());
        assert!(!compose(reporting, &["--netstack-no-report-servers"]).get_report_servers());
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
    fn every_netstack_setting_the_library_offers_has_a_flag_that_reaches_it() {
        // The stack the flags describe is composed by `netstack_builder`, so
        // reading its settings back is what proves a flag reaches the builder
        // rather than only reaching `Options`.
        let options = run_options(&[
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
        ]);
        assert_eq!(
            options
                .netstack_cidr6
                .map(|subnet| subnet.to_string())
                .as_deref(),
            Some("fd11:2233::/64")
        );
        let composed = netstack_builder(&options, NetStack::builder());
        assert_eq!(composed.get_ipv4_cidr().to_string(), "192.168.5.0/24");
        assert_eq!(composed.get_ipv6_cidr().to_string(), "fd11:2233::/64");
        assert!(composed.get_ipv4());
        assert!(!composed.get_ipv6());
        assert_eq!(composed.get_interface(), "eth9");
        assert_eq!(composed.get_mtu(), 1400);
        composed.build().expect("the settings compose a stack");

        // Both protocols off is the one combination the flags can name and the
        // stack has no answer for, and it is the library that says so.
        let neither = run_options(&[
            "--rootfs",
            "/r",
            "--netstack",
            "--netstack-no-ipv4",
            "--netstack-no-ipv6",
            "/bin/true",
        ]);
        assert!(flags_stack(&neither).is_err());
    }

    #[test]
    fn netstack_names_the_stacks_nameserver_unless_the_run_says_otherwise() {
        let stack = NetStack::default();
        let named = |builder: CageBuilder| {
            resolve_through_the_stack(builder, &stack, None)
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
            resolve_through_the_stack(base(), &off, None)
                .get_nameservers()
                .is_empty()
        );
    }

    #[test]
    fn the_sandboxs_resolver_waits_for_a_stack_that_asks() {
        let window = Duration::from_secs(90);
        let asks = |flags: &[&str]| {
            let line = [&["--rootfs", "/r", "--netstack"], flags, &["/bin/true"]].concat();
            netstack_builder(&run_options(&line), NetStack::builder())
        };
        let silent = asks(&[]);
        assert_eq!(silent.get_ask(), None);
        let ask = ["--netstack-ask", "/run/ask.sock"];
        assert_eq!(asks(&ask).get_ask(), Some(ASK_TIMEOUT));
        let timed = [&ask[..], &["--netstack-ask-timeout", "90"]].concat();
        let asking = asks(&timed);
        let unnamed = asks(&[&timed[..], &["--netstack-no-nameserver"]].concat());
        let base = || Cage::builder().rootfs("/r").command("/bin/true");
        let wait = |builder, stack: &NetStackBuilder| {
            let built = stack.clone().build().expect("a stack");
            resolve_through_the_stack(builder, &built, stack.get_ask()).get_resolver_wait()
        };
        assert_eq!(wait(base(), &silent), None);
        assert_eq!(wait(base(), &asking), Some(window));
        let own = || base().nameservers([IpAddr::from([192, 0, 2, 53])]);
        assert_eq!(wait(own(), &asking), Some(window), "held as any flow is");
        assert_eq!(wait(own(), &unnamed), Some(window), "and so here");
        assert_eq!(wait(base(), &unnamed), None, "no nameserver is named");
        let stated = Duration::from_secs(20);
        assert_eq!(wait(base().resolver_wait(stated), &asking), Some(stated));
        // With no file to state it in, none is asked for, and the run builds.
        assert_eq!(wait(base().resolv_conf(false), &asking), None);
    }
}
