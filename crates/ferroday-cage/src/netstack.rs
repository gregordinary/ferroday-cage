//! The native userspace network stack.
//!
//! The default sandbox network is an isolated namespace whose only interface
//! is loopback. This module attaches the library's own network stack to
//! such a sandbox at the [`Pending`] seam: [`NetStack::attach`] creates a
//! tap device in the sandbox's network namespace, configures its addresses
//! and routes, and hands the device's descriptor to a pump thread in the
//! caller's process. The pump terminates the guest's TCP connections and
//! UDP flows in an in-process TCP/IP implementation and forwards each over
//! an ordinary, unprivileged host socket, so the sandbox gets outbound
//! connectivity while the host sees a normal application. The stack is
//! self-contained, and the privilege it needs is exactly what creating the
//! sandbox already granted: the caller's user owns the sandbox's user
//! namespace, and entering it confers the network capabilities inside.
//!
//! The stack is an egress NAT. An accepted destination is reached from the
//! host's own network position, so the guest reaches what the host reaches:
//! peers on the host's own networks, and a host service bound to a wildcard
//! address, through the host's own addresses. Multicast, broadcast, loopback,
//! and link-local destinations are refused, and link-local covers the IPv4
//! cloud metadata services. The clouds' instance services at routable
//! addresses, AWS's `fd00:ec2::/32`, the metadata servers of Google Cloud,
//! Oracle Cloud, Akamai Cloud, Scaleway and Alibaba Cloud, and Azure's
//! WireServer, are refused too, under any configuration. A caller bounds the rest with destination rules, by address
//! or by name: [`allow`](NetStackBuilder::allow) names what the guest may
//! reach, and [`deny`](NetStackBuilder::deny) what it may not. One exception is
//! deliberate: [`host_loopback`](NetStackBuilder::host_loopback) and
//! [`host_loopback_port`](NetStackBuilder::host_loopback_port) map connections
//! to the gateway address onto the host's loopback. A refused TCP connection is
//! answered with a reset, with one exception: the guest's own subnet is
//! on-link from the guest's point of view, so it resolves a hardware address
//! before it sends a segment, and the stack answers address resolution only
//! for the addresses it holds. Those destinations fail when the guest's own
//! resolution gives up rather than on a reset. A refused UDP datagram is dropped, and
//! whether the guest also receives an ICMP port-unreachable depends on
//! whether the stack happens to hold a socket on that port for some other
//! destination, so a caller must not read anything into either outcome.
//!
//! The stack reports each decision it takes about a flow or a question of the
//! guest's, carried or refused and why, and each server it reads a flow to ask
//! for, to a queue the caller reads through
//! [`NetStackHandle::take_reports`]. The pump never waits on that reader: a
//! report the queue has no room for is dropped and counted.
//!
//! Connections run the other way only where the caller publishes a port:
//! [`publish`](NetStackBuilder::publish) has the stack listen on a host address
//! and carry each connection it accepts to a TCP port of the guest's.
//!
//! The stack serves the guest's DNS itself, on port 53 of host 3 of each
//! network, `10.0.2.3` and `fd00::3` by default: the addresses
//! [`NetStack::nameservers`] names for the sandbox's `resolv.conf`. Its
//! nameserver relays each query to a resolver of the host's and the answer
//! back, over host sockets as everything else the stack carries. The host's
//! resolver is commonly on its loopback, which the guest itself cannot reach;
//! see [`NetStackBuilder::nameserver`]. The destination rules decide each
//! question before it is relayed, the deny rules decide its answer by the
//! aliases the answer passes through, and the addresses each answer gives are
//! what a name rule admits a flow by. Under name rules the stack also reads the
//! server a TCP flow asks for, a TLS server name or the host of each HTTP
//! request on it, and holds it to the rules before it forwards the ClientHello
//! or the request. Under a deny name rule it reads the server each QUIC
//! connection on a UDP flow asks for, in its client's Initial packets, the same
//! way. [`NetStackBuilder::report_servers`] has it read every flow so, to report
//! the servers and hold nothing.
//!
//! Only TCP and UDP are forwarded, and only from the guest's own address: a
//! segment or datagram from any other source is dropped, since nothing sent
//! back to it could be delivered. The stack answers ICMP echo for the addresses
//! it holds, the gateway's and the nameserver's, and for nothing else, and a
//! sandboxed command cannot send one: it
//! holds no capability over its network namespace and is outside the
//! namespace's `ping_group_range`, so `ping` is refused inside a sandbox
//! whether or not a stack is attached. Reachability is what a TCP or UDP
//! connection reports.
//!
//! Attachment happens in a forked, short-lived helper process that joins
//! the sandbox's user and network namespaces, creates and configures the
//! tap, passes its descriptor back, and exits; the caller's own threads
//! never change namespace ([`tap`] explains why the kernel forces this
//! shape). The returned [`NetStackHandle`] owns the pump thread. The pump's
//! open tap descriptor pins the device and its namespace, so the handle
//! outlives the sandbox gracefully: wait for the command first, then
//! [`stop`](NetStackHandle::stop) the stack, which goes on until the host has
//! taken what the command sent. Dropping the handle stops the pump the same way
//! and leaves the sandbox running — a sandbox without its stack merely loses
//! connectivity.

mod asked;
mod builder;
mod device;
mod dns;
mod error;
mod explain;
#[cfg(test)]
mod frames;
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing;
mod held_stream;
mod nameserver;
mod own;
mod pins;
mod plan;
mod policy;
mod prefix;
mod pump;
mod quic;
mod report;
mod requests;
mod server_name;
mod sniff;
mod subnet;
mod tap;
mod tcp;
mod udp;

pub use builder::NetStackBuilder;
pub use error::NetStackError;
pub(crate) use explain::findings as explain_findings;
pub use policy::{
    DestinationQuery, DestinationRule, ParseDestinationQueryError, ParseDestinationRuleError,
    Transport,
};
pub use report::{FlowAdmission, FlowRefusal, NetStackReport};
pub use requests::{NetStackRequest, NetStackRequests, RequestedDestination};
pub use subnet::{GuestSubnetV4, GuestSubnetV6, ParseGuestSubnetError};

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::poll;
use crate::reports::Reports;
use crate::running::Pending;
use plan::{Plan, Publication};

/// A frozen network-stack configuration, ready to attach to sandboxes.
///
/// Built by [`NetStackBuilder`]; the default configuration is valid and
/// matches the builder's defaults. One `NetStack` may be attached to any
/// number of sandboxes — [`attach`](Self::attach) borrows it and every
/// attachment is independent.
///
/// ```no_run
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let cage = ferroday_cage::Cage::builder().rootfs("/r").command("/bin/x").build()?;
/// use ferroday_cage::NetStack;
///
/// let stack = NetStack::default();
/// let pending = cage.spawn_pending()?;
/// let handle = stack.attach(&pending)?;
/// let mut running = pending.proceed()?;
/// let status = running.wait()?;
/// handle.stop()?;
/// # let _ = status;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct NetStack {
    plan: Plan,
}

impl NetStack {
    /// Returns a builder holding the default configuration.
    pub fn builder() -> NetStackBuilder {
        NetStackBuilder::default()
    }

    /// Whether the stack carries the guest's traffic over `transport` to
    /// `destination` on to the host.
    ///
    /// This is the forwarding decision every attachment makes, asked of one
    /// destination. It answers `false` for a destination the stack refuses
    /// under any configuration: loopback, link-local, multicast, a cloud's
    /// instance services, the guest's own subnet, and a protocol the
    /// configuration turns off. It answers `false` too for one the
    /// configuration's [`allow`](NetStackBuilder::allow) and
    /// [`deny`](NetStackBuilder::deny) rules refuse. The gateway address is
    /// carried only on a port [`host_loopback`](NetStackBuilder::host_loopback)
    /// or [`host_loopback_port`](NetStackBuilder::host_loopback_port) admits,
    /// whatever the rules say.
    ///
    /// It answers by the rules alone. A destination the host has no route to,
    /// which an attachment admits and cannot open, answers `true`, and an
    /// attachment reports nothing of a flow to it. Nor does this read what a
    /// flow asks for: the server names a deny name rule holds a flow's
    /// ClientHellos and requests to.
    ///
    /// Under [`ask`](NetStackBuilder::ask) it answers `false` for a destination
    /// an attachment would ask its caller about, since none is carried before an
    /// answer.
    ///
    /// A caller composing the guest's configuration asks this rather than
    /// restating the rules: one that turns the stack's nameserver off, say, and
    /// gives the guest a resolver of its own to reach through the stack.
    ///
    /// A name rule matches a destination only through the names an
    /// attachment's nameserver resolved to it, and this asks of no attachment,
    /// so it answers by the address rules: a destination a name rule alone
    /// would admit answers `false`, and one a name rule alone would refuse
    /// answers as the address rules have it. An `@local` rule matches the
    /// private ranges here, and the host's own networks only where
    /// [`with_own_networks`](Self::with_own_networks) has read them.
    ///
    /// ```
    /// use ferroday_cage::{NetStack, Transport};
    ///
    /// let stack = NetStack::default();
    /// assert!(stack.forwards(Transport::Udp, "192.0.2.53:53".parse().unwrap()));
    /// // systemd-resolved's stub, and AWS's IPv4 resolver.
    /// assert!(!stack.forwards(Transport::Udp, "127.0.0.53:53".parse().unwrap()));
    /// assert!(!stack.forwards(Transport::Udp, "169.254.169.253:53".parse().unwrap()));
    ///
    /// let bounded = NetStack::builder()
    ///     .allow("tcp:192.0.2.0/24".parse().unwrap())
    ///     .build()
    ///     .unwrap();
    /// assert!(bounded.forwards(Transport::Tcp, "192.0.2.53:53".parse().unwrap()));
    /// assert!(!bounded.forwards(Transport::Udp, "192.0.2.53:53".parse().unwrap()));
    /// ```
    pub fn forwards(&self, transport: Transport, destination: SocketAddr) -> bool {
        policy::host_target(transport, destination.into(), &self.plan, None).is_ok()
    }

    /// Whether `address` is the one the stack gives its guest, which the guest
    /// reaches within itself, as it reaches its loopback, and never through
    /// the stack.
    pub(crate) fn is_guest(&self, address: IpAddr) -> bool {
        self.plan.is_guest(address.into())
    }

    /// The stack with the host's own networks read, so that
    /// [`forwards`](Self::forwards) decides an `@local` rule by them, as an
    /// attachment made now would.
    ///
    /// They are read as [`attach`](Self::attach) reads them, in the calling
    /// thread's network namespace, and only where a destination rule decides by
    /// them or the stack [asks](NetStackBuilder::ask). They are a snapshot. An
    /// attachment of the stack reads them again, as they stand then.
    ///
    /// A stack that allows `@local` alone tells the addresses an allow name rule
    /// admits none of:
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ferroday_cage::{NetStack, Transport};
    ///
    /// let local = NetStack::builder()
    ///     .allow("@local".parse()?)
    ///     .build()?
    ///     .with_own_networks()?;
    /// // A global address, which is local where the host's LAN holds it.
    /// let printer = "[2001:db8:1:2::77]:631".parse()?;
    /// if local.forwards(Transport::Tcp, printer) {
    ///     println!("{printer} needs an address rule");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`NetStackError::OwnNetworks`] where they cannot all be read.
    pub fn with_own_networks(mut self) -> Result<NetStack, NetStackError> {
        self.plan.policy.own = self.own_networks()?;
        Ok(self)
    }

    /// The host's own networks as they stand now, where a destination rule
    /// decides by them or one allowed later could, and none otherwise.
    fn own_networks(&self) -> Result<Vec<(IpAddr, u8)>, NetStackError> {
        match self.plan.policy.reads_own_networks() {
            true => own::networks(),
            false => Ok(Vec::new()),
        }
    }

    /// The addresses the stack's nameserver answers on, for the sandbox's
    /// `resolv.conf` to name through
    /// [`CageBuilder::nameservers`](crate::CageBuilder::nameservers): host 3 of
    /// each enabled network, `10.0.2.3` and `fd00::3` by default, IPv4 first.
    /// Empty where
    /// [`nameserver(false)`](NetStackBuilder::nameserver) turns the
    /// nameserver off.
    ///
    /// The stack serves these, so [`forwards`](Self::forwards) answers `false`
    /// for them: nothing to them is carried on to the host. The destination
    /// rules do not decide a connection to them, since the nameserver is the
    /// stack's own. They decide the questions it relays instead.
    ///
    /// ```
    /// use ferroday_cage::{NetStack, Transport};
    ///
    /// let stack = NetStack::default();
    /// let named: Vec<String> = stack.nameservers().iter().map(|a| a.to_string()).collect();
    /// assert_eq!(named, ["10.0.2.3", "fd00::3"]);
    /// assert!(!stack.forwards(Transport::Udp, "10.0.2.3:53".parse().unwrap()));
    /// ```
    pub fn nameservers(&self) -> Vec<IpAddr> {
        if !self.plan.nameserver {
            return Vec::new();
        }
        self.plan.sides().map(|side| side.nameserver).collect()
    }

    /// How long the sandbox's resolver is to wait for the stack's nameserver,
    /// for [`CageBuilder::resolver_wait`](crate::CageBuilder::resolver_wait):
    /// the time the stack gives its caller to [answer](NetStackBuilder::ask),
    /// since it holds a question that long. `None` where the stack does not ask,
    /// or [`nameserver(false)`](NetStackBuilder::nameserver) turns the
    /// nameserver off.
    pub fn resolver_wait(&self) -> Option<Duration> {
        self.plan.ask.filter(|_| self.plan.nameserver)
    }

    /// Attaches the stack to a pending sandbox launch.
    ///
    /// A forked helper process joins the sandbox's user and network
    /// namespaces through `/proc/<pid>/ns`, creates the tap device, assigns
    /// the guest addresses and default routes, brings the interface up, and
    /// exits. The tap's descriptor comes back to a pump thread in the
    /// caller's process, owned by the returned handle. On return the
    /// sandbox's interface is fully configured, so the caller proceeds
    /// immediately:
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let cage = ferroday_cage::Cage::builder().rootfs("/r").command("/bin/x").build()?;
    /// # let stack = ferroday_cage::NetStack::default();
    /// let pending = cage.spawn_pending()?;
    /// let handle = stack.attach(&pending)?;
    /// let mut running = pending.proceed()?;
    /// let status = running.wait()?;
    /// handle.stop()?;
    /// # let _ = status;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The sandbox must have a private network namespace —
    /// [`Network::Isolated`](crate::Network::Isolated) (the default) or
    /// [`Network::None`](crate::Network::None). A sandbox sharing the host's
    /// namespace ([`Network::Host`](crate::Network::Host)) is refused with
    /// [`NetStackError::SharedNamespace`].
    ///
    /// A sandbox carrying a Landlock network grant, from
    /// `CageBuilder::landlock_net`, is refused with
    /// [`NetStackError::LandlockNetUnenforceable`] where the kernel cannot
    /// enforce the grant: below Landlock ABI 4, or without the LSM. The stack
    /// gives the sandbox outbound TCP, so the grant is then the only bound on
    /// the ports the command's TCP sockets reach through it, beside the
    /// stack's own destination rules. The grant governs TCP sockets alone; the
    /// sandbox's network filter refuses the Multipath TCP and SMC sockets that
    /// would reach a TCP service past it.
    ///
    /// Where a destination rule decides by the host's own networks, an allow
    /// name rule or an `@local` rule, and where the stack
    /// [asks](NetStackBuilder::ask), attaching reads them from the kernel over
    /// rtnetlink, in the calling thread's network namespace, and fails with
    /// [`NetStackError::OwnNetworks`] where it cannot read them all.
    ///
    /// When the configuration enables IPv6, the guest address is usable
    /// immediately where the stack could disable duplicate address detection
    /// (it tries, through the sandbox's `net.ipv6.conf` sysctls); where it
    /// could not, the kernel holds the address tentative for about a second
    /// after launch, and the guest's first IPv6 connection may stall that
    /// long. IPv4 is never delayed.
    pub fn attach(&self, pending: &Pending<'_>) -> Result<NetStackHandle, NetStackError> {
        #[cfg(feature = "hardening")]
        ensure_net_grant_enforced(
            pending.landlock_net_handled(),
            crate::mechanism::probe_landlock_abi,
        )?;

        // Refuse a sandbox that shares the caller's namespace: attaching
        // would create a tap on the host network, which is never what a
        // caller means. Nothing is listened on for one, since a listener opens
        // a port to the host's network, however briefly.
        if pending.network() == crate::Network::Host {
            return Err(NetStackError::SharedNamespace);
        }

        // The published ports first, since a host address already in use is the
        // failure a caller is likeliest to meet, and it is better met before a
        // tap exists to be torn down again.
        let listeners = self
            .plan
            .publish
            .iter()
            .map(listen)
            .collect::<Result<Vec<_>, _>>()?;
        let published = listeners.iter().map(|listener| listener.bound).collect();

        // The host's own networks, where a rule decides by them, as they stand
        // now. Read before the tap exists, so a failure to read them leaves
        // nothing to tear down.
        let own = self.own_networks()?;

        let namespaces =
            pending
                .namespaces()
                .map_err(|(which, errno)| NetStackError::NamespaceJoin {
                    which,
                    source: Some(errno.into()),
                })?;

        let tap = tap::create(&namespaces, &self.plan, pending.init())?;

        // What wakes the pump to stop, which stop() and a dropped handle send.
        let (stop, polled) = poll::Stop::new().map_err(|source| NetStackError::Spawn { source })?;
        let running = Arc::new(AtomicBool::new(true));
        let running_pump = Arc::clone(&running);
        let mut plan = self.plan.clone();
        plan.policy.own = own;
        // The host's resolver is read now, on the caller's thread, so the
        // pump does no file I/O and a stack attached later reads the host's
        // configuration as it stands then.
        let upstream = self
            .plan
            .nameserver
            .then(|| self.plan.upstream.unwrap_or_else(nameserver::host_upstream));
        let (reporter, reports) =
            report::Reporter::new().map_err(|source| NetStackError::Spawn { source })?;
        let (asking, requests) = self
            .plan
            .ask
            .map(|window| requests::Requests::new(window, self.plan.nameserver))
            .transpose()
            .map_err(|source| NetStackError::Spawn { source })?
            .unzip();
        let pump = std::thread::Builder::new()
            .name("fcage-netstack".to_string())
            .spawn(move || {
                run_caught(
                    || pump::run(tap, polled, plan, listeners, upstream, reporter, asking),
                    &running_pump,
                )
            })
            .map_err(|err| NetStackError::Spawn { source: err })?;

        Ok(NetStackHandle {
            pump: Some(pump),
            stop,
            running,
            published,
            reports: Some(reports),
            requests,
        })
    }
}

/// Runs a pump on its thread, catching a panic as [`PumpExit::Panicked`], and
/// clears `running` however the pump ends, so the handle's view of the pump is
/// always truthful and [`stop`](NetStackHandle::stop) never rethrows.
fn run_caught(pump: impl FnOnce() -> PumpExit, running: &AtomicBool) -> PumpExit {
    let exit = std::panic::catch_unwind(AssertUnwindSafe(pump));
    running.store(false, Ordering::SeqCst);
    exit.unwrap_or(PumpExit::Panicked)
}

/// Refuses an attachment that would carry the guest's connections past a
/// Landlock network grant the kernel does not enforce.
///
/// Without a stack, the sandbox's network namespace bounds what a network grant
/// governs, so the command stage narrows the grant best-effort on a kernel too
/// old for it. An attached stack gives that namespace outbound TCP to every
/// destination it forwards, and the grant becomes the only bound on the ports
/// the command connects to. `net_handled` is the launch's grant mask, and
/// `landlock_abi` probes the kernel, asked only where there is a grant.
#[cfg(feature = "hardening")]
fn ensure_net_grant_enforced(
    net_handled: u64,
    landlock_abi: impl FnOnce() -> Option<i32>,
) -> Result<(), NetStackError> {
    if net_handled == 0 {
        return Ok(());
    }
    let abi = landlock_abi();
    if crate::mechanism::HardeningPlan::net_grant_unenforced(net_handled, abi) {
        return Err(NetStackError::LandlockNetUnenforceable { abi });
    }
    Ok(())
}

/// A host listener for one published port, bound and ready for the pump.
pub(super) struct Listener {
    /// The listening socket, nonblocking.
    pub(super) socket: OwnedFd,
    /// The address it is bound to, which names the port the kernel chose
    /// where the publication asked for port 0.
    pub(super) bound: SocketAddr,
    /// The guest port each accepted connection is carried to.
    pub(super) guest_port: u16,
}

/// Binds the host listener for one publication.
fn listen(publication: &Publication) -> Result<Listener, NetStackError> {
    let failed = |source| NetStackError::Publish {
        host: publication.host,
        source,
    };
    let listener = std::net::TcpListener::bind(publication.host).map_err(failed)?;
    listener.set_nonblocking(true).map_err(failed)?;
    let bound = listener.local_addr().map_err(failed)?;
    Ok(Listener {
        socket: listener.into(),
        bound,
        guest_port: publication.guest_port,
    })
}

impl Default for NetStack {
    fn default() -> Self {
        NetStackBuilder::default()
            .build()
            .expect("the default network-stack configuration is valid")
    }
}

/// How the pump thread concluded.
enum PumpExit {
    /// The pump stopped because the handle asked it to.
    Clean,
    /// The pump stopped on an unrecoverable error of its own machinery. The
    /// error is absent where the pump stopped on something that was not a
    /// syscall failure, such as a tap that read as ended.
    Failed {
        op: &'static str,
        source: Option<io::Error>,
    },
    /// The pump panicked, and the thread that runs it caught the panic.
    Panicked,
}

/// A handle to one attached network stack.
///
/// Owns the pump thread serving one sandbox's tap device. The intended order
/// is: wait for the sandbox's command, then [`stop`](Self::stop) the stack —
/// the pump holds the sandbox's network namespace open, so it never observes
/// the sandbox's death and does not stop by itself. Dropping the handle stops
/// the pump the same way, discarding its outcome, and so can take as long. Stopping or dropping never
/// affects the sandbox: a running command merely loses connectivity.
#[derive(Debug)]
pub struct NetStackHandle {
    /// The pump thread; `None` only after `stop` or `drop` takes it.
    pump: Option<JoinHandle<PumpExit>>,
    /// What stops the pump.
    stop: poll::Stop,
    /// Cleared by the pump on every exit path.
    running: Arc<AtomicBool>,
    /// The host addresses the published ports listen on, in publication
    /// order.
    published: Vec<SocketAddr>,
    /// The receiving end of the pump's reports, until the caller takes it.
    reports: Option<Reports<NetStackReport>>,
    /// The receiving end of the pump's requests, where the stack asks, until the
    /// caller takes it.
    requests: Option<NetStackRequests>,
}

impl NetStackHandle {
    /// The host addresses the published ports listen on, in the order
    /// [`publish`](NetStackBuilder::publish) named them.
    ///
    /// Each is the address the listener is bound to, so a publication that
    /// asked for port 0 reports the port the kernel chose. Empty for a stack
    /// that publishes nothing.
    pub fn published(&self) -> &[SocketAddr] {
        &self.published
    }

    /// Takes the receiving end of the stack's reports: each decision the stack
    /// takes about a flow the guest opens, carried or refused and why. `None`
    /// once it has been taken.
    ///
    /// The stack reports whether or not the caller takes the reports, and
    /// never waits on a reader: its queue holds 1024 reports, and a report
    /// it has no room for is dropped and counted. A handle whose reports are
    /// never taken therefore holds 1024 at most. Dropping the receiving end
    /// stops the stack making them.
    ///
    /// The reports end once the stack has stopped and every queued report has
    /// been read, so a thread that reads them ends after [`stop`](Self::stop):
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let cage = ferroday_cage::Cage::builder().rootfs("/r").command("/bin/x").build()?;
    /// use ferroday_cage::NetStack;
    ///
    /// let stack = NetStack::builder().allow("tcp:192.0.2.0/24:443".parse()?).build()?;
    /// let pending = cage.spawn_pending()?;
    /// let mut handle = stack.attach(&pending)?;
    /// let reports = handle.take_reports().expect("the reports are not yet taken");
    /// let reader = std::thread::spawn(move || {
    ///     while let Ok(report) = reports.recv() {
    ///         if report.is_refusal() {
    ///             eprintln!("{report}");
    ///         }
    ///     }
    /// });
    /// let mut running = pending.proceed()?;
    /// let status = running.wait()?;
    /// handle.stop()?;
    /// reader.join().expect("the reader finishes");
    /// # let _ = status;
    /// # Ok(())
    /// # }
    /// ```
    pub fn take_reports(&mut self) -> Option<Reports<NetStackReport>> {
        self.reports.take()
    }

    /// Takes the receiving end of the stack's requests: each destination the
    /// stack asks about before it refuses it. `None` where
    /// [`ask`](NetStackBuilder::ask) is not set, and once it has been taken.
    ///
    /// The stack asks whether or not the caller takes the requests. What waits
    /// on one nobody answers is refused once its time is up, so a caller takes
    /// them before the command starts. [`ask`](NetStackBuilder::ask) shows it.
    pub fn take_requests(&mut self) -> Option<NetStackRequests> {
        self.requests.take()
    }

    /// Stops the stack and reports how the pump fared.
    ///
    /// Signals the pump, waits for it to exit, and returns the first error
    /// the pump stopped on, if any. A pump that failed earlier — leaving
    /// [`is_running`](Self::is_running) false — still has its outcome
    /// reported here.
    ///
    /// A command can send, close its connection and exit while the stack still
    /// holds what it sent. The pump therefore goes on until the host has taken
    /// that, for up to five seconds, and usually exits at once. A TCP flow the
    /// host has not taken all of by then is reset, and reported as
    /// [`NetStackReport::FlowCut`]. A command that still runs has what it sends
    /// carried for a quarter of a second past the last of it, within the same
    /// five seconds, and then its connections are reset on the host's side.
    pub fn stop(mut self) -> Result<(), NetStackError> {
        let pump = self
            .pump
            .take()
            .expect("a handle owns its pump thread until stop or drop consumes it");
        self.stop.send();
        match pump.join() {
            Ok(PumpExit::Clean) => Ok(()),
            Ok(PumpExit::Failed { op, source }) => Err(NetStackError::Pump { op, source }),
            // The pump's thread catches its panics; a join error means a panic
            // escaped the catch, which is a panic all the same. Report, not
            // rethrow.
            Ok(PumpExit::Panicked) | Err(_) => Err(NetStackError::PumpPanicked),
        }
    }

    /// Whether the pump thread is still serving the tap device.
    ///
    /// False once the stack has stopped — after [`stop`](Self::stop), or on
    /// its own if the pump hit an unrecoverable error (reported by `stop`).
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
}

impl Drop for NetStackHandle {
    fn drop(&mut self) {
        self.stop.send();
        // Join so the tap descriptor is closed — and the sandbox's namespace
        // released — before drop returns; the outcome is discarded, stop()
        // being the reporting path.
        if let Some(pump) = self.pump.take() {
            let _ = pump.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn the_nameserver_is_host_3_of_each_enabled_network() {
        let stack = NetStack::default();
        assert_eq!(
            stack.nameservers(),
            [
                IpAddr::from([10, 0, 2, 3]),
                "fd00::3".parse::<IpAddr>().unwrap()
            ],
        );
        let custom = NetStack::builder()
            .ipv4_cidr(GuestSubnetV4::new(Ipv4Addr::new(192, 168, 100, 0), 24).unwrap())
            .ipv6(false)
            .build()
            .expect("a valid custom network");
        assert_eq!(custom.nameservers(), [IpAddr::from([192, 168, 100, 3])]);
        let off = NetStack::builder()
            .nameserver(false)
            .build()
            .expect("a stack without a nameserver");
        assert!(off.nameservers().is_empty());

        // A resolver waits as long as the stack does, for a nameserver of its.
        let window = Duration::from_secs(90);
        let asking = NetStack::builder().ask(window);
        assert_eq!(
            asking.clone().build().unwrap().resolver_wait(),
            Some(window)
        );
        assert_eq!(
            asking.nameserver(false).build().unwrap().resolver_wait(),
            None
        );
        assert_eq!(stack.resolver_wait(), None);
    }

    /// An attachment carries the guest's connections past a network grant
    /// only where the kernel enforces the grant: from Landlock ABI 4, with the
    /// LSM present. The kernel is asked only about a launch with a grant.
    #[cfg(feature = "hardening")]
    #[test]
    fn a_network_grant_the_kernel_cannot_enforce_refuses_the_attachment() {
        use crate::mechanism::landlock::net_access;

        for abi in [None, Some(1), Some(3)] {
            let refused = ensure_net_grant_enforced(net_access::CONNECT_TCP, || abi);
            assert!(
                matches!(
                    refused,
                    Err(NetStackError::LandlockNetUnenforceable { abi: reported }) if reported == abi
                ),
                "{abi:?}: {refused:?}",
            );
        }
        for abi in [4, 9] {
            ensure_net_grant_enforced(net_access::ALL, || Some(abi))
                .expect("a kernel at ABI 4 or later enforces the grant");
        }
        ensure_net_grant_enforced(0, || panic!("a launch without a grant probes nothing"))
            .expect("a launch without a grant is not the check's to refuse");
    }

    #[test]
    fn a_pump_that_panics_is_reported_as_a_panic_the_stack_caught() {
        let running = Arc::new(AtomicBool::new(true));
        let running_pump = Arc::clone(&running);
        let (stop, _polled) = poll::Stop::new().expect("an eventfd");
        let handle = NetStackHandle {
            pump: Some(std::thread::spawn(move || {
                run_caught(|| panic!("a pump that panics"), &running_pump)
            })),
            stop,
            running,
            published: Vec::new(),
            reports: None,
            requests: None,
        };
        let reported = handle.stop().expect_err("a panicked pump is reported");
        assert!(
            matches!(reported, NetStackError::PumpPanicked),
            "{reported:?}"
        );
        let said = reported.to_string();
        assert!(said.contains("panicked"), "{said}");
        assert!(!said.contains("failed while"), "{said}");
    }
}
