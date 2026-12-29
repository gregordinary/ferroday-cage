//! A network stack's configuration ([`NetStackBuilder`]): each setting, and the
//! checks [`build`](NetStackBuilder::build) holds them to before it writes the
//! plan.

use std::net::SocketAddr;
use std::time::Duration;

use super::error::NetStackError;
use super::plan::{HostLoopback, Plan, PlanV4, PlanV6, Publication};
use super::policy::{Answers, DestinationRule};
use super::subnet::{GuestSubnetV4, GuestSubnetV6};
use super::{NetStack, policy};

/// The smallest usable MTU with IPv4 alone (RFC 791's reassembly minimum).
const MIN_MTU_V4: u16 = 576;
/// The smallest usable MTU when IPv6 is enabled (RFC 8200's link minimum).
const MIN_MTU_V6: u16 = 1280;
/// The largest MTU a tap takes: the 65,535 bytes the kernel bounds any
/// interface's frame to, less the Ethernet header.
const MAX_MTU: u16 = 65_521;

/// Builder for a [`NetStack`].
///
/// The defaults follow the established userspace-networking convention:
/// IPv4 and IPv6 both enabled, the guest at `10.0.2.15/24` and `fd00::15/64`,
/// the gateway — the stack itself — at `10.0.2.2` and `fd00::2`, MTU 1500,
/// interface `tap0`. Within a configured network the stack always places the
/// gateway at host 2 and the guest at host 15.
///
/// With the `serde` feature the builder serializes and deserializes as the
/// stack specification, for embedding in a consumer's own configuration.
/// Keys are kebab-case; unknown keys are rejected; each subnet reads and
/// writes as its `ADDRESS/LENGTH` text, and each destination rule as its text.
/// [`ask`](Self::ask) is left out: whether anyone is there to answer is the
/// launch's to say, so a document that states it is refused. In TOML:
///
/// ```toml
/// ipv4-cidr = "10.0.2.0/24"
/// ipv6 = false
/// mtu = 1500
/// interface = "tap0"
/// host-loopback-ports = [5432]
/// allow = ["192.0.2.0/24", "[2001:db8::/32]:443"]
/// deny = ["192.0.2.7:22"]
///
/// [[publish]]
/// host = "127.0.0.1:8080"
/// guest-port = 8000
/// ```
#[derive(Debug, Clone)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(default, rename_all = "kebab-case", deny_unknown_fields)
)]
pub struct NetStackBuilder {
    ipv4: bool,
    ipv6: bool,
    ipv4_cidr: GuestSubnetV4,
    ipv6_cidr: GuestSubnetV6,
    mtu: u16,
    interface: String,
    host_loopback: bool,
    host_loopback_ports: Vec<u16>,
    publish: Vec<Publication>,
    nameserver: bool,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    upstream: Option<SocketAddr>,
    allow: Vec<DestinationRule>,
    deny: Vec<DestinationRule>,
    report_servers: bool,
    /// Left out of the serialized form, so a profile that states it is refused
    /// for an unknown key: a profile is written by one person and run by another,
    /// and only the one who launches the sandbox can say who answers it.
    #[cfg_attr(feature = "serde", serde(skip))]
    ask: Option<Duration>,
}

impl Default for NetStackBuilder {
    fn default() -> Self {
        NetStackBuilder {
            ipv4: true,
            ipv6: true,
            ipv4_cidr: GuestSubnetV4::default(),
            ipv6_cidr: GuestSubnetV6::default(),
            mtu: 1500,
            interface: "tap0".to_string(),
            host_loopback: false,
            host_loopback_ports: Vec::new(),
            publish: Vec::new(),
            nameserver: true,
            upstream: None,
            allow: Vec::new(),
            deny: Vec::new(),
            report_servers: false,
            ask: None,
        }
    }
}

impl NetStackBuilder {
    /// Enables or disables IPv4. Enabled by default.
    pub fn ipv4(mut self, enabled: bool) -> Self {
        self.ipv4 = enabled;
        self
    }

    /// Enables or disables IPv6. Enabled by default.
    pub fn ipv6(mut self, enabled: bool) -> Self {
        self.ipv6 = enabled;
        self
    }

    /// Sets the IPv4 network the guest's link is on. The default is
    /// `10.0.2.0/24`; [`GuestSubnetV4`] says what a subnet holds to.
    pub fn ipv4_cidr(mut self, subnet: GuestSubnetV4) -> Self {
        self.ipv4_cidr = subnet;
        self
    }

    /// Sets the IPv6 network the guest's link is on. The default is
    /// `fd00::/64`; [`GuestSubnetV6`] says what a subnet holds to.
    pub fn ipv6_cidr(mut self, subnet: GuestSubnetV6) -> Self {
        self.ipv6_cidr = subnet;
        self
    }

    /// Sets the tap interface's MTU. The default is 1500.
    ///
    /// A larger one makes a bulk TCP transfer faster, since the stack handles
    /// the guest's traffic a packet at a time. It also has the guest take the
    /// whole path to carry as much, so a UDP datagram it sends can be one the
    /// host has to fragment.
    ///
    /// The minimum is 576, or 1280 while IPv6 is enabled, and the maximum is
    /// 65,521, the most a tap takes. Validated by [`build`](Self::build).
    pub fn mtu(mut self, mtu: u16) -> Self {
        self.mtu = mtu;
        self
    }

    /// Names the tap interface inside the sandbox. The default is `tap0`.
    ///
    /// The name must satisfy the kernel's interface-name rules: 1 to 15
    /// bytes, not `.` or `..`, and free of `/`, `:`, and whitespace as the
    /// kernel reads it, which includes the vertical tab and the byte `0xA0`.
    /// It must be free of `%` too. The kernel reads a name holding one, such as
    /// `tap%d`, as a template for a name of its own choosing, while the stack
    /// configures the interface by the name given here. Validated by
    /// [`build`](Self::build).
    pub fn interface(mut self, name: impl Into<String>) -> Self {
        self.interface = name.into();
        self
    }

    /// Maps connections to the gateway address onto host loopback, on every
    /// port. Off by default.
    ///
    /// The stack never forwards guest traffic to the host's loopback
    /// addresses: `127.0.0.0/8` and `::1` destinations are refused
    /// outright. With this option, a connection to the *gateway* address
    /// (`10.0.2.2` and `fd00::2` by default) is instead forwarded to
    /// `127.0.0.1` or `::1` on the host, port preserved — the conventional
    /// way to reach a host-local service from inside the sandbox, granted
    /// deliberately rather than by making the whole loopback range
    /// reachable. TCP and UDP are mapped alike.
    ///
    /// [`host_loopback_port`](Self::host_loopback_port) grants the same
    /// mapping one port at a time, which is the narrower answer where the
    /// command needs one host service rather than all of them.
    pub fn host_loopback(mut self, enabled: bool) -> Self {
        self.host_loopback = enabled;
        self
    }

    /// Maps connections to the gateway address on `port` alone onto host
    /// loopback. Repeatable; none by default.
    ///
    /// The mapping [`host_loopback`](Self::host_loopback) grants for every
    /// port, granted for one: a connection to the gateway on `port` is
    /// forwarded to `127.0.0.1` or `::1` on the host, port preserved, and a
    /// connection to any other port of the gateway is refused. TCP and UDP are
    /// mapped alike. The ports named here and `host_loopback(true)` combine,
    /// so with both every port maps.
    pub fn host_loopback_port(mut self, port: u16) -> Self {
        self.host_loopback_ports.push(port);
        self
    }

    /// Publishes a TCP port of the guest on the host. Repeatable; none by
    /// default.
    ///
    /// [`attach`](NetStack::attach) listens on `host`, and each connection it
    /// accepts there is carried to `guest_port` on the guest's address of the
    /// same family, arriving from the gateway address. That is how a server
    /// inside the sandbox, a development web server say, is reached from the
    /// host. A connection the guest refuses, because nothing listens on the
    /// port, is reset on the host side.
    ///
    /// At most 128 published connections are carried at once, a budget apart
    /// from the guest's own connections, so neither kind can crowd out the
    /// other. A connection past it is reset on the host side as well.
    ///
    /// `host` is the caller's to choose, and it decides who else can connect.
    /// `127.0.0.1` admits the host's own processes, every local user's
    /// included. `0.0.0.0` or `::` admits whatever reaches the host over the
    /// network. Port 0 has the kernel choose a free port, which
    /// [`NetStackHandle::published`] reports. The family of `host` has to be
    /// enabled, since it decides which of the guest's addresses the
    /// connection is carried to. Validated by [`build`](Self::build), and the
    /// listener is bound by `attach`.
    ///
    /// [`NetStackHandle::published`]: crate::netstack::NetStackHandle::published
    pub fn publish(mut self, host: SocketAddr, guest_port: u16) -> Self {
        self.publish.push(Publication { host, guest_port });
        self
    }

    /// Serves the guest's DNS from the stack itself. On by default.
    ///
    /// The nameserver answers on port 53, over UDP and TCP, at host 3 of each
    /// enabled network: `10.0.2.3` and `fd00::3` by default, the addresses
    /// [`NetStack::nameservers`] names. It relays each query to the host's own
    /// resolver, or to [`upstream`](Self::upstream)'s, and the answer back. The
    /// sandbox's `resolv.conf` has to name it for the guest to ask it, which
    /// [`CageBuilder::nameservers`](crate::CageBuilder::nameservers) arranges.
    ///
    /// The stack does not fragment, so an answer longer than one packet cannot
    /// go back over UDP. The nameserver sends a truncated answer in its place,
    /// and the guest's resolver asks again over TCP, as it does of any resolver
    /// that truncates.
    ///
    /// Under destination rules the nameserver answers a question for a name the
    /// rules refuse itself, and the names it resolves are what a name rule
    /// admits a flow by; see [`allow`](Self::allow).
    ///
    /// Off, host 3 is an address of the guest's subnet like any other, refused
    /// as the rest of it is, and the guest resolves through whatever its
    /// `resolv.conf` names that the stack forwards to. An allow name rule then
    /// has no addresses to admit, so [`build`](Self::build) refuses one. A deny
    /// name rule still refuses the server a TCP flow asks for; see
    /// [`deny`](Self::deny).
    pub fn nameserver(mut self, enabled: bool) -> Self {
        self.nameserver = enabled;
        self
    }

    /// Names the resolver the stack's nameserver asks, in place of the host's.
    ///
    /// By default the nameserver asks the first nameserver the host's
    /// `/etc/resolv.conf` names when the stack attaches, on port 53, or
    /// `127.0.0.1` where it names none, as the host's C library takes such a
    /// file. The stack's sockets are the host's, so a resolver on the host's
    /// loopback is reached, systemd-resolved's stub at `127.0.0.53` among them,
    /// although the guest's own connections to loopback are refused. The port
    /// is the caller's to give, which is how a resolver on another port is
    /// reached.
    ///
    /// [`build`](Self::build) refuses port 0, the unspecified address, and an
    /// upstream for a nameserver [`nameserver(false)`](Self::nameserver) turns
    /// off.
    pub fn upstream(mut self, resolver: SocketAddr) -> Self {
        self.upstream = Some(resolver);
        self
    }

    /// Admits the destinations `rule` matches. Repeatable; none by default.
    ///
    /// Once any allow rule is given, the stack refuses every destination no
    /// allow rule admits, so the allow rules name everything the guest's flows
    /// may reach: an allow rule of `192.0.2.0/24` reads as "only
    /// `192.0.2.0/24`". A
    /// [`deny`](Self::deny) rule that matches refuses a destination whatever
    /// an allow rule says.
    ///
    /// A name rule, `example.com` or `*.example.com`, works through the stack's
    /// [nameserver](Self::nameserver). Once any allow rule is given, the nameserver
    /// answers a question for a name no allow name rule admits with NXDOMAIN, and
    /// relays nothing; an address rule admits no name. Each address the upstream's
    /// answers give an admitted name is pinned to that name, past the record's own
    /// life, and the rule admits a TCP flow to it. The stack holds 4,096 pins and
    /// evicts the one taken or renewed longest ago past that, and an address whose
    /// pins are all evicted is one the nameserver resolved no name to until the
    /// guest resolves the name again. The aliases an answer passes through on the
    /// way to an address are held to the [`deny`](Self::deny) rules, and no allow
    /// rule is asked of one. A name rule admits no UDP flow, no address in a
    /// private range, and no address the guest learned other than through the
    /// nameserver: an address rule admits those. Under any name rule the nameserver
    /// answers a question for a name's HTTPS or SVCB records with none, and so a
    /// question for its records of every type, or for a zone's.
    ///
    /// Many sites share an address on a content network, and the name a client
    /// sends picks the site. So a TCP flow an allow name rule admits forwards
    /// nothing the guest sends until the stack has read the server its first
    /// bytes ask for: the server name of a TLS ClientHello, or the host of an
    /// HTTP/1 request. An allow name rule must admit that server on the flow's
    /// port too. A flow an address rule admits is not held to the allow rules
    /// this way, since the address is the grant. A refusal there is answered in
    /// the flow's own protocol, a TLS alert or an HTTP `403`, before the flow
    /// is closed. First bytes that are neither TLS nor HTTP are carried as they
    /// stand, and so is a ClientHello or a request naming no server. A
    /// ClientHello carrying Encrypted Client Hello is refused, a browser's
    /// GREASE one included, since its server reads a name the stack cannot.
    ///
    /// Each later request on an HTTP/1 connection is read and held to the rules
    /// as the first is, and one refused resets the flow. So does a request
    /// whose end two servers could find in different places, bytes behind a
    /// request that begin none, and a request to upgrade to a protocol other
    /// than WebSocket, HTTP/2 (`h2c`) among them. What follows a `CONNECT`, or a
    /// request to upgrade to WebSocket, waits on the server's answer, and is
    /// carried as it stands where the server grants it.
    ///
    /// Inside TLS the stack sees nothing after the first ClientHello, a second
    /// after a HelloRetryRequest and the HTTP host included, so a client that
    /// names an admitted server and asks it for another site reaches that site
    /// wherever the content network routes such a request.
    ///
    /// The rules decide the destinations the stack would otherwise carry.
    /// Those it refuses under any configuration, loopback and link-local among
    /// them, stay refused, and no rule admits them. The gateway's
    /// [loopback mapping](Self::host_loopback) and the
    /// [published ports](Self::publish) are grants of their own, which the rules
    /// do not decide.
    ///
    /// The stack reports each flow and each question it decides, naming the
    /// rule that admitted or refused it; see [`NetStackHandle::take_reports`].
    ///
    /// [`build`](Self::build) refuses `*`, and a wildcard over the names under
    /// one label such as `*.com`, as an allow rule, since either admits nearly
    /// every name. It refuses an allow name rule where the nameserver is turned
    /// off, with [`NetStackError::RuleInvalid`]. The wildcard refusal guards
    /// against an obvious mistake and does not judge the zone. A wildcard
    /// admits every name under it, whoever registers or hosts that name, so
    /// one over a public suffix of more than one label, `*.co.uk`,
    /// `*.github.io` or a cloud provider's zone of customer names, builds and
    /// admits every registrant below it.
    ///
    /// ```
    /// use ferroday_cage::{NetStack, Transport};
    ///
    /// let stack = NetStack::builder()
    ///     .allow("192.0.2.0/24".parse()?)
    ///     .allow("[2001:db8::/32]:443".parse()?)
    ///     .allow("*.example.com:443".parse()?)
    ///     .deny("192.0.2.7:22".parse()?)
    ///     .build()?;
    /// assert!(stack.forwards(Transport::Tcp, "192.0.2.8:22".parse()?));
    /// assert!(!stack.forwards(Transport::Tcp, "192.0.2.7:22".parse()?));
    /// assert!(!stack.forwards(Transport::Tcp, "[2001:db8::1]:80".parse()?));
    /// assert!(!stack.forwards(Transport::Tcp, "203.0.113.9:443".parse()?));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// [`NetStackHandle::take_reports`]: crate::netstack::NetStackHandle::take_reports
    pub fn allow(mut self, rule: DestinationRule) -> Self {
        self.allow.push(rule);
        self
    }

    /// Refuses the destinations `rule` matches, whatever an
    /// [`allow`](Self::allow) rule admits. Repeatable; none by default.
    ///
    /// With deny rules alone, the stack carries every destination no deny rule
    /// refuses: a deny rule of `192.168.0.0/16` reads as "everything but
    /// `192.168.0.0/16`".
    ///
    /// A deny name rule without ports has the nameserver answer a question for
    /// a name it matches with NXDOMAIN. With ports or without, it refuses a
    /// flow on its ports to an address the nameserver resolved such a name to,
    /// over either transport unless `tcp:` qualifies it, and a TCP flow on its
    /// ports that asks for such a name as its server, in a ClientHello or in any
    /// of its HTTP requests, as [`allow`](Self::allow) describes. Unless `tcp:`
    /// qualifies it, it also refuses a QUIC connection on a UDP flow on its
    /// ports that asks for such a name in the ClientHello its client's Initial
    /// packets carry. The stack reads QUIC versions 1 and 2, and holds the
    /// flow's datagrams while a ClientHello on it is unfinished. It carries a
    /// datagram that holds no Initial of either version as it stands: a server
    /// that speaks another version reads a ClientHello there the stack does
    /// not. Under deny rules alone a flow to an address the guest learned other
    /// than through the nameserver is carried, so a name deny holds only where
    /// the guest resolves through the stack or names the server on the flow. It
    /// holds there with the nameserver turned off too.
    ///
    /// A deny name rule matches the aliases an answer passes through as it does
    /// the name the guest asked for: the names its CNAME records lead to from
    /// that one. Without ports, the rule has the nameserver answer NXDOMAIN in
    /// place of an answer, of any type, that passes through an alias it matches.
    /// With ports, it refuses the flows on them to the answer's addresses. An
    /// alias the upstream's answer does not write is not seen, as where a zone
    /// gives another name's addresses as its own.
    ///
    /// What the rules decide, and what they leave to grants of their own, is
    /// as [`allow`](Self::allow) describes.
    pub fn deny(mut self, rule: DestinationRule) -> Self {
        self.deny.push(rule);
        self
    }

    /// Reads each flow the guest opens for the servers it asks for, and reports
    /// them as [`NetStackReport::ServerAsked`], whatever the destination rules.
    /// Off by default.
    ///
    /// A flow is reported when the guest opens it, before it has sent anything,
    /// by the name last resolved to its address. On a content network many names
    /// share an address, and what the guest sends on the flow names the one it
    /// connected for: a TLS server name, over TCP or in a QUIC connection's
    /// Initial packets, or the host of each HTTP/1 request. The stack reads it
    /// on the flows a name rule holds to it, and reports the servers it reads
    /// there, with this setting or without it. With this setting it reads every
    /// other flow the guest opens too, those the gateway address maps to the
    /// host's loopback among them. It reads neither a connection to a
    /// [published](Self::publish) port nor one to the stack's nameserver.
    ///
    /// The setting refuses nothing and holds nothing back. What the guest sends
    /// goes to the host as it comes, and the stack reads it once the host has
    /// taken it. A flow that names no server, or whose bytes the stack does not
    /// read, is carried and makes no such report. A ClientHello that carries
    /// Encrypted Client Hello is one the stack does not read, and a client that
    /// sends a decoy of it in every ClientHello, as browsers do, goes
    /// unreported.
    ///
    /// [`NetStackReport::ServerAsked`]: crate::netstack::NetStackReport::ServerAsked
    pub fn report_servers(mut self, enabled: bool) -> Self {
        self.report_servers = enabled;
        self
    }

    /// Has the stack ask its caller before it refuses a destination no rule
    /// matches, and wait `window` for each answer. Off by default.
    ///
    /// The stack asks through [`NetStackHandle::take_requests`], and holds what
    /// the guest attempted meanwhile. The attempt goes on once the caller allows
    /// it. It is refused once the caller refuses it, or `window` passes without
    /// an answer. An answer stands for as long as the stack is attached; see
    /// [`NetStackRequest`].
    ///
    /// Once asking is on, no destination is admitted by default. One an
    /// [`allow`](Self::allow) rule admits is carried, one a [`deny`](Self::deny)
    /// rule matches is refused, and the stack asks about the rest, with no allow
    /// rule given too. It asks about:
    ///
    /// - A question for a name's addresses, or for its HTTPS or SVCB records.
    ///   Nothing about the name leaves the host before the answer.
    /// - A TCP connection attempt, or a UDP flow's first datagram, to an address
    ///   no rule admits.
    ///
    /// It refuses the rest as it does where it does not ask: a destination it
    /// refuses under any configuration, a question of another type for a name not
    /// yet allowed, a server a flow asks for that no rule admits, and a
    /// destination no rule can spell.
    ///
    /// An allowed name admits what an allow name rule does, so a UDP flow, or one
    /// to a local address, is asked about by its address.
    ///
    /// The guest decides how much is asked, so what waits is bounded: 32 requests
    /// at once, 64 questions, and the first frames of 64 flows. A destination past
    /// that is refused as [`FlowRefusal::TooManyAsked`]. A window of zero refuses
    /// each attempt at once, and the answer then counts for the next.
    ///
    /// A program may give up before the answer comes, and the answer then counts
    /// for its next attempt. A resolver often gives up within ten seconds. Give
    /// the sandbox the wait [`NetStack::resolver_wait`] returns, beside the
    /// stack's nameservers, and it waits for the caller. While the stack asks, its
    /// nameserver asks the host's resolver a second time where an answer is lost,
    /// since the sandbox's resolver no longer does so soon.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use std::time::Duration;
    ///
    /// use ferroday_cage::{Cage, NetStack};
    ///
    /// let stack = NetStack::builder()
    ///     .allow("example.com".parse()?)
    ///     .ask(Duration::from_secs(120))
    ///     .build()?;
    /// let cage = Cage::builder()
    ///     .rootfs("/srv/rootfs")
    ///     .nameservers(stack.nameservers())
    ///     .resolver_wait(stack.resolver_wait())
    ///     .command("/usr/bin/job")
    ///     .build()?;
    /// let pending = cage.spawn_pending()?;
    /// let mut handle = stack.attach(&pending)?;
    /// let requests = handle.take_requests().expect("the stack asks");
    /// let answers = std::thread::spawn(move || {
    ///     while let Ok(request) = requests.recv() {
    ///         match request.suggested().to_string().as_str() {
    ///             "static.example.net" => request.allow(),
    ///             _ => request.refuse(),
    ///         }
    ///     }
    /// });
    /// let mut running = pending.proceed()?;
    /// let status = running.wait()?;
    /// handle.stop()?;
    /// answers.join().expect("the requests end with the stack");
    /// # let _ = status;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`NetStackHandle::take_requests`]: crate::netstack::NetStackHandle::take_requests
    /// [`NetStackRequest`]: crate::netstack::NetStackRequest
    /// [`FlowRefusal::TooManyAsked`]: crate::netstack::FlowRefusal::TooManyAsked
    pub fn ask(mut self, window: Duration) -> Self {
        self.ask = Some(window);
        self
    }

    /// Whether IPv4 is enabled; see [`ipv4`](Self::ipv4).
    pub fn get_ipv4(&self) -> bool {
        self.ipv4
    }

    /// Whether IPv6 is enabled; see [`ipv6`](Self::ipv6).
    pub fn get_ipv6(&self) -> bool {
        self.ipv6
    }

    /// The IPv4 network; see [`ipv4_cidr`](Self::ipv4_cidr).
    pub fn get_ipv4_cidr(&self) -> GuestSubnetV4 {
        self.ipv4_cidr
    }

    /// The IPv6 network; see [`ipv6_cidr`](Self::ipv6_cidr).
    pub fn get_ipv6_cidr(&self) -> GuestSubnetV6 {
        self.ipv6_cidr
    }

    /// The tap interface's MTU; see [`mtu`](Self::mtu).
    pub fn get_mtu(&self) -> u16 {
        self.mtu
    }

    /// The tap interface's name; see [`interface`](Self::interface).
    pub fn get_interface(&self) -> &str {
        &self.interface
    }

    /// Whether every port of the gateway maps onto host loopback; see
    /// [`host_loopback`](Self::host_loopback).
    pub fn get_host_loopback(&self) -> bool {
        self.host_loopback
    }

    /// The ports of the gateway mapped onto host loopback one at a time, in the
    /// order they were named; see [`host_loopback_port`](Self::host_loopback_port).
    pub fn get_host_loopback_ports(&self) -> &[u16] {
        &self.host_loopback_ports
    }

    /// The published ports, each the host address listened on and the guest
    /// port its connections are carried to, in the order they were published.
    ///
    /// [`NetStackHandle::published`] reports the address each listener is bound
    /// to, in the same order, which is how a caller learns the port the kernel
    /// chose for a publication on port 0.
    ///
    /// [`NetStackHandle::published`]: crate::netstack::NetStackHandle::published
    pub fn get_publications(&self) -> impl Iterator<Item = (SocketAddr, u16)> + '_ {
        self.publish
            .iter()
            .map(|publication| (publication.host, publication.guest_port))
    }

    /// Whether the stack serves the guest's DNS; see
    /// [`nameserver`](Self::nameserver).
    pub fn get_nameserver(&self) -> bool {
        self.nameserver
    }

    /// The resolver the nameserver asks in place of the host's, where one is
    /// named; see [`upstream`](Self::upstream).
    pub fn get_upstream(&self) -> Option<SocketAddr> {
        self.upstream
    }

    /// The allow rules, in the order they were given; see
    /// [`allow`](Self::allow).
    pub fn get_allow(&self) -> &[DestinationRule] {
        &self.allow
    }

    /// The deny rules, in the order they were given; see [`deny`](Self::deny).
    pub fn get_deny(&self) -> &[DestinationRule] {
        &self.deny
    }

    /// Whether the stack reads every flow for the servers it asks for; see
    /// [`report_servers`](Self::report_servers).
    pub fn get_report_servers(&self) -> bool {
        self.report_servers
    }

    /// How long the stack waits for its caller's answer about a destination no
    /// rule matches, or `None` where it does not ask; see [`ask`](Self::ask).
    pub fn get_ask(&self) -> Option<Duration> {
        self.ask
    }

    /// Validates the configuration and freezes it into a [`NetStack`].
    pub fn build(self) -> Result<NetStack, NetStackError> {
        if !self.ipv4 && !self.ipv6 {
            return Err(NetStackError::NoProtocols);
        }
        let v4 = self.ipv4.then(|| PlanV4::of(self.ipv4_cidr));
        let v6 = self.ipv6.then(|| PlanV6::of(self.ipv6_cidr));
        validate_mtu(self.mtu, self.ipv6)?;
        if !interface_name_valid(&self.interface) {
            return Err(NetStackError::InterfaceNameInvalid {
                name: self.interface,
            });
        }
        validate_publications(&self.publish, v4.is_some(), v6.is_some())?;
        if let Some(upstream) = self.upstream {
            validate_upstream(upstream, self.nameserver)?;
        }
        validate_rules(&self.allow, self.nameserver)?;
        Ok(NetStack {
            plan: Plan {
                v4,
                v6,
                mtu: self.mtu,
                interface: self.interface,
                host_loopback: HostLoopback {
                    all: self.host_loopback,
                    ports: self.host_loopback_ports.into_iter().collect(),
                },
                publish: self.publish,
                nameserver: self.nameserver,
                upstream: self.upstream,
                policy: policy::Policy {
                    allow: self.allow,
                    deny: self.deny,
                    own: Vec::new(),
                    answers: self.ask.map(|_| Answers::default()),
                },
                report_servers: self.report_servers,
                ask: self.ask,
            },
        })
    }
}

/// Refuses an MTU below what the enabled protocols need, IPv6's link minimum
/// where IPv6 is on and IPv4's reassembly minimum otherwise, and one above what
/// a tap takes, which the kernel would refuse as the stack attaches.
fn validate_mtu(mtu: u16, ipv6: bool) -> Result<(), NetStackError> {
    let minimum = if ipv6 { MIN_MTU_V6 } else { MIN_MTU_V4 };
    if !(minimum..=MAX_MTU).contains(&mtu) {
        return Err(NetStackError::MtuInvalid {
            mtu,
            minimum,
            maximum: MAX_MTU,
        });
    }
    Ok(())
}

/// Refuses a publication to guest port 0, or one whose host address is of a
/// family the plan does not enable (`v4` and `v6` say which it does): the
/// guest has no address of that family to carry the connection to.
fn validate_publications(publish: &[Publication], v4: bool, v6: bool) -> Result<(), NetStackError> {
    for publication in publish {
        let refused = |reason| NetStackError::PublishInvalid {
            host: publication.host,
            guest_port: publication.guest_port,
            reason,
        };
        if publication.guest_port == 0 {
            return Err(refused("the guest port must not be 0"));
        }
        let family_enabled = match publication.host {
            SocketAddr::V4(_) => v4,
            SocketAddr::V6(_) => v6,
        };
        if !family_enabled {
            return Err(refused(
                "the host address's family is disabled, so the guest has no address of it to \
                 carry the connection to",
            ));
        }
    }
    Ok(())
}

/// Refuses an upstream resolver nothing would ask, where the stack's
/// nameserver is off, and one no address names: port 0, or the unspecified
/// address.
fn validate_upstream(upstream: SocketAddr, nameserver: bool) -> Result<(), NetStackError> {
    let refused = |reason| NetStackError::UpstreamInvalid { upstream, reason };
    if !nameserver {
        return Err(refused(
            "the nameserver is turned off, so nothing would ask the resolver",
        ));
    }
    if upstream.port() == 0 {
        return Err(refused("port 0 names no resolver"));
    }
    if upstream.ip().is_unspecified() {
        return Err(refused("the unspecified address names no resolver"));
    }
    Ok(())
}

/// Refuses an allow rule the stack cannot use: one over every name, or every
/// name under one label, which admits nearly every destination, and then any
/// name rule where the stack's nameserver is off, which resolves the names it
/// admits addresses by.
///
/// The first refusal guards against an obvious mistake, and judges a
/// wildcard's shape rather than its zone
/// ([`DestinationRule::is_broad_wildcard`]). A wildcard over a public suffix
/// of more than one label builds.
///
/// A rule the caller allows when the stack asks is held to the same.
pub(super) fn validate_rules(
    allow: &[DestinationRule],
    nameserver: bool,
) -> Result<(), NetStackError> {
    for rule in allow {
        if rule.is_broad_wildcard() {
            return Err(NetStackError::RuleInvalid {
                rule: rule.clone(),
                reason: "an allow rule over every name, or every name under one label, \
                         admits nearly every destination",
            });
        }
    }
    if !nameserver && let Some(rule) = allow.iter().find(|rule| rule.is_name()) {
        return Err(NetStackError::RuleInvalid {
            rule: rule.clone(),
            reason: "the stack's nameserver is turned off, and an allow name rule admits only \
                     the addresses it resolves names to",
        });
    }
    Ok(())
}

/// Mirrors the kernel's `dev_valid_name`: 1 to 15 bytes (`IFNAMSIZ` minus
/// the terminator), not `.` or `..`, and free of `/`, `:`, and every byte the
/// kernel's `isspace` accepts. NUL is additionally rejected so the name embeds
/// cleanly in the NUL-terminated kernel requests.
///
/// `%` is refused as well, though `dev_valid_name` accepts it. Creating the
/// tap expands a name holding one as a template, `tap%d` to `tap0`, and the
/// configuration requests that follow name the interface as configured, a name
/// no interface has. A valid name is therefore the interface's exact name.
fn interface_name_valid(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && name != "."
        && name != ".."
        && !name.bytes().any(|byte| {
            byte == b'/' || byte == b':' || byte == b'%' || byte == 0 || kernel_isspace(byte)
        })
}

/// The kernel's `isspace`, which its `_ctype` table defines over bytes: tab,
/// line feed, vertical tab, form feed, carriage return, space, and `0xA0`, the
/// Latin-1 no-break space.
///
/// Wider than [`u8::is_ascii_whitespace`] by the vertical tab and `0xA0`. The
/// kernel tests the name byte by byte, so `0xA0` refuses every UTF-8 sequence
/// that ends in it, `à` (`C3 A0`) among them.
fn kernel_isspace(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | 0x0B | 0x0C | b'\r' | b' ' | 0xA0)
}

/// Plans the stack's tests build through the builder.
#[cfg(test)]
pub(super) mod fixture {
    use crate::netstack::NetStack;
    use crate::netstack::plan::Plan;

    /// The default plan under `allow` and `deny` rules, given as text.
    pub(in crate::netstack) fn ruled(
        allow: &[&str],
        deny: &[&str],
        host_loopback_port: Option<u16>,
    ) -> Plan {
        let mut builder = NetStack::builder();
        for rule in allow {
            builder = builder.allow(rule.parse().unwrap());
        }
        for rule in deny {
            builder = builder.deny(rule.parse().unwrap());
        }
        if let Some(port) = host_loopback_port {
            builder = builder.host_loopback_port(port);
        }
        builder.build().expect("address rules build").plan
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn the_default_configuration_builds() {
        let stack = NetStack::builder().build().expect("the defaults are valid");
        let v4 = stack.plan.v4.expect("IPv4 is on by default");
        assert_eq!(v4.guest, Ipv4Addr::new(10, 0, 2, 15));
        assert_eq!(v4.gateway, Ipv4Addr::new(10, 0, 2, 2));
        assert_eq!(v4.prefix_len, 24);
        let v6 = stack.plan.v6.expect("IPv6 is on by default");
        assert_eq!(v6.guest, "fd00::15".parse::<Ipv6Addr>().unwrap());
        assert_eq!(v6.gateway, "fd00::2".parse::<Ipv6Addr>().unwrap());
        assert_eq!(v6.prefix_len, 64);
        assert_eq!(stack.plan.mtu, 1500);
        assert_eq!(stack.plan.interface, "tap0");
    }

    #[test]
    fn an_upstream_that_cannot_be_asked_is_refused() {
        for (builder, said) in [
            (
                NetStack::builder().upstream("127.0.0.53:0".parse().unwrap()),
                "port 0",
            ),
            (
                NetStack::builder().upstream("0.0.0.0:53".parse().unwrap()),
                "unspecified",
            ),
            (
                NetStack::builder()
                    .nameserver(false)
                    .upstream("127.0.0.53:53".parse().unwrap()),
                "turned off",
            ),
        ] {
            let err = builder.build().expect_err("an unusable upstream");
            assert!(
                matches!(err, NetStackError::UpstreamInvalid { .. }),
                "{err}"
            );
            assert!(err.to_string().contains(said), "{err}");
        }
        NetStack::builder()
            .upstream("127.0.0.53:53".parse().unwrap())
            .build()
            .expect("a loopback resolver is the stack's to ask");
    }

    #[test]
    fn the_destination_rules_reach_the_plan_in_order() {
        let stack = NetStack::builder()
            .allow("192.0.2.0/24".parse().unwrap())
            .deny("192.0.2.7".parse().unwrap())
            .allow("198.51.100.0/24:443".parse().unwrap())
            .build()
            .expect("address rules build");
        let written = |rules: &[DestinationRule]| -> Vec<String> {
            rules.iter().map(ToString::to_string).collect()
        };
        assert_eq!(
            written(&stack.plan.policy.allow),
            ["192.0.2.0/24", "198.51.100.0/24:443"]
        );
        assert_eq!(written(&stack.plan.policy.deny), ["192.0.2.7"]);
        let open = NetStack::default().plan.policy;
        assert!(open.allow.is_empty() && open.deny.is_empty());
    }

    #[test]
    fn a_rule_the_stack_cannot_use_is_refused() {
        let rule = |text: &str| text.parse::<DestinationRule>().unwrap();
        for (builder, refused, said) in [
            // An allow rule that admits nearly everything, as a rule of any
            // kind would be refused where the stack matched names.
            (NetStack::builder().allow(rule("*")), "*", "every name"),
            (
                NetStack::builder().allow(rule("tcp:*.com:443")),
                "tcp:*.com:443",
                "every name",
            ),
            // An allow name rule with no nameserver to resolve its names.
            (
                NetStack::builder()
                    .nameserver(false)
                    .allow(rule("example.com")),
                "example.com",
                "turned off",
            ),
        ] {
            let err = builder.build().expect_err(refused);
            match &err {
                NetStackError::RuleInvalid { rule, .. } => assert_eq!(rule.to_string(), refused),
                other => panic!("{refused}: {other}"),
            }
            assert!(err.to_string().contains(said), "{err}");
            assert!(err.to_string().contains(refused), "{err}");
        }
        // A name rule the nameserver resolves for builds, a deny over every
        // name among them, and a deny name rule builds without the
        // nameserver, since the server a flow asks for gives it names to
        // match.
        for builder in [
            NetStack::builder().allow(rule("example.com")),
            NetStack::builder()
                .allow(rule("192.0.2.0/24"))
                .deny(rule("*.example.com")),
            NetStack::builder().deny(rule("*")).deny(rule("*.com")),
            NetStack::builder()
                .nameserver(false)
                .allow(rule("192.0.2.0/24"))
                .deny(rule("*.example.com")),
        ] {
            builder
                .build()
                .expect("a name rule something gives names to match");
        }
    }

    #[test]
    fn a_custom_network_places_the_plan_within_it() {
        let stack = NetStack::builder()
            .ipv4_cidr("192.168.100.0/24".parse().unwrap())
            .ipv6_cidr("fdab:cd::/64".parse().unwrap())
            .build()
            .expect("a valid custom network");
        let v4 = stack.plan.v4.expect("IPv4 is on");
        assert_eq!(v4.guest, Ipv4Addr::new(192, 168, 100, 15));
        assert_eq!(v4.gateway, Ipv4Addr::new(192, 168, 100, 2));
        let v6 = stack.plan.v6.expect("IPv6 is on");
        assert_eq!(v6.guest, "fdab:cd::15".parse::<Ipv6Addr>().unwrap());
        assert_eq!(v6.gateway, "fdab:cd::2".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn disabling_both_protocols_is_refused() {
        let err = NetStack::builder()
            .ipv4(false)
            .ipv6(false)
            .build()
            .expect_err("no protocols is invalid");
        assert!(matches!(err, NetStackError::NoProtocols), "{err}");
    }

    #[test]
    fn an_mtu_past_what_a_tap_takes_is_refused() {
        NetStack::builder()
            .mtu(65_521)
            .build()
            .expect("a tap takes 65,521");
        let err = NetStack::builder()
            .mtu(65_522)
            .build()
            .expect_err("the kernel refuses a tap 65,522");
        assert!(
            matches!(
                err,
                NetStackError::MtuInvalid {
                    maximum: 65_521,
                    ..
                }
            ),
            "{err}"
        );
        assert!(err.to_string().contains("above 65521"), "{err}");
    }

    #[test]
    fn the_mtu_floor_follows_the_enabled_protocols() {
        let err = NetStack::builder()
            .mtu(1279)
            .build()
            .expect_err("1279 is below the IPv6 minimum");
        assert!(
            matches!(err, NetStackError::MtuInvalid { minimum: 1280, .. }),
            "{err}"
        );

        NetStack::builder()
            .ipv6(false)
            .mtu(576)
            .build()
            .expect("576 suffices for IPv4 alone");

        let err = NetStack::builder()
            .ipv6(false)
            .mtu(575)
            .build()
            .expect_err("575 is below the IPv4 minimum");
        assert!(
            matches!(err, NetStackError::MtuInvalid { minimum: 576, .. }),
            "{err}"
        );
    }

    #[test]
    fn interface_names_follow_the_kernel_rules() {
        for name in [
            "",
            ".",
            "..",
            "a/b",
            "a:b",
            "a b",
            "sixteen-byte-name",
            // The two the kernel's `isspace` adds to ASCII whitespace: the
            // vertical tab, and 0xA0 as a byte of any UTF-8 sequence.
            "a\u{b}b",
            "a\u{a0}b",
            "\u{e0}",
            // Valid to the kernel, which reads it as a template and names the
            // interface itself.
            "tap%d",
            "a%b",
        ] {
            let err = NetStack::builder()
                .interface(name)
                .build()
                .expect_err("an invalid interface name is refused");
            assert!(
                matches!(err, NetStackError::InterfaceNameInvalid { .. }),
                "{name:?}: {err}"
            );
        }
        NetStack::builder()
            .interface("fifteen-byte-nm")
            .build()
            .expect("a 15-byte name is the longest valid one");
        // Other bytes past ASCII are names to the kernel.
        NetStack::builder()
            .interface("\u{e9}th0")
            .build()
            .expect("a name the kernel accepts");
    }

    #[test]
    fn a_publication_needs_a_guest_port_and_an_enabled_family() {
        let err = NetStack::builder()
            .publish("127.0.0.1:8080".parse().unwrap(), 0)
            .build()
            .expect_err("guest port 0 names nothing to connect to");
        assert!(matches!(err, NetStackError::PublishInvalid { .. }), "{err}");

        let err = NetStack::builder()
            .ipv6(false)
            .publish("[::1]:8080".parse().unwrap(), 80)
            .build()
            .expect_err("an IPv6 listener has no guest address to reach");
        assert!(matches!(err, NetStackError::PublishInvalid { .. }), "{err}");

        let stack = NetStack::builder()
            .publish("127.0.0.1:0".parse().unwrap(), 80)
            .publish("[::1]:0".parse().unwrap(), 443)
            .build()
            .expect("a publication in each enabled family");
        assert_eq!(stack.plan.publish.len(), 2, "both are kept, in order");
        assert_eq!(stack.plan.publish[1].guest_port, 443);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn the_builder_round_trips_through_serde() {
        let toml = "ipv4-cidr = \"192.168.7.0/24\"\nipv6 = false\ninterface = \"net0\"\n";
        let builder: NetStackBuilder = toml::from_str(toml).expect("the profile parses");
        assert_eq!(builder.ipv4_cidr.to_string(), "192.168.7.0/24");
        assert!(!builder.ipv6);
        assert_eq!(builder.interface, "net0");
        assert_eq!(builder.mtu, 1500, "unset keys keep their defaults");

        let serialized = toml::to_string(&builder).expect("the builder serializes");
        let reparsed: NetStackBuilder = toml::from_str(&serialized).expect("and round-trips");
        assert_eq!(reparsed.ipv4_cidr, builder.ipv4_cidr);
        assert_eq!(reparsed.ipv6_cidr, builder.ipv6_cidr);

        // The two repeatable settings: a list of ports, and an array of
        // publication tables, each with its own keys.
        let toml = "host-loopback-ports = [5432, 6379]\n\n\
                    [[publish]]\nhost = \"127.0.0.1:8080\"\nguest-port = 80\n";
        let builder: NetStackBuilder = toml::from_str(toml).expect("the profile parses");
        assert_eq!(builder.host_loopback_ports, [5432, 6379]);
        assert_eq!(
            builder.publish,
            [Publication {
                host: "127.0.0.1:8080".parse().unwrap(),
                guest_port: 80,
            }],
        );
        let serialized = toml::to_string(&builder).expect("the builder serializes");
        let reparsed: NetStackBuilder = toml::from_str(&serialized).expect("and round-trips");
        assert_eq!(reparsed.publish, builder.publish);
        assert_eq!(reparsed.host_loopback_ports, builder.host_loopback_ports);

        let err = toml::from_str::<NetStackBuilder>(
            "[[publish]]\nhost = \"127.0.0.1:8080\"\nguest-port = 80\nexpose = true\n",
        )
        .expect_err("a publication's unknown keys are refused");
        assert!(err.to_string().contains("expose"), "{err}");

        let err = toml::from_str::<NetStackBuilder>("ipv4-cidr = \"10.0.2.0\"")
            .expect_err("a subnet without a length is refused");
        assert!(err.to_string().contains("ADDRESS/LENGTH"), "{err}");
        let err = toml::from_str::<NetStackBuilder>("ipv4-cidr = \"10.0.2.0/28\"")
            .expect_err("a subnet the address plan cannot take is refused as it is read");
        assert!(err.to_string().contains("between 1 and 27"), "{err}");

        let err = toml::from_str::<NetStackBuilder>("gateway = \"10.0.2.1\"")
            .expect_err("unknown keys are refused");
        assert!(err.to_string().contains("gateway"), "{err}");

        // Whether the stack asks is the launch's to say, so a document can
        // neither carry it nor turn it on.
        let asking = NetStack::builder().ask(Duration::from_secs(120));
        let serialized = toml::to_string(&asking).expect("the builder serializes");
        let reparsed: NetStackBuilder = toml::from_str(&serialized).expect("and round-trips");
        assert_eq!(reparsed.get_ask(), None);
        for stated in ["ask = 120", "ask = true", "[ask]\nsecs = 120\nnanos = 0"] {
            let err = toml::from_str::<NetStackBuilder>(stated)
                .expect_err("a document that has the stack ask is refused");
            assert!(err.to_string().contains("unknown field `ask`"), "{err}");
        }

        // The nameserver's two keys: a switch, and the resolver as a string.
        let builder: NetStackBuilder =
            toml::from_str("nameserver = true\nupstream = \"[::1]:5353\"\n")
                .expect("the profile parses");
        assert_eq!(builder.upstream, Some("[::1]:5353".parse().unwrap()));
        let serialized = toml::to_string(&builder).expect("the builder serializes");
        let reparsed: NetStackBuilder = toml::from_str(&serialized).expect("and round-trips");
        assert_eq!(reparsed.upstream, builder.upstream);
        assert!(reparsed.nameserver);
        let unset = toml::to_string(&NetStack::builder()).expect("the defaults serialize");
        assert!(
            !unset.contains("upstream"),
            "an unset upstream is left out: {unset}"
        );

        // The destination rules: each a string in the rule grammar, written
        // back in its one spelling.
        let builder: NetStackBuilder = toml::from_str(
            "allow = [\"192.0.2.0/24\", \"[2001:DB8::/32]:443\"]\ndeny = [\"udp:192.0.2.7\"]\n\n\
             [[publish]]\nhost = \"127.0.0.1:8080\"\nguest-port = 80\n",
        )
        .expect("the profile parses");
        assert_eq!(
            builder.allow,
            [
                "192.0.2.0/24".parse::<DestinationRule>().unwrap(),
                "[2001:db8::/32]:443".parse().unwrap(),
            ],
        );
        assert_eq!(builder.deny, ["udp:192.0.2.7".parse().unwrap()]);
        let serialized = toml::to_string(&builder).expect("the builder serializes");
        assert!(
            serialized.contains("\"[2001:db8::/32]:443\""),
            "a rule renders as its text: {serialized}"
        );
        let reparsed: NetStackBuilder = toml::from_str(&serialized).expect("and round-trips");
        assert_eq!(reparsed.allow, builder.allow);
        assert_eq!(reparsed.deny, builder.deny);
        let err = toml::from_str::<NetStackBuilder>("allow = [\"example.com:0\"]")
            .expect_err("a rule outside the grammar is refused");
        assert!(err.to_string().contains("port 0"), "{err}");
    }

    /// Every key the builder's serde format can carry, pinned as the profile
    /// format's are: the format is the one a consumer embeds in a document of
    /// its own, and a field rename or a new setting would move a key silently.
    #[cfg(feature = "serde")]
    #[test]
    fn the_builder_format_keys_are_what_they_are() {
        let builder = NetStack::builder()
            .host_loopback(true)
            .host_loopback_port(5432)
            .publish("127.0.0.1:8080".parse().unwrap(), 80)
            .upstream("127.0.0.53:53".parse().unwrap())
            .allow("192.0.2.0/24".parse().unwrap())
            .deny("192.0.2.7".parse().unwrap())
            .ask(Duration::from_secs(120));
        let rendered = toml::to_string(&builder).expect("the builder serializes");
        assert_eq!(
            crate::spec::fixture::profile_keys(&rendered),
            [
                "allow",
                "deny",
                "host-loopback",
                "host-loopback-ports",
                "interface",
                "ipv4",
                "ipv4-cidr",
                "ipv6",
                "ipv6-cidr",
                "mtu",
                "nameserver",
                "publish",
                "publish[].guest-port",
                "publish[].host",
                "report-servers",
                "upstream",
            ],
            "the network stack's format keys moved",
        );
    }

    #[test]
    fn each_getter_reads_back_its_setting() {
        let defaults = NetStack::builder();
        assert!(defaults.get_ipv4() && defaults.get_ipv6());
        assert_eq!(defaults.get_ipv4_cidr().to_string(), "10.0.2.0/24");
        assert_eq!(defaults.get_ipv6_cidr().to_string(), "fd00::/64");
        assert_eq!(defaults.get_mtu(), 1500);
        assert_eq!(defaults.get_interface(), "tap0");
        assert!(!defaults.get_host_loopback());
        assert!(defaults.get_host_loopback_ports().is_empty());
        assert_eq!(defaults.get_publications().count(), 0);
        assert!(defaults.get_nameserver());
        assert_eq!(defaults.get_upstream(), None);
        assert!(defaults.get_allow().is_empty() && defaults.get_deny().is_empty());
        assert!(!defaults.get_report_servers());
        assert_eq!(defaults.get_ask(), None);

        let allow: DestinationRule = "example.com:443".parse().unwrap();
        let deny: DestinationRule = "192.0.2.7".parse().unwrap();
        let set = NetStack::builder()
            .ipv4(false)
            .ipv6(false)
            .ipv4_cidr("192.168.7.0/24".parse().unwrap())
            .ipv6_cidr("fd00:7::/64".parse().unwrap())
            .mtu(1400)
            .interface("net0")
            .host_loopback(true)
            .host_loopback_port(5432)
            .host_loopback_port(6379)
            .publish("127.0.0.1:0".parse().unwrap(), 80)
            .publish("[::1]:8443".parse().unwrap(), 443)
            .nameserver(false)
            .upstream("127.0.0.53:53".parse().unwrap())
            .allow(allow.clone())
            .deny(deny.clone())
            .report_servers(true)
            .ask(Duration::from_secs(30));
        assert_eq!(set.get_ask(), Some(Duration::from_secs(30)));
        assert!(!set.get_ipv4() && !set.get_ipv6());
        assert_eq!(set.get_ipv4_cidr().to_string(), "192.168.7.0/24");
        assert_eq!(set.get_ipv6_cidr().to_string(), "fd00:7::/64");
        assert_eq!(set.get_mtu(), 1400);
        assert_eq!(set.get_interface(), "net0");
        assert!(set.get_host_loopback());
        assert_eq!(set.get_host_loopback_ports(), [5432, 6379]);
        assert_eq!(
            set.get_publications().collect::<Vec<_>>(),
            [
                ("127.0.0.1:0".parse().unwrap(), 80),
                ("[::1]:8443".parse().unwrap(), 443),
            ]
        );
        assert!(!set.get_nameserver());
        assert_eq!(set.get_upstream(), Some("127.0.0.53:53".parse().unwrap()));
        assert_eq!(set.get_allow(), [allow]);
        assert_eq!(set.get_deny(), [deny]);
        assert!(set.get_report_servers());
    }
}
