//! A network stack's configuration ([`NetStackBuilder`]): each setting, and the
//! checks [`build`](NetStackBuilder::build) holds them to before it writes the
//! plan.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::error::NetStackError;
use super::plan::{
    GATEWAY_HOST_V4, GATEWAY_HOST_V6, GUEST_HOST_V4, GUEST_HOST_V6, HostLoopback, MAX_PREFIX_V4,
    MAX_PREFIX_V6, NAMESERVER_HOST_V4, NAMESERVER_HOST_V6, Plan, PlanV4, PlanV6, Publication,
};
use super::policy::DestinationRule;
use super::{NetStack, policy, prefix};

/// The smallest usable MTU with IPv4 alone (RFC 791's reassembly minimum).
const MIN_MTU_V4: u16 = 576;
/// The smallest usable MTU when IPv6 is enabled (RFC 8200's link minimum).
const MIN_MTU_V6: u16 = 1280;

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
/// Keys are kebab-case; unknown keys are rejected; the CIDR fields read and
/// write as strings, and each destination rule as its text. In TOML:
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
/// guest-port = 80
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
    #[cfg_attr(feature = "serde", serde(with = "serde_cidr::v4"))]
    ipv4_cidr: (Ipv4Addr, u8),
    #[cfg_attr(feature = "serde", serde(with = "serde_cidr::v6"))]
    ipv6_cidr: (Ipv6Addr, u8),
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
}

impl Default for NetStackBuilder {
    fn default() -> Self {
        NetStackBuilder {
            ipv4: true,
            ipv6: true,
            ipv4_cidr: (Ipv4Addr::new(10, 0, 2, 0), 24),
            ipv6_cidr: (Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 64),
            mtu: 1500,
            interface: "tap0".to_string(),
            host_loopback: false,
            host_loopback_ports: Vec::new(),
            publish: Vec::new(),
            nameserver: true,
            upstream: None,
            allow: Vec::new(),
            deny: Vec::new(),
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

    /// Sets the IPv4 network. The default is `10.0.2.0/24`.
    ///
    /// `network` must be the network address itself — no bits set past the
    /// prefix — and the prefix length must be between 1 and 27, leaving room
    /// for the gateway at host 2 and the guest at host 15. Validated by
    /// [`build`](Self::build).
    pub fn ipv4_cidr(mut self, network: Ipv4Addr, prefix_len: u8) -> Self {
        self.ipv4_cidr = (network, prefix_len);
        self
    }

    /// Sets the IPv6 network. The default is `fd00::/64`.
    ///
    /// `network` must be the network address itself and the prefix length
    /// must be between 1 and 120, leaving the address plan the final byte.
    /// Validated by [`build`](Self::build).
    pub fn ipv6_cidr(mut self, network: Ipv6Addr, prefix_len: u8) -> Self {
        self.ipv6_cidr = (network, prefix_len);
        self
    }

    /// Sets the tap interface's MTU. The default is 1500.
    ///
    /// The minimum is 576, or 1280 while IPv6 is enabled. Validated by
    /// [`build`](Self::build).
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
    /// [nameserver](Self::nameserver). Once any allow rule is given, the
    /// nameserver answers a question for a name no allow name rule admits with
    /// NXDOMAIN, and relays nothing; an address rule admits no name. Each
    /// address the upstream's answers give an admitted name is pinned to that
    /// name for the attachment's life, past the record's own, and the rule
    /// admits a TCP flow to it. The aliases an answer passes through on the way
    /// to an address are held to the [`deny`](Self::deny) rules, and no allow
    /// rule is asked of one. A name rule admits no UDP flow, no address in a
    /// private range, and no address the guest learned other than through the
    /// nameserver: an address rule admits those. Under any name rule the
    /// nameserver answers a question for a name's HTTPS or SVCB records with
    /// none, and so a question for its records of every type, or for a zone's.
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
    /// off, with [`NetStackError::RuleInvalid`].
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
    /// of its HTTP requests, as [`allow`](Self::allow) describes. Under deny
    /// rules alone a flow to an address the guest learned other than through the
    /// nameserver is carried, so a name deny holds only where the guest resolves
    /// through the stack or names the server on the flow. It holds there with
    /// the nameserver turned off too.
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

    /// Whether IPv4 is enabled; see [`ipv4`](Self::ipv4).
    pub fn get_ipv4(&self) -> bool {
        self.ipv4
    }

    /// Whether IPv6 is enabled; see [`ipv6`](Self::ipv6).
    pub fn get_ipv6(&self) -> bool {
        self.ipv6
    }

    /// The IPv4 network and its prefix length; see [`ipv4_cidr`](Self::ipv4_cidr).
    pub fn get_ipv4_cidr(&self) -> (Ipv4Addr, u8) {
        self.ipv4_cidr
    }

    /// The IPv6 network and its prefix length; see [`ipv6_cidr`](Self::ipv6_cidr).
    pub fn get_ipv6_cidr(&self) -> (Ipv6Addr, u8) {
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

    /// Validates the configuration and freezes it into a [`NetStack`].
    pub fn build(self) -> Result<NetStack, NetStackError> {
        if !self.ipv4 && !self.ipv6 {
            return Err(NetStackError::NoProtocols);
        }
        let v4 = self
            .ipv4
            .then(|| {
                let (network, prefix_len) = self.ipv4_cidr;
                let invalid = |reason| NetStackError::PrefixInvalid {
                    network: IpAddr::V4(network),
                    prefix_len,
                    reason,
                };
                if prefix_len == 0 || prefix_len > MAX_PREFIX_V4 {
                    return Err(invalid("the IPv4 prefix length must be between 1 and 27"));
                }
                let base = u32::from(network);
                if !prefix::is_network(IpAddr::V4(network), prefix_len) {
                    return Err(invalid("the address has bits set past the prefix"));
                }
                if network.is_loopback()
                    || network.is_multicast()
                    || network.is_broadcast()
                    || network.is_link_local()
                    || network.octets()[0] == 0
                {
                    return Err(invalid("the network must be an ordinary unicast range"));
                }
                Ok(PlanV4 {
                    guest: Ipv4Addr::from(base | GUEST_HOST_V4),
                    gateway: Ipv4Addr::from(base | GATEWAY_HOST_V4),
                    nameserver: Ipv4Addr::from(base | NAMESERVER_HOST_V4),
                    prefix_len,
                })
            })
            .transpose()?;
        let v6 = self
            .ipv6
            .then(|| {
                let (network, prefix_len) = self.ipv6_cidr;
                let invalid = |reason| NetStackError::PrefixInvalid {
                    network: IpAddr::V6(network),
                    prefix_len,
                    reason,
                };
                if prefix_len == 0 || prefix_len > MAX_PREFIX_V6 {
                    return Err(invalid("the IPv6 prefix length must be between 1 and 120"));
                }
                let base = u128::from(network);
                if !prefix::is_network(IpAddr::V6(network), prefix_len) {
                    return Err(invalid("the address has bits set past the prefix"));
                }
                if base == 0 || network.is_multicast() || network.is_unicast_link_local() {
                    return Err(invalid("the network must be an ordinary unicast range"));
                }
                Ok(PlanV6 {
                    guest: Ipv6Addr::from(base | GUEST_HOST_V6),
                    gateway: Ipv6Addr::from(base | GATEWAY_HOST_V6),
                    nameserver: Ipv6Addr::from(base | NAMESERVER_HOST_V6),
                    prefix_len,
                })
            })
            .transpose()?;
        let minimum = if self.ipv6 { MIN_MTU_V6 } else { MIN_MTU_V4 };
        if self.mtu < minimum {
            return Err(NetStackError::MtuInvalid {
                mtu: self.mtu,
                minimum,
            });
        }
        if !interface_name_valid(&self.interface) {
            return Err(NetStackError::InterfaceNameInvalid {
                name: self.interface,
            });
        }
        for publication in &self.publish {
            let refused = |reason| NetStackError::PublishInvalid {
                host: publication.host,
                guest_port: publication.guest_port,
                reason,
            };
            if publication.guest_port == 0 {
                return Err(refused("the guest port must not be 0"));
            }
            let family_enabled = match publication.host {
                SocketAddr::V4(_) => v4.is_some(),
                SocketAddr::V6(_) => v6.is_some(),
            };
            if !family_enabled {
                return Err(refused(
                    "the host address's family is disabled, so the guest has no address of it to \
                     carry the connection to",
                ));
            }
        }
        if let Some(upstream) = self.upstream {
            let refused = |reason| NetStackError::UpstreamInvalid { upstream, reason };
            if !self.nameserver {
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
        }
        for rule in &self.allow {
            if rule.is_broad_wildcard() {
                return Err(NetStackError::RuleInvalid {
                    rule: rule.clone(),
                    reason: "an allow rule over every name, or every name under one label, \
                             admits nearly every destination",
                });
            }
        }
        if !self.nameserver
            && let Some(rule) = self.allow.iter().find(|rule| rule.is_name())
        {
            return Err(NetStackError::RuleInvalid {
                rule: rule.clone(),
                reason: "the stack's nameserver is turned off, and an allow name rule admits only \
                         the addresses it resolves names to",
            });
        }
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
                },
            },
        })
    }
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

/// Serde adapters presenting the CIDR fields as `"address/len"` strings, the
/// reviewable form for profile files.
#[cfg(feature = "serde")]
mod serde_cidr {
    use std::fmt;
    use std::marker::PhantomData;
    use std::str::FromStr;

    use serde::de::{self, Visitor};
    use serde::{Deserializer, Serializer};

    /// Serializes an `(address, prefix_len)` pair as `"address/len"`.
    fn serialize_pair<A: fmt::Display, S: Serializer>(
        (address, len): &(A, u8),
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{address}/{len}"))
    }

    /// Deserializes `"address/len"` into an `(address, prefix_len)` pair.
    fn deserialize_pair<'de, A, D>(
        deserializer: D,
        family: &'static str,
    ) -> Result<(A, u8), D::Error>
    where
        A: FromStr,
        D: Deserializer<'de>,
    {
        struct CidrVisitor<A> {
            family: &'static str,
            marker: PhantomData<A>,
        }

        impl<A: FromStr> Visitor<'_> for CidrVisitor<A> {
            type Value = (A, u8);

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "an {} network in \"address/len\" form", self.family)
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                let (address, len) = value
                    .split_once('/')
                    .ok_or_else(|| E::custom(format!("{value:?} has no '/' separator")))?;
                let address = address.parse().map_err(|_| {
                    E::custom(format!("{address:?} is not an {} address", self.family))
                })?;
                let len = len
                    .parse()
                    .map_err(|_| E::custom(format!("{len:?} is not a prefix length")))?;
                Ok((address, len))
            }
        }

        deserializer.deserialize_str(CidrVisitor {
            family,
            marker: PhantomData,
        })
    }

    pub(super) mod v4 {
        use std::net::Ipv4Addr;

        use serde::{Deserializer, Serializer};

        pub(crate) fn serialize<S: Serializer>(
            pair: &(Ipv4Addr, u8),
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            super::serialize_pair(pair, serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<(Ipv4Addr, u8), D::Error> {
            super::deserialize_pair(deserializer, "IPv4")
        }
    }

    pub(super) mod v6 {
        use std::net::Ipv6Addr;

        use serde::{Deserializer, Serializer};

        pub(crate) fn serialize<S: Serializer>(
            pair: &(Ipv6Addr, u8),
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            super::serialize_pair(pair, serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<(Ipv6Addr, u8), D::Error> {
            super::deserialize_pair(deserializer, "IPv6")
        }
    }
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
            // A name rule, allow or deny, with no nameserver to resolve its
            // names.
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
            .ipv4_cidr(Ipv4Addr::new(192, 168, 100, 0), 24)
            .ipv6_cidr("fdab:cd::".parse().unwrap(), 64)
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
    fn a_prefix_length_the_address_plan_cannot_take_is_refused() {
        // Refused for its length before the address is looked at: the zero
        // network's /0, the one network a /0 can be, would otherwise be
        // refused for its range.
        let for_length = |built: Result<NetStack, NetStackError>, why: &str, expected: &str| {
            let err = built.expect_err(why);
            assert!(
                matches!(err, NetStackError::PrefixInvalid { reason, .. } if reason == expected),
                "{why}: {err}"
            );
        };
        let v4 = "the IPv4 prefix length must be between 1 and 27";
        let v6 = "the IPv6 prefix length must be between 1 and 120";
        for_length(
            NetStack::builder()
                .ipv4_cidr(Ipv4Addr::new(10, 0, 2, 0), 28)
                .build(),
            "/28 cannot hold host 15 below broadcast",
            v4,
        );
        for_length(
            NetStack::builder()
                .ipv4_cidr(Ipv4Addr::UNSPECIFIED, 0)
                .build(),
            "/0 is every IPv4 address",
            v4,
        );
        for_length(
            NetStack::builder()
                .ipv6_cidr("fd00::".parse().unwrap(), 121)
                .build(),
            "/121 does not leave the final byte",
            v6,
        );
        for_length(
            NetStack::builder()
                .ipv6_cidr("::".parse().unwrap(), 0)
                .build(),
            "/0 is every IPv6 address",
            v6,
        );
    }

    #[test]
    fn host_bits_past_the_prefix_are_refused() {
        let err = NetStack::builder()
            .ipv4_cidr(Ipv4Addr::new(10, 0, 2, 5), 24)
            .build()
            .expect_err("10.0.2.5 is not a /24 network address");
        assert!(matches!(err, NetStackError::PrefixInvalid { .. }), "{err}");

        let err = NetStack::builder()
            .ipv6_cidr("fd00::1".parse().unwrap(), 64)
            .build()
            .expect_err("fd00::1 is not a /64 network address");
        assert!(matches!(err, NetStackError::PrefixInvalid { .. }), "{err}");
    }

    /// A network that is not an ordinary unicast range is refused with the
    /// reason that says so, and the ranges either side of each refused block
    /// are taken: for IPv4 the zero network, loopback, link-local and
    /// multicast, and for IPv6 the unspecified network, multicast, and
    /// link-local, `fe80::/10` to both of its ends.
    #[test]
    fn a_network_that_is_not_an_ordinary_unicast_range_is_refused() {
        let v4 = |network: &str, prefix_len| {
            NetStack::builder()
                .ipv6(false)
                .ipv4_cidr(network.parse().unwrap(), prefix_len)
                .build()
        };
        let v6 = |network: &str, prefix_len| {
            NetStack::builder()
                .ipv4(false)
                .ipv6_cidr(network.parse().unwrap(), prefix_len)
                .build()
        };
        let refused = |built: Result<NetStack, NetStackError>, network: &str, prefix_len: u8| {
            let err = built.expect_err(network);
            assert!(
                matches!(
                    err,
                    NetStackError::PrefixInvalid { reason, .. }
                        if reason == "the network must be an ordinary unicast range"
                ),
                "{network}/{prefix_len}: {err}"
            );
        };
        for (network, prefix_len) in [
            ("0.0.0.0", 8),
            ("0.1.0.0", 16),
            ("127.0.0.0", 8),
            ("127.255.255.0", 24),
            ("169.254.0.0", 16),
            ("224.0.0.0", 24),
            ("239.255.255.0", 24),
        ] {
            refused(v4(network, prefix_len), network, prefix_len);
        }
        for (network, prefix_len) in [
            ("1.0.0.0", 8),
            ("126.255.255.0", 24),
            ("128.0.0.0", 24),
            ("169.253.0.0", 16),
            ("169.255.0.0", 16),
            ("223.255.255.0", 24),
        ] {
            v4(network, prefix_len).unwrap_or_else(|err| panic!("{network}/{prefix_len}: {err}"));
        }
        for (network, prefix_len) in [
            ("::", 64),
            ("ff00::", 64),
            ("ff02::", 64),
            ("fe80::", 10),
            ("fe80::", 64),
            ("febf:ffff::", 32),
        ] {
            refused(v6(network, prefix_len), network, prefix_len);
        }
        for (network, prefix_len) in [
            ("fd00::", 64),
            ("fe7f:ffff::", 32),
            ("fec0::", 64),
            ("feff:ffff::", 32),
        ] {
            v6(network, prefix_len).unwrap_or_else(|err| panic!("{network}/{prefix_len}: {err}"));
        }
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
        assert_eq!(builder.ipv4_cidr, (Ipv4Addr::new(192, 168, 7, 0), 24));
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
            .expect_err("a CIDR without a length is refused");
        assert!(err.to_string().contains("separator"), "{err}");

        let err = toml::from_str::<NetStackBuilder>("gateway = \"10.0.2.1\"")
            .expect_err("unknown keys are refused");
        assert!(err.to_string().contains("gateway"), "{err}");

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
            .deny("192.0.2.7".parse().unwrap());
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
                "upstream",
            ],
            "the network stack's format keys moved",
        );
    }

    #[test]
    fn each_getter_reads_back_its_setting() {
        let defaults = NetStack::builder();
        assert!(defaults.get_ipv4() && defaults.get_ipv6());
        assert_eq!(defaults.get_ipv4_cidr(), (Ipv4Addr::new(10, 0, 2, 0), 24));
        assert_eq!(
            defaults.get_ipv6_cidr(),
            (Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 64)
        );
        assert_eq!(defaults.get_mtu(), 1500);
        assert_eq!(defaults.get_interface(), "tap0");
        assert!(!defaults.get_host_loopback());
        assert!(defaults.get_host_loopback_ports().is_empty());
        assert_eq!(defaults.get_publications().count(), 0);
        assert!(defaults.get_nameserver());
        assert_eq!(defaults.get_upstream(), None);
        assert!(defaults.get_allow().is_empty() && defaults.get_deny().is_empty());

        let allow: DestinationRule = "example.com:443".parse().unwrap();
        let deny: DestinationRule = "192.0.2.7".parse().unwrap();
        let set = NetStack::builder()
            .ipv4(false)
            .ipv6(false)
            .ipv4_cidr(Ipv4Addr::new(192, 168, 7, 0), 24)
            .ipv6_cidr(Ipv6Addr::new(0xfd00, 7, 0, 0, 0, 0, 0, 0), 64)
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
            .deny(deny.clone());
        assert!(!set.get_ipv4() && !set.get_ipv6());
        assert_eq!(set.get_ipv4_cidr(), (Ipv4Addr::new(192, 168, 7, 0), 24));
        assert_eq!(
            set.get_ipv6_cidr(),
            (Ipv6Addr::new(0xfd00, 7, 0, 0, 0, 0, 0, 0), 64)
        );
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
    }
}
