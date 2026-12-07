//! The plan an attachment executes ([`Plan`]): the addresses the guest, the
//! gateway and the nameserver take in each network, and what a configuration
//! settles beside them.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use smoltcp::wire::{IpAddress, IpEndpoint};

use super::error::NetStackError;
use super::{nameserver, policy, prefix};

/// The guest interface's MAC address: locally administered and stable, so
/// the guest side of every exchange is deterministic.
pub(super) const GUEST_MAC: [u8; 6] = [0x02, 0xfc, 0x0d, 0x00, 0x00, 0x0f];

/// The gateway MAC address the stack's interface answers with.
pub(super) const GATEWAY_MAC: [u8; 6] = [0x02, 0xfc, 0x0d, 0x00, 0x00, 0x02];

/// The host part of the guest's IPv4 address within the configured network.
const GUEST_HOST_V4: u32 = 15;
/// The host part of the gateway's IPv4 address. The stack's interface owns
/// this address; the guest's default route points at it.
const GATEWAY_HOST_V4: u32 = 2;
/// The host part of the guest's IPv6 address (`::15`).
const GUEST_HOST_V6: u128 = 0x15;
/// The host part of the gateway's IPv6 address (`::2`).
const GATEWAY_HOST_V6: u128 = 0x2;
/// The host part of the nameserver's IPv4 address. The stack's interface owns
/// this address where the stack serves the guest's DNS.
const NAMESERVER_HOST_V4: u32 = 3;
/// The host part of the nameserver's IPv6 address (`::3`).
const NAMESERVER_HOST_V6: u128 = 0x3;

/// The widest IPv4 prefix that leaves room for the address plan: the
/// gateway at host 2 and the guest at host 15, below the broadcast address.
const MAX_PREFIX_V4: u8 = 27;
/// The widest IPv6 prefix that leaves the address plan a full final byte.
const MAX_PREFIX_V6: u8 = 120;

/// Written out as 27 and 120 in `NetStackBuilder::ipv4_cidr`'s and
/// `ipv6_cidr`'s documentation and in the refusals [`PlanV4::of`] and
/// [`PlanV6::of`] give a prefix past them.
const _: () = assert!(MAX_PREFIX_V4 == 27 && MAX_PREFIX_V6 == 120);

/// The validated address and interface plan an attachment executes.
#[derive(Debug, Clone)]
pub(super) struct Plan {
    /// The IPv4 side, when enabled.
    pub(super) v4: Option<PlanV4>,
    /// The IPv6 side, when enabled.
    pub(super) v6: Option<PlanV6>,
    /// The tap interface's MTU.
    pub(super) mtu: u16,
    /// The tap interface's name inside the sandbox.
    pub(super) interface: String,
    /// Which ports of the gateway address map to host loopback.
    pub(super) host_loopback: HostLoopback,
    /// The guest ports published on the host, in the order they were asked
    /// for.
    pub(super) publish: Vec<Publication>,
    /// Whether the stack serves the guest's DNS at its nameserver addresses.
    pub(super) nameserver: bool,
    /// The resolver the nameserver asks, where the configuration names one;
    /// otherwise the host's, read when the stack attaches.
    pub(super) upstream: Option<SocketAddr>,
    /// The caller's destination rules.
    pub(super) policy: policy::Policy,
}

impl Plan {
    /// The addresses the stack's interface holds, each with its network's
    /// prefix length: in each enabled family the gateway, then the
    /// nameserver where the stack serves one.
    pub(super) fn held(&self) -> impl Iterator<Item = (IpAddr, u8)> + '_ {
        let v4 = self.v4.iter().flat_map(move |v4| {
            let nameserver = self.nameserver.then_some(IpAddr::V4(v4.nameserver));
            [Some(IpAddr::V4(v4.gateway)), nameserver]
                .into_iter()
                .flatten()
                .map(move |address| (address, v4.prefix_len))
        });
        let v6 = self.v6.iter().flat_map(move |v6| {
            let nameserver = self.nameserver.then_some(IpAddr::V6(v6.nameserver));
            [Some(IpAddr::V6(v6.gateway)), nameserver]
                .into_iter()
                .flatten()
                .map(move |address| (address, v6.prefix_len))
        });
        v4.chain(v6)
    }

    /// Whether `destination` is the stack's nameserver: port 53 of a
    /// nameserver address, where the stack serves one.
    pub(super) fn serves(&self, destination: IpEndpoint) -> bool {
        self.nameserver
            && destination.port == nameserver::PORT
            && match IpAddr::from(destination.addr) {
                IpAddr::V4(addr) => self.v4.as_ref().is_some_and(|v4| v4.nameserver == addr),
                IpAddr::V6(addr) => self.v6.as_ref().is_some_and(|v6| v6.nameserver == addr),
            }
    }

    /// Whether `addr` is the guest's own address in its family.
    ///
    /// TCP and UDP are carried from that address alone. A segment or datagram
    /// from any other source names a peer the stack has no route to: the
    /// guest's link holds no other host, and the stack resolves no neighbor but
    /// the guest. Anything sent back to such a source waits on a hardware
    /// address that never arrives, and a UDP reply waiting at the head of its
    /// port's transmit ring holds up every reply queued behind it.
    pub(super) fn is_guest(&self, addr: IpAddress) -> bool {
        match IpAddr::from(addr) {
            IpAddr::V4(addr) => self.v4.as_ref().is_some_and(|v4| v4.guest == addr),
            IpAddr::V6(addr) => self.v6.as_ref().is_some_and(|v6| v6.guest == addr),
        }
    }
}

/// Which connections to the gateway address the stack carries to the host's
/// loopback, port preserved.
#[derive(Debug, Clone, Default)]
pub(super) struct HostLoopback {
    /// Every port, from [`NetStackBuilder::host_loopback`].
    ///
    /// [`NetStackBuilder::host_loopback`]: crate::netstack::NetStackBuilder::host_loopback
    pub(super) all: bool,
    /// The ports named one at a time, from
    /// [`NetStackBuilder::host_loopback_port`].
    ///
    /// [`NetStackBuilder::host_loopback_port`]: crate::netstack::NetStackBuilder::host_loopback_port
    pub(super) ports: BTreeSet<u16>,
}

impl HostLoopback {
    /// Whether a connection to the gateway on `port` maps to host loopback.
    pub(super) fn admits(&self, port: u16) -> bool {
        self.all || self.ports.contains(&port)
    }
}

/// One guest port published on the host: the stack listens on `host` and
/// carries each connection it accepts to `guest_port` on the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case", deny_unknown_fields)
)]
pub(super) struct Publication {
    /// The host address to listen on.
    pub(super) host: SocketAddr,
    /// The guest port each accepted connection is carried to.
    pub(super) guest_port: u16,
}

/// The IPv4 half of the plan: the guest address the tap carries, and the
/// gateway and nameserver addresses the stack's interface answers for.
#[derive(Debug, Clone)]
pub(super) struct PlanV4 {
    pub(super) guest: Ipv4Addr,
    pub(super) gateway: Ipv4Addr,
    pub(super) nameserver: Ipv4Addr,
    pub(super) prefix_len: u8,
}

impl PlanV4 {
    /// The plan of the IPv4 network `network`, `prefix_len` bits long: the
    /// guest, the gateway and the nameserver at their host parts in it.
    ///
    /// A prefix that leaves the plan no room, an address with bits set past
    /// the prefix, and a network that is not an ordinary unicast range are
    /// refused, as [`NetStackError::PrefixInvalid`].
    pub(super) fn of(network: Ipv4Addr, prefix_len: u8) -> Result<PlanV4, NetStackError> {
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
    }
}

/// The IPv6 half of the plan.
#[derive(Debug, Clone)]
pub(super) struct PlanV6 {
    pub(super) guest: Ipv6Addr,
    pub(super) gateway: Ipv6Addr,
    pub(super) nameserver: Ipv6Addr,
    pub(super) prefix_len: u8,
}

impl PlanV6 {
    /// The plan of the IPv6 network `network`, `prefix_len` bits long, as
    /// [`PlanV4::of`] makes an IPv4 one.
    pub(super) fn of(network: Ipv6Addr, prefix_len: u8) -> Result<PlanV6, NetStackError> {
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netstack::NetStack;

    #[test]
    fn the_plan_holds_and_serves_the_nameserver_only_where_it_is_on() {
        let on = NetStack::default().plan;
        let held: Vec<IpAddr> = on.held().map(|(address, _)| address).collect();
        assert_eq!(
            held,
            [
                IpAddr::from([10, 0, 2, 2]),
                IpAddr::from([10, 0, 2, 3]),
                "fd00::2".parse().unwrap(),
                "fd00::3".parse().unwrap(),
            ],
            "the gateway first in each family",
        );
        let server =
            |address: &str, port| IpEndpoint::new(address.parse::<IpAddr>().unwrap().into(), port);
        assert!(on.serves(server("10.0.2.3", 53)));
        assert!(on.serves(server("fd00::3", 53)));
        assert!(!on.serves(server("10.0.2.3", 54)), "port 53 alone");
        assert!(
            !on.serves(server("10.0.2.2", 53)),
            "the gateway is not the nameserver"
        );

        let off = NetStack::builder().nameserver(false).build().unwrap().plan;
        assert_eq!(off.held().count(), 2, "the two gateways alone");
        assert!(!off.serves(server("10.0.2.3", 53)));
    }
}
