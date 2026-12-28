//! The forwarding decision ([`host_target`]): whether the stack carries a flow
//! to a destination, and where. The refusals no configuration lifts come
//! first, the special-purpose blocks, the clouds' instance services and the
//! guest's own subnet among them, then the gateway's mapping onto the host's
//! loopback, and then the caller's destination rules.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use smoltcp::wire::IpEndpoint;

use super::super::pins::Pins;
use super::super::plan::{Plan, PlanV4, PlanV6};
use super::super::prefix;
use super::super::report::{FlowAdmission, FlowRefusal};
use super::rule::{DestinationRule, Transport};

/// Applies the forwarding policy to a guest-addressed destination over
/// `transport`: where the stack carries the flow and what admitted it, or why
/// the stack refuses it (the interface answers a refused connection with a
/// reset).
///
/// This is an egress NAT: an accepted destination is reached from the host's
/// own network position and source IP, so without destination rules the
/// sandbox can reach whatever the host can, an SSRF-style egress that is by
/// design.
///
/// The refusals no configuration lifts are:
///
/// - Multicast, broadcast, unspecified, loopback, and link-local destinations,
///   in both families. Refusing loopback specifically shields host services
///   bound to `127.0.0.1` or `::1`. Link-local covers the IPv4 cloud metadata
///   services at `169.254.169.254`.
/// - The clouds' instance services outside the link-local block: AWS's
///   `fd00:ec2::/32`, the metadata servers of Google Cloud, Oracle Cloud,
///   Akamai Cloud, Scaleway and Alibaba Cloud, and Azure's WireServer; see
///   [`INSTANCE_SERVICES`].
/// - The whole IPv4 `0.0.0.0/8` "this network" block and the IPv6 addresses that
///   embed an IPv4 one — the mapped `::ffff:a.b.c.d` and the deprecated
///   compatible `::a.b.c.d` alike — so an IPv4 refusal cannot be re-expressed in
///   the other family.
/// - An address under NAT64's well-known prefix, `64:ff9b::/96`, whose embedded
///   IPv4 address the IPv4 rules refuse, for that address's reason; see
///   [`prefix::nat64_embedded`].
/// - The guest's own subnet, which is a private link between the guest and this
///   stack. Forwarding it would send the guest's on-link traffic to the host's
///   view of those addresses instead, colliding with a real LAN wherever the two
///   overlap. This subsumes the subnet's broadcast address.
///
/// A destination past those is then held to the caller's destination rules
/// ([`Policy::decide`](crate::netstack::policy::Policy::decide)), which refuse
/// what a deny rule matches, and what no allow rule admits where there are
/// allow rules. A name rule matches the names `pins` holds at the destination's
/// address, the ones the stack's nameserver resolved to it, and a deny name
/// rule the aliases it resolved them through as well; `None` holds neither. An
/// address under NAT64's well-known prefix has the pins of the IPv4 address it
/// embeds as well as its own, as it has that address's rules.
/// Without rules the refusals above are the whole policy.
///
/// The answer names the destination by the name a name rule matched where one
/// decided, and otherwise by the name most recently resolved to its address,
/// for the flow's report. Where the stack is to ask about a name, it is that
/// one: several can share the address, and what the caller reads beside the rule
/// is what the rule admits.
///
/// A destination in a special-purpose block that falls in the guest's subnet
/// too, as a subnet the caller configures may make one, is refused for its
/// block.
///
/// Every refusal but the guest's own subnet is answered with a reset: the guest
/// routes those destinations through the gateway, so its segment arrives, finds
/// no listener waiting for it, and the interface resets it. The subnet is
/// different in kind. Those addresses are on-link from the guest's point of
/// view, so it resolves a hardware address before sending anything, and the
/// interface answers ARP and neighbor discovery only for the addresses it owns
/// — the gateway. Nothing replies, and the connection fails when the guest's
/// own address resolution gives up. That property is [held by
/// ingestion](crate::netstack::pump), not by the interface: under `any_ip`
/// smoltcp would answer for every on-link address, and a stack that did would
/// be claiming to be each of them and then resetting.
///
/// Without rules, the refusals do not shield a host service bound to a wildcard
/// address (`0.0.0.0` or `::`): that service is reachable through the host's
/// own routable IP, which is an ordinary accepted destination, and RFC 1918 LAN
/// peers are reachable too, as is a metadata service at any routable address
/// [`INSTANCE_SERVICES`] does not list. A deny rule over them, or allow rules
/// that leave them out, is how a caller bounds that. The gateway address is the
/// one special case, outside the rules: on a port `host_loopback` or
/// `host_loopback_port` admits, a connection to it maps to the host's loopback,
/// port preserved, and on any other port it is refused.
pub(in crate::netstack) fn host_target(
    transport: Transport,
    dst: IpEndpoint,
    plan: &Plan,
    pins: Option<&Pins>,
) -> Result<Carried, Refused> {
    let address = IpAddr::from(dst.addr);
    let spellings = std::iter::once(address).chain(prefix::translated(address));
    let at_each = pins
        .into_iter()
        .flat_map(move |pins| spellings.clone().map(move |address| (pins, address)));
    let names = at_each.clone().flat_map(|(pins, at)| pins.names(at));
    let aliases = at_each.flat_map(|(pins, at)| pins.aliases(at));
    let latest = names.clone().next();
    let refused = |refusal| Refused {
        refusal,
        name: latest.cloned(),
        ask: None,
    };
    let fixed = match address {
        IpAddr::V4(addr) => {
            let v4 = plan
                .v4
                .as_ref()
                .ok_or_else(|| refused(FlowRefusal::ProtocolDisabled))?;
            if addr == v4.gateway {
                let loopback = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, dst.port));
                return gateway(plan, loopback, latest).map_err(refused);
            }
            refusal_v4(addr, Some(v4))
        }
        IpAddr::V6(addr) => {
            let v6 = plan
                .v6
                .as_ref()
                .ok_or_else(|| refused(FlowRefusal::ProtocolDisabled))?;
            if addr == v6.gateway {
                let loopback = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, dst.port));
                return gateway(plan, loopback, latest).map_err(refused);
            }
            refusal_v6(addr, v6, plan.v4.as_ref())
        }
    };
    if let Some(refusal) = fixed {
        return Err(refused(refusal));
    }
    let (decision, matched) =
        plan.policy
            .decide(transport, address, dst.port, names.clone(), aliases);
    let name = matched.or(latest);
    match decision {
        Ok(admission) => Ok(Carried {
            target: SocketAddr::new(address, dst.port),
            admission,
            name: name.cloned(),
        }),
        Err(refusal) => {
            let ask = plan
                .policy
                .suggest_flow(transport, address, dst.port, names.clone(), &refusal)
                .map(Box::new);
            let asked = ask
                .as_deref()
                .and_then(|rule| names.clone().find(|name| rule.matches_name(name)));
            Err(Refused {
                refusal,
                name: asked.or(name).cloned(),
                ask,
            })
        }
    }
}

/// Where the stack carries a flow it admits, what admitted it, and the name
/// resolved to its destination: [`host_target`]'s answer for a destination it
/// does not refuse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::netstack) struct Carried {
    /// The host socket address the flow is carried to.
    pub(in crate::netstack) target: SocketAddr,
    /// What admitted the flow, for its report.
    pub(in crate::netstack) admission: FlowAdmission,
    /// The name the flow's report names its destination by.
    pub(in crate::netstack) name: Option<Arc<str>>,
}

/// Why the stack refuses a flow, and the name resolved to its destination:
/// [`host_target`]'s answer for a destination it refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::netstack) struct Refused {
    /// Why, for the flow's report.
    pub(in crate::netstack) refusal: FlowRefusal,
    /// The name the flow's report names its destination by.
    pub(in crate::netstack) name: Option<Arc<str>>,
    /// The rule that would admit the flow, where the stack asks its caller
    /// about it before refusing. Boxed, so a refusal costs no more to return
    /// where the stack does not ask.
    pub(in crate::netstack) ask: Option<Box<DestinationRule>>,
}

/// The gateway's answer: carried to `loopback`, the host's loopback on the
/// port the guest addressed, where the plan maps that port, and refused on any
/// other. `name` is the name resolved to the gateway's address, if any.
fn gateway(
    plan: &Plan,
    loopback: SocketAddr,
    name: Option<&Arc<str>>,
) -> Result<Carried, FlowRefusal> {
    if !plan.host_loopback.admits(loopback.port()) {
        return Err(FlowRefusal::GatewayUnmapped);
    }
    Ok(Carried {
        target: loopback,
        admission: FlowAdmission::HostLoopback,
        name: name.cloned(),
    })
}

/// Why the IPv4 rules refuse `addr`, other than as the gateway, or `None`
/// where they do not: the special-purpose blocks, the clouds' instance
/// services, and the guest's own subnet where the plan has an IPv4 side.
///
/// The gateway is the caller's to settle first, since a connection to it may
/// map to host loopback. Reached through NAT64 it is just an address on the
/// guest's subnet, and refused as one.
fn refusal_v4(addr: std::net::Ipv4Addr, v4: Option<&PlanV4>) -> Option<FlowRefusal> {
    let on_link = v4.is_some_and(|v4| {
        prefix::contains(IpAddr::V4(v4.gateway), v4.prefix_len, IpAddr::V4(addr))
    });
    // 0.0.0.0/8: `is_unspecified` covers only 0.0.0.0 itself, and the rest of
    // the block is no more routable.
    if addr.octets()[0] == 0 {
        Some(FlowRefusal::Unspecified)
    } else if addr.is_multicast() {
        Some(FlowRefusal::Multicast)
    } else if addr.is_broadcast() {
        Some(FlowRefusal::Broadcast)
    } else if addr.is_loopback() {
        Some(FlowRefusal::Loopback)
    } else if addr.is_link_local() {
        Some(FlowRefusal::LinkLocal)
    } else if let Some(cloud) = instance_services(IpAddr::V4(addr)) {
        Some(FlowRefusal::InstanceServices { cloud })
    } else if on_link {
        Some(FlowRefusal::GuestNetwork)
    } else {
        None
    }
}

/// Why the IPv6 rules refuse `addr`, other than as the gateway, or `None`
/// where they do not: the special-purpose blocks, the addresses that embed an
/// IPv4 one, the clouds' instance services, and the guest's own subnet.
///
/// An address under NAT64's well-known prefix is refused for its embedded
/// address's reason, which [`refusal_v4`] gives against `v4`, the plan's IPv4
/// side where it has one. The gateway is the caller's to settle first, as for
/// `refusal_v4`, and a block that falls in the guest's subnet is refused for
/// the block.
fn refusal_v6(addr: std::net::Ipv6Addr, v6: &PlanV6, v4: Option<&PlanV4>) -> Option<FlowRefusal> {
    if addr.is_unspecified() {
        Some(FlowRefusal::Unspecified)
    } else if addr.is_multicast() {
        Some(FlowRefusal::Multicast)
    } else if addr.is_loopback() {
        Some(FlowRefusal::Loopback)
    } else if addr.is_unicast_link_local() {
        Some(FlowRefusal::LinkLocal)
    } else if addr.to_ipv4().is_some() {
        // Both IPv4-in-IPv6 forms: mapped and the deprecated
        // compatible. `to_ipv4` accepts either, where `to_ipv4_mapped`
        // would let `::a.b.c.d` through.
        Some(FlowRefusal::EmbeddedIpv4)
    } else if let Some(embedded) = prefix::nat64_embedded(addr)
        && let Some(refusal) = refusal_v4(embedded, v4)
    {
        Some(refusal)
    } else if let Some(cloud) = instance_services(IpAddr::V6(addr)) {
        Some(FlowRefusal::InstanceServices { cloud })
    } else if prefix::contains(IpAddr::V6(v6.gateway), v6.prefix_len, IpAddr::V6(addr)) {
        Some(FlowRefusal::GuestNetwork)
    } else {
        None
    }
}

/// The addresses clouds serve an instance's own services at outside the
/// link-local block: each block, its prefix length, and the cloud, as a
/// [`FlowRefusal::InstanceServices`] names it.
///
/// Most clouds serve them at `169.254.169.254` or elsewhere in
/// `169.254.0.0/16`, which is refused as link-local. These are addresses the
/// host routes like any other, so nothing about the address marks them as the
/// host's own. A metadata service answers anything on the instance that asks,
/// with the instance's credentials among what it serves, so reaching one from
/// the guest would hand the guest the host's cloud identity.
///
/// - AWS reserves `fd00:ec2::/32` for them: the metadata service at
///   `fd00:ec2::254`, the DNS resolver at `fd00:ec2::253`, and the time
///   service at `fd00:ec2::123`. The whole block is refused, the resolver and
///   the time service with it, as their IPv4 counterparts are.
/// - Google Cloud serves the metadata server at `fd20:ce::254` to an instance
///   with only IPv6. Its internal networks take their ranges from `fd20::/20`,
///   so the address alone is refused.
/// - Oracle Cloud serves the metadata service at `fd00:c1::a9fe:a9fe`, which
///   cloud-init's Oracle datasource reads. A network of its customers' may take
///   its range from anywhere in `fd00::/8`, so the address alone is refused.
/// - Akamai Cloud, formerly Linode, serves the metadata service at
///   `fd00:a9fe:a9fe::1`, and Scaleway at `fd00:42::42`, each beside its
///   link-local IPv4 one. The addresses alone are refused, for the same reason.
/// - Alibaba Cloud serves the metadata service at `100.100.100.200`, and with
///   it the temporary credentials of an instance's RAM role. Its other services
///   share `100.64.0.0/10`, its resolvers among them, so the address alone is
///   refused.
/// - Azure serves its WireServer at `168.63.129.16`: the goal state and the
///   certificates its VM agent reads, the guest agent's plugin channel, and
///   the platform's DNS resolver and DHCP. The address is refused whole, the
///   resolver with it, as AWS's is. The stack's own nameserver asks the host's
///   resolver from the host, which the refusal does not reach.
const INSTANCE_SERVICES: [(IpAddr, u8, &str); 7] = [
    (
        IpAddr::V6(std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0)),
        32,
        "AWS",
    ),
    (
        IpAddr::V6(std::net::Ipv6Addr::new(
            0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254,
        )),
        128,
        "Google Cloud",
    ),
    (
        IpAddr::V6(std::net::Ipv6Addr::new(
            0xfd00, 0x00c1, 0, 0, 0, 0, 0xa9fe, 0xa9fe,
        )),
        128,
        "Oracle Cloud",
    ),
    (
        IpAddr::V6(std::net::Ipv6Addr::new(
            0xfd00, 0xa9fe, 0xa9fe, 0, 0, 0, 0, 0x0001,
        )),
        128,
        "Akamai Cloud",
    ),
    (
        IpAddr::V6(std::net::Ipv6Addr::new(
            0xfd00, 0x0042, 0, 0, 0, 0, 0, 0x0042,
        )),
        128,
        "Scaleway",
    ),
    (
        IpAddr::V4(std::net::Ipv4Addr::new(100, 100, 100, 200)),
        32,
        "Alibaba Cloud",
    ),
    (
        IpAddr::V4(std::net::Ipv4Addr::new(168, 63, 129, 16)),
        32,
        "Azure",
    ),
];

/// The cloud whose instance services `addr` is among, of
/// [`INSTANCE_SERVICES`].
fn instance_services(addr: IpAddr) -> Option<&'static str> {
    INSTANCE_SERVICES
        .iter()
        .find(|(block, length, _)| prefix::contains(*block, *length, addr))
        .map(|(_, _, cloud)| *cloud)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use smoltcp::wire::IpAddress;

    use super::*;
    use crate::netstack::NetStack;
    use crate::netstack::builder::fixture::ruled;
    use crate::netstack::policy::Answers;

    /// The default plan, with or without the loopback mapping.
    fn plan(host_loopback: bool) -> Plan {
        let stack = NetStack::builder()
            .host_loopback(host_loopback)
            .build()
            .expect("the default configuration is valid");
        stack.plan
    }

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddress::Ipv4(Ipv4Addr::new(a, b, c, d)), port)
    }

    fn v6(addr: &str, port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddress::Ipv6(addr.parse::<Ipv6Addr>().unwrap()), port)
    }

    /// Where the stack carries a flow to `dst`, or `None` where it refuses it.
    fn target(transport: Transport, dst: IpEndpoint, plan: &Plan) -> Option<SocketAddr> {
        host_target(transport, dst, plan, None)
            .ok()
            .map(|carried| carried.target)
    }

    /// Why the stack refuses a flow to `dst`, or `None` where it carries it.
    fn refusal(transport: Transport, dst: IpEndpoint, plan: &Plan) -> Option<FlowRefusal> {
        host_target(transport, dst, plan, None)
            .err()
            .map(|refused| refused.refusal)
    }

    #[test]
    fn what_the_stack_always_refuses_is_not_asked_about() {
        let mut plan = plan(false);
        plan.policy.answers = Some(Answers::default());
        for (dst, asked) in [
            (v4(127, 0, 0, 1, 80), None),
            (v4(169, 254, 169, 254, 80), None),
            (v4(168, 63, 129, 16, 80), None),
            (v4(10, 0, 2, 2, 80), None),
            (v4(10, 0, 2, 9, 80), None),
            (v6("64:ff9b::169.254.169.254", 80), None),
            (v6("::ffff:192.0.2.7", 80), None),
            // An address no block holds is the caller's to decide.
            (v4(192, 0, 2, 7, 80), Some("tcp:192.0.2.7:80")),
            (v6("2001:db8::7", 80), Some("tcp:[2001:db8::7]:80")),
        ] {
            let refused = host_target(Transport::Tcp, dst, &plan, None).unwrap_err();
            let ask = refused.ask.map(|rule| rule.to_string());
            assert_eq!(ask.as_deref(), asked, "{dst}");
        }
    }

    #[test]
    fn a_question_names_the_destination_as_the_rule_it_suggests_does() {
        // Two names at one address, the one resolved last declined, so the
        // stack asks about the other.
        let mut plan = plan(false);
        let mut answers = Answers::default();
        answers.decline("last.example".parse().unwrap());
        plan.policy.answers = Some(answers);
        let address = "198.51.100.7".parse().unwrap();
        let mut pins = Pins::default();
        pins.pin(address, &Arc::from("first.example"), &[]);
        pins.pin(address, &Arc::from("last.example"), &[]);
        let refused =
            host_target(Transport::Tcp, v4(198, 51, 100, 7, 443), &plan, Some(&pins)).unwrap_err();
        let ask = refused.ask.map(|rule| rule.to_string());
        assert_eq!(ask.as_deref(), Some("first.example:443"));
        assert_eq!(refused.name.as_deref(), Some("first.example"));
    }

    #[test]
    fn ordinary_destinations_pass_through_unchanged() {
        let plan = plan(false);
        assert_eq!(
            target(Transport::Tcp, v4(203, 0, 113, 9, 443), &plan),
            Some("203.0.113.9:443".parse().unwrap()),
        );
        assert_eq!(
            target(Transport::Tcp, v6("2001:db8::1", 443), &plan),
            Some("[2001:db8::1]:443".parse().unwrap()),
        );
    }

    #[test]
    fn loopback_link_local_and_group_destinations_are_refused() {
        let plan = plan(false);
        for (dst, why) in [
            (v4(127, 0, 0, 1, 80), FlowRefusal::Loopback),
            (v4(127, 9, 9, 9, 80), FlowRefusal::Loopback),
            (v4(169, 254, 1, 1, 80), FlowRefusal::LinkLocal),
            (v4(224, 0, 0, 1, 80), FlowRefusal::Multicast),
            (v4(255, 255, 255, 255, 80), FlowRefusal::Broadcast),
            (v4(0, 0, 0, 0, 80), FlowRefusal::Unspecified),
            // The rest of 0.0.0.0/8, not just the unspecified address itself.
            (v4(0, 1, 2, 3, 80), FlowRefusal::Unspecified),
            (v6("::1", 80), FlowRefusal::Loopback),
            (v6("fe80::1", 80), FlowRefusal::LinkLocal),
            (v6("ff02::1", 80), FlowRefusal::Multicast),
            (v6("::", 80), FlowRefusal::Unspecified),
            (v6("::ffff:127.0.0.1", 80), FlowRefusal::EmbeddedIpv4),
            (v6("::ffff:203.0.113.9", 80), FlowRefusal::EmbeddedIpv4),
            // The deprecated IPv4-compatible form of the same addresses.
            (v6("::127.0.0.1", 80), FlowRefusal::EmbeddedIpv4),
            (v6("::203.0.113.9", 80), FlowRefusal::EmbeddedIpv4),
        ] {
            assert_eq!(refusal(Transport::Tcp, dst, &plan), Some(why), "{dst}");
        }
    }

    #[test]
    fn the_cloud_metadata_services_are_refused() {
        // The IPv4 service is link-local; the clouds' IPv6 services are at
        // unique local addresses the host routes, so they are refused by name.
        let plan = plan(false);
        let services = |cloud| FlowRefusal::InstanceServices { cloud };
        for (dst, why) in [
            (v4(169, 254, 169, 254, 80), FlowRefusal::LinkLocal),
            (v6("fd00:ec2::254", 80), services("AWS")),
            (v6("fd00:ec2::253", 53), services("AWS")),
            (v6("fd00:ec2:ffff::1", 443), services("AWS")),
            (v6("fd20:ce::254", 80), services("Google Cloud")),
            (v6("fd00:c1::a9fe:a9fe", 80), services("Oracle Cloud")),
            (v6("fd00:a9fe:a9fe::1", 80), services("Akamai Cloud")),
            (v6("fd00:42::42", 80), services("Scaleway")),
            (v4(100, 100, 100, 200, 80), services("Alibaba Cloud")),
            (v4(168, 63, 129, 16, 80), services("Azure")),
            (v4(168, 63, 129, 16, 32526), services("Azure")),
            // NAT64's spelling of an IPv4 service is refused as the address it
            // embeds.
            (v6("64:ff9b::6464:64c8", 80), services("Alibaba Cloud")),
            (v6("64:ff9b::a83f:8110", 80), services("Azure")),
        ] {
            assert_eq!(
                refusal(Transport::Tcp, dst, &plan),
                Some(why.clone()),
                "{dst}"
            );
            assert_eq!(refusal(Transport::Udp, dst, &plan), Some(why), "{dst}");
        }
        // AWS's block is exactly a /32, and the others are an address each:
        // their neighbours are ordinary unique local destinations, which a
        // cloud's customers number their own networks from.
        for dst in [
            v6("fd00:ec3::254", 80),
            v6("fd00:ec1:ffff::1", 80),
            v6("fd20:ce::253", 80),
            v6("fd20:ce:1::254", 80),
            v6("fd00:c1::a9fe:a9ff", 80),
            v6("fd00:a9fe:a9fe::2", 80),
            v6("fd00:42::43", 80),
            v4(100, 100, 100, 201, 80),
            v4(168, 63, 129, 17, 80),
        ] {
            assert_eq!(
                target(Transport::Tcp, dst, &plan),
                Some(SocketAddr::from((IpAddr::from(dst.addr), dst.port))),
                "{dst}",
            );
        }
    }

    /// A name resolved to an IPv4 address holds a flow to that address by way of
    /// a translator, as an IPv4 address rule does: a deny rule of either kind
    /// refuses it, and an allow rule of either kind admits it.
    #[test]
    fn a_name_holds_its_addresses_nat64_spelling_too() {
        let mut pins = Pins::default();
        let address: IpAddr = "203.0.113.9".parse().unwrap();
        pins.pin(
            address,
            &Arc::from("name.example"),
            &[Arc::from("alias.example")],
        );
        pins.pin("10.1.2.3".parse().unwrap(), &Arc::from("name.example"), &[]);
        let decided = |allow: &[&str], deny: &[&str], dst: &str| {
            let plan = ruled(allow, deny, None);
            host_target(Transport::Tcp, v6(dst, 443), &plan, Some(&pins))
                .map(|carried| carried.name.as_deref().map(str::to_owned))
                .map_err(|refused| refused.refusal)
        };
        let translated = "64:ff9b::203.0.113.9";
        let named = Some("name.example".to_owned());
        assert_eq!(decided(&["name.example"], &[], translated), Ok(named));
        for rule in ["name.example:443", "alias.example:443"] {
            let refused = decided(&[], &[rule], translated);
            assert!(
                matches!(&refused, Err(FlowRefusal::Denied { rule: by }) if by.to_string() == rule),
                "{rule}: {refused:?}"
            );
        }
        // A name's private address is no more reached by way of a translator
        // than directly, and an address outside the prefix embeds none.
        assert!(matches!(
            decided(&["name.example"], &[], "64:ff9b::10.1.2.3"),
            Err(FlowRefusal::PrivateBehindName { .. })
        ));
        assert_eq!(
            decided(&["name.example"], &[], "64:ff9b:1::cb00:7109"),
            Err(FlowRefusal::NotResolved)
        );
    }

    #[test]
    fn nat64_carries_what_the_ipv4_rules_carry_and_nothing_else() {
        // A translator connects to the embedded IPv4 address from its own
        // position, possibly the host's, so that address is held to the IPv4
        // rules: the metadata service, loopback, and the guest's own IPv4
        // subnet stay refused when spelled under the well-known prefix.
        // Each is refused for the reason its embedded address is.
        let plan = plan(false);
        for (dst, why) in [
            (v6("64:ff9b::169.254.169.254", 80), FlowRefusal::LinkLocal),
            (v6("64:ff9b::127.0.0.1", 80), FlowRefusal::Loopback),
            (v6("64:ff9b::10.0.2.2", 80), FlowRefusal::GuestNetwork),
            (v6("64:ff9b::10.0.2.15", 80), FlowRefusal::GuestNetwork),
            (v6("64:ff9b::0.1.2.3", 80), FlowRefusal::Unspecified),
            (v6("64:ff9b::224.0.0.1", 80), FlowRefusal::Multicast),
        ] {
            assert_eq!(refusal(Transport::Tcp, dst, &plan), Some(why), "{dst}");
        }
        // What the IPv4 rules carry, a translator is asked to carry too: an
        // IPv6-only host reaches the IPv4 world this way.
        assert_eq!(
            target(Transport::Tcp, v6("64:ff9b::203.0.113.9", 443), &plan),
            Some("[64:ff9b::cb00:7109]:443".parse().unwrap()),
        );
        // Only the well-known /96 embeds an address in its last 32 bits. Its
        // neighbours, the local-use /48 among them, are ordinary destinations.
        for dst in [
            v6("64:ff9b:1::a9fe:a9fe", 80),
            v6("64:ff9b:0:0:0:1:a9fe:a9fe", 80),
        ] {
            assert_eq!(
                target(Transport::Tcp, dst, &plan),
                Some(SocketAddr::from((IpAddr::from(dst.addr), dst.port))),
                "{dst}",
            );
        }
        // Without an IPv4 side the guest has no IPv4 subnet to collide with,
        // and the special-purpose blocks are refused all the same.
        let v6_only = NetStack::builder()
            .ipv4(false)
            .build()
            .expect("a v6-only configuration is valid")
            .plan;
        assert_eq!(
            target(Transport::Tcp, v6("64:ff9b::10.0.2.7", 80), &v6_only),
            Some("[64:ff9b::a00:207]:80".parse().unwrap()),
        );
        assert_eq!(
            target(Transport::Tcp, v6("64:ff9b::169.254.169.254", 80), &v6_only),
            None
        );
    }

    #[test]
    fn the_guests_own_subnet_is_refused() {
        // The guest's link is private to the guest and this stack. Forwarding
        // it would reach the host's view of those addresses instead, which
        // collides with a real LAN wherever the default range overlaps one.
        let plan = plan(false);
        for dst in [
            // The guest itself, a neighbour, and the subnet's broadcast.
            v4(10, 0, 2, 15, 80),
            v4(10, 0, 2, 7, 80),
            v4(10, 0, 2, 255, 80),
            v4(10, 0, 2, 0, 80),
            v6("fd00::15", 80),
            v6("fd00::7", 80),
            // The nameserver's address on any port but its own.
            v4(10, 0, 2, 3, 80),
        ] {
            assert_eq!(
                refusal(Transport::Tcp, dst, &plan),
                Some(FlowRefusal::GuestNetwork),
                "{dst}"
            );
        }
        // A neighbouring subnet is not the guest's own and still forwards.
        assert_eq!(
            target(Transport::Tcp, v4(10, 0, 3, 7, 80), &plan),
            Some("10.0.3.7:80".parse().unwrap()),
        );
    }

    #[test]
    fn a_special_destination_in_the_guests_own_subnet_is_refused_for_its_block() {
        // A configured IPv6 subnet may cover a block refused for a reason of
        // its own: an instance service, the IPv4-mapped addresses, or NAT64's
        // prefix. The block's reason is the one given, and an address of the
        // subnet no block refuses is the guest network's.
        for (network, dst, why, beside) in [
            (
                "fd20:ce::",
                "fd20:ce::254",
                FlowRefusal::InstanceServices {
                    cloud: "Google Cloud",
                },
                Some("fd20:ce::7"),
            ),
            (
                "::ffff:0:0",
                "::ffff:203.0.113.9",
                FlowRefusal::EmbeddedIpv4,
                None,
            ),
            (
                "64:ff9b::",
                "64:ff9b::127.0.0.1",
                FlowRefusal::Loopback,
                Some("64:ff9b::203.0.113.9"),
            ),
        ] {
            let plan = NetStack::builder()
                .ipv6_cidr(
                    crate::netstack::GuestSubnetV6::new(network.parse().unwrap(), 96).unwrap(),
                )
                .build()
                .expect("an ordinary unicast network")
                .plan;
            assert_eq!(
                refusal(Transport::Tcp, v6(dst, 80), &plan),
                Some(why),
                "{dst} in {network}/96"
            );
            if let Some(beside) = beside {
                assert_eq!(
                    refusal(Transport::Tcp, v6(beside, 80), &plan),
                    Some(FlowRefusal::GuestNetwork),
                    "{beside} in {network}/96"
                );
            }
        }
    }

    #[test]
    fn the_gateway_is_refused_by_default_and_maps_with_host_loopback() {
        let closed = plan(false);
        assert_eq!(
            refusal(Transport::Tcp, v4(10, 0, 2, 2, 8080), &closed),
            Some(FlowRefusal::GatewayUnmapped)
        );
        assert_eq!(
            refusal(Transport::Tcp, v6("fd00::2", 8080), &closed),
            Some(FlowRefusal::GatewayUnmapped)
        );

        let open = plan(true);
        assert_eq!(
            target(Transport::Tcp, v4(10, 0, 2, 2, 8080), &open),
            Some("127.0.0.1:8080".parse().unwrap()),
        );
        assert_eq!(
            target(Transport::Tcp, v6("fd00::2", 8080), &open),
            Some("[::1]:8080".parse().unwrap()),
        );
    }

    #[test]
    fn a_named_port_maps_alone() {
        // The narrower grant: one host service, not the whole loopback. A
        // neighbouring port of the gateway stays refused.
        let plan = NetStack::builder()
            .host_loopback_port(5432)
            .build()
            .expect("a valid configuration")
            .plan;
        assert_eq!(
            target(Transport::Tcp, v4(10, 0, 2, 2, 5432), &plan),
            Some("127.0.0.1:5432".parse().unwrap()),
        );
        assert_eq!(
            target(Transport::Tcp, v6("fd00::2", 5432), &plan),
            Some("[::1]:5432".parse().unwrap()),
        );
        assert_eq!(target(Transport::Tcp, v4(10, 0, 2, 2, 5433), &plan), None);
        assert_eq!(target(Transport::Tcp, v6("fd00::2", 80), &plan), None);
    }

    #[test]
    fn every_port_and_a_named_port_combine() {
        // The two grants are a union, so neither order of the calls narrows
        // what the other granted.
        for plan in [
            NetStack::builder()
                .host_loopback(true)
                .host_loopback_port(5432)
                .build(),
            NetStack::builder()
                .host_loopback_port(5432)
                .host_loopback(true)
                .build(),
        ] {
            let plan = plan.expect("a valid configuration").plan;
            assert_eq!(
                target(Transport::Tcp, v4(10, 0, 2, 2, 8080), &plan),
                Some("127.0.0.1:8080".parse().unwrap()),
            );
        }
    }

    #[test]
    fn a_disabled_protocol_admits_nothing() {
        let stack = NetStack::builder()
            .ipv6(false)
            .build()
            .expect("a v4-only configuration is valid");
        assert_eq!(
            refusal(Transport::Tcp, v6("2001:db8::1", 443), &stack.plan),
            Some(FlowRefusal::ProtocolDisabled)
        );
    }

    #[test]
    fn a_carried_flow_names_what_admitted_it() {
        let admission = |plan: &Plan, dst| {
            host_target(Transport::Tcp, dst, plan, None)
                .expect("the stack carries the flow")
                .admission
        };
        let open = plan(true);
        assert_eq!(
            admission(&open, v4(203, 0, 113, 9, 443)),
            FlowAdmission::Default
        );
        assert_eq!(
            admission(&open, v4(10, 0, 2, 2, 5432)),
            FlowAdmission::HostLoopback
        );
        let denying = ruled(&[], &["192.168.0.0/16"], None);
        assert_eq!(
            admission(&denying, v4(203, 0, 113, 9, 443)),
            FlowAdmission::Default
        );
        let allowing = ruled(&["198.51.100.0/24", "203.0.113.0/24:443"], &[], Some(5432));
        assert_eq!(
            admission(&allowing, v4(203, 0, 113, 9, 443)),
            FlowAdmission::Allowed {
                rule: "203.0.113.0/24:443".parse().unwrap()
            }
        );
        // The gateway's mapping is outside the rules, and says so.
        assert_eq!(
            admission(&allowing, v4(10, 0, 2, 2, 5432)),
            FlowAdmission::HostLoopback
        );
        assert_eq!(
            refusal(Transport::Tcp, v4(192, 0, 2, 1, 443), &allowing),
            Some(FlowRefusal::NotAllowed)
        );
        assert_eq!(
            refusal(Transport::Tcp, v4(192, 168, 1, 1, 443), &denying),
            Some(FlowRefusal::Denied {
                rule: "192.168.0.0/16".parse().unwrap()
            })
        );
    }

    #[test]
    fn allow_rules_carry_what_they_admit_and_nothing_else() {
        let plan = ruled(&["203.0.113.0/24:443", "udp:198.51.100.53:53"], &[], None);
        assert_eq!(
            target(Transport::Tcp, v4(203, 0, 113, 9, 443), &plan),
            Some("203.0.113.9:443".parse().unwrap()),
        );
        assert_eq!(target(Transport::Tcp, v4(203, 0, 113, 9, 80), &plan), None);
        assert_eq!(
            target(Transport::Tcp, v4(198, 51, 100, 7, 443), &plan),
            None
        );
        assert_eq!(
            target(Transport::Udp, v4(198, 51, 100, 53, 53), &plan),
            Some("198.51.100.53:53".parse().unwrap()),
        );
        assert_eq!(
            target(Transport::Tcp, v4(198, 51, 100, 53, 53), &plan),
            None
        );
        // An IPv4 allow rule leaves IPv6 refused, and the reverse.
        assert_eq!(target(Transport::Tcp, v6("2001:db8::1", 443), &plan), None);
    }

    #[test]
    fn deny_rules_alone_carry_everything_else() {
        let plan = ruled(&[], &["192.168.0.0/16", "2001:db8::/32"], None);
        assert_eq!(target(Transport::Tcp, v4(192, 168, 1, 1, 80), &plan), None);
        assert_eq!(target(Transport::Udp, v4(192, 168, 1, 1, 53), &plan), None);
        assert_eq!(target(Transport::Tcp, v6("2001:db8::1", 443), &plan), None);
        assert_eq!(
            target(Transport::Tcp, v4(203, 0, 113, 9, 443), &plan),
            Some("203.0.113.9:443".parse().unwrap()),
        );
        assert_eq!(
            target(Transport::Udp, v6("2001:db9::1", 443), &plan),
            Some("[2001:db9::1]:443".parse().unwrap()),
        );
    }

    #[test]
    fn a_deny_rule_beats_an_allow_rule_for_the_flow_it_names() {
        let plan = ruled(&["203.0.113.0/24"], &["tcp:203.0.113.9:22"], None);
        assert_eq!(target(Transport::Tcp, v4(203, 0, 113, 9, 22), &plan), None);
        assert_eq!(
            target(Transport::Udp, v4(203, 0, 113, 9, 22), &plan),
            Some("203.0.113.9:22".parse().unwrap()),
        );
        assert_eq!(
            target(Transport::Tcp, v4(203, 0, 113, 10, 22), &plan),
            Some("203.0.113.10:22".parse().unwrap()),
        );
    }

    #[test]
    fn no_rule_admits_what_the_stack_always_refuses() {
        // Allow rules over everything still leave each fixed refusal standing:
        // they are settled before any rule is read.
        let plan = ruled(&["0.0.0.0/0", "::/0"], &[], None);
        for dst in [
            v4(127, 0, 0, 1, 80),
            v4(169, 254, 169, 254, 80),
            v4(224, 0, 0, 1, 80),
            v4(0, 1, 2, 3, 80),
            v4(10, 0, 2, 7, 80),
            v4(10, 0, 2, 2, 80),
            v6("::1", 80),
            v6("fe80::1", 80),
            v6("fd00:ec2::254", 80),
            v6("::ffff:203.0.113.9", 80),
            v6("64:ff9b::169.254.169.254", 80),
            v6("fd00::7", 80),
        ] {
            for transport in [Transport::Tcp, Transport::Udp] {
                assert_eq!(target(transport, dst, &plan), None, "{dst}");
            }
        }
        assert_eq!(
            target(Transport::Tcp, v4(203, 0, 113, 9, 80), &plan),
            Some("203.0.113.9:80".parse().unwrap()),
        );
    }

    #[test]
    fn the_gateways_loopback_mapping_sits_outside_the_rules() {
        // A policy that admits nothing the guest could reach, and a deny over
        // the whole of both families: the mapped port still maps, being a grant
        // of its own, and the gateway's other ports stay refused.
        for plan in [
            ruled(&["192.0.2.0/32"], &[], Some(5432)),
            ruled(&[], &["0.0.0.0/0", "::/0"], Some(5432)),
        ] {
            assert_eq!(
                target(Transport::Tcp, v4(10, 0, 2, 2, 5432), &plan),
                Some("127.0.0.1:5432".parse().unwrap()),
            );
            assert_eq!(
                target(Transport::Udp, v6("fd00::2", 5432), &plan),
                Some("[::1]:5432".parse().unwrap()),
            );
            assert_eq!(target(Transport::Tcp, v4(10, 0, 2, 2, 5433), &plan), None);
            assert_eq!(target(Transport::Tcp, v4(203, 0, 113, 9, 443), &plan), None);
            // The nameserver is the stack's own: served, never forwarded.
            assert!(plan.serves(v4(10, 0, 2, 3, 53)));
        }
    }

    #[test]
    fn a_translated_destination_is_held_to_the_ipv4_rules() {
        let denied = ruled(&[], &["203.0.113.0/24"], None);
        assert_eq!(
            target(Transport::Tcp, v6("64:ff9b::203.0.113.9", 443), &denied),
            None
        );
        let allowed = ruled(&["203.0.113.0/24"], &[], None);
        assert_eq!(
            target(Transport::Tcp, v6("64:ff9b::203.0.113.9", 443), &allowed),
            Some("[64:ff9b::cb00:7109]:443".parse().unwrap()),
        );
        assert_eq!(
            target(Transport::Tcp, v6("64:ff9b::198.51.100.1", 443), &allowed),
            None
        );
    }

    #[test]
    fn the_public_question_is_answered_by_the_policy_itself() {
        // `NetStack::forwards` is how a consumer composing the guest's resolver
        // configuration asks this, so it must answer as the pump does for every
        // kind of destination, the resolvers a host lists among them.
        let resolvers = [
            v4(9, 9, 9, 9, 53),
            v4(127, 0, 0, 53, 53),
            v4(169, 254, 169, 253, 53),
            v4(10, 0, 2, 3, 53),
            v4(10, 0, 2, 2, 53),
            v6("2606:4700:4700::1111", 53),
            v6("fd00:ec2::253", 53),
            v6("fe80::1", 53),
            v6("fd00::2", 53),
        ];
        for stack in [
            NetStack::default(),
            NetStack::builder()
                .host_loopback_port(53)
                .build()
                .expect("a valid configuration"),
            NetStack::builder()
                .ipv6(false)
                .build()
                .expect("a valid configuration"),
        ] {
            for dst in resolvers {
                let destination = SocketAddr::from((IpAddr::from(dst.addr), dst.port));
                for transport in [Transport::Tcp, Transport::Udp] {
                    assert_eq!(
                        stack.forwards(transport, destination),
                        target(transport, dst, &stack.plan).is_some(),
                        "{dst} over {transport:?}",
                    );
                }
            }
        }
        let stack = NetStack::default();
        assert!(stack.forwards(Transport::Udp, "9.9.9.9:53".parse().unwrap()));
        assert!(!stack.forwards(Transport::Udp, "169.254.169.253:53".parse().unwrap()));
        assert!(!stack.forwards(Transport::Udp, "[fd00:ec2::253]:53".parse().unwrap()));
    }
}
