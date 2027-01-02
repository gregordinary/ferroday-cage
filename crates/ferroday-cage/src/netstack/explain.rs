//! What a stack would decide about a destination, before anything is attached:
//! the question its nameserver would be asked for a name, and the flow its
//! pump would be asked to carry.
//!
//! Both are decided by the code an attachment decides them with:
//! [`Fate::of`] for a question, and [`host_target`](policy::host_target) for a
//! flow. What an attachment learns as it runs is not known here: the addresses
//! a name resolves to, what its caller answers where it asks, and how many
//! flows are open. A name's flow is therefore decided for an address the name
//! could resolve to, a public one and a private one, with the name pinned at
//! it as the nameserver would pin it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use super::NetStack;
use super::dns;
use super::nameserver::Fate;
use super::pins::Pins;
use super::plan::Plan;
use super::policy::{self, DestinationQuery, DestinationRule, QueryTarget, Transport};
use super::report::{FlowAdmission, FlowRefusal};
use super::server_name::Host;
use crate::explain::{
    Decision, Finding, FlowDecision, FlowTo, Mechanism, QuestionDecision, Setting, SettingKind,
    StackAnswer,
};

/// Addresses a name could resolve to that are in no private range and on no
/// network of the host's: one from each documentation block, which no network
/// numbers its hosts from.
const PUBLIC_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(192, 0, 2, 1),
    Ipv4Addr::new(198, 51, 100, 1),
    Ipv4Addr::new(203, 0, 113, 1),
];
/// The same, for a stack with no IPv4 side.
const PUBLIC_V6: [Ipv6Addr; 1] = [Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)];
/// Addresses in a private range, one from each of RFC 1918's, for a name that
/// resolves into a private network.
const PRIVATE_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(10, 255, 255, 1),
    Ipv4Addr::new(172, 31, 255, 1),
    Ipv4Addr::new(192, 168, 255, 1),
];
/// The same, among IPv6's unique local addresses.
const PRIVATE_V6: [Ipv6Addr; 1] = [Ipv6Addr::new(0xfd00, 0xffff, 0xffff, 0xffff, 0, 0, 0, 1)];

/// What `stack` would decide about `query`: a finding for the question where
/// it names a name, and one for each flow.
///
/// A name with a port has a finding for a flow to a public address it could
/// resolve to, and a second for a private one where the rules decide that
/// differently. Where the nameserver refuses the question, no address is
/// resolved, and there is no flow to decide.
pub(crate) fn findings(stack: &NetStack, query: &DestinationQuery) -> Vec<Finding> {
    let plan = &stack.plan;
    let transport = query.transport;
    let name = match &query.target {
        QueryTarget::Address(address) => {
            return (query.port.into_iter())
                .map(|port| {
                    let target = SocketAddr::new(*address, port);
                    flow(plan, transport, target, FlowTo::Address(target), None)
                })
                .collect();
        }
        QueryTarget::Name(name) => name,
    };
    let asked = question(plan, name);
    let outcome = match &asked.decision {
        Decision::Question(decision) => decision.outcome.clone(),
        _ => StackAnswer::Unserved,
    };
    let mut findings = vec![asked];
    let Some(port) = query.port else {
        return findings;
    };
    // The nameserver pins a name at the addresses it resolves it to. A stack
    // that serves no DNS pins none, so only its address rules see the flow.
    let pinned = match outcome {
        StackAnswer::Refused(_) | StackAnswer::Withheld => return findings,
        StackAnswer::Admitted(_) | StackAnswer::Asked(_) => Some(name),
        StackAnswer::Unserved => None,
    };
    let (public, private) = representatives(plan, transport, port);
    let to_public = flow(plan, transport, public, FlowTo::Public, pinned);
    let to_private = flow(plan, transport, private, FlowTo::Private, pinned);
    let differs = match (&to_public.decision, &to_private.decision) {
        (Decision::Flow(public), Decision::Flow(private)) => {
            (&public.outcome, public.held) != (&private.outcome, private.held)
        }
        _ => true,
    };
    findings.push(to_public);
    if differs {
        findings.push(to_private);
    }
    findings
}

/// What the stack's nameserver would do with a question for `name`'s
/// addresses.
fn question(plan: &Plan, name: &Arc<str>) -> Finding {
    let policy = &plan.policy;
    let outcome = match plan.nameserver {
        false => StackAnswer::Unserved,
        true => match Fate::of(policy, name, dns::TYPE_A) {
            Fate::Relayed(admission) => StackAnswer::Admitted(admission),
            Fate::Withheld => StackAnswer::Withheld,
            Fate::Refused(refusal) => match policy.suggest_question(name, dns::TYPE_A, &refusal) {
                Some(rule) => StackAnswer::Asked(rule),
                None => StackAnswer::Refused(refusal),
            },
        },
    };
    let withholds_service_bindings = matches!(outcome, StackAnswer::Admitted(_))
        && Fate::of(policy, name, dns::TYPE_HTTPS) == Fate::Withheld;
    Finding {
        mechanism: Mechanism::Nameserver,
        settings: settings(&outcome),
        decision: Decision::Question(QuestionDecision {
            name: name.to_string(),
            outcome,
            withholds_service_bindings,
        }),
        only_where: None,
    }
}

/// What the stack would do with a flow over `transport` to `target`, which the
/// finding names as `to`. `name` is the name the stack's nameserver resolved
/// to the address, where the flow is one to a name.
///
/// The stack holds some flows to the server they ask for, in a TLS handshake
/// or an HTTP request. A flow to a name is taken to ask for that name, and is
/// decided by it here. One to an address alone asks for a server only a launch
/// sees, and the finding says it is held.
fn flow(
    plan: &Plan,
    transport: Transport,
    target: SocketAddr,
    to: FlowTo,
    name: Option<&Arc<str>>,
) -> Finding {
    let pins = name.map(|name| {
        let mut pins = Pins::default();
        pins.pin(target.ip(), name, &[]);
        pins
    });
    let decided = policy::host_target(transport, target.into(), plan, pins.as_ref());
    let (outcome, held) = match decided {
        Err(refused) => match refused.ask {
            Some(rule) => (StackAnswer::Asked(*rule), false),
            None => (StackAnswer::Refused(refused.refusal), false),
        },
        Ok(carried) => {
            let hold = plan
                .policy
                .hold(transport, &carried.admission, target.port());
            let admitted = StackAnswer::Admitted(carried.admission);
            match (hold, name) {
                (None, _) => (admitted, false),
                (Some(_), None) => (admitted, true),
                (Some(hold), Some(name)) => {
                    let servers = [Host::Name(name.to_string())];
                    let decided = plan.policy.decide_servers(
                        transport,
                        hold,
                        target.ip(),
                        target.port(),
                        &servers,
                    );
                    match decided {
                        Ok(()) => (admitted, false),
                        Err(refusal) => (StackAnswer::Refused(refusal), false),
                    }
                }
            }
        }
    };
    Finding {
        mechanism: Mechanism::NetStack,
        settings: settings(&outcome),
        decision: Decision::Flow(FlowDecision { to, outcome, held }),
        only_where: None,
    }
}

/// The settings of the stack's builder behind `outcome`: the rule that
/// decided, the list no rule of which did, or the switch.
fn settings(outcome: &StackAnswer) -> Vec<Setting> {
    let by = |kind, rule: &DestinationRule| vec![Setting::new(kind, rule.to_string())];
    let whole = |kind| vec![Setting::new(kind, "")];
    match outcome {
        StackAnswer::Admitted(FlowAdmission::Allowed { rule }) => by(SettingKind::Allow, rule),
        StackAnswer::Admitted(FlowAdmission::HostLoopback) => whole(SettingKind::HostLoopback),
        StackAnswer::Admitted(_) => Vec::new(),
        StackAnswer::Refused(
            FlowRefusal::Denied { rule } | FlowRefusal::ServerNameDenied { rule, .. },
        ) => by(SettingKind::Deny, rule),
        StackAnswer::Refused(
            FlowRefusal::PrivateBehindName { rule } | FlowRefusal::NameOverUdp { rule },
        ) => by(SettingKind::Allow, rule),
        StackAnswer::Refused(
            FlowRefusal::NotAllowed
            | FlowRefusal::NotResolved
            | FlowRefusal::ServerNameNotAllowed { .. },
        ) => whole(SettingKind::Allow),
        StackAnswer::Refused(FlowRefusal::GatewayUnmapped) => whole(SettingKind::HostLoopback),
        // The refusals no configuration lifts, and a family that is off.
        StackAnswer::Refused(_) => Vec::new(),
        StackAnswer::Withheld => whole(SettingKind::Allow),
        StackAnswer::Asked(_) => whole(SettingKind::Ask),
        StackAnswer::Unserved => vec![Setting::new(SettingKind::Nameserver, "false")],
    }
}

/// An address a name could resolve to in no private range, and one in a
/// private range, for a flow over `transport` on `port`, in the family the
/// stack has on, IPv4 where it has both.
///
/// The public one is an address no address rule of the stack's decides, where
/// there is one among the candidates, so that the finding says what the name's
/// own rule comes to. The private one is off the guest's own subnet, which the
/// stack refuses whatever the rules.
fn representatives(plan: &Plan, transport: Transport, port: u16) -> (SocketAddr, SocketAddr) {
    let (public, private): (Vec<IpAddr>, Vec<IpAddr>) = match plan.v4.is_some() {
        true => (
            PUBLIC_V4.map(IpAddr::V4).to_vec(),
            PRIVATE_V4.map(IpAddr::V4).to_vec(),
        ),
        false => (
            PUBLIC_V6.map(IpAddr::V6).to_vec(),
            PRIVATE_V6.map(IpAddr::V6).to_vec(),
        ),
    };
    // With no name pinned, only an address rule can name the destination.
    let alone = |address: IpAddr| {
        let target = SocketAddr::new(address, port);
        policy::host_target(transport, target.into(), plan, None)
    };
    let by_an_address_rule = |address: &IpAddr| match alone(*address) {
        Ok(carried) => matches!(carried.admission, FlowAdmission::Allowed { .. }),
        Err(refused) => matches!(refused.refusal, FlowRefusal::Denied { .. }),
    };
    let on_the_guest_s_subnet = |address: &IpAddr| {
        alone(*address).is_err_and(|refused| refused.refusal == FlowRefusal::GuestNetwork)
    };
    let pick = |candidates: &[IpAddr], passed_over: &dyn Fn(&IpAddr) -> bool| {
        let chosen = candidates.iter().find(|address| !passed_over(address));
        let address = chosen.or(candidates.first()).copied();
        SocketAddr::new(address.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), port)
    };
    (
        pick(&public, &by_an_address_rule),
        pick(&private, &on_the_guest_s_subnet),
    )
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::netstack::NetStackBuilder;

    /// A stack with `allow` and `deny` rules over `builder`.
    fn ruled(builder: NetStackBuilder, allow: &[&str], deny: &[&str]) -> NetStack {
        let builder = allow.iter().fold(builder, |builder, rule| {
            builder.allow(rule.parse().expect("an allow rule"))
        });
        let builder = deny.iter().fold(builder, |builder, rule| {
            builder.deny(rule.parse().expect("a deny rule"))
        });
        builder.build().expect("the stack builds")
    }

    /// A stack with `allow` and `deny` rules and nothing else set.
    fn stack(allow: &[&str], deny: &[&str]) -> NetStack {
        ruled(NetStack::builder(), allow, deny)
    }

    /// What `stack` finds of `query`, each finding as its mechanism, its
    /// decision's text and its settings' text.
    fn found(stack: &NetStack, query: &str) -> Vec<(Mechanism, String, Vec<String>)> {
        findings(stack, &query.parse().expect("a query"))
            .into_iter()
            .map(|finding| {
                assert_eq!(finding.only_where, None);
                let settings = finding.settings.iter().map(ToString::to_string).collect();
                (finding.mechanism, finding.decision.to_string(), settings)
            })
            .collect()
    }

    /// A finding of the stack's about a flow.
    fn flow_found(decision: &str, settings: &[&str]) -> (Mechanism, String, Vec<String>) {
        let settings = settings.iter().map(ToString::to_string).collect();
        (Mechanism::NetStack, decision.to_string(), settings)
    }

    /// A finding of the nameserver's about a question.
    fn question_found(decision: &str, settings: &[&str]) -> (Mechanism, String, Vec<String>) {
        let settings = settings.iter().map(ToString::to_string).collect();
        (Mechanism::Nameserver, decision.to_string(), settings)
    }

    #[test]
    fn a_flow_to_an_address_is_decided_as_the_pump_decides_it() {
        let open = stack(&[], &[]);
        assert_eq!(
            found(&open, "tcp:192.0.2.7:443"),
            [flow_found("admitted: no rule refuses it", &[])]
        );
        // What no configuration lifts names no setting.
        let (_, loopback, settings) = found(&open, "tcp:127.0.0.1:80").remove(0);
        assert!(
            loopback.starts_with("refused: a loopback address"),
            "{loopback}"
        );
        assert!(settings.is_empty());

        let bounded = stack(&["192.0.2.0/24", "tcp:198.51.100.7:443"], &["192.0.2.66"]);
        assert_eq!(
            found(&bounded, "tcp:192.0.2.7:443"),
            [flow_found(
                "admitted: the allow rule 192.0.2.0/24 admits it",
                &["allow: 192.0.2.0/24"]
            )]
        );
        assert_eq!(
            found(&bounded, "tcp:192.0.2.66:443"),
            [flow_found(
                "refused: the deny rule 192.0.2.66 refuses it",
                &["deny: 192.0.2.66"]
            )]
        );
        // No allow rule admits it: the list as a whole is the setting.
        assert_eq!(
            found(&bounded, "tcp:203.0.113.7:443"),
            [flow_found("refused: no allow rule admits it", &["allow"])]
        );
        assert_eq!(
            found(&bounded, "udp:198.51.100.7:443"),
            [flow_found("refused: no allow rule admits it", &["allow"])]
        );
    }

    #[test]
    fn every_flow_s_finding_is_host_target_s_answer() {
        let stacks = [
            stack(&[], &[]),
            stack(&["192.0.2.0/24:443", "@local", "example.com"], &[]),
            stack(&[], &["198.51.100.0/24", "udp:192.0.2.7"]),
            stack(&["tcp:192.0.2.7"], &["192.0.2.7:22"]),
            ruled(NetStack::builder().host_loopback(true), &[], &[]),
            ruled(NetStack::builder().ipv6(false), &[], &[]),
        ];
        let addresses = [
            "192.0.2.7",
            "198.51.100.7",
            "10.0.2.2",
            "10.0.2.99",
            "10.1.2.3",
            "127.0.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "2001:db8::7",
            "fd00::2",
            "::1",
            "64:ff9b::c000:207",
        ];
        let mut asked = 0;
        for stack in &stacks {
            for address in addresses {
                for transport in [Transport::Tcp, Transport::Udp] {
                    for port in [22, 443] {
                        let target = SocketAddr::new(address.parse().expect("an address"), port);
                        let query = DestinationQuery::to(transport, target);
                        let [finding] = &findings(stack, &query)[..] else {
                            panic!("{query} has one finding");
                        };
                        let Decision::Flow(decision) = &finding.decision else {
                            panic!("{query} is a flow");
                        };
                        assert_eq!(decision.to, FlowTo::Address(target));
                        let expected =
                            policy::host_target(transport, target.into(), &stack.plan, None);
                        match (&decision.outcome, expected) {
                            (StackAnswer::Admitted(admission), Ok(carried)) => {
                                assert_eq!(*admission, carried.admission, "{query}");
                            }
                            (StackAnswer::Refused(refusal), Err(refused)) => {
                                assert_eq!(*refusal, refused.refusal, "{query}");
                            }
                            (outcome, expected) => {
                                panic!("{query}: {outcome:?} is not {expected:?}")
                            }
                        }
                        // And what `forwards` answers of the same destination.
                        let admitted = matches!(decision.outcome, StackAnswer::Admitted(_));
                        assert_eq!(admitted, stack.forwards(transport, target), "{query}");
                        asked += 1;
                    }
                }
            }
        }
        assert_eq!(asked, stacks.len() * addresses.len() * 4);
    }

    #[test]
    fn the_gateway_is_carried_to_the_host_s_loopback_where_its_port_is_mapped() {
        let mapped = ruled(NetStack::builder().host_loopback_port(8080), &[], &[]);
        assert_eq!(
            found(&mapped, "tcp:10.0.2.2:8080"),
            [flow_found(
                "admitted: the gateway's port is mapped to the host's loopback",
                &["host_loopback"]
            )]
        );
        let (_, unmapped, settings) = found(&mapped, "tcp:10.0.2.2:8081").remove(0);
        assert!(unmapped.starts_with("refused: "), "{unmapped}");
        assert_eq!(settings, ["host_loopback"]);
    }

    #[test]
    fn a_flow_admitted_under_a_deny_name_rule_is_held_to_the_server_it_asks_for() {
        let denying = stack(&[], &["tracker.example"]);
        assert_eq!(
            found(&denying, "tcp:192.0.2.7:443"),
            [flow_found(
                "admitted: no rule refuses it, and the stack holds the flow to the server it \
                 asks for",
                &[]
            )]
        );
        // A rule on other ports holds nothing on this one.
        let elsewhere = stack(&[], &["tracker.example:80"]);
        assert_eq!(
            found(&elsewhere, "tcp:192.0.2.7:443"),
            [flow_found("admitted: no rule refuses it", &[])]
        );
    }

    #[test]
    fn a_question_is_decided_as_the_nameserver_decides_it() {
        let open = stack(&[], &[]);
        assert_eq!(
            found(&open, "Example.COM"),
            [question_found(
                "the question for example.com: admitted: no rule refuses it",
                &[]
            )]
        );
        let named = stack(&["example.com", "192.0.2.0/24"], &["*.tracker.example"]);
        assert_eq!(
            found(&named, "example.com"),
            [question_found(
                "the question for example.com: admitted: the allow rule example.com admits it, \
                 and its HTTPS records are withheld",
                &["allow: example.com"]
            )]
        );
        assert_eq!(
            found(&named, "other.example"),
            [question_found(
                "the question for other.example: refused: no allow rule admits it",
                &["allow"]
            )]
        );
        assert_eq!(
            found(&named, "a.tracker.example"),
            [question_found(
                "the question for a.tracker.example: refused: the deny rule *.tracker.example \
                 refuses it",
                &["deny: *.tracker.example"]
            )]
        );
        // A refused question resolves no address, so a port adds no flow.
        assert_eq!(found(&named, "other.example:443").len(), 1);

        let unserved = ruled(NetStack::builder().nameserver(false), &[], &[]);
        assert_eq!(
            found(&unserved, "example.com"),
            [question_found(
                "the question for example.com: the stack serves no DNS",
                &["nameserver: false"]
            )]
        );
    }

    #[test]
    fn a_name_s_flow_is_decided_for_a_public_address_and_for_a_private_one() {
        // Without rules, both are carried alike, and one finding says so.
        let open = stack(&[], &[]);
        assert_eq!(
            found(&open, "example.com:443")[1..],
            [flow_found(
                "to a public address: admitted: no rule refuses it",
                &[]
            )]
        );

        let named = stack(&["example.com"], &[]);
        assert_eq!(
            found(&named, "tcp:example.com:443")[1..],
            [
                flow_found(
                    "to a public address: admitted: the allow rule example.com admits it",
                    &["allow: example.com"]
                ),
                flow_found(
                    "to a private address: refused: the rule example.com admits the name but no \
                     address behind it on a private range or the host's own network",
                    &["allow: example.com"]
                ),
            ]
        );
        // A name rule admits TCP alone, to either.
        let over_udp = found(&named, "udp:example.com:443");
        assert_eq!(over_udp.len(), 2, "{over_udp:?}");
        assert!(
            over_udp[1].1.starts_with("to a public address: refused: "),
            "{over_udp:?}"
        );
        // `@local` is an address rule, and admits the private one.
        let local = stack(&["example.com", "@local"], &[]);
        assert_eq!(
            found(&local, "example.com:443")[2],
            flow_found(
                "to a private address: admitted: the allow rule @local admits it",
                &["allow: @local"]
            )
        );
        // A deny rule on a port relays the question and refuses the flow.
        let on_a_port = stack(&[], &["example.com:443"]);
        assert_eq!(
            found(&on_a_port, "example.com:443"),
            [
                question_found(
                    "the question for example.com: admitted: no rule refuses it, and its HTTPS \
                     records are withheld",
                    &[]
                ),
                flow_found(
                    "to a public address: refused: the deny rule example.com:443 refuses it",
                    &["deny: example.com:443"]
                ),
            ]
        );
        assert_eq!(found(&on_a_port, "example.com:80").len(), 2);
    }

    #[test]
    fn a_name_s_public_address_is_one_no_address_rule_names() {
        // The first documentation block is an address rule's, so the name's
        // flow is decided at an address in the next.
        let both = stack(&["192.0.2.0/24", "example.com"], &["198.51.100.0/24"]);
        assert_eq!(
            found(&both, "example.com:443")[1],
            flow_found(
                "to a public address: admitted: the allow rule example.com admits it",
                &["allow: example.com"]
            )
        );
    }

    #[test]
    fn a_name_s_flow_is_in_the_family_the_stack_has() {
        let v6_only = ruled(NetStack::builder().ipv4(false), &["example.com"], &[]);
        assert_eq!(
            found(&v6_only, "example.com:443")[1],
            flow_found(
                "to a public address: admitted: the allow rule example.com admits it",
                &["allow: example.com"]
            )
        );
    }

    #[test]
    fn a_stack_that_serves_no_dns_pins_no_name_for_a_flow() {
        // Nothing resolved the name here, so the address rules alone decide.
        let unserved = ruled(
            NetStack::builder().nameserver(false),
            &["192.0.2.0/24"],
            &["tracker.example"],
        );
        let flows = &found(&unserved, "example.com:443")[1..];
        assert_eq!(flows.len(), 1, "{flows:?}");
        assert!(
            flows[0].1.starts_with("to a public address: refused: "),
            "{flows:?}"
        );
    }

    #[test]
    fn a_stack_that_asks_says_which_rule_it_would_suggest() {
        let asking = ruled(
            NetStack::builder().ask(Duration::from_secs(30)),
            &["192.0.2.0/24"],
            &[],
        );
        assert_eq!(
            found(&asking, "tcp:198.51.100.7:443"),
            [flow_found(
                "the stack asks its caller, suggesting the rule tcp:198.51.100.7:443",
                &["ask"]
            )]
        );
        assert_eq!(
            found(&asking, "example.com:443"),
            [
                question_found(
                    "the question for example.com: the stack asks its caller, suggesting the \
                     rule example.com",
                    &["ask"]
                ),
                flow_found(
                    "to a public address: the stack asks its caller, suggesting the rule \
                     example.com:443",
                    &["ask"]
                ),
                flow_found(
                    "to a private address: the stack asks its caller, suggesting the rule \
                     tcp:10.255.255.1:443",
                    &["ask"]
                ),
            ]
        );
    }
}
