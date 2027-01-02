//! The stack's destination policy: the rules a caller allows and denies the
//! guest's destinations by, and the decision they make together.
//!
//! [`DestinationRule`] is the one grammar the builder, the stack's profile
//! format and `fcage` share. [`Policy`] holds a configuration's allow and deny
//! rules, and decides by them: a flow, after the refusals no rule overrides
//! ([`host_target`]), a question the stack's nameserver would relay, the
//! answer it would give one, by the aliases the answer passes through, and
//! each server a TCP flow asks for ([`server_name`](super::server_name)). Where
//! the stack asks its caller before it refuses, the [`Answers`] decide after
//! the rules.

mod asking;
mod fixed;
mod query;
mod rule;

pub(super) use asking::Answers;
pub(super) use fixed::{Carried, Refused, host_target};
pub(super) use query::QueryTarget;
#[cfg(any(test, fuzzing))]
pub(super) use query::exercise as exercise_query;
pub use query::{DestinationQuery, ParseDestinationQueryError};
#[cfg(any(test, fuzzing))]
pub(super) use rule::exercise;
pub use rule::{DestinationRule, ParseDestinationRuleError, Transport};

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use super::prefix;
use super::report::{FlowAdmission, FlowRefusal};
use super::server_name::Host;

/// What the destination rules hold a flow to: the server a TLS ClientHello, or
/// each HTTP request, on a TCP flow asks for
/// ([`server_name`](super::server_name)), and the server each QUIC connection on
/// a UDP flow asks for ([`quic`](super::quic)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Hold {
    /// The flow was admitted by a name the stack resolved to its address, so
    /// an allow name rule or a granted one must admit the server too, and
    /// neither a deny rule nor a decline refuse it.
    AllowRules,
    /// The flow was admitted by an address rule or by default, so a deny name
    /// rule alone refuses the server. A name rule admits no UDP flow, so this
    /// is the one a UDP flow is held to, unless a grant admitted it.
    DenyRules,
    /// The flow was admitted by an address the caller granted, which the
    /// caller's declines stand against, so a deny name rule or a declined one
    /// refuses the server.
    DenyRulesAndDeclines,
}

/// A configuration's allow and deny rules, which decide each destination the
/// stack would otherwise carry.
#[derive(Debug, Clone, Default)]
pub(super) struct Policy {
    /// The rules that admit, in the order given.
    pub(super) allow: Vec<DestinationRule>,
    /// The rules that refuse, in the order given.
    pub(super) deny: Vec<DestinationRule>,
    /// The host's own networks, which a name rule admits no address on, read
    /// when the stack attaches, or before it by
    /// [`NetStack::with_own_networks`](super::NetStack::with_own_networks),
    /// where a rule decides by them
    /// ([`reads_own_networks`](Self::reads_own_networks)); see
    /// [`own`](super::own).
    pub(super) own: Vec<(IpAddr, u8)>,
    /// What the caller has answered, where the stack asks before it refuses
    /// what no rule matches; `None` where it does not ask.
    pub(super) answers: Option<Answers>,
}

/// The private ranges a name rule does not admit an address in, and `@local`
/// matches: RFC 1918's three, the shared address space of RFC 6598, and IPv6's
/// unique local addresses. Beside them, the blocks no global route reaches that
/// a network can route within itself: IETF protocol assignments
/// (`192.0.0.0/24`, RFC 6890), the benchmarking block (`198.18.0.0/15`, RFC
/// 2544), the reserved `240.0.0.0/4`, and IPv6's site-local addresses
/// (`fec0::/10`), deprecated by RFC 3879 and still routed where a site kept
/// them. The IANA registries mark each not globally reachable.
///
/// The documentation blocks are not among them: no network numbers its hosts
/// from one.
const PRIVATE: [(IpAddr, u8); 9] = [
    (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
    (IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
    (IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
    (IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10),
    (IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
    (IpAddr::V4(Ipv4Addr::new(192, 0, 0, 0)), 24),
    (IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15),
    (IpAddr::V4(Ipv4Addr::new(240, 0, 0, 0)), 4),
    (IpAddr::V6(Ipv6Addr::new(0xfec0, 0, 0, 0, 0, 0, 0, 0)), 10),
];

impl Policy {
    /// Whether any rule, allow, deny or granted, is a name rule.
    pub(super) fn has_names(&self) -> bool {
        self.allow
            .iter()
            .chain(&self.deny)
            .chain(self.granted())
            .any(DestinationRule::is_name)
    }

    /// Whether a rule decides by the host's own networks, which an attachment
    /// then reads ([`own`](super::own)): an allow name rule, which admits no
    /// address on them, and an `@local` rule, allow or deny, which matches
    /// them. Where the stack asks, either can be granted later.
    pub(super) fn reads_own_networks(&self) -> bool {
        self.answers.is_some()
            || self.allow.iter().any(DestinationRule::is_name)
            || self
                .allow
                .iter()
                .chain(&self.deny)
                .any(DestinationRule::is_local)
    }

    /// Whether `address` is local: in a [private range](PRIVATE), or on one of
    /// the host's own networks, as itself or as the IPv4 address it reaches
    /// through NAT64's well-known prefix ([`prefix::holds`]). An allow name
    /// rule admits no local address, and `@local` matches every one.
    pub(super) fn is_local(&self, address: IpAddr) -> bool {
        prefix::holds(&PRIVATE, address) || prefix::holds(&self.own, address)
    }

    /// Whether any deny rule is a name rule, so an alias an answer passes
    /// through has one to be held to.
    pub(super) fn denies_names(&self) -> bool {
        self.deny.iter().any(DestinationRule::is_name)
    }

    /// What the rules decide of a question for `name`, a name's text as the
    /// stack's nameserver writes it, and which rule decided it.
    ///
    /// A deny name rule without ports that matches the name refuses it,
    /// whatever else matches. One with ports leaves the question to the other
    /// rules and refuses the flows to the name on its ports. Otherwise a policy
    /// with any allow rule admits a name an allow name rule matches, whatever
    /// that rule's ports, and refuses the rest, since an address rule admits no
    /// name. One without admits every name by default, unless the stack asks.
    ///
    /// Where the stack asks, a name no allow rule matches is decided by the
    /// caller's answers: refused where a declined rule without ports matches
    /// it, admitted where a granted name rule does, and otherwise refused, once
    /// the caller has been asked
    /// ([`suggest_question`](Self::suggest_question)).
    pub(super) fn decide_question(&self, name: &str) -> Result<FlowAdmission, FlowRefusal> {
        if let Some(rule) = self
            .deny
            .iter()
            .find(|rule| rule.ports.is_empty() && rule.matches_name(name))
        {
            return Err(FlowRefusal::Denied { rule: rule.clone() });
        }
        if self.admits_by_default() {
            return Ok(FlowAdmission::Default);
        }
        if let Some(rule) = self.allow.iter().find(|rule| rule.matches_name(name)) {
            return Ok(FlowAdmission::Allowed { rule: rule.clone() });
        }
        if let Some(rule) = self
            .declined()
            .iter()
            .find(|rule| rule.ports.is_empty() && rule.matches_name(name))
        {
            return Err(FlowRefusal::Declined { rule: rule.clone() });
        }
        match self.granted().iter().find(|rule| rule.matches_name(name)) {
            Some(rule) => Ok(FlowAdmission::Granted { rule: rule.clone() }),
            None => Err(FlowRefusal::NotAllowed),
        }
    }

    /// Whether the policy admits what no rule matches: it has no allow rule,
    /// and the stack does not ask.
    fn admits_by_default(&self) -> bool {
        self.allow.is_empty() && self.answers.is_none()
    }

    /// What the deny rules decide of an answer that passes through `aliases`,
    /// which the stack's nameserver would give the guest. The first rule
    /// without ports, in the order given, that matches one of them refuses the
    /// answer, and the alias comes back beside the refusal. Otherwise the
    /// aliases a rule with ports matches come back, for the flows to the
    /// answer's addresses to be held to ([`decide`](Self::decide)).
    ///
    /// A deny name rule then holds a name however the guest reaches it. No
    /// allow rule is asked: one admits the names the guest asks for, and the
    /// aliases of a name are its zone's to choose, so a zone would otherwise
    /// widen its own grant by an alias into another. No decline is asked either:
    /// the caller refused the name where the guest asked for it, and a name
    /// admitted since is admitted however its zone writes its addresses.
    pub(super) fn decide_aliases<'a>(
        &self,
        aliases: &'a [Arc<str>],
    ) -> Result<Vec<Arc<str>>, (FlowRefusal, &'a Arc<str>)> {
        for rule in self.deny.iter().filter(|rule| rule.ports.is_empty()) {
            if let Some(alias) = aliases.iter().find(|alias| rule.matches_name(alias)) {
                return Err((FlowRefusal::Denied { rule: rule.clone() }, alias));
            }
        }
        Ok(aliases
            .iter()
            .filter(|alias| self.deny.iter().any(|rule| rule.matches_name(alias)))
            .cloned()
            .collect())
    }

    /// What the rules decide of a flow over `transport` to `address` on `port`,
    /// which the stack's nameserver resolved `names` to, the most recently
    /// resolved first, by way of `aliases`, and which rule decided it. Where a
    /// name rule decided, the name it matched comes back beside the decision.
    ///
    /// A deny rule that matches refuses, whatever else matches, and the first
    /// that matches is the one named. A deny name rule matches a flow to any of
    /// `names`, or by way of any of `aliases`, over either transport, unless
    /// `tcp:` qualifies it. No other rule is asked of the aliases. Otherwise a
    /// policy with any allow rule admits what an allow rule matches and refuses
    /// the rest, and one without admits everything by default. The allow rule
    /// named is the first address rule that matches, and only where none does,
    /// the first name rule: an address rule is the exact grant, and a flow it
    /// admits is not held to the allow rules by the servers it asks for
    /// ([`hold`](Self::hold)). The destinations no rule can admit are the
    /// caller's to refuse first.
    ///
    /// An allow name rule admits a TCP flow to an address one of `names` it
    /// matches was resolved to, and two flows it would otherwise admit are
    /// refused, unless an address rule admits them: a UDP flow, since a name
    /// rule admits TCP alone, and a flow to an address in a private range,
    /// since a name anyone can register could be resolved to the host's own
    /// network. A flow to an address no allow rule admits, which the nameserver
    /// resolved no name to, is refused as [`FlowRefusal::NotResolved`] where
    /// the policy has an allow name rule: the guest learned the address
    /// elsewhere.
    ///
    /// Where the stack asks, a flow no allow rule admits is decided by the
    /// caller's answers before it is refused. A declined rule that matches its
    /// address refuses it, and so does one that matches its names where each of
    /// `names` has been declined. Another site at a shared address is so left
    /// to its own answer, and the servers the flow asks for are held to the
    /// declines ([`hold`](Self::hold)). Then a granted rule admits the flow as an
    /// allow rule does. What is left is refused, once the caller has been asked
    /// ([`suggest_flow`](Self::suggest_flow)).
    ///
    /// An `@local` rule is an address rule over every [local](Self::is_local)
    /// address.
    ///
    /// An address under NAT64's well-known prefix is matched as itself and as
    /// the IPv4 address it embeds, since a translator carries the flow to that
    /// address ([`prefix::nat64_embedded`]). An IPv4 rule therefore covers the
    /// address's spelling under that prefix as well, and a deny rule written
    /// for IPv4 cannot be passed by way of a translator on it. No other prefix
    /// says in the address that it embeds one: an IPv4 rule does not cover an
    /// address under a network-specific prefix such as `64:ff9b:1::/48`, under
    /// 6to4's `2002::/16`, or in the translated form `::ffff:0:a.b.c.d`. A
    /// caller whose host reaches IPv4 through one of those names its prefix in
    /// a rule of its own.
    pub(super) fn decide<'a>(
        &self,
        transport: Transport,
        address: IpAddr,
        port: u16,
        names: impl Iterator<Item = &'a Arc<str>> + Clone,
        aliases: impl Iterator<Item = &'a Arc<str>> + Clone,
    ) -> (Result<FlowAdmission, FlowRefusal>, Option<&'a Arc<str>>) {
        let embedded = prefix::translated(address);
        let local = |address| self.is_local(address);
        let by_address = |rule: &DestinationRule| {
            rule.matches_address(transport, address, port, local)
                || embedded
                    .is_some_and(|embedded| rule.matches_address(transport, embedded, port, local))
        };
        let by_name = |rule: &DestinationRule| names.clone().find(|name| rule.matches_name(name));
        for rule in &self.deny {
            if by_address(rule) {
                return (Err(FlowRefusal::Denied { rule: rule.clone() }), None);
            }
            if rule.covers(transport, port)
                && let Some(name) =
                    by_name(rule).or_else(|| aliases.clone().find(|alias| rule.matches_name(alias)))
            {
                return (Err(FlowRefusal::Denied { rule: rule.clone() }), Some(name));
            }
        }
        if self.admits_by_default() {
            return (Ok(FlowAdmission::Default), None);
        }
        let admits = |rule| self.withheld(transport, address, rule).is_none();
        let allowed = matching(&self.allow, by_address, port, names.clone());
        if let Some((rule, name)) = allowed
            && admits(rule)
        {
            return (Ok(FlowAdmission::Allowed { rule: rule.clone() }), name);
        }
        let refused = |rule: &DestinationRule| Err(FlowRefusal::Declined { rule: rule.clone() });
        if let Some(rule) = self.declined().iter().find(|rule| by_address(rule)) {
            return (refused(rule), None);
        }
        let decline = |name: &Arc<str>| self.declines(transport, port, name);
        // Gathered once, since each granted rule reads them again and telling
        // whether a name is open reads every decline.
        let open: Vec<&Arc<str>> = names
            .clone()
            .filter(|name| decline(name).is_none())
            .collect();
        if open.is_empty()
            && let Some(name) = names.clone().next()
            && let Some(rule) = decline(name)
        {
            return (refused(rule), Some(name));
        }
        let granted = matching(self.granted(), by_address, port, open.iter().copied());
        if let Some((rule, name)) = granted
            && admits(rule)
        {
            return (Ok(FlowAdmission::Granted { rule: rule.clone() }), name);
        }
        // A name rule matches a flow no name rule admits.
        if let Some((rule, name)) = allowed.or(granted)
            && let Some(refusal) = self.withheld(transport, address, rule)
        {
            return (Err(refusal), name);
        }
        let unresolved = names.clone().next().is_none()
            && (self.allow.iter().chain(self.granted())).any(DestinationRule::is_name);
        match unresolved {
            true => (Err(FlowRefusal::NotResolved), None),
            false => (Err(FlowRefusal::NotAllowed), None),
        }
    }

    /// Why `rule`, which matches a flow over `transport` to `address`, does not
    /// admit it, or `None` where it does. No name rule admits a UDP flow, or one
    /// to a [local](Self::is_local) address.
    fn withheld(
        &self,
        transport: Transport,
        address: IpAddr,
        rule: &DestinationRule,
    ) -> Option<FlowRefusal> {
        let rule = rule.is_name().then(|| rule.clone())?;
        if transport == Transport::Udp {
            Some(FlowRefusal::NameOverUdp { rule })
        } else if self.is_local(address) {
            Some(FlowRefusal::PrivateBehindName { rule })
        } else {
            None
        }
    }

    /// What the rules hold what the guest sends on a flow over `transport` to
    /// `port` to, which `admission` admitted, or `None` where nothing it could
    /// ask for would refuse the flow.
    ///
    /// On an address many sites share, the name the client sends picks the
    /// site. A flow an allow name rule or a granted one admitted reached its
    /// address through a name the guest resolved, so the name it sends is held to
    /// the allow rules and the grants as that one was. A flow admitted otherwise
    /// is held where a deny name rule covers its transport and port, and one a
    /// granted address admitted where a declined name rule does too. The
    /// gateway's loopback mapping is outside the rules.
    pub(super) fn hold(
        &self,
        transport: Transport,
        admission: &FlowAdmission,
        port: u16,
    ) -> Option<Hold> {
        let names = |rules: &[DestinationRule]| {
            rules
                .iter()
                .any(|rule| rule.is_name() && rule.covers(transport, port))
        };
        match admission {
            FlowAdmission::Allowed { rule } | FlowAdmission::Granted { rule } if rule.is_name() => {
                Some(Hold::AllowRules)
            }
            FlowAdmission::HostLoopback => None,
            FlowAdmission::Default | FlowAdmission::Allowed { .. } => {
                names(&self.deny).then_some(Hold::DenyRules)
            }
            FlowAdmission::Granted { .. } => {
                (names(&self.deny) || names(self.declined())).then_some(Hold::DenyRulesAndDeclines)
            }
        }
    }

    /// What the rules decide of `hosts`, the servers a ClientHello or a request
    /// on a flow over `transport` to `destination` on `port` asks for, which
    /// `hold` holds them to.
    ///
    /// A deny name rule covering the transport and port that matches a name
    /// refuses the flow, and under every hold but [`Hold::DenyRules`] a declined
    /// one does where no allow name rule matches the name. Under
    /// [`Hold::AllowRules`] an allow name rule or a granted one covering them must
    /// also match each name. An address names no site but itself, so under
    /// [`Hold::AllowRules`] it is the flow's own destination or the flow is
    /// refused, and otherwise it is passed over. What asks for no server is
    /// decided at the flow's attempt alone.
    pub(super) fn decide_servers(
        &self,
        transport: Transport,
        hold: Hold,
        destination: IpAddr,
        port: u16,
        hosts: &[Host],
    ) -> Result<(), FlowRefusal> {
        for host in hosts {
            let name = match host {
                Host::Name(name) => name,
                Host::Address(address) if hold == Hold::AllowRules && *address != destination => {
                    return Err(FlowRefusal::ServerNameNotAllowed {
                        name: host.to_string(),
                    });
                }
                Host::Address(_) => continue,
            };
            let matches =
                |rule: &&DestinationRule| rule.covers(transport, port) && rule.matches_name(name);
            if let Some(rule) = self.deny.iter().find(matches) {
                return Err(FlowRefusal::ServerNameDenied {
                    name: name.clone(),
                    rule: rule.clone(),
                });
            }
            if hold == Hold::DenyRules || self.allow.iter().any(|rule| matches(&rule)) {
                continue;
            }
            if let Some(rule) = self.declines(transport, port, name) {
                return Err(FlowRefusal::ServerNameDeclined {
                    name: name.clone(),
                    rule: rule.clone(),
                });
            }
            if hold == Hold::AllowRules && !self.granted().iter().any(|rule| matches(&rule)) {
                return Err(FlowRefusal::ServerNameNotAllowed { name: name.clone() });
            }
        }
        Ok(())
    }
}

/// The one of `rules` that decides a flow on `port`: the first `by_address`
/// matches, or where none does, the first name rule that covers a TCP flow on
/// the port and matches one of `names`, and that name beside it.
fn matching<'r, 'a>(
    rules: &'r [DestinationRule],
    by_address: impl Fn(&DestinationRule) -> bool,
    port: u16,
    names: impl Iterator<Item = &'a Arc<str>> + Clone,
) -> Option<(&'r DestinationRule, Option<&'a Arc<str>>)> {
    if let Some(rule) = rules.iter().find(|rule| by_address(rule)) {
        return Some((rule, None));
    }
    rules
        .iter()
        .filter(|rule| rule.covers(Transport::Tcp, port))
        .find_map(|rule| {
            let name = names.clone().find(|name| rule.matches_name(name))?;
            Some((rule, Some(name)))
        })
}

#[cfg(test)]
mod tests {
    use super::rule::fixture::rule;
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn rules(allow: &[&str], deny: &[&str]) -> Policy {
        Policy {
            own: Vec::new(),
            answers: None,
            allow: allow.iter().map(|text| rule(text)).collect(),
            deny: deny.iter().map(|text| rule(text)).collect(),
        }
    }

    impl Policy {
        /// The decision of a flow to an address the nameserver resolved no
        /// name to.
        fn decide_unnamed(
            &self,
            transport: Transport,
            address: IpAddr,
            port: u16,
        ) -> Result<FlowAdmission, FlowRefusal> {
            let none = std::iter::empty();
            self.decide(transport, address, port, none.clone(), none).0
        }

        /// The decision of a flow to an address the nameserver resolved
        /// `names` to, the most recent first, and the name it was taken for.
        fn decide_named(
            &self,
            transport: Transport,
            address: &str,
            port: u16,
            names: &[&str],
        ) -> (Result<FlowAdmission, FlowRefusal>, Option<String>) {
            self.decide_aliased(transport, address, port, names, &[])
        }

        /// The decision of a flow to an address the nameserver resolved
        /// `names` to by way of `aliases`, and the name it was taken for.
        fn decide_aliased(
            &self,
            transport: Transport,
            address: &str,
            port: u16,
            names: &[&str],
            aliases: &[&str],
        ) -> (Result<FlowAdmission, FlowRefusal>, Option<String>) {
            let (names, aliases) = (texts(names), texts(aliases));
            let (decision, name) =
                self.decide(transport, ip(address), port, names.iter(), aliases.iter());
            (decision, name.map(ToString::to_string))
        }
    }

    fn texts(names: &[&str]) -> Vec<Arc<str>> {
        names.iter().map(|&name| Arc::from(name)).collect()
    }

    #[test]
    fn a_question_is_held_to_the_name_rules() {
        let open = Policy::default();
        assert_eq!(
            open.decide_question("example.com"),
            Ok(FlowAdmission::Default)
        );
        // Allow rules of either kind admit only the names an allow name rule
        // matches, whatever its ports.
        let allowing = rules(&["192.0.2.0/24", "*.example.com:443"], &[]);
        assert_eq!(
            allowing.decide_question("www.example.com"),
            Ok(FlowAdmission::Allowed {
                rule: rule("*.example.com:443")
            })
        );
        assert_eq!(
            allowing.decide_question("example.com"),
            Err(FlowRefusal::NotAllowed)
        );
        let by_address = rules(&["192.0.2.0/24"], &[]);
        assert_eq!(
            by_address.decide_question("example.com"),
            Err(FlowRefusal::NotAllowed)
        );
        // A deny name rule refuses its names whatever an allow rule admits,
        // unless it names ports, when it refuses flows and leaves the question.
        let denying = rules(
            &["*.example.com"],
            &["tcp:bad.example.com", "*.example.com:25"],
        );
        assert_eq!(
            denying.decide_question("bad.example.com"),
            Err(FlowRefusal::Denied {
                rule: rule("tcp:bad.example.com")
            })
        );
        assert_eq!(
            denying.decide_question("mail.example.com"),
            Ok(FlowAdmission::Allowed {
                rule: rule("*.example.com")
            })
        );
        // Deny rules alone admit every other name, an address deny none.
        let deny_alone = rules(&[], &["bad.example.com", "192.0.2.0/24"]);
        assert!(deny_alone.decide_question("bad.example.com").is_err());
        assert_eq!(
            deny_alone.decide_question("good.example.com"),
            Ok(FlowAdmission::Default)
        );
        assert!(deny_alone.has_names() && allowing.has_names());
        assert!(!by_address.has_names() && !open.has_names());
    }

    #[test]
    fn an_answer_s_aliases_are_held_to_the_deny_rules_alone() {
        let policy = rules(
            &["*.shop.example", "edge.shop.example"],
            &[
                "mail.example:25",
                "tcp:*.tracker.example",
                "x.tracker.example",
            ],
        );
        // The first rule without ports that matches an alias refuses the
        // answer, and the alias it matched is named.
        let aliases = texts(&["cdn.example", "x.tracker.example", "y.tracker.example"]);
        assert_eq!(
            policy.decide_aliases(&aliases),
            Err((
                FlowRefusal::Denied {
                    rule: rule("tcp:*.tracker.example")
                },
                &aliases[1]
            ))
        );
        // A rule with ports leaves the answer, and its alias goes to the
        // flows. No allow rule is asked of one, and none refuses it.
        assert_eq!(
            policy.decide_aliases(&texts(&[
                "cdn.example",
                "mail.example",
                "edge.shop.example"
            ])),
            Ok(texts(&["mail.example"]))
        );
        assert_eq!(policy.decide_aliases(&[]), Ok(Vec::new()));
        // A wildcard matches the names below its own, and not its own.
        assert_eq!(
            policy.decide_aliases(&texts(&["tracker.example"])),
            Ok(Vec::new())
        );
    }

    #[test]
    fn a_flow_s_aliases_are_held_to_the_deny_rules_alone() {
        let policy = rules(
            &["*.shop.example:80,443", "edge.example:22"],
            &["edge.example:443", "tcp:far.example:8443"],
        );
        let decide = |transport, port| {
            policy.decide_aliased(
                transport,
                "198.51.100.7",
                port,
                &["www.shop.example"],
                &["edge.example", "far.example"],
            )
        };
        // Refused over either transport on the rule's port, and named by the
        // alias the rule matched.
        for transport in [Transport::Tcp, Transport::Udp] {
            assert_eq!(
                decide(transport, 443),
                (
                    Err(FlowRefusal::Denied {
                        rule: rule("edge.example:443")
                    }),
                    Some("edge.example".to_string())
                ),
                "{transport}"
            );
        }
        assert_eq!(
            decide(Transport::Tcp, 8443),
            (
                Err(FlowRefusal::Denied {
                    rule: rule("tcp:far.example:8443")
                }),
                Some("far.example".to_string())
            )
        );
        // Another port is the asked name's to admit.
        assert_eq!(
            decide(Transport::Tcp, 80),
            (
                Ok(FlowAdmission::Allowed {
                    rule: rule("*.shop.example:80,443")
                }),
                Some("www.shop.example".to_string())
            )
        );
        // An alias an allow rule matches admits nothing, nor does one make an
        // address resolved.
        assert_eq!(
            decide(Transport::Tcp, 22),
            (Err(FlowRefusal::NotAllowed), None)
        );
        assert_eq!(
            policy.decide_aliased(Transport::Tcp, "198.51.100.7", 22, &[], &["edge.example"]),
            (Err(FlowRefusal::NotResolved), None)
        );
        // Under one deny rule, the asked name is named before an alias is.
        let both = rules(&[], &["*.example:443"]);
        assert_eq!(
            both.decide_aliased(
                Transport::Tcp,
                "198.51.100.7",
                443,
                &["asked.example"],
                &["alias.example"]
            )
            .1
            .as_deref(),
            Some("asked.example")
        );
    }

    #[test]
    fn an_allow_name_rule_admits_tcp_to_a_resolved_address() {
        let policy = rules(&["example.com:443", "*.example.net"], &[]);
        assert_eq!(
            policy.decide_named(Transport::Tcp, "198.51.100.7", 443, &["example.com"]),
            (
                Ok(FlowAdmission::Allowed {
                    rule: rule("example.com:443")
                }),
                Some("example.com".to_string())
            )
        );
        // Another port, or an address resolved for no admitted name.
        assert_eq!(
            policy.decide_named(Transport::Tcp, "198.51.100.7", 80, &["example.com"]),
            (Err(FlowRefusal::NotAllowed), None)
        );
        assert_eq!(
            policy.decide_named(Transport::Tcp, "198.51.100.7", 80, &[]),
            (Err(FlowRefusal::NotResolved), None)
        );
        // Of several names at one address, the one a rule admits is named.
        assert_eq!(
            policy.decide_named(
                Transport::Tcp,
                "198.51.100.7",
                22,
                &["other.example", "www.example.net"]
            ),
            (
                Ok(FlowAdmission::Allowed {
                    rule: rule("*.example.net")
                }),
                Some("www.example.net".to_string())
            )
        );
    }

    #[test]
    fn a_name_rule_admits_no_address_on_the_host_s_own_networks() {
        // A LAN numbered from global addresses, and the host's own public
        // address, read when the stack attached.
        let mut policy = rules(&["example.com"], &[]);
        policy.own = vec![
            ("2001:db8:1:2::".parse().unwrap(), 64),
            ("203.0.113.0".parse().unwrap(), 24),
        ];
        for own in ["2001:db8:1:2::77", "203.0.113.9", "64:ff9b::203.0.113.9"] {
            assert_eq!(
                policy
                    .decide_named(Transport::Tcp, own, 443, &["example.com"])
                    .0,
                Err(FlowRefusal::PrivateBehindName {
                    rule: rule("example.com")
                }),
                "{own}"
            );
        }
        for elsewhere in ["2001:db8:1:3::77", "203.0.114.9"] {
            assert!(
                policy
                    .decide_named(Transport::Tcp, elsewhere, 443, &["example.com"])
                    .0
                    .is_ok(),
                "{elsewhere}"
            );
        }
    }

    #[test]
    fn local_matches_the_private_ranges_and_the_host_s_own_networks() {
        let own = vec![
            ("2001:db8:1:2::".parse().unwrap(), 64),
            ("203.0.113.0".parse().unwrap(), 24),
        ];
        // Everything but the local network.
        let mut outward = rules(&[], &["@local"]);
        outward.own = own.clone();
        for local in [
            "192.168.1.1",
            "10.0.0.1",
            "fd12::1",
            "2001:db8:1:2::77",
            "203.0.113.9",
            "64:ff9b::203.0.113.9",
            "64:ff9b::10.1.2.3",
        ] {
            for transport in [Transport::Tcp, Transport::Udp] {
                assert_eq!(
                    outward.decide_unnamed(transport, ip(local), 443),
                    Err(FlowRefusal::Denied {
                        rule: rule("@local")
                    }),
                    "{local}"
                );
            }
        }
        for elsewhere in ["198.51.100.7", "2001:db8:1:3::77", "64:ff9b::198.51.100.7"] {
            assert_eq!(
                outward.decide_unnamed(Transport::Tcp, ip(elsewhere), 443),
                Ok(FlowAdmission::Default),
                "{elsewhere}"
            );
        }
        // The local network's SSH alone.
        let mut inward = rules(&["tcp:@local:22"], &[]);
        inward.own = own;
        let ssh = inward.decide_unnamed(Transport::Tcp, ip("2001:db8:1:2::77"), 22);
        assert_eq!(
            ssh,
            Ok(FlowAdmission::Allowed {
                rule: rule("tcp:@local:22")
            })
        );
        for (transport, address, port) in [
            (Transport::Tcp, "2001:db8:1:2::77", 80),
            (Transport::Udp, "192.168.1.1", 22),
            (Transport::Tcp, "198.51.100.7", 22),
        ] {
            assert_eq!(
                inward.decide_unnamed(transport, ip(address), port),
                Err(FlowRefusal::NotAllowed),
                "{address}"
            );
        }
        // An exact grant, as an address rule's is: what the flow sends is
        // held to no rule.
        assert_eq!(inward.hold(Transport::Tcp, &ssh.unwrap(), 22), None);
        // Where the host's networks were not read, the private ranges alone
        // are local, as they are to `NetStack::forwards`.
        let bare = rules(&[], &["@local"]);
        assert!(
            bare.decide_unnamed(Transport::Tcp, ip("203.0.113.9"), 443)
                .is_ok()
        );
        assert!(
            bare.decide_unnamed(Transport::Tcp, ip("192.168.1.1"), 443)
                .is_err()
        );
    }

    #[test]
    fn only_a_rule_that_decides_by_the_host_s_networks_has_them_read() {
        for (allow, deny, reads) in [
            (&["example.com"][..], &[][..], true),
            (&["*.example.com:443"], &[], true),
            (&["@local"], &[], true),
            (&[], &["tcp:@local:22"], true),
            (&["192.0.2.0/24"], &["example.com"], false),
            (&[], &[], false),
        ] {
            assert_eq!(
                rules(allow, deny).reads_own_networks(),
                reads,
                "{allow:?} {deny:?}"
            );
        }
    }

    #[test]
    fn a_name_rule_admits_neither_udp_nor_a_private_address() {
        let policy = rules(&["example.com"], &[]);
        assert_eq!(
            policy.decide_named(Transport::Udp, "198.51.100.7", 443, &["example.com"]),
            (
                Err(FlowRefusal::NameOverUdp {
                    rule: rule("example.com")
                }),
                Some("example.com".to_string())
            )
        );
        for private in [
            "10.1.2.3",
            "172.31.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "fd12::1",
            "64:ff9b::10.1.2.3",
            "192.0.0.170",
            "198.19.255.254",
            "240.0.0.1",
            "fec0::1",
            "64:ff9b::198.18.0.1",
        ] {
            assert_eq!(
                policy
                    .decide_named(Transport::Tcp, private, 443, &["example.com"])
                    .0,
                Err(FlowRefusal::PrivateBehindName {
                    rule: rule("example.com")
                }),
                "{private}"
            );
        }
        // Next to those ranges, a name admits as it does anywhere.
        for public in [
            "172.32.0.1",
            "100.128.0.1",
            "fe00::1",
            "64:ff9b::198.51.100.7",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.1",
        ] {
            assert!(
                policy
                    .decide_named(Transport::Tcp, public, 443, &["example.com"])
                    .0
                    .is_ok(),
                "{public}"
            );
        }
        // An address rule admits either, the name still named.
        let with_address = rules(&["example.com", "192.168.0.0/16", "udp:198.51.100.7"], &[]);
        assert_eq!(
            with_address.decide_named(Transport::Tcp, "192.168.1.1", 443, &["example.com"]),
            (
                Ok(FlowAdmission::Allowed {
                    rule: rule("192.168.0.0/16")
                }),
                None
            )
        );
        assert!(
            with_address
                .decide_named(Transport::Udp, "198.51.100.7", 443, &["example.com"])
                .0
                .is_ok()
        );
    }

    #[test]
    fn a_deny_name_rule_refuses_flows_to_its_names_addresses() {
        let policy = rules(&["*.example.com"], &["mail.example.com:25"]);
        assert_eq!(
            policy.decide_named(Transport::Tcp, "198.51.100.7", 25, &["mail.example.com"]),
            (
                Err(FlowRefusal::Denied {
                    rule: rule("mail.example.com:25")
                }),
                Some("mail.example.com".to_string())
            )
        );
        assert!(
            policy
                .decide_named(Transport::Tcp, "198.51.100.7", 443, &["mail.example.com"])
                .0
                .is_ok()
        );
        // Over either transport, unless the rule names TCP, and under deny
        // rules alone as well.
        let deny_alone = rules(&[], &["mail.example.com:443", "tcp:tcp.example.com"]);
        assert!(
            deny_alone
                .decide_named(Transport::Udp, "198.51.100.7", 443, &["mail.example.com"])
                .0
                .is_err()
        );
        assert_eq!(
            deny_alone
                .decide_named(Transport::Udp, "198.51.100.8", 443, &["tcp.example.com"])
                .0,
            Ok(FlowAdmission::Default)
        );
        assert!(
            deny_alone
                .decide_named(Transport::Tcp, "198.51.100.8", 443, &["tcp.example.com"])
                .0
                .is_err()
        );
    }

    #[test]
    fn no_rules_admit_everything() {
        let open = Policy::default();
        assert!(
            open.decide_unnamed(Transport::Tcp, ip("203.0.113.9"), 443)
                .is_ok()
        );
        assert!(
            open.decide_unnamed(Transport::Udp, ip("2001:db8::1"), 53)
                .is_ok()
        );
    }

    #[test]
    fn any_allow_rule_refuses_what_no_allow_rule_admits() {
        let policy = rules(&["192.0.2.0/24", "[2001:db8::/32]:443"], &[]);
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("192.0.2.7"), 22)
                .is_ok()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Udp, ip("192.0.2.255"), 53)
                .is_ok()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("192.0.3.1"), 22)
                .is_err()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("2001:db8::1"), 443)
                .is_ok()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("2001:db8::1"), 80)
                .is_err()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("2001:db9::1"), 443)
                .is_err()
        );
    }

    #[test]
    fn deny_rules_alone_admit_what_they_do_not_refuse() {
        let policy = rules(&[], &["192.168.0.0/16", "tcp:203.0.113.9:25"]);
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("192.168.1.1"), 80)
                .is_err()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Udp, ip("192.168.1.1"), 53)
                .is_err()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("192.169.0.1"), 80)
                .is_ok()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("203.0.113.9"), 25)
                .is_err()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Udp, ip("203.0.113.9"), 25)
                .is_ok()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("203.0.113.9"), 26)
                .is_ok()
        );
    }

    #[test]
    fn a_deny_rule_beats_an_allow_rule() {
        let policy = rules(&["192.0.2.0/24"], &["192.0.2.7:22"]);
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("192.0.2.7"), 22)
                .is_err()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("192.0.2.7"), 23)
                .is_ok()
        );
        assert!(
            policy
                .decide_unnamed(Transport::Tcp, ip("192.0.2.8"), 22)
                .is_ok()
        );
    }

    #[test]
    fn a_transport_qualifies_a_rule_to_itself() {
        let udp = rules(&["udp:192.0.2.53:53"], &[]);
        assert!(
            udp.decide_unnamed(Transport::Udp, ip("192.0.2.53"), 53)
                .is_ok()
        );
        assert!(
            udp.decide_unnamed(Transport::Tcp, ip("192.0.2.53"), 53)
                .is_err()
        );
        let tcp = rules(&["tcp:0.0.0.0/0"], &[]);
        assert!(
            tcp.decide_unnamed(Transport::Tcp, ip("192.0.2.1"), 443)
                .is_ok()
        );
        assert!(
            tcp.decide_unnamed(Transport::Udp, ip("192.0.2.1"), 443)
                .is_err()
        );
    }

    #[test]
    fn a_name_rule_matches_no_address_by_itself() {
        let allow = rules(&["example.com", "*"], &[]);
        assert!(
            allow
                .decide_unnamed(Transport::Tcp, ip("192.0.2.1"), 443)
                .is_err()
        );
        let deny = rules(&[], &["*"]);
        assert!(
            deny.decide_unnamed(Transport::Tcp, ip("192.0.2.1"), 443)
                .is_ok()
        );
    }

    #[test]
    fn a_translated_address_is_held_to_the_ipv4_rules() {
        // Denied as itself, the address is denied under NAT64's prefix too,
        // which the translator would carry it to.
        let deny = rules(&[], &["203.0.113.0/24"]);
        assert!(
            deny.decide_unnamed(Transport::Tcp, ip("64:ff9b::203.0.113.9"), 443)
                .is_err()
        );
        assert!(
            deny.decide_unnamed(Transport::Tcp, ip("64:ff9b::198.51.100.1"), 443)
                .is_ok()
        );
        // Allowed as itself, so it is under the prefix.
        let allow = rules(&["203.0.113.0/24"], &[]);
        assert!(
            allow
                .decide_unnamed(Transport::Tcp, ip("64:ff9b::203.0.113.9"), 443)
                .is_ok()
        );
        assert!(
            allow
                .decide_unnamed(Transport::Tcp, ip("64:ff9b::198.51.100.1"), 443)
                .is_err()
        );
        // Outside the well-known /96 an address embeds nothing.
        assert!(
            allow
                .decide_unnamed(Transport::Tcp, ip("64:ff9b:1::cb00:7109"), 443)
                .is_err()
        );
        // An IPv6 rule over the prefix is a rule like any other, and a deny of
        // the embedded address still beats it.
        let both = rules(&["64:ff9b::/96"], &["203.0.113.9"]);
        assert!(
            both.decide_unnamed(Transport::Tcp, ip("64:ff9b::198.51.100.1"), 443)
                .is_ok()
        );
        assert!(
            both.decide_unnamed(Transport::Tcp, ip("64:ff9b::203.0.113.9"), 443)
                .is_err()
        );
    }

    #[test]
    fn the_first_rule_that_matches_is_the_one_named() {
        let policy = rules(
            &["192.0.2.0/24", "192.0.2.7"],
            &["192.0.2.7:22", "192.0.2.0/24:22"],
        );
        assert_eq!(
            policy.decide_unnamed(Transport::Tcp, ip("192.0.2.7"), 22),
            Err(FlowRefusal::Denied {
                rule: rule("192.0.2.7:22")
            })
        );
        assert_eq!(
            policy.decide_unnamed(Transport::Tcp, ip("192.0.2.8"), 22),
            Err(FlowRefusal::Denied {
                rule: rule("192.0.2.0/24:22")
            })
        );
        assert_eq!(
            policy.decide_unnamed(Transport::Tcp, ip("192.0.2.7"), 80),
            Ok(FlowAdmission::Allowed {
                rule: rule("192.0.2.0/24")
            })
        );
        assert_eq!(
            policy.decide_unnamed(Transport::Tcp, ip("198.51.100.1"), 80),
            Err(FlowRefusal::NotAllowed)
        );
        // An address under NAT64's prefix names the IPv4 rule that matched what
        // it embeds.
        assert_eq!(
            policy.decide_unnamed(Transport::Tcp, ip("64:ff9b::192.0.2.9"), 80),
            Ok(FlowAdmission::Allowed {
                rule: rule("192.0.2.0/24")
            })
        );
    }

    #[test]
    fn an_address_rule_admits_ahead_of_a_name_rule_given_before_it() {
        // The address rule is the exact grant, so it is named whatever the
        // order, and the flow is held to nothing but the deny rules.
        let policy = rules(&["example.com", "198.51.100.0/24"], &[]);
        let (admission, name) =
            policy.decide_named(Transport::Tcp, "198.51.100.7", 443, &["example.com"]);
        assert_eq!(
            admission,
            Ok(FlowAdmission::Allowed {
                rule: rule("198.51.100.0/24")
            })
        );
        assert_eq!(name, None);
        assert_eq!(policy.hold(Transport::Tcp, &admission.unwrap(), 443), None);
    }

    #[test]
    fn a_flow_is_held_to_the_rules_its_admission_leaves_open() {
        let allowed = |text: &str| FlowAdmission::Allowed { rule: rule(text) };
        let policy = rules(&["example.com", "192.0.2.0/24"], &["tcp:*.bad.example:443"]);
        // Admitted by a name: an allow rule must admit the server too.
        assert_eq!(
            policy.hold(Transport::Tcp, &allowed("example.com"), 80),
            Some(Hold::AllowRules)
        );
        // Admitted by an address, or by default: held where a deny name rule
        // covers the port, and nowhere else.
        assert_eq!(
            policy.hold(Transport::Tcp, &allowed("192.0.2.0/24"), 443),
            Some(Hold::DenyRules)
        );
        assert_eq!(
            policy.hold(Transport::Tcp, &allowed("192.0.2.0/24"), 80),
            None
        );
        let deny_alone = rules(&[], &["*.bad.example"]);
        assert_eq!(
            deny_alone.hold(Transport::Tcp, &FlowAdmission::Default, 22),
            Some(Hold::DenyRules)
        );
        assert_eq!(
            Policy::default().hold(Transport::Tcp, &FlowAdmission::Default, 443),
            None
        );
        // The gateway's mapping is outside the rules.
        assert_eq!(
            deny_alone.hold(Transport::Tcp, &FlowAdmission::HostLoopback, 22),
            None
        );
        // A UDP flow is held where a deny name rule covers UDP: one without a
        // transport does, and one `tcp:` qualifies does not.
        assert_eq!(
            deny_alone.hold(Transport::Udp, &FlowAdmission::Default, 443),
            Some(Hold::DenyRules)
        );
        assert_eq!(
            policy.hold(Transport::Udp, &allowed("192.0.2.0/24"), 443),
            None
        );
    }

    fn hosts(hosts: &[&str]) -> Vec<Host> {
        hosts
            .iter()
            .map(|host| match host.parse() {
                Ok(address) => Host::Address(address),
                Err(_) => Host::Name(host.to_string()),
            })
            .collect()
    }

    #[test]
    fn the_server_first_bytes_ask_for_is_held_to_the_name_rules() {
        let policy = rules(
            &["example.com:443", "*.cdn.example", "192.0.2.0/24"],
            &["tcp:mail.cdn.example:25", "bad.cdn.example"],
        );
        let destination = ip("198.51.100.7");
        let decide = |hold, port, servers: &[&str]| {
            policy.decide_servers(Transport::Tcp, hold, destination, port, &hosts(servers))
        };
        // Under the allow rules: a server an allow name rule admits on the
        // port, or none at all.
        for (port, servers) in [
            (443, &["example.com"][..]),
            (443, &["img.cdn.example"]),
            (80, &["img.cdn.example"]),
            (443, &[]),
            (443, &["198.51.100.7"]),
        ] {
            assert_eq!(
                decide(Hold::AllowRules, port, servers),
                Ok(()),
                "{servers:?} on {port}"
            );
        }
        for (port, servers, name) in [
            (80, &["example.com"][..], "example.com"),
            (443, &["other.example"], "other.example"),
            (443, &["example.com", "other.example"], "other.example"),
            (443, &["192.0.2.7"], "192.0.2.7"),
        ] {
            assert_eq!(
                decide(Hold::AllowRules, port, servers),
                Err(FlowRefusal::ServerNameNotAllowed {
                    name: name.to_string()
                }),
                "{servers:?} on {port}"
            );
        }
        // A deny name rule on its ports, under either hold.
        for hold in [Hold::AllowRules, Hold::DenyRules] {
            assert_eq!(
                decide(hold, 443, &["bad.cdn.example"]),
                Err(FlowRefusal::ServerNameDenied {
                    name: "bad.cdn.example".to_string(),
                    rule: rule("bad.cdn.example")
                })
            );
            assert_eq!(
                decide(hold, 25, &["mail.cdn.example"]),
                Err(FlowRefusal::ServerNameDenied {
                    name: "mail.cdn.example".to_string(),
                    rule: rule("tcp:mail.cdn.example:25")
                })
            );
        }
        assert_eq!(decide(Hold::AllowRules, 443, &["mail.cdn.example"]), Ok(()));
        // Under the deny rules alone, anything else passes, an address
        // included.
        for servers in [&["other.example"][..], &["192.0.2.7"], &[]] {
            assert_eq!(decide(Hold::DenyRules, 443, servers), Ok(()), "{servers:?}");
        }
        // The server a QUIC connection asks for, on a UDP flow, is held to the
        // deny rules that cover UDP: one `tcp:` qualifies does not.
        let quic = |port, server| {
            let servers = hosts(&[server]);
            policy.decide_servers(Transport::Udp, Hold::DenyRules, destination, port, &servers)
        };
        assert_eq!(
            quic(443, "bad.cdn.example"),
            Err(FlowRefusal::ServerNameDenied {
                name: "bad.cdn.example".to_string(),
                rule: rule("bad.cdn.example")
            })
        );
        assert_eq!(quic(25, "mail.cdn.example"), Ok(()));
    }

    #[test]
    fn without_allow_rules_what_no_deny_rule_refuses_is_admitted_by_default() {
        assert_eq!(
            Policy::default().decide_unnamed(Transport::Tcp, ip("192.0.2.1"), 443),
            Ok(FlowAdmission::Default)
        );
        let deny = rules(&[], &["192.0.2.0/24"]);
        assert_eq!(
            deny.decide_unnamed(Transport::Udp, ip("198.51.100.1"), 53),
            Ok(FlowAdmission::Default)
        );
    }
}
