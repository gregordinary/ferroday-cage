//! What the stack asks its caller about before it refuses a destination, and
//! what the answers decide from then on ([`Answers`]).
//!
//! The stack asks where a rule the caller could add would admit the
//! destination, and suggests the narrowest one that does
//! ([`Policy::suggest_flow`], [`Policy::suggest_question`]). A rule the caller
//! allows is a grant, and one the caller refuses is a decline. From the
//! strongest to the weakest, a destination is decided by the refusals no rule
//! lifts, the deny rules, the allow rules, the declines and the grants, and is
//! refused where none of them matches it. A decline therefore stands against a
//! broader grant, whichever came first, and neither answer changes what the
//! configuration's own rules decide.

use std::net::IpAddr;
use std::sync::Arc;

use super::super::dns;
use super::super::report::FlowRefusal;
use super::{DestinationRule, Policy, Transport};

/// The most answers after which the stack still asks.
///
/// The guest chooses what is asked about, and a caller may answer by a program,
/// so without a bound the guest would choose how much memory the answers take.
/// A decision reads each of the names pinned at an address against each answer,
/// so the bound holds its time too, beside the bound on the pins. Past it a
/// destination no rule admits is refused as it is where the stack does not ask.
/// The answers given stay, since a decline forgotten would let a broader grant
/// admit what it refused.
const MAX_ANSWERS: usize = 1024;

/// What the caller has answered during an attachment.
#[derive(Debug, Clone, Default)]
pub(in crate::netstack) struct Answers {
    /// The rules allowed, in the order they were.
    pub(super) granted: Vec<DestinationRule>,
    /// The rules refused, in the order they were.
    pub(super) declined: Vec<DestinationRule>,
}

impl Answers {
    /// Admits what `rule` matches from here on, but for what a decline matches.
    pub(in crate::netstack) fn grant(&mut self, rule: DestinationRule) {
        if !self.granted.contains(&rule) {
            self.granted.push(rule);
        }
    }

    /// Refuses what `rule` matches from here on, but for what the
    /// configuration's allow rules admit, and has the stack ask about it no
    /// more.
    pub(in crate::netstack) fn decline(&mut self, rule: DestinationRule) {
        if !self.declined.contains(&rule) {
            self.declined.push(rule);
        }
    }

    /// Whether the stack still asks; see [`MAX_ANSWERS`].
    fn has_room(&self) -> bool {
        self.granted.len() + self.declined.len() < MAX_ANSWERS
    }
}

impl Policy {
    /// The rules the caller allowed when asked, none where the stack does not
    /// ask.
    pub(super) fn granted(&self) -> &[DestinationRule] {
        self.answers
            .as_ref()
            .map_or(&[], |answers| &answers.granted)
    }

    /// The rules the caller refused when asked, none where the stack does not
    /// ask.
    pub(super) fn declined(&self) -> &[DestinationRule] {
        self.answers
            .as_ref()
            .map_or(&[], |answers| &answers.declined)
    }

    /// Whether the stack asks about a destination no answer decides yet.
    fn asks(&self) -> bool {
        self.answers.as_ref().is_some_and(Answers::has_room)
    }

    /// The rule to ask the caller about before the stack refuses the question
    /// for `name`'s records of `record_type` with `refusal`, or `None` where it
    /// refuses without asking.
    ///
    /// It is the name, on every port. The stack asks about a question a client
    /// asks to connect ([`dns::asks_to_connect`]). One for another type, TXT
    /// say, is a way to send data out in its name, and goes only once the name
    /// has been granted. A name no rule can spell is refused.
    pub(in crate::netstack) fn suggest_question(
        &self,
        name: &str,
        record_type: u16,
        refusal: &FlowRefusal,
    ) -> Option<DestinationRule> {
        if !self.asks() || !lifted_by_a_rule(refusal) || !dns::asks_to_connect(record_type) {
            return None;
        }
        DestinationRule::for_name(name, None)
    }

    /// The rule to ask the caller about before the stack refuses the flow over
    /// `transport` to `address` on `port` with `refusal`, or `None` where it
    /// refuses without asking. `names` are those the nameserver resolved to the
    /// address, as [`decide`](Policy::decide) takes them.
    ///
    /// It is the narrowest rule that admits the flow: the name most recently
    /// resolved to the address that no decline matches, on the port, or the
    /// address on the port over the transport where a name rule would not admit
    /// the flow. That is a UDP flow, one to a local address, and one to an
    /// address with no name a rule can spell.
    pub(in crate::netstack) fn suggest_flow<'a>(
        &self,
        transport: Transport,
        address: IpAddr,
        port: u16,
        names: impl Iterator<Item = &'a Arc<str>>,
        refusal: &FlowRefusal,
    ) -> Option<DestinationRule> {
        if !self.asks() || !lifted_by_a_rule(refusal) {
            return None;
        }
        let by_name = match transport {
            Transport::Tcp if !self.is_local(address) => names
                .filter(|name| self.declines(transport, port, name).is_none())
                .find_map(|name| DestinationRule::for_name(name, Some(port))),
            Transport::Tcp | Transport::Udp => None,
        };
        by_name.or_else(|| DestinationRule::for_address(transport, address, port))
    }

    /// The first decline that matches a flow over `transport` on `port` to an
    /// address `name` was resolved to, or that asks for the server `name`.
    pub(super) fn declines(
        &self,
        transport: Transport,
        port: u16,
        name: &str,
    ) -> Option<&DestinationRule> {
        self.declined()
            .iter()
            .find(|rule| rule.covers(transport, port) && rule.matches_name(name))
    }
}

/// Whether a rule the caller could add would admit what `refusal` refuses, at
/// the flow's attempt or the question.
///
/// The servers a carried flow asks for are not asked about: such a flow's name
/// was admitted when it was resolved.
fn lifted_by_a_rule(refusal: &FlowRefusal) -> bool {
    match refusal {
        FlowRefusal::NotAllowed
        | FlowRefusal::NotResolved
        | FlowRefusal::PrivateBehindName { .. }
        | FlowRefusal::NameOverUdp { .. } => true,
        FlowRefusal::Denied { .. }
        | FlowRefusal::Declined { .. }
        | FlowRefusal::Loopback
        | FlowRefusal::LinkLocal
        | FlowRefusal::Multicast
        | FlowRefusal::Broadcast
        | FlowRefusal::Unspecified
        | FlowRefusal::EmbeddedIpv4
        | FlowRefusal::InstanceServices { .. }
        | FlowRefusal::GuestNetwork
        | FlowRefusal::GatewayUnmapped
        | FlowRefusal::ProtocolDisabled
        | FlowRefusal::TooManyFlows
        | FlowRefusal::TooManyQuestions
        | FlowRefusal::ServerNameNotAllowed { .. }
        | FlowRefusal::ServerNameDenied { .. }
        | FlowRefusal::ServerNameDeclined { .. }
        | FlowRefusal::ServerNameUnfinished
        | FlowRefusal::ServerNameUnreadable { .. }
        | FlowRefusal::ServerNameEnded
        | FlowRefusal::Unanswered
        | FlowRefusal::TooManyAsked => false,
    }
}

#[cfg(test)]
mod tests {
    use super::super::rule::fixture::rule;
    use super::super::{Hold, Host};
    use super::*;
    use crate::netstack::report::FlowAdmission;

    const A: u16 = 1;
    const TXT: u16 = 16;
    const AAAA: u16 = 28;
    const SVCB: u16 = 64;
    const HTTPS: u16 = 65;
    const ANY: u16 = 255;

    /// A policy that asks, under `allow` and `deny` rules.
    fn asking(allow: &[&str], deny: &[&str]) -> Policy {
        Policy {
            allow: allow.iter().map(|text| rule(text)).collect(),
            deny: deny.iter().map(|text| rule(text)).collect(),
            own: vec![("203.0.113.0".parse().unwrap(), 24)],
            answers: Some(Answers::default()),
        }
    }

    impl Policy {
        fn with(mut self, granted: &[&str], declined: &[&str]) -> Policy {
            let answers = self.answers.as_mut().expect("the policy asks");
            for text in granted {
                answers.grant(rule(text));
            }
            for text in declined {
                answers.decline(rule(text));
            }
            self
        }
    }

    /// A flow, by its transport, address and port, and the names resolved to
    /// its address, the most recent first.
    type Flow<'a> = (Transport, &'a str, u16, &'a [&'a str]);

    /// What `policy` decides of `flow`, and the rule it would ask about.
    fn flow(
        policy: &Policy,
        (transport, address, port, names): Flow<'_>,
    ) -> (Result<FlowAdmission, FlowRefusal>, Option<String>) {
        let address = address.parse().unwrap();
        let names: Vec<Arc<str>> = names.iter().map(|&name| Arc::from(name)).collect();
        let none = std::iter::empty();
        let (decision, _) = policy.decide(transport, address, port, names.iter(), none);
        let asked = decision.as_ref().err().and_then(|refusal| {
            policy.suggest_flow(transport, address, port, names.iter(), refusal)
        });
        (decision, asked.map(|rule| rule.to_string()))
    }

    /// What `policy` decides of a question for `name`'s records of
    /// `record_type`, and the rule it would ask about.
    fn question(
        policy: &Policy,
        name: &str,
        record_type: u16,
    ) -> (Result<FlowAdmission, FlowRefusal>, Option<String>) {
        let decision = policy.decide_question(name);
        let asked = decision
            .as_ref()
            .err()
            .and_then(|refusal| policy.suggest_question(name, record_type, refusal));
        (decision, asked.map(|rule| rule.to_string()))
    }

    fn granted(text: &str) -> Result<FlowAdmission, FlowRefusal> {
        Ok(FlowAdmission::Granted { rule: rule(text) })
    }

    fn declined(text: &str) -> Result<FlowAdmission, FlowRefusal> {
        Err(FlowRefusal::Declined { rule: rule(text) })
    }

    use Transport::{Tcp, Udp};

    #[test]
    fn the_rule_asked_about_is_what_the_answer_decides() {
        // Each flow no rule admits, why, and the rule that would admit it.
        let allow = &["example.com:443", "192.0.2.0/24:22"][..];
        type Refusal = fn(&FlowRefusal) -> bool;
        let not_allowed: Refusal = |refusal| matches!(refusal, FlowRefusal::NotAllowed);
        let not_resolved: Refusal = |refusal| matches!(refusal, FlowRefusal::NotResolved);
        let private: Refusal = |refusal| matches!(refusal, FlowRefusal::PrivateBehindName { .. });
        let over_udp: Refusal = |refusal| matches!(refusal, FlowRefusal::NameOverUdp { .. });
        let example = &["example.com"][..];
        let cases: [(Flow<'_>, Refusal, &str); 11] = [
            // A name the rules admit on another port, and one they do not.
            (
                (Tcp, "198.51.100.7", 80, example),
                not_allowed,
                "example.com:80",
            ),
            (
                (Tcp, "198.51.100.7", 443, &["a.example"]),
                not_allowed,
                "a.example:443",
            ),
            // A name spelled as a transport.
            ((Tcp, "198.51.100.7", 80, &["tcp"]), not_allowed, "tcp.:80"),
            // An address no name was resolved to, in either family, and one
            // reached through a translator.
            (
                (Tcp, "198.51.100.7", 80, &[]),
                not_resolved,
                "tcp:198.51.100.7:80",
            ),
            (
                (Udp, "2001:db8::7", 53, &[]),
                not_resolved,
                "udp:[2001:db8::7]:53",
            ),
            (
                (Tcp, "64:ff9b::198.51.100.7", 80, &[]),
                not_resolved,
                "tcp:198.51.100.7:80",
            ),
            // What a name rule admits no flow to: a local address, in a private
            // range or on the host's own network, and datagrams.
            ((Tcp, "10.1.2.3", 443, example), private, "tcp:10.1.2.3:443"),
            (
                (Tcp, "203.0.113.9", 443, example),
                private,
                "tcp:203.0.113.9:443",
            ),
            (
                (Tcp, "10.1.2.3", 80, &["a.example"]),
                not_allowed,
                "tcp:10.1.2.3:80",
            ),
            (
                (Udp, "198.51.100.7", 443, example),
                over_udp,
                "udp:198.51.100.7:443",
            ),
            // A name no rule can spell.
            (
                (Tcp, "198.51.100.7", 80, &["a\\032b.example"]),
                not_allowed,
                "tcp:198.51.100.7:80",
            ),
        ];
        for (case, why, suggested) in cases {
            let policy = asking(allow, &[]);
            let (decision, asked) = flow(&policy, case);
            assert!(
                why(&decision.clone().unwrap_err()),
                "{case:?}: {decision:?}"
            );
            assert_eq!(asked.as_deref(), Some(suggested), "{case:?}");
            // Allowed, the rule admits the flow. Refused, it refuses it, against
            // every broader rule allowed beside it, and is not asked about again.
            assert_eq!(
                flow(&policy.clone().with(&[suggested], &[]), case),
                (granted(suggested), None),
                "{case:?}"
            );
            let broad = &["*.example", "*.com", "0.0.0.0/0", "::/0"];
            assert_eq!(
                flow(&policy.with(broad, &[suggested]), case),
                (declined(suggested), None),
                "{case:?}"
            );
            // A stack that does not ask refuses it for the same reason.
            let silent = Policy {
                answers: None,
                ..asking(allow, &[])
            };
            assert_eq!(flow(&silent, case), (decision, None), "{case:?}");
        }
    }

    #[test]
    fn a_question_is_asked_about_by_its_name() {
        let policy = asking(&["*.example.com", "192.0.2.0/24"], &["bad.example"]);
        for record_type in [A, AAAA, HTTPS, SVCB] {
            assert_eq!(
                question(&policy, "a.example", record_type),
                (Err(FlowRefusal::NotAllowed), Some("a.example".to_string()))
            );
        }
        // Other types go only once the name is granted, and then all do.
        let allowing = policy.clone().with(&["a.example"], &[]);
        for record_type in [TXT, ANY] {
            assert_eq!(
                question(&policy, "a.example", record_type),
                (Err(FlowRefusal::NotAllowed), None)
            );
            assert_eq!(
                question(&allowing, "a.example", record_type).0,
                granted("a.example")
            );
        }
        // Refused, the name is refused against a broader rule, and another
        // name is still asked about.
        let refusing = policy.clone().with(&["*.example"], &["a.example"]);
        assert_eq!(
            question(&refusing, "a.example", A),
            (declined("a.example"), None)
        );
        assert_eq!(question(&refusing, "b.example", A).0, granted("*.example"));
        assert_eq!(
            question(&refusing, "a.example.net", A).1.as_deref(),
            Some("a.example.net")
        );
        // A decline with ports is of flows, and leaves the question.
        let ports = policy.clone().with(&["a.example:443"], &["a.example:80"]);
        assert_eq!(question(&ports, "a.example", A).0, granted("a.example:443"));
        // A denied name, and ones no rule can spell.
        for name in ["bad.example", ".", "a\\032b.example", "192.0.2.7"] {
            assert_eq!(question(&policy, name, A).1, None, "{name}");
        }
    }

    #[test]
    fn without_allow_rules_everything_is_asked_about() {
        let policy = asking(&[], &["198.51.100.0/24:22"]);
        assert_eq!(
            question(&policy, "a.example", A).1.as_deref(),
            Some("a.example")
        );
        assert_eq!(
            flow(&policy, (Udp, "198.51.100.7", 53, &[])),
            (
                Err(FlowRefusal::NotAllowed),
                Some("udp:198.51.100.7:53".to_string())
            )
        );
        let denied = flow(&policy, (Tcp, "198.51.100.7", 22, &[]));
        assert!(matches!(denied, (Err(FlowRefusal::Denied { .. }), None)));
    }

    #[test]
    fn the_configuration_s_rules_outrank_the_answers() {
        let policy = asking(
            &["a.example", "192.0.2.0/24"],
            &["b.example", "198.51.100.0/24"],
        )
        .with(&["b.example", "198.51.100.7"], &["a.example", "192.0.2.7"]);
        let allowed = |text: &str| Ok(FlowAdmission::Allowed { rule: rule(text) });
        let denied = |text: &str| Err(FlowRefusal::Denied { rule: rule(text) });
        assert_eq!(question(&policy, "a.example", A).0, allowed("a.example"));
        assert_eq!(
            question(&policy, "b.example", A),
            (denied("b.example"), None)
        );
        for (case, decision) in [
            (
                (Tcp, "1.1.1.1", 443, &["a.example"][..]),
                allowed("a.example"),
            ),
            ((Tcp, "1.1.1.1", 443, &["b.example"]), denied("b.example")),
            ((Tcp, "192.0.2.7", 443, &[]), allowed("192.0.2.0/24")),
            ((Tcp, "198.51.100.7", 443, &[]), denied("198.51.100.0/24")),
        ] {
            assert_eq!(flow(&policy, case), (decision, None), "{case:?}");
        }
    }

    #[test]
    fn a_declined_site_leaves_another_at_its_address_to_its_own_answer() {
        let policy = asking(&["a.example:443"], &[]).with(&[], &["a.example:80"]);
        let both = &["a.example", "b.example"][..];
        let shared = |port| (Tcp, "198.51.100.7", port, both);
        // Of two sites neither decided, the one resolved last is asked about.
        assert_eq!(
            flow(&asking(&[], &[]), shared(80)).1.as_deref(),
            Some("a.example:80")
        );
        // The other site is asked about, though its name is the older, and is
        // admitted once it is allowed.
        assert_eq!(
            flow(&policy, shared(80)),
            (
                Err(FlowRefusal::NotAllowed),
                Some("b.example:80".to_string())
            )
        );
        let policy = policy.with(&["b.example"], &[]);
        let (admission, _) = flow(&policy, shared(80));
        assert_eq!(admission, granted("b.example"));
        // What the flow then asks for is held to both answers, and on a port
        // the configuration admits, to its rules as well.
        let destination = "198.51.100.7".parse().unwrap();
        let hold = policy.hold(Tcp, &admission.unwrap(), 80);
        assert_eq!(hold, Some(Hold::AllowRules));
        let asks = |port, name: &str| {
            let hosts = [Host::Name(name.to_string())];
            policy.decide_servers(Tcp, Hold::AllowRules, destination, port, &hosts)
        };
        assert_eq!(asks(80, "b.example"), Ok(()));
        assert_eq!(asks(443, "a.example"), Ok(()));
        assert_eq!(
            asks(80, "a.example"),
            Err(FlowRefusal::ServerNameDeclined {
                name: "a.example".to_string(),
                rule: rule("a.example:80")
            })
        );
        assert_eq!(
            asks(80, "c.example"),
            Err(FlowRefusal::ServerNameNotAllowed {
                name: "c.example".to_string()
            })
        );
        // A granted address admits the flow for the site not refused, and holds
        // it to the one that is.
        let address = asking(&[], &[]).with(&["198.51.100.7"], &["a.example"]);
        let (admission, _) = flow(&address, shared(80));
        assert_eq!(admission, granted("198.51.100.7"));
        assert_eq!(
            address.hold(Tcp, &admission.unwrap(), 80),
            Some(Hold::DenyRulesAndDeclines)
        );
        // Once both are refused, the flow is.
        let policy = asking(&[], &[]).with(&["198.51.100.7"], &["a.example", "b.example"]);
        assert_eq!(flow(&policy, shared(80)), (declined("a.example"), None));
    }

    #[test]
    fn a_granted_address_is_held_to_the_declined_names() {
        let policy = asking(&["192.0.2.0/24", "c.example"], &["d.example"])
            .with(&["198.51.100.7"], &["a.example:443", "c.example"]);
        let destination = "198.51.100.7".parse().unwrap();
        for transport in [Tcp, Udp] {
            let (admission, _) = flow(&policy, (transport, "198.51.100.7", 443, &[]));
            assert_eq!(admission, granted("198.51.100.7"));
            let hold = policy.hold(transport, &admission.unwrap(), 443).unwrap();
            assert_eq!(hold, Hold::DenyRulesAndDeclines);
            let asks = |name: &str| {
                let hosts = [Host::Name(name.to_string())];
                policy.decide_servers(transport, hold, destination, 443, &hosts)
            };
            assert!(matches!(
                asks("a.example"),
                Err(FlowRefusal::ServerNameDeclined { .. })
            ));
            assert!(matches!(
                asks("d.example"),
                Err(FlowRefusal::ServerNameDenied { .. })
            ));
            // One nothing refused, and one the configuration admits.
            assert_eq!(asks("b.example"), Ok(()));
            assert_eq!(asks("c.example"), Ok(()));
        }
        // An address the configuration admits is held to its deny rules alone.
        let (admission, _) = flow(&policy, (Tcp, "192.0.2.7", 443, &[]));
        let hold = policy.hold(Tcp, &admission.unwrap(), 443).unwrap();
        let hosts = [Host::Name("a.example".to_string())];
        let decision = policy.decide_servers(Tcp, hold, destination, 443, &hosts);
        assert_eq!((hold, decision), (Hold::DenyRules, Ok(())));
        // Where no rule or decline names a server there, nothing is held.
        let bare = asking(&[], &[]).with(&["198.51.100.7"], &["a.example:22"]);
        let (admission, _) = flow(&bare, (Tcp, "198.51.100.7", 443, &[]));
        assert_eq!(bare.hold(Tcp, &admission.unwrap(), 443), None);
    }

    #[test]
    fn a_grant_is_read_where_the_rules_are() {
        // A grant can decide by the host's own networks, so they are read
        // whatever the rules, and a granted name is a name rule.
        let policy = asking(&["192.0.2.0/24"], &[]);
        assert!(policy.reads_own_networks() && !policy.has_names());
        assert!(!policy.clone().with(&["@local"], &["a.example"]).has_names());
        let named = policy.with(&["a.example"], &[]);
        assert!(named.has_names());
        // An address elsewhere is then one the guest did not resolve.
        assert_eq!(
            flow(&named, (Tcp, "198.51.100.7", 443, &[])).0,
            Err(FlowRefusal::NotResolved)
        );
        // A granted name does not admit what no name rule does.
        for case in [
            (Tcp, "10.1.2.3", 443, &["a.example"][..]),
            (Udp, "198.51.100.7", 443, &["a.example"]),
        ] {
            let (decision, asked) = flow(&named, case);
            assert!(
                matches!(
                    decision,
                    Err(FlowRefusal::PrivateBehindName { .. } | FlowRefusal::NameOverUdp { .. })
                ),
                "{decision:?}"
            );
            assert!(asked.is_some());
        }
    }

    #[test]
    fn past_the_bound_nothing_more_is_asked_about() {
        let mut policy = asking(&[], &[]);
        let answers = policy.answers.as_mut().unwrap();
        // An answer given twice is one.
        for _ in 0..2 {
            answers.grant(rule("allowed.example"));
            for n in 2..MAX_ANSWERS {
                answers.decline(rule(&format!("n{n}.example")));
            }
        }
        assert!(question(&policy, "a.example", A).1.is_some());
        policy = policy.with(&[], &["last.example"]);
        let other = (Tcp, "198.51.100.7", 80, &[][..]);
        assert_eq!(
            question(&policy, "a.example", A),
            (Err(FlowRefusal::NotAllowed), None)
        );
        assert_eq!(flow(&policy, other), (Err(FlowRefusal::NotResolved), None));
        // The answers given stand, and so does one still to come.
        assert_eq!(
            question(&policy, "allowed.example", A).0,
            granted("allowed.example")
        );
        assert_eq!(question(&policy, "n2.example", A).0, declined("n2.example"));
        let policy = policy.with(&["a.example"], &[]);
        assert_eq!(question(&policy, "a.example", A).0, granted("a.example"));
    }

    #[test]
    fn a_decision_reads_the_names_once_for_each_answer() {
        const EACH: usize = 100;
        let policy = {
            let mut policy = asking(&[], &[]);
            let answers = policy.answers.as_mut().expect("the policy asks");
            for index in 0..EACH {
                answers.grant(rule(&format!("granted-{index}.example")));
                answers.decline(rule(&format!("declined-{index}.example")));
            }
            policy
        };
        let names: Vec<Arc<str>> = (0..EACH)
            .map(|index| Arc::from(format!("open-{index}.example")))
            .collect();
        let read = std::cell::Cell::new(0);
        let counted = names.iter().inspect(|_| read.set(read.get() + 1));
        let address = "198.51.100.7".parse().unwrap();
        let (decision, _) = policy.decide(Tcp, address, 443, counted, std::iter::empty());
        assert_eq!(decision, Err(FlowRefusal::NotAllowed));
        // A name is held to the declines each time it is read here, so reading
        // them again for each grant multiplies the two.
        assert!(
            read.get() <= 2 * EACH,
            "read {} times: {EACH} names",
            read.get()
        );
    }
}
