//! What a launch decides about a network destination.
//!
//! Three mechanisms have a say, in this order: the network the launch gives
//! its command, Landlock's network rights where the launch grants any, and the
//! network stack where one is attached. The first two are read from the
//! launch's plan, and the third is the stack's own answer
//! ([`netstack::explain`](crate::netstack)).
//!
//! The network filter refuses kinds of socket and no destination, so it is a
//! finding of a system call's explanation and not of this one.

use std::fmt;
use std::net::SocketAddr;

use super::{
    Decision, DependsOn, Explanation, Finding, Mechanism, Setting, SettingKind, Subject, Verdict,
};
use crate::Network;
use crate::mechanism::{Confinement, LaunchPlan};
use crate::netstack::{DestinationQuery, DestinationRule, FlowAdmission, FlowRefusal, NetStack};
use crate::roster::write_series;

/// What the network a launch gives its command reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum NetworkReach {
    /// Nothing: a network namespace with no interface up.
    Nothing,
    /// The sandbox's own loopback, and nothing outside it.
    OwnLoopback,
    /// What the attached network stack carries.
    Stack,
    /// The host's network. The sandbox decides nothing about a destination
    /// there but what Landlock's network rights decide.
    Host,
}

impl fmt::Display for NetworkReach {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            NetworkReach::Nothing => "reaches nothing",
            NetworkReach::OwnLoopback => "reaches the sandbox's own loopback and nothing else",
            NetworkReach::Stack => "reaches what the network stack carries",
            NetworkReach::Host => "is the host's own",
        })
    }
}

/// Whether Landlock's network rights let the command connect on a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum PortDecision {
    /// A grant lets the command connect on the port.
    Granted,
    /// The launch grants some ports, and no grant lets the command connect on
    /// this one.
    NotGranted,
    /// The rights govern TCP alone, and the flow is over another transport.
    NotGoverned,
    /// The running kernel does not enforce the rights.
    Unenforced,
}

impl fmt::Display for PortDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PortDecision::Granted => "connecting on the port is granted",
            PortDecision::NotGranted => "no grant lets the command connect on the port",
            PortDecision::NotGoverned => "governs TCP alone",
            PortDecision::Unenforced => "is not enforced by this kernel",
        })
    }
}

/// What a network stack answers a question or a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum StackAnswer {
    /// The stack relays the question, or carries the flow.
    Admitted(FlowAdmission),
    /// The stack refuses it.
    Refused(FlowRefusal),
    /// The stack answers the question with no records.
    Withheld,
    /// No rule decides it, and the stack asks its caller before it refuses,
    /// suggesting this rule.
    Asked(DestinationRule),
    /// The stack serves no DNS, so the question is not its to answer. Whatever
    /// resolves the name is a destination of its own.
    Unserved,
}

impl fmt::Display for StackAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StackAnswer::Admitted(admission) => write!(f, "admitted: {admission}"),
            StackAnswer::Refused(refusal) => write!(f, "refused: {refusal}"),
            StackAnswer::Withheld => f.write_str("answered with no records"),
            StackAnswer::Asked(rule) => {
                write!(f, "the stack asks its caller, suggesting the rule {rule}")
            }
            StackAnswer::Unserved => f.write_str("the stack serves no DNS"),
        }
    }
}

/// What a stack's nameserver does with a question for a name's addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct QuestionDecision {
    /// The name asked about.
    pub name: String,
    /// What the nameserver does with the question.
    pub outcome: StackAnswer,
    /// Whether the nameserver relays this question and answers one for the
    /// name's service bindings, its HTTPS records, with none. It does where
    /// the stack has name rules, since those records name an address the rules
    /// could not hold a flow to.
    pub withholds_service_bindings: bool,
}

impl fmt::Display for QuestionDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the question for {}: {}", self.name, self.outcome)?;
        if self.withholds_service_bindings {
            f.write_str(", and its HTTPS records are withheld")?;
        }
        Ok(())
    }
}

/// Which destination a flow's finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum FlowTo {
    /// The address and port the query stated.
    Address(SocketAddr),
    /// An address the query's name could resolve to that is in no private
    /// range and that no address rule names.
    Public,
    /// An address the query's name could resolve to in a private range.
    Private,
}

/// What a stack does with a flow.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct FlowDecision {
    /// Which destination the flow is to.
    pub to: FlowTo,
    /// What the stack does with it.
    pub outcome: StackAnswer,
    /// Whether the stack, having admitted the flow, holds it to the server it
    /// asks for in a TLS handshake or an HTTP request, which only a launch
    /// sees. A flow to a name is decided as one that asks for that name, and
    /// is never held here.
    pub held: bool,
}

impl fmt::Display for FlowDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to {
            FlowTo::Address(_) => {}
            FlowTo::Public => f.write_str("to a public address: ")?,
            FlowTo::Private => f.write_str("to a private address: ")?,
        }
        self.outcome.fmt(f)?;
        if self.held {
            f.write_str(", and the stack holds the flow to the server it asks for")?;
        }
        Ok(())
    }
}

/// What the network of a launch of `plan` reaches, with `attached` saying
/// whether a stack is attached to it, and the setting that says so.
fn reach(plan: &LaunchPlan, attached: bool) -> (NetworkReach, Vec<Setting>) {
    // A restriction runs its command in the caller's own network namespace,
    // and has no setting for it.
    if !matches!(plan.confinement, Confinement::Container) {
        return (NetworkReach::Host, Vec::new());
    }
    let (reach, value) = match plan.network {
        Network::None => (NetworkReach::Nothing, "none"),
        Network::Host => (NetworkReach::Host, "host"),
        Network::Isolated if attached => (NetworkReach::Stack, "isolated"),
        Network::Isolated => (NetworkReach::OwnLoopback, "isolated"),
    };
    (reach, vec![Setting::new(SettingKind::Network, value)])
}

/// What Landlock's network rights decide about connecting on `query`'s port,
/// or `None` where the launch grants no port or the query names none.
#[cfg(feature = "hardening")]
fn landlock(plan: &LaunchPlan, query: &DestinationQuery) -> Option<Finding> {
    use crate::Transport;
    use crate::mechanism::landlock::net_access::CONNECT_TCP;

    let hardening = &plan.hardening;
    let port = query.port()?;
    if hardening.landlock_net_handled == 0 {
        return None;
    }
    // The labels name the filesystem grants first, then the network grants.
    let labels = hardening
        .landlock_labels
        .iter()
        .skip(hardening.landlock.len());
    let granted = (hardening.landlock_net.iter().zip(labels))
        .find(|(rule, _)| rule.port == port && rule.access & CONNECT_TCP != 0);
    let unenforced = crate::mechanism::HardeningPlan::net_grant_unenforced(
        hardening.landlock_net_handled,
        crate::host::landlock_abi(),
    );
    let (decision, settings) = match (query.transport(), granted) {
        (Transport::Udp, _) => (PortDecision::NotGoverned, Vec::new()),
        (Transport::Tcp, _) if unenforced => (PortDecision::Unenforced, Vec::new()),
        (Transport::Tcp, Some((_, label))) => (
            PortDecision::Granted,
            vec![Setting::new(SettingKind::LandlockNet, label)],
        ),
        // Every grant has a part in a port that none of them names.
        (Transport::Tcp, None) => (
            PortDecision::NotGranted,
            (hardening.landlock_labels.iter())
                .skip(hardening.landlock.len())
                .map(|label| Setting::new(SettingKind::LandlockNet, label))
                .collect(),
        ),
    };
    Some(Finding {
        mechanism: Mechanism::LandlockNet,
        decision: Decision::Port(decision),
        settings,
        only_where: None,
    })
}

/// What Landlock's network rights decide: nothing, in a build without them.
#[cfg(not(feature = "hardening"))]
fn landlock(_: &LaunchPlan, _: &DestinationQuery) -> Option<Finding> {
    None
}

/// What a launch of `plan` would decide about the destination `query` names,
/// with `stack` attached to its network where there is one.
///
/// A stack attaches to an isolated network alone, and is not asked where the
/// launch has another.
pub(crate) fn explain(
    plan: &LaunchPlan,
    stack: Option<&NetStack>,
    query: &DestinationQuery,
) -> Explanation {
    let (reach, settings) = reach(plan, stack.is_some());
    let mut findings = vec![Finding {
        mechanism: Mechanism::Network,
        decision: Decision::Network(reach),
        settings,
        only_where: None,
    }];
    if reach != NetworkReach::Nothing {
        findings.extend(landlock(plan, query));
    }
    let own = is_own(reach, stack, query);
    if let (NetworkReach::Stack, Some(stack), false) = (reach, stack, own) {
        findings.extend(crate::netstack::explain_findings(stack, query));
    }
    let verdict = verdict(reach, own, query, &findings);
    Explanation {
        subject: Subject::Destination(query.clone()),
        findings,
        verdict,
    }
}

/// Whether `query` names an address of the sandbox's own, which its command
/// reaches without leaving the sandbox: its loopback, where it has a network
/// namespace of its own with one, and the address an attached stack gives it.
/// No stack is asked about a flow to one.
fn is_own(reach: NetworkReach, stack: Option<&NetStack>, query: &DestinationQuery) -> bool {
    let Some(address) = query.address() else {
        return false;
    };
    match reach {
        NetworkReach::OwnLoopback => address.is_loopback(),
        NetworkReach::Stack => {
            address.is_loopback() || stack.is_some_and(|stack| stack.is_guest(address))
        }
        NetworkReach::Nothing | NetworkReach::Host => false,
    }
}

/// What the findings of a destination come to, under a network that reaches
/// `reach`. `own` says whether the destination is an address of the sandbox's
/// own.
fn verdict(
    reach: NetworkReach,
    own: bool,
    query: &DestinationQuery,
    findings: &[Finding],
) -> Verdict {
    if reach == NetworkReach::Nothing {
        return Verdict::Refused { by: 0 };
    }
    let port = findings.iter().enumerate().find_map(|(at, finding)| {
        let Decision::Port(decision) = &finding.decision else {
            return None;
        };
        Some((at, *decision))
    });
    match port {
        Some((by, PortDecision::NotGranted)) => return Verdict::Refused { by },
        // A stack does not attach to a launch whose grant the kernel would
        // leave unenforced, since the grant would be the only bound on the
        // ports the command connects to.
        Some((by, PortDecision::Unenforced)) if reach == NetworkReach::Stack => {
            return Verdict::FailsLaunch { by };
        }
        _ => {}
    }
    match reach {
        NetworkReach::Nothing => Verdict::Refused { by: 0 },
        NetworkReach::Host => Verdict::NotRefused,
        NetworkReach::OwnLoopback | NetworkReach::Stack if own => Verdict::NotRefused,
        NetworkReach::OwnLoopback => match query.address() {
            Some(_) => Verdict::Refused { by: 0 },
            // A name the sandbox's own files resolve to its loopback is
            // reached, and nothing else is.
            None => Verdict::Depends {
                on: vec![DependsOn::Resolution],
            },
        },
        NetworkReach::Stack => stack_verdict(query, findings),
    }
}

/// What the stack's findings come to: its question's, where there is one, and
/// its flows'.
fn stack_verdict(query: &DestinationQuery, findings: &[Finding]) -> Verdict {
    /// What an answer leaves to the launch: its caller's answer, and the
    /// server a held flow asks for.
    fn left(answer: &StackAnswer, held: bool) -> impl Iterator<Item = DependsOn> {
        let asked = matches!(answer, StackAnswer::Asked(_)).then_some(DependsOn::Answer);
        asked
            .into_iter()
            .chain(held.then_some(DependsOn::ServerName))
    }
    let mut on = Vec::new();
    let mut flows = 0usize;
    let mut refused_flow = None;
    let mut refused_flows = 0usize;
    for (at, finding) in findings.iter().enumerate() {
        match &finding.decision {
            Decision::Question(question) => match &question.outcome {
                // No address is resolved, so there is no flow either.
                StackAnswer::Refused(_) | StackAnswer::Withheld => {
                    return Verdict::Refused { by: at };
                }
                // What resolves the name is not the stack's to say.
                StackAnswer::Unserved => on.push(DependsOn::Resolution),
                answer => on.extend(left(answer, false)),
            },
            Decision::Flow(flow) => {
                flows += 1;
                if matches!(flow.outcome, StackAnswer::Refused(_)) {
                    refused_flows += 1;
                    refused_flow.get_or_insert(at);
                }
                on.extend(left(&flow.outcome, flow.held));
            }
            _ => {}
        }
    }
    if let Some(by) = refused_flow
        && refused_flows == flows
    {
        return Verdict::Refused { by };
    }
    // A flow to a name goes to whichever address the name resolves to, which
    // an address rule may name, and which may be private.
    if query.name().is_some() && flows > 0 {
        on.push(DependsOn::Resolution);
    }
    on.sort_unstable();
    on.dedup();
    match on.is_empty() {
        true => Verdict::NotRefused,
        false => Verdict::Depends { on },
    }
}

/// Writes the verdict of a destination's explanation as a sentence without
/// its full stop.
pub(super) fn write_verdict(explanation: &Explanation, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let mechanism = |at: usize| explanation.finding(at).map(|finding| finding.mechanism);
    let reaches = |reach| {
        (explanation.findings.iter()).any(|finding| finding.decision == Decision::Network(reach))
    };
    let host = reaches(NetworkReach::Host);
    // Under a stack, only an address of the sandbox's own has no finding of
    // the stack's.
    let own = match &explanation.subject {
        Subject::Destination(query) => query.address().is_some_and(|address| {
            let unasked = !explanation.findings.iter().any(|finding| {
                matches!(finding.decision, Decision::Flow(_) | Decision::Question(_))
            });
            (reaches(NetworkReach::OwnLoopback) && address.is_loopback())
                || (reaches(NetworkReach::Stack) && unasked)
        }),
        Subject::Syscall(_) | Subject::Path(_) => false,
    };
    match &explanation.verdict {
        Verdict::Refused { by } => match mechanism(*by) {
            Some(mechanism) => write!(f, "refused, by {mechanism}"),
            None => f.write_str("refused"),
        },
        Verdict::NotRefused if host => f.write_str(
            "not refused by the launch, which decides nothing more about a destination on the \
             host's network",
        ),
        Verdict::NotRefused if own => f.write_str(
            "not refused by the launch: the address is the sandbox's own, which its command \
             reaches without leaving it",
        ),
        Verdict::NotRefused => f.write_str("not refused by the launch"),
        Verdict::Depends { on } => {
            f.write_str("decided at launch, by ")?;
            write_series(f, on, " and ")
        }
        // A path's verdict, which no destination has.
        Verdict::Partly { .. } => f.write_str("refused in part"),
        Verdict::FailsLaunch { .. } => f.write_str(
            "the launch fails: a network stack does not attach where the kernel does not \
             enforce Landlock's network rights",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cage, CageBuilder};

    /// A sandbox on an empty root, with an isolated network.
    fn plain() -> CageBuilder {
        Cage::builder().empty_rootfs().command("/bin/true")
    }

    /// A stack with `allow` rules and nothing else set.
    fn stack(allow: &[&str]) -> NetStack {
        allow
            .iter()
            .fold(NetStack::builder(), |builder, rule| {
                builder.allow(rule.parse().expect("an allow rule"))
            })
            .build()
            .expect("the stack builds")
    }

    /// What a launch of `builder` decides about `query`, with `stack` attached.
    fn explained(builder: CageBuilder, stack: Option<&NetStack>, query: &str) -> Explanation {
        let cage = builder.build().expect("the sandbox builds");
        cage.explain_destination(stack, &query.parse().expect("a query"))
    }

    /// The mechanisms of an explanation's findings, in order.
    fn mechanisms(explanation: &Explanation) -> Vec<Mechanism> {
        (explanation.findings.iter())
            .map(|finding| finding.mechanism)
            .collect()
    }

    /// A verdict that rests on `on`.
    fn depends(on: &[DependsOn]) -> Verdict {
        Verdict::Depends { on: on.to_vec() }
    }

    #[test]
    fn a_network_that_reaches_nothing_refuses_every_destination() {
        let none = || plain().network(Network::None);
        for query in ["tcp:192.0.2.7:443", "tcp:127.0.0.1:80", "example.com"] {
            let explanation = explained(none(), Some(&stack(&[])), query);
            assert_eq!(mechanisms(&explanation), [Mechanism::Network]);
            assert_eq!(explanation.verdict, Verdict::Refused { by: 0 }, "{query}");
        }
        assert_eq!(
            explained(none(), None, "tcp:192.0.2.7:443").to_string(),
            "destination tcp:192.0.2.7:443\n  \
             the network  reaches nothing [network: none]\n  \
             verdict      refused, by the network"
        );
    }

    #[test]
    fn the_host_s_network_leaves_a_destination_to_the_host() {
        let host = || plain().network(Network::Host);
        let explanation = explained(host(), None, "tcp:192.0.2.7:443");
        assert_eq!(explanation.verdict, Verdict::NotRefused);
        assert_eq!(
            explanation.to_string(),
            "destination tcp:192.0.2.7:443\n  \
             the network  is the host's own [network: host]\n  \
             verdict      not refused by the launch, which decides nothing more about a \
             destination on the host's network"
        );
        // A stack attaches to an isolated network alone, and is not asked.
        let refusing = stack(&["198.51.100.0/24"]);
        let with_stack = explained(host(), Some(&refusing), "tcp:192.0.2.7:443");
        assert_eq!(mechanisms(&with_stack), [Mechanism::Network]);
        assert_eq!(with_stack.verdict, Verdict::NotRefused);
    }

    #[test]
    fn an_isolated_network_alone_reaches_its_own_loopback() {
        let outside = explained(plain(), None, "tcp:192.0.2.7:443");
        assert_eq!(outside.verdict, Verdict::Refused { by: 0 });
        assert_eq!(
            outside.to_string(),
            "destination tcp:192.0.2.7:443\n  \
             the network  reaches the sandbox's own loopback and nothing else \
             [network: isolated]\n  \
             verdict      refused, by the network"
        );
        for own in ["tcp:127.0.0.1:8080", "udp:[::1]:53"] {
            assert_eq!(explained(plain(), None, own).verdict, Verdict::NotRefused);
        }
        assert!(
            explained(plain(), None, "tcp:127.0.0.1:8080")
                .to_string()
                .ends_with(
                    "not refused by the launch: the address is the sandbox's own, which its \
                     command reaches without leaving it"
                )
        );
        // A name is reached where the sandbox's own files resolve it there.
        for name in ["localhost.example", "localhost.example:80"] {
            assert_eq!(
                explained(plain(), None, name).verdict,
                depends(&[DependsOn::Resolution])
            );
        }
    }

    #[test]
    fn an_attached_stack_s_answer_is_the_verdict() {
        let bounded = stack(&["192.0.2.0/24", "example.com"]);
        let admitted = explained(plain(), Some(&bounded), "tcp:192.0.2.7:443");
        assert_eq!(
            mechanisms(&admitted),
            [Mechanism::Network, Mechanism::NetStack]
        );
        assert_eq!(admitted.verdict, Verdict::NotRefused);
        assert_eq!(
            admitted.to_string(),
            "destination tcp:192.0.2.7:443\n  \
             the network  reaches what the network stack carries [network: isolated]\n  \
             the stack    admitted: the allow rule 192.0.2.0/24 admits it \
             [allow: 192.0.2.0/24]\n  \
             verdict      not refused by the launch"
        );
        let refused = explained(plain(), Some(&bounded), "tcp:198.51.100.7:443");
        assert_eq!(refused.verdict, Verdict::Refused { by: 1 });
        assert!(refused.to_string().ends_with("refused, by the stack"));

        // A name alone: its question's answer.
        let relayed = explained(plain(), Some(&bounded), "example.com");
        assert_eq!(
            mechanisms(&relayed),
            [Mechanism::Network, Mechanism::Nameserver]
        );
        assert_eq!(relayed.verdict, Verdict::NotRefused);
        let unnamed = explained(plain(), Some(&bounded), "other.example:443");
        assert_eq!(unnamed.verdict, Verdict::Refused { by: 1 });
        assert!(unnamed.to_string().ends_with("refused, by the nameserver"));

        // A name with a port: the launch decides between the addresses.
        let named = explained(plain(), Some(&bounded), "example.com:443");
        assert_eq!(named.verdict, depends(&[DependsOn::Resolution]));
        assert_eq!(
            named.to_string(),
            "destination tcp:example.com:443\n  \
             the network     reaches what the network stack carries [network: isolated]\n  \
             the nameserver  the question for example.com: admitted: the allow rule \
             example.com admits it, and its HTTPS records are withheld \
             [allow: example.com]\n  \
             the stack       to a public address: admitted: the allow rule example.com \
             admits it [allow: example.com]\n  \
             the stack       to a private address: refused: the rule example.com admits the \
             name but no address behind it on a private range or the host's own network \
             [allow: example.com]\n  \
             verdict         decided at launch, by what the name resolves to"
        );
        // Every flow the name could have is refused, so the launch decides
        // nothing: a name rule admits no UDP.
        let over_udp = explained(plain(), Some(&bounded), "udp:example.com:443");
        assert_eq!(over_udp.verdict, Verdict::Refused { by: 2 });
    }

    #[test]
    fn a_stack_is_not_asked_about_an_address_of_the_sandbox_s_own() {
        // Its loopback and the address the stack gives it are reached within
        // the sandbox, whatever the stack's rules say of them.
        let refusing = stack(&["192.0.2.0/24"]);
        for own in ["tcp:127.0.0.1:8080", "udp:[::1]:53", "tcp:10.0.2.15:22"] {
            let explanation = explained(plain(), Some(&refusing), own);
            assert_eq!(mechanisms(&explanation), [Mechanism::Network], "{own}");
            assert_eq!(explanation.verdict, Verdict::NotRefused, "{own}");
            assert!(
                explanation
                    .to_string()
                    .contains("the address is the sandbox's own"),
                "{explanation}"
            );
        }
        // Another address on the guest's subnet is the stack's to refuse.
        let beside = explained(plain(), Some(&refusing), "tcp:10.0.2.16:22");
        assert_eq!(beside.verdict, Verdict::Refused { by: 1 });
        // The host's network is the host's, loopback included.
        let on_host = explained(plain().network(Network::Host), None, "tcp:127.0.0.1:80");
        assert!(
            !on_host.to_string().contains("the sandbox's own"),
            "{on_host}"
        );
    }

    #[test]
    fn what_the_stack_leaves_to_the_launch_is_what_the_verdict_rests_on() {
        let held = NetStack::builder()
            .deny("tracker.example".parse().expect("a rule"))
            .build()
            .expect("the stack builds");
        assert_eq!(
            explained(plain(), Some(&held), "tcp:192.0.2.7:443").verdict,
            depends(&[DependsOn::ServerName])
        );
        let asking = NetStack::builder()
            .allow("192.0.2.0/24".parse().expect("a rule"))
            .ask(std::time::Duration::from_secs(30))
            .build()
            .expect("the stack builds");
        assert_eq!(
            explained(plain(), Some(&asking), "tcp:198.51.100.7:443").verdict,
            depends(&[DependsOn::Answer])
        );
        assert_eq!(
            explained(plain(), Some(&asking), "example.com:443").verdict,
            depends(&[DependsOn::Resolution, DependsOn::Answer])
        );
        let unserved = NetStack::builder()
            .nameserver(false)
            .build()
            .expect("the stack builds");
        assert_eq!(
            explained(plain(), Some(&unserved), "example.com").verdict,
            depends(&[DependsOn::Resolution])
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn a_destination_s_explanation_serializes_every_key() {
        let bounded = stack(&["192.0.2.0/24", "example.com"]);
        let named = explained(plain(), Some(&bounded), "example.com:443");
        let rendered = toml::to_string(&named).expect("the explanation serializes");
        assert_eq!(
            crate::spec::fixture::profile_keys(&rendered),
            [
                "findings",
                "findings[].decision",
                "findings[].decision.flow",
                "findings[].decision.flow.held",
                "findings[].decision.flow.outcome",
                "findings[].decision.flow.outcome.admitted",
                "findings[].decision.flow.outcome.admitted.allowed",
                "findings[].decision.flow.outcome.admitted.allowed.rule",
                "findings[].decision.flow.outcome.refused",
                "findings[].decision.flow.outcome.refused.private-behind-name",
                "findings[].decision.flow.outcome.refused.private-behind-name.rule",
                "findings[].decision.flow.to",
                "findings[].decision.network",
                "findings[].decision.question",
                "findings[].decision.question.name",
                "findings[].decision.question.outcome",
                "findings[].decision.question.outcome.admitted",
                "findings[].decision.question.outcome.admitted.allowed",
                "findings[].decision.question.outcome.admitted.allowed.rule",
                "findings[].decision.question.withholds-service-bindings",
                "findings[].mechanism",
                "findings[].settings",
                "findings[].settings[].kind",
                "findings[].settings[].value",
                "subject",
                "subject.destination",
                "verdict",
                "verdict.depends",
                "verdict.depends.on",
            ],
            "{rendered}"
        );
        assert!(
            rendered.contains("destination = \"tcp:example.com:443\""),
            "{rendered}"
        );
        assert!(rendered.contains("network = \"stack\""), "{rendered}");
        assert!(rendered.contains("to = \"public\""), "{rendered}");
        assert!(rendered.contains("on = [\"resolution\"]"), "{rendered}");
        assert!(rendered.contains("mechanism = \"net-stack\""), "{rendered}");

        // A refusal with nothing to carry, and a stated address.
        let fixed = explained(plain(), Some(&bounded), "tcp:169.254.169.254:80");
        let rendered = toml::to_string(&fixed).expect("the explanation serializes");
        assert!(rendered.contains("refused = \"link-local\""), "{rendered}");
        assert!(
            rendered.contains("address = \"169.254.169.254:80\""),
            "{rendered}"
        );
    }

    /// The tests of Landlock's network rights, which need the hardening layer.
    #[cfg(feature = "hardening")]
    mod hardened {
        use super::*;
        use crate::{NetAccess, Restriction};

        /// Whether the kernel enforces a network grant, reporting the skip
        /// where it does not: a build refuses one it could not enforce on the
        /// host's network.
        fn enforced() -> bool {
            let enforced = crate::host::landlock_enforces_net(NetAccess::CONNECT);
            if !enforced {
                eprintln!("skipped: the kernel does not enforce Landlock's network rights");
            }
            enforced
        }

        #[test]
        fn a_port_no_grant_names_is_refused_whatever_the_network() {
            if !enforced() {
                return;
            }
            let granted = || {
                plain()
                    .landlock_net(NetAccess::CONNECT, 443)
                    .landlock_net(NetAccess::BIND, 8080)
            };
            let on_host = || granted().network(Network::Host);
            let connected = explained(on_host(), None, "tcp:192.0.2.7:443");
            assert_eq!(
                mechanisms(&connected),
                [Mechanism::Network, Mechanism::LandlockNet]
            );
            assert_eq!(connected.verdict, Verdict::NotRefused);
            assert_eq!(
                connected.findings[1].settings,
                [Setting::new(SettingKind::LandlockNet, "c on tcp:443")]
            );
            // A grant to bind on a port is none to connect on it.
            for port in [80, 8080] {
                let refused = explained(on_host(), None, &format!("tcp:192.0.2.7:{port}"));
                assert_eq!(refused.verdict, Verdict::Refused { by: 1 }, "{port}");
                assert_eq!(refused.findings[1].settings.len(), 2);
            }
            assert_eq!(
                explained(on_host(), None, "tcp:192.0.2.7:80").to_string(),
                "destination tcp:192.0.2.7:80\n  \
                 the network  is the host's own [network: host]\n  \
                 Landlock     no grant lets the command connect on the port \
                 [landlock_net: c on tcp:443 and landlock_net: b on tcp:8080]\n  \
                 verdict      refused, by Landlock"
            );
            // The rights govern TCP alone.
            let datagrams = explained(on_host(), None, "udp:192.0.2.7:80");
            assert_eq!(
                datagrams.findings[1].decision,
                Decision::Port(PortDecision::NotGoverned)
            );
            assert_eq!(datagrams.verdict, Verdict::NotRefused);

            // Ahead of an attached stack, and of the sandbox's own loopback.
            let open = stack(&[]);
            let through = explained(granted(), Some(&open), "tcp:192.0.2.7:80");
            assert_eq!(
                mechanisms(&through),
                [
                    Mechanism::Network,
                    Mechanism::LandlockNet,
                    Mechanism::NetStack
                ]
            );
            assert_eq!(through.verdict, Verdict::Refused { by: 1 });
            assert_eq!(
                explained(granted(), Some(&open), "tcp:192.0.2.7:443").verdict,
                Verdict::NotRefused
            );
            for attached in [None, Some(&open)] {
                assert_eq!(
                    explained(granted(), attached, "tcp:127.0.0.1:80").verdict,
                    Verdict::Refused { by: 1 }
                );
                let own = explained(granted(), attached, "tcp:127.0.0.1:443");
                assert_eq!(own.verdict, Verdict::NotRefused);
                // The grant's finding beside the network's does not hide that
                // the address is the sandbox's own.
                assert!(
                    own.to_string().contains("the address is the sandbox's own"),
                    "{own}"
                );
            }
            // A name alone states no port for a grant to name.
            let name = explained(granted(), Some(&open), "example.com");
            assert_eq!(
                mechanisms(&name),
                [Mechanism::Network, Mechanism::Nameserver]
            );
        }

        #[test]
        fn a_restriction_s_command_is_on_the_caller_s_network() {
            if !enforced() {
                return;
            }
            let restriction = Restriction::builder()
                .command("/bin/true")
                .landlock_net(NetAccess::CONNECT, 443)
                .build()
                .expect("the restriction builds");
            let query = |text: &str| text.parse().expect("a query");
            let granted = restriction.explain_destination(&query("tcp:192.0.2.7:443"));
            assert_eq!(
                granted.findings[0].decision,
                Decision::Network(NetworkReach::Host)
            );
            assert!(granted.findings[0].settings.is_empty());
            assert_eq!(granted.verdict, Verdict::NotRefused);
            let refused = restriction.explain_destination(&query("tcp:192.0.2.7:80"));
            assert_eq!(refused.verdict, Verdict::Refused { by: 1 });
        }
    }
}
