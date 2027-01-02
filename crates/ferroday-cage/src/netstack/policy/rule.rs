//! A destination rule ([`DestinationRule`]): the grammar a caller writes one
//! in, the one spelling it is written back in, and the transports, ports,
//! addresses and names it matches.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;

use super::super::{dns, prefix};
use crate::number;
use crate::serde_text::serde_text;

/// A transport the stack carries the guest's traffic over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Transport {
    /// TCP: each connection the guest opens.
    Tcp,
    /// UDP: each flow of datagrams between a guest port and a destination.
    Udp,
}

impl Transport {
    /// The spelling of the transport in a rule, `tcp` or `udp`.
    fn spelling(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        }
    }
}

/// A transport writes as a rule spells it, `tcp` or `udp`.
impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.spelling())
    }
}

/// One rule of a network stack's destination policy, as
/// [`NetStackBuilder::allow`](crate::netstack::NetStackBuilder::allow) and
/// [`deny`](crate::netstack::NetStackBuilder::deny) take it.
///
/// A rule is parsed from text, the one form the builder, the stack's profile
/// format and `fcage` share, and [`Display`](fmt::Display) writes it back:
///
/// | Rule | Matches |
/// | --- | --- |
/// | `192.0.2.7`, `2001:db8::1` | the address |
/// | `192.0.2.0/24`, `2001:db8::/32` | every address in the network |
/// | `example.com` | the name |
/// | `*.example.com` | every name below `example.com`, at any depth, and not `example.com` itself |
/// | `*` | every name |
/// | `@local` | every address in a private range or on one of the host's own networks |
/// | `RULE:443`, `RULE:80,443`, `RULE:8000-8999` | the rule, on those ports alone |
/// | `tcp:RULE`, `udp:RULE` | the rule, over that transport alone |
///
/// An IPv6 address or network with ports is bracketed, as `[2001:db8::1]:443`
/// and `[2001:db8::/32]:443` are, since its own colons would otherwise read as
/// a port's. Unbracketed it carries no ports, so `2001:db8::1:443` is one
/// address. An address rule covers TCP and UDP unless a transport says
/// otherwise. A name rule admits TCP alone, so `udp:` does not qualify one.
///
/// `@local` is the local network, which no fixed address can name: the
/// private ranges a name rule admits no address in, and the networks the host
/// is on, which the stack reads from the host as it attaches. It is an address
/// rule like any other, with transports and ports, written in any case and
/// written back as `@local`. `local` alone is a name.
///
/// A name rule matches the names the guest asks the stack's nameserver about,
/// and a flow to an address the nameserver resolved such a name to; see
/// [`NetStackBuilder::allow`](crate::netstack::NetStackBuilder::allow). A name
/// is compared without regard to ASCII case and without a trailing dot, and is
/// written back in lower case without one. The exception is a name spelled as
/// a transport, `tcp` or `udp`, with ports and no transport: it keeps its dot,
/// as in `tcp.:80`, since `tcp:80` reads as the transport. A rule written with
/// a network's full width, `192.0.2.7/32`, is written back as the address.
///
/// Parsing refuses a port of 0, a range of ports that runs backwards, a prefix
/// longer than its family's width, and a network with bits set past its
/// prefix. It refuses `udp:` on a name, a wildcard anywhere but as a whole first
/// label, and a name not in its ASCII form, which for an internationalized name
/// is its `xn--` spelling. It refuses a name whose last label is a number,
/// `2130706433`, `127.1` or `0x7f`, since a resolver may read such a name as an
/// address. It refuses a network inside NAT64's well-known prefix,
/// `64:ff9b::/96`, and longer than it, such as `64:ff9b::192.0.2.7`: that names
/// IPv4 addresses in a translator's spelling, and the IPv4 rule, `192.0.2.7`,
/// covers both spellings. The prefix itself names every translated destination,
/// and is a rule like any other network. It refuses a network of IPv4 addresses
/// in their mapped form, `::ffff:192.0.2.7`, which the stack refuses as a
/// destination under every rule, so the rule would match nothing.
///
/// ```
/// use ferroday_cage::DestinationRule;
///
/// let rule: DestinationRule = "TCP:[2001:DB8::/32]:443,8000-8999".parse().unwrap();
/// assert_eq!(rule.to_string(), "tcp:[2001:db8::/32]:443,8000-8999");
/// let rule: DestinationRule = "192.0.2.7/32".parse().unwrap();
/// assert_eq!(rule.to_string(), "192.0.2.7");
/// let rule: DestinationRule = "TCP:@Local:22".parse().unwrap();
/// assert_eq!(rule.to_string(), "tcp:@local:22");
/// assert!("udp:example.com".parse::<DestinationRule>().is_err());
/// assert!("127.1".parse::<DestinationRule>().is_err());
/// assert!("64:ff9b::192.0.2.7".parse::<DestinationRule>().is_err());
/// ```
// A rule's parts are shared rather than owned, so a clone costs no allocation:
// the stack clones the rule that decides a flow into the flow's report, and it
// decides a UDP flow it does not carry, one a rule refuses among them, at each
// datagram the guest sends on it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DestinationRule {
    /// The transport the rule covers, or `None` for every transport its target
    /// can be reached over.
    transport: Option<Transport>,
    /// What the rule matches.
    target: Target,
    /// The ports the rule covers, in the order given, or none for every port.
    pub(super) ports: Arc<[Ports]>,
}

/// What a rule matches.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Target {
    /// One name, exactly: lower case, with no trailing dot.
    Name(Arc<str>),
    /// Every name below this one, at any depth, and not the name itself. Empty
    /// for the root, below which every name is.
    Below(Arc<str>),
    /// Every address in a network.
    Network {
        /// The network's address, with no bit set past the prefix.
        network: IpAddr,
        /// The prefix length, at most the family's width.
        prefix_len: u8,
    },
    /// Every address the policy holds local: in a private range, or on one of
    /// the host's own networks ([`Policy::is_local`](super::Policy::is_local)).
    Local,
}

/// How `@local` is spelled, in lower case.
const LOCAL: &str = "@local";

/// A range of ports, both ends included and neither 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Ports {
    first: u16,
    last: u16,
}

impl Ports {
    /// `port` alone.
    fn one(port: u16) -> Ports {
        Ports {
            first: port,
            last: port,
        }
    }

    /// The one port of the range, or `None` where it holds more.
    pub(super) fn single(self) -> Option<u16> {
        (self.first == self.last).then_some(self.first)
    }
}

impl DestinationRule {
    /// The rule that matches `name` alone, on `port` or on every port, or
    /// `None` where no rule can spell the name.
    ///
    /// `name` is a name's text as the stack's nameserver writes it. One that
    /// holds an escape, one whose last label is a number, and the root are the
    /// names a rule cannot spell.
    pub(super) fn for_name(name: &str, port: Option<u16>) -> Option<DestinationRule> {
        validate_name(name).ok()?;
        Some(DestinationRule {
            transport: None,
            target: Target::Name(name.into()),
            ports: port.into_iter().map(Ports::one).collect(),
        })
    }

    /// The rule that matches a flow over `transport` to `address` on `port`
    /// alone, or `None` where no rule can spell the address.
    ///
    /// An address under NAT64's well-known prefix is named by the IPv4 address
    /// it embeds, which a rule covers both spellings by. An IPv4 address in its
    /// mapped form is one a rule cannot spell.
    pub(super) fn for_address(
        transport: Transport,
        address: IpAddr,
        port: u16,
    ) -> Option<DestinationRule> {
        let network = prefix::translated(address).unwrap_or(address);
        let prefix_len = prefix::width(network);
        if ipv4_spelled_as_ipv6(network, prefix_len).is_some() {
            return None;
        }
        Some(DestinationRule {
            transport: Some(transport),
            target: Target::Network {
                network,
                prefix_len,
            },
            ports: [Ports::one(port)].into(),
        })
    }

    /// Whether the rule covers a flow over `transport` on `port`, whatever its
    /// destination: the rule names that transport or none, and that port or
    /// none.
    pub(super) fn covers(&self, transport: Transport, port: u16) -> bool {
        self.transport.is_none_or(|covered| covered == transport)
            && (self.ports.is_empty()
                || self
                    .ports
                    .iter()
                    .any(|ports| (ports.first..=ports.last).contains(&port)))
    }

    /// Whether the rule matches a flow over `transport` to `address` on
    /// `port` by its address: a network rule where its network holds the
    /// address, and `@local` where `local` says the address is local. A name
    /// rule matches no address.
    pub(super) fn matches_address(
        &self,
        transport: Transport,
        address: IpAddr,
        port: u16,
        local: impl FnOnce(IpAddr) -> bool,
    ) -> bool {
        if !self.covers(transport, port) {
            return false;
        }
        match self.target {
            Target::Network {
                network,
                prefix_len,
            } => prefix::contains(network, prefix_len, address),
            Target::Local => local(address),
            Target::Name(_) | Target::Below(_) => false,
        }
    }

    /// Whether the rule matches `name`, a name's text as the stack's nameserver
    /// writes it, whatever the transport and port. An address rule matches no
    /// name.
    ///
    /// The text holds a dot only between two labels (see the [`dns`] module),
    /// so a name is below `example.com` exactly where its text ends in
    /// `.example.com`, whatever its other labels hold. A rule's name holds
    /// letters, digits, `-` and `_` alone, so no name whose text carries an
    /// escape equals one, and `*` matches every name but the root, `.`.
    pub(super) fn matches_name(&self, name: &str) -> bool {
        match &self.target {
            Target::Name(exact) => name == &**exact,
            Target::Below(base) if base.is_empty() => name != ".",
            Target::Below(base) => name
                .strip_suffix(&**base)
                .is_some_and(|above| above.len() > 1 && above.ends_with('.')),
            Target::Network { .. } | Target::Local => false,
        }
    }

    /// Whether the rule matches names rather than addresses.
    pub(in crate::netstack) fn is_name(&self) -> bool {
        matches!(self.target, Target::Name(_) | Target::Below(_))
    }

    /// Whether the rule is `@local`, which matches by the host's own networks.
    pub(in crate::netstack) fn is_local(&self) -> bool {
        matches!(self.target, Target::Local)
    }

    /// Whether the rule is a wildcard over every name, or over every name
    /// below a single label: `*`, or `*.com`.
    ///
    /// The test is of the rule's shape alone, and does not judge the zone: a
    /// wildcard over a public suffix of more than one label, `*.co.uk` or
    /// `*.github.io`, is not broad by it.
    pub(in crate::netstack) fn is_broad_wildcard(&self) -> bool {
        matches!(&self.target, Target::Below(base) if !base.contains('.'))
    }
}

impl FromStr for DestinationRule {
    type Err = ParseDestinationRuleError;

    /// Parses a rule from the grammar [`DestinationRule`] describes.
    fn from_str(text: &str) -> Result<DestinationRule, ParseDestinationRuleError> {
        let refused = |reason| ParseDestinationRuleError {
            text: text.to_string(),
            reason,
        };
        let (transport, rest) = split_transport(text);
        let (target, ports) = split_ports(rest).map_err(refused)?;
        let target = parse_target(target).map_err(refused)?;
        let ports = match ports {
            Some(ports) => parse_ports(ports).map_err(refused)?.into(),
            None => Arc::from([]),
        };
        if transport == Some(Transport::Udp) && matches!(target, Target::Name(_) | Target::Below(_))
        {
            return Err(refused(
                "a name rule covers TCP alone, so `udp:` cannot qualify one",
            ));
        }
        Ok(DestinationRule {
            transport,
            target,
            ports,
        })
    }
}

/// Splits a leading `tcp:` or `udp:`, in any case, from the rest of a rule.
///
/// Compared as bytes: a rule is text a caller supplies, and a character that
/// is not ASCII can straddle where a spelling would end.
pub(super) fn split_transport(text: &str) -> (Option<Transport>, &str) {
    let bytes = text.as_bytes();
    for transport in [Transport::Tcp, Transport::Udp] {
        let spelling = transport.spelling().as_bytes();
        if let Some(prefix) = bytes.get(..spelling.len())
            && prefix.eq_ignore_ascii_case(spelling)
            && bytes.get(spelling.len()) == Some(&b':')
        {
            // The byte before the cut is an ASCII colon, so the cut falls
            // between two characters.
            return (Some(transport), &text[spelling.len() + 1..]);
        }
    }
    (None, text)
}

/// Splits a rule's target from its ports, where it has any: after the closing
/// bracket of a bracketed target, and otherwise after the one colon a name or
/// an IPv4 target can hold. Text with more colons than that is an unbracketed
/// IPv6 target, which carries no ports.
///
/// A bracketed target comes back with its brackets, which tell
/// [`parse_target`] it may only be IPv6.
pub(super) fn split_ports(text: &str) -> Result<(&str, Option<&str>), &'static str> {
    if text.is_empty() {
        return Err("it names no destination");
    }
    if text.starts_with('[') {
        let close = text.find(']').ok_or("an opening `[` has no closing `]`")?;
        let (target, after) = text.split_at(close + 1);
        return match after {
            "" => Ok((target, None)),
            _ => match after.strip_prefix(':') {
                Some(ports) => Ok((target, Some(ports))),
                None => Err("only `:PORTS` may follow a bracketed address"),
            },
        };
    }
    match text.matches(':').count() {
        1 => Ok(text
            .split_once(':')
            .map(|(target, ports)| (target, Some(ports)))
            .expect("the text holds a colon")),
        _ => Ok((text, None)),
    }
}

/// Parses a rule's target: a network, an address, a bracketed IPv6 one of
/// either, `@local`, or a name.
pub(super) fn parse_target(text: &str) -> Result<Target, &'static str> {
    if text.eq_ignore_ascii_case(LOCAL) {
        return Ok(Target::Local);
    }
    if text.starts_with('@') {
        return Err("`@local` is the one target spelled with `@`");
    }
    if let Some(inner) = text.strip_prefix('[') {
        let inner = inner.strip_suffix(']').unwrap_or(inner);
        return match parse_network(inner) {
            Some(Ok(
                target @ Target::Network {
                    network: IpAddr::V6(_),
                    ..
                },
            )) => Ok(target),
            Some(Err(reason)) => Err(reason),
            _ => Err("only an IPv6 address or network is bracketed"),
        };
    }
    if let Some(network) = parse_network(text) {
        return network;
    }
    if text.contains(':') {
        return Err(
            "it is neither an address nor a name; an IPv6 address with ports is bracketed, \
             as in `[2001:db8::1]:443`",
        );
    }
    parse_name(text)
}

/// Parses `ADDRESS` or `ADDRESS/LEN` as a network, or answers `None` where the
/// text before any `/` is not an address, so the text may yet be a name.
fn parse_network(text: &str) -> Option<Result<Target, &'static str>> {
    let (address, prefix_len) = match text.split_once('/') {
        Some((address, prefix_len)) => (address, Some(prefix_len)),
        None => (text, None),
    };
    let Ok(network) = address.parse::<IpAddr>() else {
        return prefix_len.map(|_| Err("the text before `/` is not an address"));
    };
    let width = prefix::width(network);
    let prefix_len = match prefix_len {
        None => width,
        Some(text) => match number::digits::<u8>(text) {
            Some(prefix_len) if prefix_len <= width => prefix_len,
            Some(_) => return Some(Err("the prefix is longer than the address family's width")),
            None => return Some(Err("the text after `/` is not a prefix length")),
        },
    };
    if !prefix::is_network(network, prefix_len) {
        return Some(Err(
            "the address has bits set past its prefix, so it names no network",
        ));
    }
    if let Some(reason) = ipv4_spelled_as_ipv6(network, prefix_len) {
        return Some(Err(reason));
    }
    Some(Ok(Target::Network {
        network,
        prefix_len,
    }))
}

/// The reason to refuse `network`/`prefix_len` where it names IPv4 addresses
/// in an IPv6 spelling, or `None` where it does not.
///
/// A rule written so reads as a rule for the IPv4 addresses and would not
/// match them. Under NAT64's well-known prefix, a network longer than the
/// prefix names the IPv4 addresses a translator reaches, and an IPv4 rule
/// already covers that spelling ([`prefix::translated`]), where this one would
/// not cover the IPv4 literal. The prefix itself, or a network around it,
/// names the translated destinations as a whole, and stays. The mapped form,
/// `::ffff:a.b.c.d`, is a destination the stack refuses under every rule
/// ([`host_target`](super::host_target)), so a rule in it would match nothing,
/// the IPv4 address it spells included.
fn ipv4_spelled_as_ipv6(network: IpAddr, prefix_len: u8) -> Option<&'static str> {
    let IpAddr::V6(v6) = network else {
        return None;
    };
    if prefix_len > 96 && prefix::nat64_embedded(v6).is_some() {
        return Some(
            "it names IPv4 addresses under NAT64's prefix, `64:ff9b::/96`; the IPv4 network \
             written as such covers that spelling too",
        );
    }
    let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0));
    if prefix_len >= 96 && prefix::contains(mapped, 96, network) {
        return Some(
            "it names IPv4 addresses in their mapped form, `::ffff:a.b.c.d`, which no flow is \
             carried to; the IPv4 network written as such is the rule",
        );
    }
    None
}

/// Parses a name, or a wildcard over the names below one, lowering its case
/// and dropping one trailing dot.
fn parse_name(text: &str) -> Result<Target, &'static str> {
    if !text.is_ascii() {
        return Err("an internationalized name is written in its ASCII `xn--` form");
    }
    let lowered = text.to_ascii_lowercase();
    let name = lowered.strip_suffix('.').unwrap_or(&lowered);
    if name == "*" {
        return Ok(Target::Below(Arc::from("")));
    }
    let (below, name) = match name.strip_prefix("*.") {
        Some(base) => (true, base),
        None => (false, name),
    };
    validate_name(name)?;
    Ok(match below {
        true => Target::Below(name.into()),
        false => Target::Name(name.into()),
    })
}

/// Checks a lowered name with no trailing dot: a host name
/// ([`dns::host_name_flaw`]) without a wildcard in it, whose last label is not
/// a number.
fn validate_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("it names no destination");
    }
    if name.contains('*') {
        return Err("a wildcard is a whole first label, as in `*.example.com`");
    }
    if let Some(flaw) = dns::host_name_flaw(name) {
        return Err(flaw);
    }
    let last = name.rsplit('.').next().unwrap_or(name);
    if is_number(last) {
        return Err("the name's last label is a number, which a resolver may read as an address");
    }
    Ok(())
}

/// Whether a lowered label reads as a number to a resolver that takes a numeric
/// host for an address: all decimal digits, or `0x` and hexadecimal digits. A
/// label is not empty, [`dns::host_name_flaw`] having passed its name.
///
/// This is the URL standard's test of a host that "ends in a number", which
/// it then parses as an IPv4 address. `inet_aton` reads the same spellings:
/// `2130706433`, `127.1` and `0x7f.1` are all `127.0.0.1` to it.
fn is_number(label: &str) -> bool {
    match label.strip_prefix("0x") {
        Some(hex) => hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
        None => number::is_digits(label),
    }
}

/// Parses a comma-separated list of ports and inclusive ranges.
pub(super) fn parse_ports(text: &str) -> Result<Vec<Ports>, &'static str> {
    let port = |text: &str| match number::digits::<u16>(text) {
        Some(0) => Err("port 0 names no port"),
        Some(port) => Ok(port),
        None => Err("a port is a number from 1 to 65535"),
    };
    text.split(',')
        .map(|entry| {
            let (first, last) = match entry.split_once('-') {
                Some((first, last)) => (port(first)?, port(last)?),
                None => return port(entry).map(Ports::one),
            };
            if first > last {
                return Err("a range of ports runs backwards");
            }
            Ok(Ports { first, last })
        })
        .collect()
}

impl fmt::Display for DestinationRule {
    /// Writes the rule in the grammar it parses from: a transport where one
    /// was given, the target, and the ports, an IPv6 target bracketed where
    /// ports follow it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(transport) = self.transport {
            write!(f, "{transport}:")?;
        }
        let bracketed = !self.ports.is_empty()
            && matches!(
                self.target,
                Target::Network {
                    network: IpAddr::V6(_),
                    ..
                }
            );
        if bracketed {
            f.write_str("[")?;
        }
        match &self.target {
            Target::Name(name) => {
                f.write_str(name)?;
                // Without its dot, `tcp.:80` would read back as the transport.
                let spelled_as_transport = [Transport::Tcp, Transport::Udp]
                    .into_iter()
                    .any(|transport| transport.spelling() == &**name);
                if spelled_as_transport && self.transport.is_none() && !self.ports.is_empty() {
                    f.write_str(".")?;
                }
            }
            Target::Below(base) if base.is_empty() => f.write_str("*")?,
            Target::Below(base) => write!(f, "*.{base}")?,
            Target::Local => f.write_str(LOCAL)?,
            Target::Network {
                network,
                prefix_len,
            } => {
                write!(f, "{network}")?;
                if *prefix_len != prefix::width(*network) {
                    write!(f, "/{prefix_len}")?;
                }
            }
        }
        if bracketed {
            f.write_str("]")?;
        }
        for (index, ports) in self.ports.iter().enumerate() {
            f.write_str(if index == 0 { ":" } else { "," })?;
            write!(f, "{}", ports.first)?;
            if ports.last != ports.first {
                write!(f, "-{}", ports.last)?;
            }
        }
        Ok(())
    }
}

serde_text!(
    DestinationRule,
    "a destination rule: an address, a network, `@local` or a name, with optional ports"
);

/// The error from parsing a [`DestinationRule`] outside its grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseDestinationRuleError {
    text: String,
    reason: &'static str,
}

impl ParseDestinationRuleError {
    /// The unparsed text, as it was given.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for ParseDestinationRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} is not a destination rule: {}",
            self.text, self.reason
        )
    }
}

impl std::error::Error for ParseDestinationRuleError {}

/// Reads `bytes` as a destination rule's text, for a fuzz target: it may not
/// panic, a refusal names the text refused, the text reads as the same rule
/// whatever the case of its ASCII letters, and a rule that parses is written
/// back in text that parses to an equal rule and is written back the same.
#[cfg(any(test, fuzzing))]
pub(in crate::netstack) fn exercise(bytes: &[u8]) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let parsed = text.parse::<DestinationRule>();
    let upper = text.to_ascii_uppercase().parse::<DestinationRule>();
    assert_eq!(parsed.as_ref().ok(), upper.as_ref().ok(), "{text:?}");
    let rule = match parsed {
        Ok(rule) => rule,
        Err(err) => {
            assert_eq!(err.text(), text);
            return;
        }
    };
    let written = rule.to_string();
    let reread = written
        .parse::<DestinationRule>()
        .unwrap_or_else(|err| panic!("{text:?} is written {written:?}, which is refused: {err}"));
    assert_eq!(reread, rule, "{text:?} is written {written:?}");
    assert_eq!(reread.to_string(), written);
}

/// A rule read from its text, for the tests of the rules and of their decisions.
#[cfg(test)]
pub(super) mod fixture {
    use super::DestinationRule;

    pub(in crate::netstack::policy) fn rule(text: &str) -> DestinationRule {
        text.parse()
            .unwrap_or_else(|err| panic!("{text:?} parses: {err}"))
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::rule;
    use super::*;

    fn refusal(text: &str) -> &'static str {
        text.parse::<DestinationRule>().expect_err(text).reason
    }

    #[test]
    fn each_form_parses_and_writes_back_as_written() {
        for text in [
            "192.0.2.7",
            "192.0.2.0/24",
            "0.0.0.0/0",
            "2001:db8::1",
            "2001:db8::/32",
            "::/0",
            "example.com",
            "*.example.com",
            "*",
            "localhost",
            "_service._tcp.example.com",
            "xn--bcher-kva.example",
            "example.com:443",
            "example.com:80,443",
            "example.com:8000-8999",
            "192.0.2.0/24:22,80,8000-8999",
            "[2001:db8::1]:443",
            "[2001:db8::/32]:443",
            "tcp:example.com",
            "tcp:*.example.com:443",
            "udp:192.0.2.0/24:53",
            "tcp:2001:db8::/32",
            "udp:[2001:db8::53]:53",
            "tcp:*:443",
            "@local",
            "tcp:@local:22,8000-8999",
            "udp:@local",
            "64:ff9b::/96",
            "64:ff9b::/64",
            "64:ff9b:1::c000:207",
        ] {
            assert_eq!(rule(text).to_string(), text, "{text}");
        }
    }

    #[test]
    fn a_rule_is_written_back_in_one_spelling() {
        for (given, written) in [
            ("EXAMPLE.Com", "example.com"),
            ("example.com.", "example.com"),
            ("*.Example.COM.", "*.example.com"),
            ("*.", "*"),
            ("TCP:example.com", "tcp:example.com"),
            ("Udp:192.0.2.1", "udp:192.0.2.1"),
            ("192.0.2.7/32", "192.0.2.7"),
            ("2001:DB8::1", "2001:db8::1"),
            ("2001:db8::1/128", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
            ("[2001:db8::/32]", "2001:db8::/32"),
            ("example.com:443-443", "example.com:443"),
            ("@LOCAL", "@local"),
            ("Tcp:@Local:22", "tcp:@local:22"),
        ] {
            let parsed = rule(given);
            assert_eq!(parsed.to_string(), written, "{given}");
            assert_eq!(rule(written), parsed, "{given} reads back as itself");
        }
    }

    #[test]
    fn a_name_spelled_as_a_transport_keeps_its_dot_before_ports() {
        // Without the dot, `tcp:80-90` reads as TCP to the name `80-90` on every
        // port, and `udp:53` is refused, so a rule for a host named `tcp` or
        // `udp` with ports is written with the dot it is read with.
        for (given, written) in [
            ("tcp.:80-90", "tcp.:80-90"),
            ("TCP.:80-90", "tcp.:80-90"),
            ("tcp.:80", "tcp.:80"),
            ("udp.:53", "udp.:53"),
            ("udp.:80-90", "udp.:80-90"),
            ("tcp.:80,443", "tcp.:80,443"),
            // With no ports, or after a transport, the name reads as itself.
            ("tcp.", "tcp"),
            ("tcp:tcp.:80", "tcp:tcp:80"),
            ("tcp:udp.:53", "tcp:udp:53"),
        ] {
            let parsed = rule(given);
            assert_eq!(parsed.to_string(), written, "{given}");
            assert_eq!(rule(written), parsed, "{given} reads back as itself");
        }
    }

    #[test]
    fn a_rule_for_one_destination_reads_back_as_itself() {
        let name = |text: &str, port| DestinationRule::for_name(text, port);
        let address = |transport, text: &str| {
            DestinationRule::for_address(transport, text.parse().unwrap(), 443)
        };
        for (made, written) in [
            (name("example.com", None), "example.com"),
            (name("example.com", Some(443)), "example.com:443"),
            (name("tcp", Some(443)), "tcp.:443"),
            (name("localhost", None), "localhost"),
            (address(Transport::Tcp, "192.0.2.7"), "tcp:192.0.2.7:443"),
            (
                address(Transport::Udp, "2001:db8::7"),
                "udp:[2001:db8::7]:443",
            ),
            (
                address(Transport::Tcp, "64:ff9b::192.0.2.7"),
                "tcp:192.0.2.7:443",
            ),
        ] {
            let made = made.unwrap_or_else(|| panic!("{written} is a rule"));
            assert_eq!(made.to_string(), written);
            assert_eq!(rule(written), made);
        }
        for text in [
            ".",
            "",
            "*",
            "*.example.com",
            "a\\032b.example",
            "192.0.2.7",
        ] {
            assert_eq!(name(text, None), None, "{text:?}");
        }
        assert_eq!(address(Transport::Tcp, "::ffff:192.0.2.7"), None);
    }

    #[test]
    fn a_character_straddling_a_transport_s_spelling_is_read_not_sliced() {
        // `é` takes two bytes, so a slice at a spelling's length would cut it.
        for text in [
            "tcé",
            "udé",
            "tcé:example.com",
            "tcpé",
            "TCé:443",
            "tcp:é.example",
        ] {
            assert!(text.parse::<DestinationRule>().is_err(), "{text}");
        }
        assert_eq!(rule("tCp:example.com").to_string(), "tcp:example.com");
    }

    #[test]
    fn an_unbracketed_ipv6_address_carries_no_ports() {
        // Its colons are its own: the last group is part of the address.
        let parsed = rule("2001:db8::1:443");
        assert!(parsed.ports.is_empty());
        assert_eq!(parsed.to_string(), "2001:db8::1:443");
    }

    #[test]
    fn every_spelling_outside_the_grammar_is_refused_with_its_reason() {
        for (text, reason) in [
            ("", "it names no destination"),
            ("tcp:", "it names no destination"),
            ("example.com:0", "port 0 names no port"),
            ("example.com:", "a port is a number from 1 to 65535"),
            ("example.com:80,", "a port is a number from 1 to 65535"),
            ("example.com:65536", "a port is a number from 1 to 65535"),
            ("example.com:http", "a port is a number from 1 to 65535"),
            ("example.com:+443", "a port is a number from 1 to 65535"),
            ("example.com:80-+90", "a port is a number from 1 to 65535"),
            ("example.com:9000-8000", "a range of ports runs backwards"),
            ("example.com:0-80", "port 0 names no port"),
            (
                "192.0.2.0/33",
                "the prefix is longer than the address family's width",
            ),
            (
                "2001:db8::/129",
                "the prefix is longer than the address family's width",
            ),
            ("192.0.2.0/x", "the text after `/` is not a prefix length"),
            ("192.0.2.0/+24", "the text after `/` is not a prefix length"),
            (
                "192.0.2.7/24",
                "the address has bits set past its prefix, so it names no network",
            ),
            ("example.com/24", "the text before `/` is not an address"),
            (
                "udp:example.com",
                "a name rule covers TCP alone, so `udp:` cannot qualify one",
            ),
            (
                "udp:*.example.com:443",
                "a name rule covers TCP alone, so `udp:` cannot qualify one",
            ),
            (
                "*example.com",
                "a wildcard is a whole first label, as in `*.example.com`",
            ),
            (
                "www.*.example.com",
                "a wildcard is a whole first label, as in `*.example.com`",
            ),
            (
                "*.*.example.com",
                "a wildcard is a whole first label, as in `*.example.com`",
            ),
            ("example..com", "the name has an empty label"),
            (".example.com", "the name has an empty label"),
            ("example.com..", "the name has an empty label"),
            (
                "exa mple.com",
                "a name holds letters, digits, `-` and `_` between its dots",
            ),
            (
                "bücher.example",
                "an internationalized name is written in its ASCII `xn--` form",
            ),
            (
                "2130706433",
                "the name's last label is a number, which a resolver may read as an address",
            ),
            (
                "127.1",
                "the name's last label is a number, which a resolver may read as an address",
            ),
            (
                "0x7f.1",
                "the name's last label is a number, which a resolver may read as an address",
            ),
            (
                "0x7f000001",
                "the name's last label is a number, which a resolver may read as an address",
            ),
            (
                // An address with a leading zero, which the address parser
                // refuses, is a name whose last label is a number.
                "192.0.2.07",
                "the name's last label is a number, which a resolver may read as an address",
            ),
            (
                "*.127.1",
                "the name's last label is a number, which a resolver may read as an address",
            ),
            (
                "[192.0.2.1]:80",
                "only an IPv6 address or network is bracketed",
            ),
            (
                "[example.com]:80",
                "only an IPv6 address or network is bracketed",
            ),
            ("[2001:db8::1", "an opening `[` has no closing `]`"),
            ("@lan", "`@local` is the one target spelled with `@`"),
            ("@local.", "`@local` is the one target spelled with `@`"),
            ("@", "`@local` is the one target spelled with `@`"),
            ("[@local]", "only an IPv6 address or network is bracketed"),
            (
                "[2001:db8::1]443",
                "only `:PORTS` may follow a bracketed address",
            ),
            (
                "64:ff9b::192.0.2.7",
                "it names IPv4 addresses under NAT64's prefix, `64:ff9b::/96`; the IPv4 network \
                 written as such covers that spelling too",
            ),
            (
                "tcp:[64:ff9b::c000:200/120]:443",
                "it names IPv4 addresses under NAT64's prefix, `64:ff9b::/96`; the IPv4 network \
                 written as such covers that spelling too",
            ),
            (
                "64:ff9b::/97",
                "it names IPv4 addresses under NAT64's prefix, `64:ff9b::/96`; the IPv4 network \
                 written as such covers that spelling too",
            ),
            (
                "::ffff:192.0.2.7",
                "it names IPv4 addresses in their mapped form, `::ffff:a.b.c.d`, which no flow \
                 is carried to; the IPv4 network written as such is the rule",
            ),
            (
                "[::ffff:192.0.2.1]:443",
                "it names IPv4 addresses in their mapped form, `::ffff:a.b.c.d`, which no flow \
                 is carried to; the IPv4 network written as such is the rule",
            ),
            (
                "::ffff:0:0/96",
                "it names IPv4 addresses in their mapped form, `::ffff:a.b.c.d`, which no flow \
                 is carried to; the IPv4 network written as such is the rule",
            ),
            (
                "2001:db8::zz",
                "it is neither an address nor a name; an IPv6 address with ports is bracketed, \
                 as in `[2001:db8::1]:443`",
            ),
        ] {
            assert_eq!(refusal(text), reason, "{text:?}");
        }
        // A label and a name at their limits, and one byte past each.
        let label = "a".repeat(63);
        rule(&format!("{label}.example"));
        assert_eq!(
            refusal(&format!("a{label}.example")),
            "a label of the name is longer than 63 characters",
        );
        let name = vec!["a".repeat(61); 4].join(".") + ".example";
        assert_eq!(name.len(), 253 + 2);
        assert_eq!(refusal(&name), "the name is longer than 253 characters");
        rule(&name[2..]);
        // A last label that only starts like a number is a name.
        rule("0xample.com");
        rule("example.123a");
    }

    #[test]
    fn the_error_names_the_text_and_why() {
        let err = "example.com:0".parse::<DestinationRule>().unwrap_err();
        assert_eq!(err.text(), "example.com:0");
        assert_eq!(
            err.to_string(),
            "\"example.com:0\" is not a destination rule: port 0 names no port"
        );
    }

    #[test]
    fn a_wildcard_over_one_label_or_none_is_broad() {
        assert!(rule("*").is_broad_wildcard());
        assert!(rule("*.com").is_broad_wildcard());
        assert!(rule("tcp:*.com:443").is_broad_wildcard());
        assert!(!rule("*.example.com").is_broad_wildcard());
        assert!(!rule("com").is_broad_wildcard());
        assert!(!rule("0.0.0.0/0").is_broad_wildcard());
        assert!(rule("com").is_name());
        assert!(rule("*").is_name());
        assert!(!rule("192.0.2.1").is_name());
        assert!(!rule("@local").is_name() && rule("@local").is_local());
        // `local` alone is a name like any other.
        assert!(rule("local").is_name() && !rule("local").is_local());
    }

    #[test]
    fn local_matches_what_the_policy_holds_local_on_its_ports() {
        let local = |address: IpAddr| address == IpAddr::from([192, 0, 2, 7]);
        let any = rule("@local");
        assert!(any.matches_address(Transport::Tcp, "192.0.2.7".parse().unwrap(), 80, local));
        assert!(any.matches_address(Transport::Udp, "192.0.2.7".parse().unwrap(), 53, local));
        assert!(!any.matches_address(Transport::Tcp, "192.0.2.8".parse().unwrap(), 80, local));
        let ruled = rule("tcp:@local:22");
        assert!(ruled.matches_address(Transport::Tcp, "192.0.2.7".parse().unwrap(), 22, local));
        assert!(!ruled.matches_address(Transport::Tcp, "192.0.2.7".parse().unwrap(), 80, local));
        assert!(!ruled.matches_address(Transport::Udp, "192.0.2.7".parse().unwrap(), 22, local));
        assert!(!any.matches_name("local"));
    }

    #[test]
    fn a_name_rule_matches_its_name_and_a_wildcard_the_names_below() {
        let exact = rule("example.com");
        assert!(exact.matches_name("example.com"));
        assert!(!exact.matches_name("www.example.com"));
        assert!(!exact.matches_name("example.co"));
        let below = rule("*.example.com");
        for name in ["www.example.com", "a.b.example.com", "\\042.example.com"] {
            assert!(below.matches_name(name), "{name}");
        }
        // The apex, a name that only ends in the same letters, and one whose
        // last labels hold an escaped dot rather than a boundary.
        for name in ["example.com", "badexample.com", "x\\046example.com", "."] {
            assert!(!below.matches_name(name), "{name}");
        }
        let every = rule("*");
        assert!(every.matches_name("com") && every.matches_name("www.example.com"));
        assert!(!every.matches_name("."), "the root is below nothing");
        assert!(!rule("192.0.2.0/24").matches_name("example.com"));
    }

    #[test]
    fn the_fuzz_targets_own_reading_holds_the_tests_rules() {
        // The oracle over each form a rule takes, each spelling written back
        // another way, a host named as a transport, and text refused, so that
        // it is held to what the parser and the writer do as the tests above
        // are.
        for text in [
            "192.0.2.0/24:22,80,8000-8999",
            "[2001:db8::/32]:443",
            "2001:db8::1:443",
            "::ffff:192.0.2.1",
            "tcp:*.example.com:443",
            "udp:[2001:db8::53]:53",
            "TCP:[2001:DB8::/32]:443,8000-8999",
            "*.Example.COM.",
            "example.com.:80",
            "tcp:tcp:80",
            "tcp:udp.:53",
            "tcp.:80-90",
            "TCP.:80,443",
            "udp.:53",
            "udp.:80-90",
            "tcp.",
            "_service._tcp.example.com",
            "xn--bcher-kva.example:443-443",
            "192.0.2.7/32",
            "example.com:9000-8000",
            "udp:example.com",
            "127.1",
            "tcé:example.com",
            "",
            "TCP:@Local:22",
            "@lan",
        ] {
            exercise(text.as_bytes());
        }
        exercise(b"\xff.example");
    }
}
