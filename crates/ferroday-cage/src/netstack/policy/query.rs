//! A destination to explain ([`DestinationQuery`]): one address and port, a
//! name, or a name and port, in the grammar a destination rule is written in.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use super::super::prefix;
use super::rule::{Target, Transport, parse_ports, parse_target, split_ports, split_transport};

/// A destination to explain: what a launch would decide about a flow its
/// command opens, or a name it asks about.
///
/// A query is read from text, in the grammar a [`DestinationRule`] is written
/// in, and names one destination where a rule may name many:
///
/// | Query | Asks about |
/// | --- | --- |
/// | `tcp:192.0.2.7:443`, `udp:[2001:db8::1]:53` | a flow over that transport to the address, on the port |
/// | `192.0.2.7:443` | the same, over TCP |
/// | `example.com` | a question for the name, as the stack's nameserver would be asked it |
/// | `tcp:example.com:443`, `example.com:443` | the question, and a flow to an address the name resolves to |
///
/// A flow is decided by its address and its port together, so an address
/// needs a port. A wildcard, a network and `@local` name more than one
/// destination, and are a rule's to write.
///
/// ```
/// use ferroday_cage::{DestinationQuery, Transport};
///
/// let query: DestinationQuery = "example.com:443".parse().unwrap();
/// assert_eq!(query.to_string(), "tcp:example.com:443");
/// let flow = DestinationQuery::to(Transport::Udp, "192.0.2.7:53".parse().unwrap());
/// assert_eq!(flow.to_string(), "udp:192.0.2.7:53");
/// assert!("192.0.2.0/24:443".parse::<DestinationQuery>().is_err());
/// assert!("192.0.2.7".parse::<DestinationQuery>().is_err());
/// ```
///
/// [`DestinationRule`]: super::DestinationRule
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DestinationQuery {
    /// The transport of the flow asked about.
    pub(in crate::netstack) transport: Transport,
    /// The address or the name.
    pub(in crate::netstack) target: QueryTarget,
    /// The port of the flow asked about, or `None` where a name alone is
    /// asked about.
    pub(in crate::netstack) port: Option<u16>,
}

/// What a query names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(in crate::netstack) enum QueryTarget {
    /// One address.
    Address(IpAddr),
    /// One name: lower case, with no trailing dot.
    Name(Arc<str>),
}

impl DestinationQuery {
    /// A query about a flow over `transport` to `destination`.
    pub fn to(transport: Transport, destination: SocketAddr) -> DestinationQuery {
        DestinationQuery {
            transport,
            target: QueryTarget::Address(destination.ip()),
            port: Some(destination.port()),
        }
    }

    /// The transport of the flow asked about. TCP where the query is of a name
    /// alone, which asks about no flow.
    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// The address asked about, or `None` where the query names a name.
    pub fn address(&self) -> Option<IpAddr> {
        match &self.target {
            QueryTarget::Address(address) => Some(*address),
            QueryTarget::Name(_) => None,
        }
    }

    /// The name asked about, lower case and with no trailing dot, or `None`
    /// where the query names an address.
    pub fn name(&self) -> Option<&str> {
        match &self.target {
            QueryTarget::Address(_) => None,
            QueryTarget::Name(name) => Some(name),
        }
    }

    /// The port of the flow asked about, or `None` where the query is of a
    /// name alone.
    pub fn port(&self) -> Option<u16> {
        self.port
    }
}

/// A query writes as it is read, with its transport stated.
impl fmt::Display for DestinationQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(port) = self.port else {
            return match &self.target {
                QueryTarget::Name(name) => f.write_str(name),
                QueryTarget::Address(address) => write!(f, "{address}"),
            };
        };
        write!(f, "{}:", self.transport)?;
        match &self.target {
            QueryTarget::Name(name) => write!(f, "{name}:{port}"),
            QueryTarget::Address(address) => write!(f, "{}", SocketAddr::new(*address, port)),
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for DestinationQuery {
    /// A query serializes as its text.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// The error from parsing a [`DestinationQuery`] outside its grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseDestinationQueryError {
    text: String,
    reason: &'static str,
}

impl ParseDestinationQueryError {
    /// The unparsed text, as it was given.
    ///
    /// Named `text` on every parse error in this crate, so a caller moving
    /// between them does not have to check.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for ParseDestinationQueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} is not a destination: {}", self.text, self.reason)
    }
}

impl std::error::Error for ParseDestinationQueryError {}

impl FromStr for DestinationQuery {
    type Err = ParseDestinationQueryError;

    /// Parses a query from the grammar [`DestinationQuery`] describes, by the
    /// readers a destination rule's parts are read with.
    fn from_str(text: &str) -> Result<DestinationQuery, ParseDestinationQueryError> {
        let refused = |reason| ParseDestinationQueryError {
            text: text.to_string(),
            reason,
        };
        let (transport, rest) = split_transport(text);
        let (target, ports) = split_ports(rest).map_err(refused)?;
        let target = match parse_target(target).map_err(refused)? {
            Target::Name(name) => QueryTarget::Name(name),
            Target::Network {
                network,
                prefix_len,
            } if prefix_len == prefix::width(network) => QueryTarget::Address(network),
            Target::Network { .. } | Target::Below(_) | Target::Local => {
                return Err(refused(
                    "it names more than one destination, as a rule may and a query may not",
                ));
            }
        };
        let port = match ports {
            None => None,
            Some(ports) => match parse_ports(ports).map_err(refused)?[..] {
                [ports] => Some(
                    ports
                        .single()
                        .ok_or_else(|| refused("a flow has one port, and this names a range"))?,
                ),
                _ => return Err(refused("a flow has one port, and this names several")),
            },
        };
        match (&target, port, transport) {
            (QueryTarget::Address(_), None, _) => Err(refused(
                "a flow is decided by its address and its port together, so an address needs \
                 a port, as in `192.0.2.7:443`",
            )),
            (QueryTarget::Name(_), None, Some(_)) => Err(refused(
                "a name without a port asks about its question alone, which no transport \
                 qualifies",
            )),
            _ => Ok(DestinationQuery {
                transport: transport.unwrap_or(Transport::Tcp),
                target,
                port,
            }),
        }
    }
}

/// Reads `bytes` as a destination query's text, for a fuzz target: it may not
/// panic, a refusal names the text refused, and a query that parses is written
/// back in text that parses to an equal query and is written back the same.
#[cfg(any(test, fuzzing))]
pub(in crate::netstack) fn exercise(bytes: &[u8]) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let query = match text.parse::<DestinationQuery>() {
        Ok(query) => query,
        Err(err) => {
            assert_eq!(err.text(), text);
            return;
        }
    };
    let written = query.to_string();
    let reread = written
        .parse::<DestinationQuery>()
        .unwrap_or_else(|err| panic!("{text:?} is written {written:?}, which is refused: {err}"));
    assert_eq!(reread, query, "{text:?} is written {written:?}");
    assert_eq!(reread.to_string(), written);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The query `text` spells.
    fn query(text: &str) -> DestinationQuery {
        text.parse()
            .unwrap_or_else(|err| panic!("{text:?} parses: {err}"))
    }

    /// Why `text` is no query.
    fn flaw(text: &str) -> String {
        let error = text.parse::<DestinationQuery>().expect_err(text);
        assert_eq!(error.text(), text);
        error.to_string()
    }

    #[test]
    fn a_query_reads_an_address_or_a_name_with_its_port() {
        let flow = query("tcp:192.0.2.7:443");
        assert_eq!(flow.transport(), Transport::Tcp);
        assert_eq!(flow.address(), Some("192.0.2.7".parse().unwrap()));
        assert_eq!((flow.name(), flow.port()), (None, Some(443)));
        assert_eq!(
            flow,
            DestinationQuery::to(Transport::Tcp, "192.0.2.7:443".parse().unwrap())
        );
        // TCP is the transport where none is stated.
        assert_eq!(query("192.0.2.7:443"), flow);
        assert_eq!(flow.to_string(), "tcp:192.0.2.7:443");

        let datagrams = query("UDP:[2001:DB8::1]:53");
        assert_eq!(datagrams.transport(), Transport::Udp);
        assert_eq!(datagrams.to_string(), "udp:[2001:db8::1]:53");
        // A host's whole prefix is the address.
        assert_eq!(query("192.0.2.7/32:443"), flow);

        let name = query("Example.COM.");
        assert_eq!((name.name(), name.port()), (Some("example.com"), None));
        assert_eq!(name.address(), None);
        assert_eq!(name.to_string(), "example.com");

        let named = query("example.com:443");
        assert_eq!(named.to_string(), "tcp:example.com:443");
        // A name rule covers TCP alone, and a query may still ask about UDP.
        assert_eq!(query("udp:example.com:443").transport(), Transport::Udp);
    }

    #[test]
    fn a_query_names_one_destination() {
        for many in ["192.0.2.0/24:443", "*.example.com", "*", "@local:22"] {
            assert!(flaw(many).contains("more than one destination"), "{many}");
        }
        assert!(flaw("192.0.2.7:80,443").contains("names several"));
        assert!(flaw("192.0.2.7:8000-8999").contains("names a range"));
        assert!(flaw("192.0.2.7").contains("an address needs a port"));
        assert!(flaw("[2001:db8::1]").contains("an address needs a port"));
        assert!(flaw("tcp:example.com").contains("no transport qualifies"));
        // What a rule refuses, a query refuses in the rule's words.
        assert!(flaw("").contains("it names no destination"));
        assert!(flaw("192.0.2.7:0").contains("port 0 names no port"));
        assert!(flaw("127.1:80").contains("last label is a number"));
    }

    #[test]
    fn a_query_is_written_back_as_it_reads() {
        for text in [
            "tcp:192.0.2.7:443",
            "udp:[2001:db8::1]:53",
            "example.com",
            "tcp:example.com:443",
            "udp:example.com:443",
            "192.0.2.0/24",
            "",
            "tcp:",
            "\u{e9}.example:1",
        ] {
            exercise(text.as_bytes());
        }
    }
}
