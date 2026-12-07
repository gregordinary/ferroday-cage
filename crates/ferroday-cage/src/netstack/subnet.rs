//! The network the guest's link is on, in each family: [`GuestSubnetV4`] and
//! [`GuestSubnetV6`].
//!
//! A subnet is named by its network address and its prefix length, written
//! `ADDRESS/LENGTH`, and is held when it is made to everything the stack's
//! address plan asks of it: a prefix that leaves the plan room, no bit set past
//! the prefix, and an ordinary unicast range. A value of either type is
//! therefore a network the stack can be built on.
//!
//! A [`DestinationRule`](super::DestinationRule)'s network is written the same
//! way and is a different question: any network a guest may be let reach or
//! kept from, of any prefix the family has, which a rule reads for itself.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use super::error::NetStackError;
use super::prefix;
use crate::number;
use crate::serde_text::serde_text;

/// The widest IPv4 prefix that leaves room for the address plan: the
/// gateway at host 2 and the guest at host 15, below the broadcast address.
const MAX_PREFIX_V4: u8 = 27;
/// The widest IPv6 prefix that leaves the address plan a full final byte.
const MAX_PREFIX_V6: u8 = 120;

/// Written out as 27 and 120 in the documentation of [`GuestSubnetV4`] and
/// [`GuestSubnetV6`] and in the refusals [`refusal_v4`] and [`refusal_v6`]
/// give a prefix past them.
const _: () = assert!(MAX_PREFIX_V4 == 27 && MAX_PREFIX_V6 == 120);

/// The IPv4 network the guest's link is on.
///
/// Written `ADDRESS/LENGTH`, as `10.0.2.0/24`, which is the default. The
/// prefix length is 1 to 27, which leaves room for the gateway at host 2, the
/// nameserver at host 3 and the guest at host 15, below the broadcast address.
/// The address is the network's own, with no bit set past the prefix, and the
/// network is an ordinary unicast range: not the zero network, loopback,
/// link-local, multicast or the broadcast address.
///
/// ```
/// use ferroday_cage::GuestSubnetV4;
///
/// let subnet: GuestSubnetV4 = "192.168.100.0/24".parse()?;
/// assert_eq!(subnet.to_string(), "192.168.100.0/24");
/// assert!("10.0.2.0/28".parse::<GuestSubnetV4>().is_err());
/// # Ok::<(), ferroday_cage::ParseGuestSubnetError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuestSubnetV4 {
    /// The network address.
    network: Ipv4Addr,
    /// The prefix length.
    prefix_len: u8,
}

impl GuestSubnetV4 {
    /// The subnet `network/prefix_len`.
    ///
    /// # Errors
    ///
    /// [`NetStackError::PrefixInvalid`], saying why, where the pair is not a
    /// subnet the address plan can take.
    pub fn new(network: Ipv4Addr, prefix_len: u8) -> Result<GuestSubnetV4, NetStackError> {
        match refusal_v4(network, prefix_len) {
            None => Ok(GuestSubnetV4 {
                network,
                prefix_len,
            }),
            Some(reason) => Err(NetStackError::PrefixInvalid {
                network: IpAddr::V4(network),
                prefix_len,
                reason,
            }),
        }
    }

    /// The network address.
    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    /// The prefix length.
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

impl Default for GuestSubnetV4 {
    /// `10.0.2.0/24`.
    fn default() -> GuestSubnetV4 {
        GuestSubnetV4 {
            network: Ipv4Addr::new(10, 0, 2, 0),
            prefix_len: 24,
        }
    }
}

impl fmt::Display for GuestSubnetV4 {
    /// Writes `ADDRESS/LENGTH`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl FromStr for GuestSubnetV4 {
    type Err = ParseGuestSubnetError;

    /// Reads `ADDRESS/LENGTH`, the length in ASCII digits.
    fn from_str(text: &str) -> Result<GuestSubnetV4, ParseGuestSubnetError> {
        let (address, prefix_len) = split(text)?;
        let network = address.parse::<Ipv4Addr>().map_err(|_| {
            ParseGuestSubnetError::of(text, "the text before `/` is not an IPv4 address")
        })?;
        match refusal_v4(network, prefix_len) {
            None => Ok(GuestSubnetV4 {
                network,
                prefix_len,
            }),
            Some(reason) => Err(ParseGuestSubnetError::of(text, reason)),
        }
    }
}

serde_text!(GuestSubnetV4, "an IPv4 network written ADDRESS/LENGTH");

/// The IPv6 network the guest's link is on.
///
/// Written `ADDRESS/LENGTH`, as `fd00::/64`, which is the default. The prefix
/// length is 1 to 120, which leaves the address plan the final byte: the
/// gateway at `::2`, the nameserver at `::3` and the guest at `::15`. The
/// address is the network's own, with no bit set past the prefix, and the
/// network is an ordinary unicast range: not the unspecified network,
/// multicast or link-local.
///
/// ```
/// use ferroday_cage::GuestSubnetV6;
///
/// let subnet: GuestSubnetV6 = "fdab:cd::/64".parse()?;
/// assert_eq!(subnet.to_string(), "fdab:cd::/64");
/// assert!("fd00::/121".parse::<GuestSubnetV6>().is_err());
/// # Ok::<(), ferroday_cage::ParseGuestSubnetError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuestSubnetV6 {
    /// The network address.
    network: Ipv6Addr,
    /// The prefix length.
    prefix_len: u8,
}

impl GuestSubnetV6 {
    /// The subnet `network/prefix_len`.
    ///
    /// # Errors
    ///
    /// [`NetStackError::PrefixInvalid`], saying why, where the pair is not a
    /// subnet the address plan can take.
    pub fn new(network: Ipv6Addr, prefix_len: u8) -> Result<GuestSubnetV6, NetStackError> {
        match refusal_v6(network, prefix_len) {
            None => Ok(GuestSubnetV6 {
                network,
                prefix_len,
            }),
            Some(reason) => Err(NetStackError::PrefixInvalid {
                network: IpAddr::V6(network),
                prefix_len,
                reason,
            }),
        }
    }

    /// The network address.
    pub fn network(&self) -> Ipv6Addr {
        self.network
    }

    /// The prefix length.
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }
}

impl Default for GuestSubnetV6 {
    /// `fd00::/64`.
    fn default() -> GuestSubnetV6 {
        GuestSubnetV6 {
            network: Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
            prefix_len: 64,
        }
    }
}

impl fmt::Display for GuestSubnetV6 {
    /// Writes `ADDRESS/LENGTH`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl FromStr for GuestSubnetV6 {
    type Err = ParseGuestSubnetError;

    /// Reads `ADDRESS/LENGTH`, the length in ASCII digits.
    fn from_str(text: &str) -> Result<GuestSubnetV6, ParseGuestSubnetError> {
        let (address, prefix_len) = split(text)?;
        let network = address.parse::<Ipv6Addr>().map_err(|_| {
            ParseGuestSubnetError::of(text, "the text before `/` is not an IPv6 address")
        })?;
        match refusal_v6(network, prefix_len) {
            None => Ok(GuestSubnetV6 {
                network,
                prefix_len,
            }),
            Some(reason) => Err(ParseGuestSubnetError::of(text, reason)),
        }
    }
}

serde_text!(GuestSubnetV6, "an IPv6 network written ADDRESS/LENGTH");

/// Why `network/prefix_len` is not an IPv4 subnet the address plan can take,
/// or `None` where it is one.
///
/// The length first, so the zero network's `/0`, the one network a `/0` can
/// be, is refused for its length rather than its range.
fn refusal_v4(network: Ipv4Addr, prefix_len: u8) -> Option<&'static str> {
    if prefix_len == 0 || prefix_len > MAX_PREFIX_V4 {
        return Some("the IPv4 prefix length must be between 1 and 27");
    }
    if !prefix::is_network(IpAddr::V4(network), prefix_len) {
        return Some("the address has bits set past the prefix");
    }
    if network.is_loopback()
        || network.is_multicast()
        || network.is_broadcast()
        || network.is_link_local()
        || network.octets()[0] == 0
    {
        return Some("the network must be an ordinary unicast range");
    }
    None
}

/// Why `network/prefix_len` is not an IPv6 subnet the address plan can take,
/// or `None` where it is one, judged in [`refusal_v4`]'s order.
fn refusal_v6(network: Ipv6Addr, prefix_len: u8) -> Option<&'static str> {
    if prefix_len == 0 || prefix_len > MAX_PREFIX_V6 {
        return Some("the IPv6 prefix length must be between 1 and 120");
    }
    if !prefix::is_network(IpAddr::V6(network), prefix_len) {
        return Some("the address has bits set past the prefix");
    }
    if network.is_unspecified() || network.is_multicast() || network.is_unicast_link_local() {
        return Some("the network must be an ordinary unicast range");
    }
    None
}

/// `text` split at its `/` into the address's text and the prefix length,
/// which is read in ASCII digits.
fn split(text: &str) -> Result<(&str, u8), ParseGuestSubnetError> {
    let (address, prefix_len) = text
        .split_once('/')
        .ok_or_else(|| ParseGuestSubnetError::of(text, "it is not written ADDRESS/LENGTH"))?;
    let prefix_len = number::digits::<u8>(prefix_len).ok_or_else(|| {
        ParseGuestSubnetError::of(text, "the text after `/` is not a prefix length")
    })?;
    Ok((address, prefix_len))
}

/// The error from reading text that is not a [`GuestSubnetV4`] or a
/// [`GuestSubnetV6`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseGuestSubnetError {
    text: String,
    reason: &'static str,
}

impl ParseGuestSubnetError {
    /// The refusal of `text`, for `reason`.
    fn of(text: &str, reason: &'static str) -> ParseGuestSubnetError {
        ParseGuestSubnetError {
            text: text.to_string(),
            reason,
        }
    }

    /// The unparsed text, as it was given.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for ParseGuestSubnetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} is not a guest subnet: {}", self.text, self.reason)
    }
}

impl std::error::Error for ParseGuestSubnetError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reason `text` is refused as an IPv4 subnet, and as an IPv6 one.
    fn refusals(text: &str) -> (&'static str, &'static str) {
        (
            text.parse::<GuestSubnetV4>().expect_err(text).reason,
            text.parse::<GuestSubnetV6>().expect_err(text).reason,
        )
    }

    #[test]
    fn a_subnet_is_written_back_as_it_was_read() {
        for text in [
            "10.0.2.0/24",
            "192.168.100.0/24",
            "1.0.0.0/8",
            "10.0.0.0/27",
        ] {
            let subnet: GuestSubnetV4 = text.parse().expect(text);
            assert_eq!(subnet.to_string(), text);
            assert_eq!(
                GuestSubnetV4::new(subnet.network(), subnet.prefix_len()).ok(),
                Some(subnet)
            );
        }
        for text in ["fd00::/64", "fdab:cd::/64", "2001:db8::/32", "fd00::/120"] {
            let subnet: GuestSubnetV6 = text.parse().expect(text);
            assert_eq!(subnet.to_string(), text);
            assert_eq!(
                GuestSubnetV6::new(subnet.network(), subnet.prefix_len()).ok(),
                Some(subnet)
            );
        }
        assert_eq!(GuestSubnetV4::default().to_string(), "10.0.2.0/24");
        assert_eq!(GuestSubnetV6::default().to_string(), "fd00::/64");
        assert!(refusal_v4(Ipv4Addr::new(10, 0, 2, 0), 24).is_none());
        assert!(refusal_v6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 64).is_none());
    }

    #[test]
    fn text_that_is_not_address_and_length_is_refused_with_its_reason() {
        for (text, v4, v6) in [
            (
                "10.0.2.0",
                "it is not written ADDRESS/LENGTH",
                "it is not written ADDRESS/LENGTH",
            ),
            (
                "10.0.2.0/",
                "the text after `/` is not a prefix length",
                "the text after `/` is not a prefix length",
            ),
            (
                "10.0.2.0/+24",
                "the text after `/` is not a prefix length",
                "the text after `/` is not a prefix length",
            ),
            (
                "10.0.2.0/ 24",
                "the text after `/` is not a prefix length",
                "the text after `/` is not a prefix length",
            ),
            (
                "10.0.2.0/256",
                "the text after `/` is not a prefix length",
                "the text after `/` is not a prefix length",
            ),
            (
                "fd00::/64",
                "the text before `/` is not an IPv4 address",
                "",
            ),
            (
                "10.0.2.0/24",
                "",
                "the text before `/` is not an IPv6 address",
            ),
        ] {
            let v4_refused = text.parse::<GuestSubnetV4>().err().map(|err| err.reason);
            let v6_refused = text.parse::<GuestSubnetV6>().err().map(|err| err.reason);
            assert_eq!(v4_refused.unwrap_or(""), v4, "{text:?}");
            assert_eq!(v6_refused.unwrap_or(""), v6, "{text:?}");
        }
        assert_eq!(
            refusals("x/1"),
            (
                "the text before `/` is not an IPv4 address",
                "the text before `/` is not an IPv6 address"
            )
        );
        let err = "10.0.2.0/+24".parse::<GuestSubnetV4>().unwrap_err();
        assert_eq!(err.text(), "10.0.2.0/+24");
        assert_eq!(
            err.to_string(),
            "\"10.0.2.0/+24\" is not a guest subnet: the text after `/` is not a prefix length"
        );
    }

    #[test]
    fn a_prefix_length_the_address_plan_cannot_take_is_refused() {
        // Refused for its length before the address is looked at: the zero
        // network's /0, the one network a /0 can be, would otherwise be
        // refused for its range.
        let v4 = "the IPv4 prefix length must be between 1 and 27";
        let v6 = "the IPv6 prefix length must be between 1 and 120";
        let for_length = |made: Result<(), NetStackError>, why: &str, expected: &str| {
            let err = made.expect_err(why);
            assert!(
                matches!(err, NetStackError::PrefixInvalid { reason, .. } if reason == expected),
                "{why}: {err}"
            );
        };
        for_length(
            GuestSubnetV4::new(Ipv4Addr::new(10, 0, 2, 0), 28).map(drop),
            "/28 cannot hold host 15 below broadcast",
            v4,
        );
        for_length(
            GuestSubnetV4::new(Ipv4Addr::UNSPECIFIED, 0).map(drop),
            "/0 is every IPv4 address",
            v4,
        );
        for_length(
            GuestSubnetV6::new("fd00::".parse().unwrap(), 121).map(drop),
            "/121 does not leave the final byte",
            v6,
        );
        for_length(
            GuestSubnetV6::new(Ipv6Addr::UNSPECIFIED, 0).map(drop),
            "/0 is every IPv6 address",
            v6,
        );
        assert_eq!(refusals("10.0.2.0/28").0, v4);
        assert_eq!(refusals("fd00::/121").1, v6);
    }

    #[test]
    fn host_bits_past_the_prefix_are_refused() {
        let past = "the address has bits set past the prefix";
        let err = GuestSubnetV4::new(Ipv4Addr::new(10, 0, 2, 5), 24)
            .expect_err("10.0.2.5 is not a /24 network address");
        assert!(
            matches!(err, NetStackError::PrefixInvalid { reason, .. } if reason == past),
            "{err}"
        );
        let err = GuestSubnetV6::new("fd00::1".parse().unwrap(), 64)
            .expect_err("fd00::1 is not a /64 network address");
        assert!(
            matches!(err, NetStackError::PrefixInvalid { reason, .. } if reason == past),
            "{err}"
        );
        assert_eq!(refusals("10.0.2.5/24").0, past);
        assert_eq!(refusals("fd00::1/64").1, past);
    }

    /// A network that is not an ordinary unicast range is refused with the
    /// reason that says so, and the ranges either side of each refused block
    /// are taken: for IPv4 the zero network, loopback, link-local and
    /// multicast, and for IPv6 the unspecified network, multicast, and
    /// link-local, `fe80::/10` to both of its ends.
    #[test]
    fn a_network_that_is_not_an_ordinary_unicast_range_is_refused() {
        let ordinary = "the network must be an ordinary unicast range";
        let refused = |made: Result<(), NetStackError>, network: &str, prefix_len: u8| {
            let err = made.expect_err(network);
            assert!(
                matches!(err, NetStackError::PrefixInvalid { reason, .. } if reason == ordinary),
                "{network}/{prefix_len}: {err}"
            );
        };
        let v4 = |network: &str, prefix_len| {
            GuestSubnetV4::new(network.parse().unwrap(), prefix_len).map(drop)
        };
        let v6 = |network: &str, prefix_len| {
            GuestSubnetV6::new(network.parse().unwrap(), prefix_len).map(drop)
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
            assert_eq!(refusals(&format!("{network}/{prefix_len}")).0, ordinary);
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
            assert_eq!(refusals(&format!("{network}/{prefix_len}")).1, ordinary);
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

    /// A profile holds a subnet as its text, and refuses one it would refuse
    /// to build.
    #[cfg(feature = "serde")]
    #[test]
    fn a_profile_holds_a_subnet_as_its_text() {
        #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
        struct Holder {
            v4: GuestSubnetV4,
            v6: GuestSubnetV6,
        }
        let text = "v4 = \"192.168.100.0/24\"\nv6 = \"fdab:cd::/64\"\n";
        let held: Holder = toml::from_str(text).expect("the subnets read");
        assert_eq!(toml::to_string(&held).expect("the subnets write"), text);
        let refused = toml::from_str::<Holder>("v4 = \"10.0.2.0/28\"\nv6 = \"fd00::/64\"\n")
            .expect_err("a /28 is refused");
        assert!(
            refused
                .to_string()
                .contains("the IPv4 prefix length must be between 1 and 27"),
            "{refused}"
        );
    }
}
