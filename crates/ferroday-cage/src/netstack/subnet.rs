//! The network the guest's link is on: the bounds its prefix length is held
//! to, which leave the stack's address plan room.

/// The widest IPv4 prefix that leaves room for the address plan: the
/// gateway at host 2 and the guest at host 15, below the broadcast address.
pub(super) const MAX_PREFIX_V4: u8 = 27;
/// The widest IPv6 prefix that leaves the address plan a full final byte.
pub(super) const MAX_PREFIX_V6: u8 = 120;

/// Written out as 27 and 120 in `NetStackBuilder::ipv4_cidr`'s and
/// `ipv6_cidr`'s documentation and in the refusals [`PlanV4::of`] and
/// [`PlanV6::of`] give a prefix past them.
///
/// [`PlanV4::of`]: super::plan::PlanV4::of
/// [`PlanV6::of`]: super::plan::PlanV6::of
const _: () = assert!(MAX_PREFIX_V4 == 27 && MAX_PREFIX_V6 == 120);
