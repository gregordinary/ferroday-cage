//! An identity map held to the kernel's rules: a request before any delegate
//! sees it ([`validate_request`]), and the map a delegate resolved it to
//! ([`validate_resolved`]).

use super::{IdRange, IdentityMap, MAX_EXTENTS, ResolvedMap, excess_text, maps_inside_id};
use crate::error::ConfigError;

/// Validates one extent list: non-empty, positive counts, no arithmetic
/// wrap, inside-id 0 present, at most [`MAX_EXTENTS`] extents, no overlap on
/// either side of the mapping, and a text the map file takes
/// ([`excess_text`]).
///
/// `which` names the list (`"uid"` or `"gid"`) in the reason.
fn validate_ranges(which: &str, ranges: &[IdRange]) -> Result<(), String> {
    if ranges.is_empty() {
        return Err(format!("the {which} range list is empty"));
    }
    if ranges.len() > MAX_EXTENTS {
        return Err(format!(
            "the {which} range list has {} extents, over the kernel maximum of {MAX_EXTENTS}",
            ranges.len(),
        ));
    }
    for range in ranges {
        if range.count == 0 {
            return Err(format!(
                "the {which} extent at inside id {} has a zero count",
                range.inside,
            ));
        }
        // `start + count` rather than `start + count - 1`: the kernel rejects
        // the id `(u32)-1`, so an extent ending exactly at `u32::MAX` is one the
        // map cannot carry. Catching it here keeps the promise that an
        // unrepresentable extent is a typed build error rather than a failure
        // at apply time.
        if range.inside.checked_add(range.count).is_none()
            || range.outside.checked_add(range.count).is_none()
        {
            return Err(format!(
                "the {which} extent at inside id {} runs past the last usable id",
                range.inside,
            ));
        }
    }
    if !maps_inside_id(ranges, 0) {
        return Err(format!(
            "the {which} map does not contain inside id 0; the sandbox is built as root inside",
        ));
    }
    check_overlap(which, "inside", ranges, |range| range.inside)?;
    check_overlap(which, "outside", ranges, |range| range.outside)?;
    if let Some(len) = excess_text(ranges) {
        return Err(format!(
            "the {which} map's {} extents take {len} bytes as a map file spells them, and the \
             kernel takes less than a page, {} bytes",
            ranges.len(),
            rustix::param::page_size(),
        ));
    }
    Ok(())
}

/// Rejects overlapping extents on one side of a mapping, `key` selecting
/// which side is examined.
///
/// The arithmetic is checked rather than plain, though both preconditions that
/// would make it wrap hold at the only call site: `validate_ranges` has already
/// refused a zero count and an extent running past the last usable id. This is
/// the identity map's validator and a release build wraps rather than panics,
/// so a wrapped comparison here would accept the overlap the function exists to
/// refuse — a cost out of all proportion to the two operations it saves.
fn check_overlap(
    which: &str,
    side: &str,
    ranges: &[IdRange],
    key: fn(&IdRange) -> u32,
) -> Result<(), String> {
    let mut sorted: Vec<&IdRange> = ranges.iter().collect();
    sorted.sort_by_key(|range| key(range));
    for pair in sorted.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        let last = key(a).saturating_add(a.count.saturating_sub(1));
        if last >= key(b) {
            return Err(format!(
                "the {which} extents at {side} ids {} and {} overlap",
                key(a),
                key(b),
            ));
        }
    }
    Ok(())
}

/// Validates a requested identity map's structure.
///
/// Single and subordinate maps carry no ranges to validate; explicit ranges
/// are checked against the kernel's rules so a map the kernel would refuse
/// is a typed configuration error instead of a launch failure.
pub(super) fn validate_request(map: &IdentityMap) -> Result<(), ConfigError> {
    match map {
        IdentityMap::Single | IdentityMap::Subordinate => Ok(()),
        IdentityMap::Ranges { uid, gid } => {
            for (which, ranges) in [("uid", uid), ("gid", gid)] {
                validate_ranges(which, ranges)
                    .map_err(|reason| ConfigError::IdentityMapInvalid { reason })?;
            }
            Ok(())
        }
    }
}

/// Validates the map a delegate resolved, with the same rules as an explicit
/// range request.
///
/// A delegate is caller-supplied code; a malformed resolution is reported as
/// the delegate's defect rather than passed to the kernel.
pub(super) fn validate_resolved(map: &ResolvedMap) -> Result<(), ConfigError> {
    for (which, ranges) in [("uid", map.uid()), ("gid", map.gid())] {
        validate_ranges(which, ranges).map_err(|reason| ConfigError::IdentityMapInvalid {
            reason: format!("the identity-map delegate resolved an invalid map: {reason}"),
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idmap::fixture::{range, ranges_map};

    #[test]
    fn the_single_and_subordinate_requests_have_nothing_to_validate() {
        validate_request(&IdentityMap::Single).unwrap();
        validate_request(&IdentityMap::Subordinate).unwrap();
    }

    #[test]
    fn a_plain_range_map_validates() {
        validate_request(&ranges_map(
            vec![range(0, 1000, 1), range(1, 100000, 65536)],
            vec![range(0, 1000, 1), range(1, 100000, 65536)],
        ))
        .unwrap();
    }

    #[test]
    fn an_empty_range_list_is_rejected() {
        let err = validate_request(&ranges_map(vec![], vec![range(0, 1000, 1)])).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::IdentityMapInvalid { reason } if reason.contains("uid range list is empty")
        ));
    }

    #[test]
    fn a_zero_count_extent_is_rejected() {
        let err = validate_request(&ranges_map(
            vec![range(0, 1000, 1), range(1, 100000, 0)],
            vec![range(0, 1000, 1)],
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::IdentityMapInvalid { reason } if reason.contains("zero count")
        ));
    }

    #[test]
    fn a_map_without_root_inside_is_rejected() {
        let err = validate_request(&ranges_map(
            vec![range(1, 100000, 65536)],
            vec![range(0, 1000, 1)],
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::IdentityMapInvalid { reason } if reason.contains("inside id 0")
        ));
    }

    #[test]
    fn overlapping_inside_extents_are_rejected() {
        let err = validate_request(&ranges_map(
            vec![
                range(0, 1000, 1),
                range(1, 100000, 100),
                range(50, 300000, 10),
            ],
            vec![range(0, 1000, 1)],
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::IdentityMapInvalid { reason } if reason.contains("overlap")
        ));
    }

    #[test]
    fn overlapping_outside_extents_are_rejected() {
        let err = validate_request(&ranges_map(
            vec![
                range(0, 1000, 1),
                range(1, 100000, 100),
                range(101, 100050, 100),
            ],
            vec![range(0, 1000, 1)],
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::IdentityMapInvalid { reason } if reason.contains("overlap")
        ));
    }

    #[test]
    fn an_extent_running_past_the_last_usable_id_is_rejected() {
        let err = validate_request(&ranges_map(
            vec![range(0, 1000, 1), range(u32::MAX, 100000, 2)],
            vec![range(0, 1000, 1)],
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::IdentityMapInvalid { reason } if reason.contains("past the last usable id")
        ));

        // The bound is the kernel's, which reserves `(u32)-1`: an extent ending
        // exactly there is refused here rather than at apply time, where the
        // build error the docs promise is no longer available.
        let ends_at_max = validate_request(&ranges_map(
            vec![range(0, 1000, 1), range(1, u32::MAX - 1, 2)],
            vec![range(0, 1000, 1)],
        ))
        .unwrap_err();
        assert!(matches!(
            ends_at_max,
            ConfigError::IdentityMapInvalid { reason } if reason.contains("past the last usable id")
        ));
        // One id short of it is fine.
        validate_request(&ranges_map(
            vec![range(0, 1000, 1), range(1, u32::MAX - 2, 2)],
            vec![range(0, 1000, 1)],
        ))
        .expect("an extent ending one short of the reserved id is representable");
    }

    #[test]
    fn more_extents_than_the_kernel_accepts_are_rejected() {
        let mut uid = vec![range(0, 1000, 1)];
        for i in 0..MAX_EXTENTS as u32 {
            uid.push(range(1 + i * 2, 100000 + i * 2, 1));
        }
        let err = validate_request(&ranges_map(uid, vec![range(0, 1000, 1)])).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::IdentityMapInvalid { reason } if reason.contains("340")
        ));
    }

    #[test]
    fn a_map_longer_than_its_file_takes_is_rejected() {
        // Within the extent ceiling and over the kernel's page, where a page is
        // 4 KiB: fifteen bytes or so to a line.
        let many = |count: u32| {
            let mut uid = vec![range(0, 1000, 1)];
            uid.extend((1..count).map(|i| range(i * 2, 100_000 + i * 2, 1)));
            uid
        };
        let longest = many(MAX_EXTENTS as u32);
        let text = crate::idmap::format_map(&longest).len();
        let request = |uid| validate_request(&ranges_map(uid, vec![range(0, 1000, 1)]));
        if text < rustix::param::page_size() {
            request(longest).expect("a map the kernel takes is accepted");
            return;
        }
        assert!(matches!(
            request(longest),
            Err(ConfigError::IdentityMapInvalid { reason }) if reason.contains("bytes")
        ));
        request(many(200)).expect("a shorter map is accepted");

        // Short as the sandbox's own map and long as the command's, which names
        // the inside ids twice.
        let inside = |i: u32| 4_000_000_000 + i * 2;
        let mut nested = vec![range(0, 1000, 1)];
        nested.extend((1..180).map(|i| range(inside(i), 2000 + i * 2, 1)));
        assert!(crate::idmap::format_map(&nested).len() < 4096);
        assert!(matches!(
            request(nested),
            Err(ConfigError::IdentityMapInvalid { reason }) if reason.contains("bytes")
        ));
    }

    #[test]
    fn a_resolved_map_is_validated_like_a_request() {
        let err = validate_resolved(&ResolvedMap::new(
            vec![range(1, 100000, 10)],
            vec![range(0, 1000, 1)],
        ))
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::IdentityMapInvalid { reason }
                if reason.contains("delegate resolved an invalid map")
        ));
    }
}
