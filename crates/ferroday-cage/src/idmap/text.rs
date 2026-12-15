//! Identity maps as the kernel's map files spell them ([`format_map`], within
//! what one write of such a file may carry, [`excess_text`]), and the two the
//! library composes itself: the single-identity map
//! ([`single_identity_extents`], and [`single_identity_lines`] as its text),
//! and the map of a namespace nested inside another ([`reflect_inside`]).

use super::IdRange;

/// The single-identity map's uid and gid extents, in that order: root inside
/// as the caller's effective uid and gid outside, and no other id.
pub(crate) fn single_identity_extents() -> (IdRange, IdRange) {
    let one = |outside| IdRange {
        inside: 0,
        outside,
        count: 1,
    };
    (
        one(rustix::process::geteuid().as_raw()),
        one(rustix::process::getegid().as_raw()),
    )
}

/// The single-identity map's `uid_map` and `gid_map` contents, in that order:
/// [`single_identity_extents`] as the map files spell them.
///
/// The kernel's one-id exception admits exactly this map, naming the writer's
/// own effective ids. A child that writes it has unshared by then, and its
/// `geteuid` answers inside the new namespace, so the lines are formatted
/// before the fork, where the ids are still the caller's, and the child only
/// writes them.
pub(crate) fn single_identity_lines() -> (Vec<u8>, Vec<u8>) {
    let (uid, gid) = single_identity_extents();
    (format_map(&[uid]), format_map(&[gid]))
}

/// Formats an extent list as the kernel map-file text: one `inside outside
/// count` line per extent.
pub(crate) fn format_map(ranges: &[IdRange]) -> Vec<u8> {
    let mut text = String::new();
    for range in ranges {
        text.push_str(&format!(
            "{} {} {}\n",
            range.inside, range.outside, range.count
        ));
    }
    text.into_bytes()
}

/// The length of these extents' map-file text where it is more than the kernel
/// takes, and `None` where it fits.
///
/// A map file is written once, and the kernel refuses a write of a page or
/// more. On a host with 4 KiB pages that is reached before
/// [`MAX_EXTENTS`](crate::idmap::MAX_EXTENTS) lines are, since a line of large
/// ids is longer than the twelve bytes that many leave each. Every launch
/// writes the map twice, the second time as the command's nested namespace
/// carries it ([`reflect_inside`]), and that text can be the longer, so the
/// length is the greater of the two.
pub(crate) fn excess_text(ranges: &[IdRange]) -> Option<usize> {
    let nested = format_map(&reflect_inside(ranges)).len();
    let len = format_map(ranges).len().max(nested);
    (len >= rustix::param::page_size()).then_some(len)
}

/// The map a namespace nested inside one these extents describe must carry to
/// leave the inside view unchanged: each extent reproduced as an identity
/// mapping of its own inside ids.
///
/// A nested user namespace maps against its parent's id space, not the host's,
/// so the parent's outside ids are not the ids to name. Reproducing each
/// extent as `inside inside count` gives the nested namespace exactly the ids
/// the outer one has, under the same names, and a process inside sees no
/// change at all.
///
/// The extent count is preserved, so a map within the kernel's
/// [`MAX_EXTENTS`] ceiling reflects to one that is too. The length of its text
/// is not, which [`excess_text`] weighs.
///
/// [`MAX_EXTENTS`]: crate::idmap::MAX_EXTENTS
pub(crate) fn reflect_inside(ranges: &[IdRange]) -> Vec<IdRange> {
    ranges
        .iter()
        .map(|range| IdRange {
            inside: range.inside,
            outside: range.inside,
            count: range.count,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idmap::checks::validate_resolved;
    use crate::idmap::fixture::range;
    use crate::idmap::{MAX_EXTENTS, ResolvedMap};

    #[test]
    fn format_map_emits_one_line_per_extent() {
        let text = format_map(&[range(0, 1000, 1), range(1, 100000, 65536)]);
        assert_eq!(text, b"0 1000 1\n1 100000 65536\n");
    }

    #[test]
    fn a_reflected_map_names_the_inside_ids_on_both_sides() {
        // The nested namespace maps against the outer one's id space, so the
        // map that leaves the inside view unchanged names each extent's inside
        // ids twice. The outside column of the outer map — the host's ids — has
        // no meaning one namespace deeper.
        let outer = [range(0, 1000, 1), range(1, 100000, 65536)];
        assert_eq!(reflect_inside(&outer), [range(0, 0, 1), range(1, 1, 65536)],);
        assert_eq!(format_map(&reflect_inside(&outer)), b"0 0 1\n1 1 65536\n",);

        // The reflection preserves the extent count, so a map the kernel
        // accepts reflects to one it accepts. Checked at the ceiling, where a
        // reflection that split or merged extents would show.
        let ceiling: Vec<IdRange> = (0..MAX_EXTENTS as u32)
            .map(|i| range(i * 2, 100_000 + i * 2, 1))
            .collect();
        let reflected = reflect_inside(&ceiling);
        assert_eq!(reflected.len(), MAX_EXTENTS);
        validate_resolved(&ResolvedMap::new(reflected.clone(), reflected))
            .expect("a reflected map at the ceiling is still a valid one");
    }
}
