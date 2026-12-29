//! The in-process delegate, [`DirectMapper`], and what writing a range map
//! directly needs of the caller ([`direct_write_refusal`]).

use std::os::fd::AsFd;

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use super::text::format_map;
use super::{IdMapError, IdMapper, IdRange, IdentityMap, ResolvedMap};
use crate::number;

/// Opens `path` and writes `data` in a single `write`, as the map files
/// require: they accept the whole map in one write and nothing else. The write
/// is [`frame::write_whole`](crate::mechanism::frame::write_whole), the one the
/// post-fork stages make for the same files.
fn write_map_by_path(path: &str, which: &'static str, data: &[u8]) -> Result<(), IdMapError> {
    let map_write = |errno: Errno| IdMapError::map_write(which, errno.into());
    let fd = rustix::fs::open(path, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())
        .map_err(map_write)?;
    crate::mechanism::frame::write_whole(fd.as_fd(), data).map_err(map_write)
}

/// The in-process delegate: the caller writes the sandbox's map itself.
///
/// Writing another process's map requires `CAP_SETUID` and `CAP_SETGID`
/// over the user namespace the new one is a child of — the caller's own
/// namespace. A process running as root holds them; so does a process
/// running inside a range-mapped user namespace, over that namespace, which
/// is what lets a cage nested inside a range-mapped cage (or a rootless
/// container) establish a range map on its own.
///
/// [`resolve`](IdMapper::resolve) checks the capabilities and, where the
/// caller's own namespace has a readable map, that the requested outside ids
/// exist in it, so an unsatisfiable request fails at build time with the
/// reason. `DirectMapper` cannot serve [`IdentityMap::Subordinate`]:
/// reporting an allocation is the subordinate delegate's business.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct DirectMapper;

impl DirectMapper {
    /// Returns the direct delegate.
    pub fn new() -> DirectMapper {
        DirectMapper
    }
}

impl IdMapper for DirectMapper {
    fn resolve(&self, request: &IdentityMap) -> Result<ResolvedMap, IdMapError> {
        let (uid, gid) = match request {
            IdentityMap::Single => {
                return Err(IdMapError::unsatisfiable(
                    "the single-identity map is established in process and needs no \
                             delegate"
                        .to_string(),
                ));
            }
            IdentityMap::Subordinate => {
                return Err(IdMapError::unsatisfiable(
                    "the direct mapper cannot report a subordinate allocation".to_string(),
                ));
            }
            IdentityMap::Ranges { uid, gid } => (uid.clone(), gid.clone()),
        };

        if let Some(reason) = direct_write_refusal(&uid, effective_capabilities()) {
            return Err(IdMapError::unsatisfiable(reason));
        }

        // Where the caller's own map is readable, require the requested
        // outside ids to exist in this namespace: the kernel would refuse
        // them at apply time, and the refusal is clearer here. An unreadable
        // map skips the check and leaves the kernel as the arbiter.
        for (which, path, ranges) in [
            ("uid", "/proc/self/uid_map", &uid),
            ("gid", "/proc/self/gid_map", &gid),
        ] {
            let Some(own) = read_own_map(path) else {
                continue;
            };
            for range in ranges {
                let last = range.outside.checked_add(range.count.saturating_sub(1));
                let covered = last.is_some_and(|last| {
                    own.iter()
                        .any(|&(inside, count)| range.outside >= inside && last - inside < count)
                });
                if !covered {
                    return Err(IdMapError::unsatisfiable(format!(
                        "the {which} extent {} {} {} names outside ids that do not exist \
                             in the caller's user namespace",
                        range.inside, range.outside, range.count,
                    )));
                }
            }
        }

        Ok(ResolvedMap::new(uid, gid))
    }

    fn apply(&self, pid: u32, map: &ResolvedMap) -> Result<(), IdMapError> {
        // A privileged writer needs no setgroups denial, and none is
        // performed: a range gid map deliberately leaves `setgroups` at
        // `allow` so supplementary groups work inside.
        write_map_by_path(
            &format!("/proc/{pid}/uid_map"),
            "uid_map",
            &format_map(map.uid()),
        )?;
        write_map_by_path(
            &format!("/proc/{pid}/gid_map"),
            "gid_map",
            &format_map(map.gid()),
        )
    }
}

/// The calling thread's effective capability set, or the empty set where it
/// cannot be read.
///
/// The effective set is the one the direct tier asks about: the map files need
/// the capabilities effective, and a write does not raise them from the
/// permitted set.
pub(crate) fn effective_capabilities() -> rustix::thread::CapabilitySet {
    rustix::thread::capabilities(None)
        .map(|sets| sets.effective)
        .unwrap_or_else(|_| rustix::thread::CapabilitySet::empty())
}

/// Why a caller holding `effective` cannot write a map with these uid extents
/// directly, or `None` when it can.
///
/// The one answer to whether a caller writes a range map directly:
/// [`DirectMapper`] asks it of a request, and
/// [`range_map_blocker`](crate::host::range_map_blocker) asks it of no extent
/// at all, which leaves the capabilities every direct write needs.
///
/// The map files need `CAP_SETUID` and `CAP_SETGID` over the parent namespace.
/// Since Linux 5.12 a `uid_map` naming the parent's uid 0 among its outside ids
/// also needs `CAP_SETFCAP`: without it, a root that had shed the capability
/// could hand the new namespace file capabilities the parent honours. The rule
/// is about the outside id alone, so `0 1 1` needs no `CAP_SETFCAP` and `5 0 1`
/// does.
pub(crate) fn direct_write_refusal(
    uid: &[IdRange],
    effective: rustix::thread::CapabilitySet,
) -> Option<String> {
    use rustix::thread::CapabilitySet;

    for (capability, name) in [
        (CapabilitySet::SETUID, "CAP_SETUID"),
        (CapabilitySet::SETGID, "CAP_SETGID"),
    ] {
        if !effective.contains(capability) {
            return Some(format!(
                "writing a range map directly requires {name} over the current user \
                 namespace, which the caller does not hold",
            ));
        }
    }
    if uid.iter().any(|range| range.outside == 0) && !effective.contains(CapabilitySet::SETFCAP) {
        return Some(
            "the uid map names outside uid 0, which a direct write may map only while \
             holding CAP_SETFCAP over the current user namespace, and the caller does not"
                .to_string(),
        );
    }
    None
}

/// Reads an identity-map file into `(inside, count)` pairs, or `None` when
/// it cannot be read or parsed. The outside column is not needed: the
/// question is which ids exist in the namespace the file describes.
fn read_own_map(path: &str) -> Option<Vec<(u32, u32)>> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut ranges = Vec::new();
    for line in text.lines() {
        // A line this does not recognize is skipped, not taken as grounds to
        // abandon the file: "unreadable" is what leaves the kernel as the
        // arbiter, and one unexpected line is a different thing. Giving up here
        // would drop the check for both id spaces and turn a named extent at
        // build time into a bare EPERM at apply time.
        let mut fields = line.split_whitespace();
        let (Some(inside), Some(outside), Some(count)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (Some(inside), Some(_outside), Some(count)) = (
            number::digits::<u32>(inside),
            number::digits::<u64>(outside),
            number::digits::<u32>(count),
        ) else {
            continue;
        };
        ranges.push((inside, count));
    }
    if ranges.is_empty() {
        None
    } else {
        Some(ranges)
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::idmap::fixture::range;

    #[test]
    fn an_unparsable_map_line_is_skipped_rather_than_abandoning_the_file() {
        // The coverage check exists so that a requested outside id the caller's
        // namespace does not hold is named at build time instead of arriving as
        // a bare EPERM from the kernel at apply time. Abandoning the file on one
        // line the parser did not expect would drop that check silently — and
        // drop it for both id spaces, since the failure is per-file.
        let dir = Scratch::new("own-map");
        let path = dir.join("uid_map");
        std::fs::write(
            &path,
            b"         0       1000          1\n\
              this line is not a map entry\n\
              1 100000 65536\n",
        )
        .unwrap();
        assert_eq!(
            read_own_map(path.to_str().unwrap()),
            Some(vec![(0, 1), (1, 65536)]),
            "the entries around an unparsable line must survive it"
        );

        // A file with nothing parsable in it is still "no map to check
        // against", which leaves the kernel as the arbiter.
        std::fs::write(&path, b"not a map at all\n").unwrap();
        assert_eq!(read_own_map(path.to_str().unwrap()), None);
        // As is a file that cannot be read.
        assert_eq!(read_own_map("/proc/self/no-such-map"), None);
    }

    #[test]
    fn the_direct_mapper_refuses_single_and_subordinate() {
        let mapper = DirectMapper::new();
        assert!(matches!(
            mapper.resolve(&IdentityMap::Single),
            Err(IdMapError::Unsatisfiable { .. })
        ));
        assert!(matches!(
            mapper.resolve(&IdentityMap::Subordinate),
            Err(IdMapError::Unsatisfiable { .. })
        ));
    }

    #[test]
    fn a_direct_write_naming_outside_uid_0_needs_cap_setfcap() {
        use rustix::thread::CapabilitySet;

        // The kernel's rule, measured: `0 0 1` and `5 0 1` are refused to a
        // writer without CAP_SETFCAP, and `0 1 1` is written.
        let setid = CapabilitySet::SETUID | CapabilitySet::SETGID;
        let names_root = [range(0, 0, 1)];
        let names_root_elsewhere = [range(0, 1, 1), range(5, 0, 1)];
        let spares_root = [range(0, 1, 1), range(1, 100_000, 65_536)];
        for uid in [&names_root[..], &names_root_elsewhere[..]] {
            let reason = direct_write_refusal(uid, setid).expect("refused without CAP_SETFCAP");
            assert!(reason.contains("CAP_SETFCAP"), "{reason}");
            assert_eq!(
                direct_write_refusal(uid, setid | CapabilitySet::SETFCAP),
                None
            );
        }
        assert_eq!(direct_write_refusal(&spares_root, setid), None);
        // The id-setting capabilities come first, whatever the map.
        let reason = direct_write_refusal(&spares_root, CapabilitySet::SETGID).unwrap();
        assert!(reason.contains("CAP_SETUID"), "{reason}");
    }
}
