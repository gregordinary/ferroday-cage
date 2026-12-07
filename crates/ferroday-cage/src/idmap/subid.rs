//! The subordinate-id delegate: `newuidmap` and `newgidmap`.

use std::process::Command;

use super::{IdMapError, IdMapper, IdRange, IdentityMap, ResolvedMap};

/// The delegated mapper: establishes range maps through the shadow
/// suite's privileged `newuidmap` and `newgidmap` helpers.
///
/// The helpers apply the subordinate-id allocation an administrator
/// granted the calling user in `/etc/subuid` and `/etc/subgid` (or a
/// site's NSS `subid` source). They are the standard mechanism every
/// rootless container runtime uses, and the only route to a range map
/// for an unprivileged caller on an ordinary host. This is the one
/// delegate that executes an external binary, which is why it lives
/// behind the `subid` feature.
///
/// [`resolve`](IdMapper::resolve) first refuses a host on which the helpers
/// cannot work at all: a caller under `no_new_privs`, a helper missing from
/// `PATH` or holding no privilege, or a subordinate file that is a symbolic
/// link. It asks the same question
/// [`host::range_map_blocker`](crate::host::range_map_blocker) asks, through
/// the same check, so the build refuses exactly the hosts the probe names.
/// It then determines the caller's allocation with the NSS-aware
/// `getsubids` query where available, falling back to reading `/etc/subuid`
/// and `/etc/subgid` only on hosts whose `nsswitch.conf` names no other
/// `subid` source — the same rule the helpers themselves follow, so the
/// fallback can never invent an allocation an NSS module would deny.
/// [`apply`](IdMapper::apply) executes the helpers against the gated
/// sandbox process.
///
/// *Which* helpers is decided by the ambient `PATH`, which is worth knowing
/// for a consumer running this from a daemon with an inherited environment.
/// They are looked up by name among the absolute `PATH` entries — a relative
/// entry is skipped rather than resolved against the process's working
/// directory — and the resolved absolute path is what executes. `resolve`
/// judges a helper's privilege through the same lookup, so the binary it
/// judged is the one `apply` runs; a `PATH` that changes between the build
/// and the launch is the caller's to keep still. The two auxiliary tools
/// `resolve` consults — `id` for the caller's user name, and `getsubids`
/// for the allocation itself — are resolved by the same rule.
///
/// [`host::range_map_blocker`](crate::host::range_map_blocker) explains
/// a host on which this delegate cannot work.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct SubidMapper;

impl SubidMapper {
    /// Returns the subordinate-id delegate.
    pub fn new() -> SubidMapper {
        SubidMapper
    }
}

impl IdMapper for SubidMapper {
    fn resolve(&self, request: &IdentityMap) -> Result<ResolvedMap, IdMapError> {
        // A condition that stops the helpers themselves fails every map
        // they are asked to write, so it is a refusal here rather than an
        // `EPERM` or a missing binary at the launch.
        if !matches!(request, IdentityMap::Single)
            && let Some(blocker) = crate::host::helper_blocker()
        {
            return Err(IdMapError::unsatisfiable(blocker.to_string()));
        }
        match request {
            IdentityMap::Single => Err(IdMapError::unsatisfiable(
                "the single-identity map is established in process and needs no \
                             delegate"
                    .to_string(),
            )),
            IdentityMap::Subordinate => {
                let euid = rustix::process::geteuid().as_raw();
                let egid = rustix::process::getegid().as_raw();
                let uid_alloc = subordinate_ranges(Kind::Uid)?;
                let gid_alloc = subordinate_ranges(Kind::Gid)?;
                Ok(ResolvedMap::new(
                    compose_subordinate(euid, &uid_alloc),
                    compose_subordinate(egid, &gid_alloc),
                ))
            }
            IdentityMap::Ranges { uid, gid } => {
                // The helpers accept an outside range only when the
                // caller's allocation (or the caller's own single id)
                // covers it; check here so the refusal happens at build
                // time with the offending extent named.
                let euid = rustix::process::geteuid().as_raw();
                let egid = rustix::process::getegid().as_raw();
                for (which, own, ranges, alloc) in [
                    ("uid", euid, uid, subordinate_ranges(Kind::Uid)?),
                    ("gid", egid, gid, subordinate_ranges(Kind::Gid)?),
                ] {
                    for range in ranges {
                        let is_own = range.count == 1 && range.outside == own;
                        if !is_own && !maps_outside_range(&alloc, range) {
                            return Err(IdMapError::unsatisfiable(format!(
                                "the {which} extent {} {} {} is outside the caller's \
                                         subordinate allocation",
                                range.inside, range.outside, range.count,
                            )));
                        }
                    }
                }
                Ok(ResolvedMap::new(uid.clone(), gid.clone()))
            }
        }
    }

    fn apply(&self, pid: u32, map: &ResolvedMap) -> Result<(), IdMapError> {
        run_helper("newuidmap", pid, map.uid())?;
        run_helper("newgidmap", pid, map.gid())
    }
}

/// Executes one helper with the extent triples for one map file.
///
/// The helper is resolved to an absolute path first, by the same lookup
/// [`host::helper_blocker`](crate::host::helper_blocker) uses to judge its
/// privilege at `resolve`, rather than handed to `Command` as a bare name
/// for it to resolve again on its own terms. The two would otherwise be free
/// to differ — `Command` searches every `PATH` entry, this lookup only the
/// absolute ones — and the build's verdict would describe a binary that is
/// not the one that runs.
fn run_helper(helper: &'static str, pid: u32, ranges: &[IdRange]) -> Result<(), IdMapError> {
    let resolved = crate::host::find_on_path(helper)
        .ok_or_else(|| IdMapError::helper_spawn(helper, Some(rustix::io::Errno::NOENT.into())))?;
    let mut command = Command::new(resolved);
    command.arg(pid.to_string());
    for range in ranges {
        command
            .arg(range.inside.to_string())
            .arg(range.outside.to_string())
            .arg(range.count.to_string());
    }
    let output = command.output().map_err(|err| {
        // A spawn failure with no OS error behind it is reported as
        // having none, rather than as errno zero.
        let carried = err.raw_os_error().is_some().then_some(err);
        IdMapError::helper_spawn(helper, carried)
    })?;
    if output.status.success() {
        Ok(())
    } else {
        Err(IdMapError::helper_failed(
            helper,
            String::from_utf8_lossy(&output.stderr).trim(),
        ))
    }
}

/// Which id space an allocation query concerns.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Uid,
    Gid,
}

impl Kind {
    fn noun(self) -> &'static str {
        match self {
            Kind::Uid => "uid",
            Kind::Gid => "gid",
        }
    }

    fn file(self) -> &'static str {
        match self {
            Kind::Uid => "/etc/subuid",
            Kind::Gid => "/etc/subgid",
        }
    }
}

/// The caller's subordinate allocation for one id space, as `(start,
/// count)` pairs in the order granted.
///
/// The query prefers `getsubids`, which consults the same NSS `subid`
/// sources the helpers do. When `getsubids` is absent, the subordinate
/// files are read directly only if `nsswitch.conf` names no `subid`
/// module beyond `files` — on any other host the files are not the
/// authority and reading them could silently miss (or invent) an
/// allocation, so the query fails naming the missing tool instead.
pub(crate) fn subordinate_ranges(kind: Kind) -> Result<Vec<(u32, u32)>, IdMapError> {
    allocation(kind).map_err(|unusable| IdMapError::unsatisfiable(unusable.to_string(kind)))
}

/// Why the caller's subordinate allocation cannot be used.
///
/// The two are different diagnoses with different remedies, and the host
/// probe reports whichever applies rather than collapsing both into "no
/// allocation": on a host whose `nsswitch.conf` sources subordinate ids
/// from a directory service, the user may well have an allocation, and
/// adding `/etc/subuid` entries would not help because the files are not
/// the authority there.
pub(crate) enum AllocationUnusable {
    /// The query answered, and the answer is that there is no allocation.
    Empty,
    /// The query could not answer at all; the reason names what to do.
    Unknown(String),
}

impl AllocationUnusable {
    /// The reason as a message, `kind` naming the id space.
    pub(crate) fn to_string(&self, kind: Kind) -> String {
        match self {
            AllocationUnusable::Empty => format!(
                "the calling user has no subordinate {} allocation; grant one with \
                     usermod --add-sub{}s or an entry in {}",
                kind.noun(),
                kind.noun(),
                kind.file(),
            ),
            AllocationUnusable::Unknown(reason) => reason.clone(),
        }
    }
}

/// The caller's allocation for one id space, or why it could not be had.
pub(crate) fn allocation(kind: Kind) -> Result<Vec<(u32, u32)>, AllocationUnusable> {
    // The helpers honour a subordinate entry under the user name and one
    // under the literal uid string alike, so the allocation is the entries
    // of both keys. The name lookup is delegated to `id`, whose NSS-aware
    // resolution covers directory-service users that /etc/passwd does not
    // list.
    //
    // Resolved through `find_on_path` rather than by bare name, for the
    // reason that lookup exists: `Command`'s own search is `execvp`'s, which
    // honours a relative or empty `PATH` entry and so would run whatever
    // binary of that name the process's working directory happens to hold.
    let mut keys: Vec<String> = Vec::new();
    if let Some(id) = crate::host::find_on_path("id")
        && let Ok(output) = Command::new(id).arg("-un").output()
        && output.status.success()
        && let Ok(name) = String::from_utf8(output.stdout)
    {
        let name = name.trim().to_string();
        if !name.is_empty() {
            keys.push(name);
        }
    }
    keys.push(rustix::process::geteuid().as_raw().to_string());

    match query_getsubids(kind, &keys) {
        Ok(ranges) => return finish(ranges),
        Err(GetsubidsUnusable::Absent) => {}
        Err(GetsubidsUnusable::Failed(detail)) => {
            return Err(AllocationUnusable::Unknown(format!(
                "getsubids could not report the allocation: {detail}"
            )));
        }
    }

    if let Some(modules) = non_files_subid_modules() {
        return Err(AllocationUnusable::Unknown(format!(
            "nsswitch.conf sources subordinate ids from `{modules}` and getsubids is \
                     not installed, so the allocation cannot be determined; install getsubids \
                     (shadow 4.10 or later)",
        )));
    }

    finish(parse_subid_file(kind.file(), &keys))
}

/// Wraps an allocation query result, turning an empty allocation into
/// the typed refusal.
fn finish(ranges: Vec<(u32, u32)>) -> Result<Vec<(u32, u32)>, AllocationUnusable> {
    if ranges.is_empty() {
        Err(AllocationUnusable::Empty)
    } else {
        Ok(ranges)
    }
}

/// Why a `getsubids` query produced no answer.
enum GetsubidsUnusable {
    /// The tool is not installed; the files may still be authoritative.
    Absent,
    /// The tool exists but failed; its answer is not safely replaceable
    /// by a file read.
    Failed(String),
}

/// Queries `getsubids` for each key, collecting the ranges every one
/// answers with, in the order of the keys.
///
/// Output lines have the shape `index: owner start count`. A `getsubids`
/// asked for a user name lists the entries under that user's uid as well,
/// and asking for the uid then lists them again; the duplicate is harmless,
/// since composing the map skips ids an earlier entry already granted.
///
/// The tool is resolved through
/// [`find_on_path`](crate::host::find_on_path), the same lookup the helpers
/// themselves go through, so only absolute `PATH` entries are searched: what
/// this query answers decides what allocation the delegate believes the
/// caller has, and it is not a question to put to a binary found in whatever
/// directory the process happens to be in. A lookup that finds nothing is
/// the tool being absent, which is the case the files may still answer.
fn query_getsubids(kind: Kind, keys: &[String]) -> Result<Vec<(u32, u32)>, GetsubidsUnusable> {
    let Some(getsubids) = crate::host::find_on_path("getsubids") else {
        return Err(GetsubidsUnusable::Absent);
    };
    let mut ranges = Vec::new();
    for key in keys {
        let mut command = Command::new(&getsubids);
        if kind == Kind::Gid {
            command.arg("-g");
        }
        let output = command.arg(key).output().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                GetsubidsUnusable::Absent
            } else {
                GetsubidsUnusable::Failed(err.to_string())
            }
        })?;
        // A key with no allocation makes getsubids exit non-zero; that
        // is an empty answer for this key, not a failure of the tool.
        if !output.status.success() {
            continue;
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut fields = line.split_whitespace();
            let (_index, _owner) = (fields.next(), fields.next());
            ranges.extend(entry(fields.next(), fields.next()));
        }
    }
    Ok(ranges)
}

/// The `subid` modules `nsswitch.conf` names beyond `files`, joined, or
/// `None` when the files are the authority (no `subid` line, or a line
/// naming only `files`).
fn non_files_subid_modules() -> Option<String> {
    let text = std::fs::read_to_string("/etc/nsswitch.conf").ok()?;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((database, modules)) = line.split_once(':') else {
            continue;
        };
        if database.trim() != "subid" {
            continue;
        }
        let foreign: Vec<&str> = modules
            .split_whitespace()
            .filter(|module| *module != "files")
            .collect();
        if foreign.is_empty() {
            return None;
        }
        return Some(foreign.join(" "));
    }
    None
}

/// Reads a subordinate file directly, collecting the ranges of every
/// entry whose owner field matches one of the keys, in file order.
///
/// Every key counts, as it does for the helpers: `newuidmap` accepts an
/// extent inside an entry under the caller's user name or under the
/// caller's uid, and one spanning adjoining entries of either. A block
/// granted under both is collected twice, which composing the map
/// absorbs. shadow also honours an entry under another user name that
/// resolves to the same uid; that one is not collected, since telling it
/// apart would take a lookup of every owner in the file, and missing it
/// only refuses at build a map the helpers would have written.
///
/// Only reached when the files are the host's authority; see
/// [`subordinate_ranges`].
fn parse_subid_file(path: &str, keys: &[String]) -> Vec<(u32, u32)> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut ranges = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split(':');
        let Some(owner) = fields.next() else { continue };
        if !keys.iter().any(|key| key == owner) {
            continue;
        }
        ranges.extend(entry(fields.next(), fields.next()));
    }
    ranges
}

/// The last id an identity map can name. The kernel refuses an extent that
/// reaches `(u32)-1` on either side, the id it keeps for none, and
/// [`validate_resolved`](super::checks::validate_resolved) refuses one as it
/// does.
const LAST_ID: u32 = u32::MAX - 1;

/// An allocation entry, `count` ids from `start`, or `None` where the fields
/// spell no entry, or one that begins past the last id.
///
/// shadow keeps both numbers wider than an id, so an entry may run far past the
/// last one. It grants the ids up to there, and its count is cut to what an id
/// space holds at most; [`span`] cuts the entry at its end.
fn entry(start: Option<&str>, count: Option<&str>) -> Option<(u32, u32)> {
    let start: u32 = start?.parse().ok()?;
    let count: u64 = count?.parse().ok()?;
    Some((start, u32::try_from(count).unwrap_or(u32::MAX)))
}

/// The ids `start` onward, `count` of them, as an inclusive span cut at
/// [`LAST_ID`], or `None` where that leaves none.
///
/// Inclusive, so a span that ends at the last id needs no id past it.
fn span(start: u32, count: u32) -> Option<(u32, u32)> {
    let last = start.saturating_add(count.checked_sub(1)?).min(LAST_ID);
    (start <= last).then_some((start, last))
}

/// Why the caller's subordinate allocation cannot be used, for the host
/// probe, or `None` when both id spaces answer with one.
///
/// The reason is carried rather than reduced to "no allocation": the probe
/// reports conditions, and the condition it reports has to be the one whose
/// remedy is right. See [`AllocationUnusable`].
pub(crate) fn probe_allocation() -> Option<(Kind, AllocationUnusable)> {
    for kind in [Kind::Uid, Kind::Gid] {
        if let Err(unusable) = allocation(kind) {
            return Some((kind, unusable));
        }
    }
    None
}

/// Composes the subordinate map: the caller's own id as inside id 0,
/// then inside ids from 1 onward covering each allocated range in order.
///
/// An outside id is mapped once. The part of an entry an earlier extent
/// already maps is skipped, so a block granted under both the user name
/// and the uid, or entries an administrator let overlap, compose to the
/// ids they grant between them rather than to a map the kernel refuses
/// for its overlap.
fn compose_subordinate(own: u32, allocation: &[(u32, u32)]) -> Vec<IdRange> {
    let mut ranges = vec![IdRange {
        inside: 0,
        outside: own,
        count: 1,
    }];
    let mut inside = 1u32;
    // A zero-count entry contributes nothing but is a legal line in a
    // subordinate file; it has no unmapped part, so it is passed over and
    // the entries after it are kept, which stopping would silently drop.
    'entries: for &(start, count) in allocation {
        for (start, count) in unmapped_parts(&ranges, start, count) {
            // An allocation vast enough to exhaust the 32-bit inside space
            // is truncated at the boundary; ids beyond it are
            // unaddressable, and nothing after this entry can be addressed
            // either.
            let count = count.min(u32::MAX - inside);
            if count == 0 {
                break 'entries;
            }
            // A map file carries at most MAX_EXTENTS lines, and an
            // administrator is free to grant more separate ranges than
            // that. Truncating keeps a legal host configuration working
            // with a smaller map, where emitting them all would fail the
            // build with a message blaming the delegate for the host's
            // allocation.
            if ranges.len() == super::MAX_EXTENTS {
                break 'entries;
            }
            ranges.push(IdRange {
                inside,
                outside: start,
                count,
            });
            inside += count;
        }
    }
    ranges
}

/// The parts of the outside ids `start` onward, `count` of them, that no
/// extent in `mapped` maps yet, as `(start, count)` pairs in ascending
/// order.
///
/// An entry running past the last id is cut at it, as [`span`] cuts one.
fn unmapped_parts(mapped: &[IdRange], start: u32, count: u32) -> Vec<(u32, u32)> {
    let mut parts = Vec::from_iter(span(start, count));
    for extent in mapped {
        let Some((taken_first, taken_last)) = span(extent.outside, extent.count) else {
            continue;
        };
        parts = parts
            .into_iter()
            .flat_map(|(first, last)| {
                if taken_last < first || taken_first > last {
                    return vec![(first, last)];
                }
                // The subtractions cannot wrap: each runs only where the
                // taken span starts after `first` or ends before `last`.
                let mut kept = Vec::with_capacity(2);
                if first < taken_first {
                    kept.push((first, taken_first - 1));
                }
                if taken_last < last {
                    kept.push((taken_last + 1, last));
                }
                kept
            })
            .collect();
    }
    // A part ends at `LAST_ID` at the latest, so the count fits.
    parts
        .into_iter()
        .map(|(first, last)| (first, last - first + 1))
        .collect()
}

/// Whether the allocation covers the extent's whole outside range.
///
/// Adjoining entries count as one span, which is what shadow's own `have_range`
/// does: a caller granted `100000:65536` and `165536:65536` may legally ask for
/// a single extent across both, and refusing it would reject a map the delegate
/// would have applied. (The kernel's own requirement, which [`DirectMapper`]
/// checks against the parent's map, is different and genuinely per-extent.)
///
/// [`DirectMapper`]: crate::idmap::DirectMapper
fn maps_outside_range(allocation: &[(u32, u32)], range: &IdRange) -> bool {
    let Some(last) = range.outside.checked_add(range.count.saturating_sub(1)) else {
        return false;
    };
    coalesce(allocation)
        .into_iter()
        .any(|(start, end)| range.outside >= start && last <= end)
}

/// The allocation as inclusive `(start, end)` spans, with adjoining and
/// overlapping entries merged.
fn coalesce(allocation: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut spans: Vec<(u32, u32)> = allocation
        .iter()
        .filter_map(|&(start, count)| span(start, count))
        .collect();
    spans.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            // `start - 1` is safe: a span starting at 0 sorts first and cannot
            // follow another.
            Some(last) if start <= last.1 || start - 1 == last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ConfigError;
    use crate::idmap::fixture::range;
    use crate::idmap::{effective_capabilities, no_new_privs};
    use crate::scratch::Scratch;

    #[test]
    fn a_subordinate_map_is_root_then_the_allocation() {
        let map = compose_subordinate(1000, &[(100000, 65536), (300000, 1000)]);
        assert_eq!(
            map,
            [
                IdRange {
                    inside: 0,
                    outside: 1000,
                    count: 1
                },
                IdRange {
                    inside: 1,
                    outside: 100000,
                    count: 65536
                },
                IdRange {
                    inside: 65537,
                    outside: 300000,
                    count: 1000
                },
            ]
        );
    }

    #[test]
    fn an_allocation_beyond_the_extent_ceiling_is_truncated_to_it() {
        // A user granted more separate subordinate ranges than a map file
        // can carry is unusual but entirely legal. Emitting them all would
        // fail `validate_resolved` with a message blaming the bundled
        // delegate for the host's allocation; truncating keeps the
        // configuration working with a smaller map, as the u32-exhaustion
        // case above it already does.
        let allocation: Vec<(u32, u32)> = (0..super::super::MAX_EXTENTS + 20)
            .map(|i| (100_000 + (i as u32) * 10, 5))
            .collect();
        let map = compose_subordinate(1000, &allocation);
        assert_eq!(map.len(), super::super::MAX_EXTENTS);
        // Still a map the kernel accepts, with the caller's own id at
        // inside id 0 where every map this library builds has it.
        let resolved = ResolvedMap::new(map.clone(), map);
        crate::idmap::checks::validate_resolved(&resolved)
            .expect("a truncated map is still a valid one");
    }

    /// `newuidmap` honours an entry under the caller's name and one under
    /// the caller's uid alike, so the allocation is every entry of either,
    /// in file order, and an entry of another owner is no part of it.
    #[test]
    fn every_entry_under_the_name_or_the_uid_is_the_allocation() {
        let dir = crate::scratch::Scratch::new("subid-owners");
        let path = dir.join("subuid");
        std::fs::write(
            &path,
            "alice:100000:65536\n\
                 bob:165536:65536\n\
                 # a comment\n\
                 1000:231072:65536\n\
                 alice:300000:1000\n",
        )
        .unwrap();
        let keys = ["alice".to_string(), "1000".to_string()];
        assert_eq!(
            parse_subid_file(path.to_str().unwrap(), &keys),
            [(100000, 65536), (231072, 65536), (300000, 1000)],
        );
    }

    /// A block granted under both the name and the uid is one grant, and
    /// entries that overlap compose to the ids they grant between them: a
    /// map naming an outside id twice is one the kernel refuses.
    #[test]
    fn an_outside_id_granted_twice_is_mapped_once() {
        let duplicated = compose_subordinate(1000, &[(100000, 65536), (100000, 65536)]);
        assert_eq!(
            duplicated,
            [
                IdRange {
                    inside: 0,
                    outside: 1000,
                    count: 1
                },
                IdRange {
                    inside: 1,
                    outside: 100000,
                    count: 65536
                },
            ]
        );

        // An entry straddling an earlier one keeps the parts on either
        // side of it, in order, and the caller's own id is not mapped a
        // second time either.
        let straddling = compose_subordinate(1000, &[(200, 100), (100, 400), (900, 200)]);
        assert_eq!(
            straddling,
            [
                IdRange {
                    inside: 0,
                    outside: 1000,
                    count: 1
                },
                IdRange {
                    inside: 1,
                    outside: 200,
                    count: 100
                },
                IdRange {
                    inside: 101,
                    outside: 100,
                    count: 100
                },
                IdRange {
                    inside: 201,
                    outside: 300,
                    count: 200
                },
                IdRange {
                    inside: 401,
                    outside: 900,
                    count: 100
                },
                IdRange {
                    inside: 501,
                    outside: 1001,
                    count: 99
                },
            ]
        );
        for map in [duplicated, straddling] {
            crate::idmap::checks::validate_resolved(&ResolvedMap::new(map.clone(), map))
                .expect("a composed map never overlaps itself");
        }
    }

    #[test]
    fn a_zero_count_allocation_entry_does_not_truncate_the_map() {
        // `user:100000:0` parses fine and grants nothing. Stopping there
        // would silently drop every range after it, leaving a map far
        // smaller than the host allocated and a sandbox unable to reach
        // ids it was granted.
        let map = compose_subordinate(1000, &[(100000, 0), (300000, 1000)]);
        assert_eq!(
            map,
            [
                IdRange {
                    inside: 0,
                    outside: 1000,
                    count: 1
                },
                IdRange {
                    inside: 1,
                    outside: 300000,
                    count: 1000
                },
            ]
        );
    }

    /// The id past the last one is `(u32)-1`, which no map can name, so an
    /// allocation that reaches it composes to a map that stops short of it
    /// rather than to one the build refuses as the delegate's defect.
    #[test]
    fn an_allocation_reaching_the_top_of_the_id_space_stops_at_the_last_usable_id() {
        let top = u32::MAX - 0xffff;
        for (allocation, extents) in [
            (vec![(top, 65_536)], vec![range(1, top, 65_535)]),
            // One that overflows, past the same end.
            (vec![(top, u32::MAX)], vec![range(1, top, 65_535)]),
            // One that ends there already.
            (vec![(top, 65_535)], vec![range(1, top, 65_535)]),
            (vec![(u32::MAX - 1, 1)], vec![range(1, u32::MAX - 1, 1)]),
            // One whose only id is no id, beside one that has some.
            (
                vec![(u32::MAX, 1), (300_000, 10)],
                vec![range(1, 300_000, 10)],
            ),
            // One granted twice, the second reaching past the first.
            (
                vec![(top, 10), (top, 65_536)],
                vec![range(1, top, 10), range(11, top + 10, 65_525)],
            ),
        ] {
            let map = compose_subordinate(1000, &allocation);
            assert_eq!(map[1..], extents, "{allocation:?}");
            crate::idmap::checks::validate_resolved(&ResolvedMap::new(map.clone(), map))
                .expect("the kernel takes the map");
        }
        // What an explicit range is held to is cut at the same id.
        assert_eq!(
            coalesce(&[(top, 65_536), (u32::MAX, 5)]),
            [(top, u32::MAX - 1)]
        );
    }

    /// shadow reads an entry's numbers wider than an id, and reads no further
    /// than the third field of a line.
    #[test]
    fn an_entry_is_read_as_shadow_reads_it() {
        let dir = Scratch::new("subid-entries");
        let path = dir.join("subuid");
        std::fs::write(
            &path,
            "alice:100000:8589934592\n\
             alice:8589934592:65536\n\
             alice:300000:10:more\n\
             alice:400000\n\
             alice:500000:\n",
        )
        .unwrap();
        assert_eq!(
            parse_subid_file(path.to_str().unwrap(), &["alice".to_string()]),
            [(100_000, u32::MAX), (300_000, 10)],
        );
    }

    #[test]
    fn an_extent_is_checked_against_the_whole_allocation() {
        // The containment check behind the `Ranges` refusal. An extent inside
        // one entry passes; one running past every entry does not.
        let allocation = [(100_000, 65_536), (300_000, 1_000)];
        assert!(maps_outside_range(&allocation, &range(1, 100_000, 65_536)));
        assert!(maps_outside_range(&allocation, &range(1, 165_535, 1)));
        assert!(!maps_outside_range(&allocation, &range(1, 165_536, 1)));
        assert!(!maps_outside_range(&allocation, &range(1, 99_999, 2)));
        assert!(!maps_outside_range(&allocation, &range(1, 300_000, 1_001)));
        // An extent spanning adjoining entries is legal — shadow's own
        // `have_range` accepts it — so refusing it would reject a map the
        // delegate would have applied.
        let adjoining = [(100_000, 65_536), (165_536, 65_536)];
        assert!(maps_outside_range(&adjoining, &range(1, 100_000, 131_072)));
        // A gap of one id is still a gap.
        let gapped = [(100_000, 65_536), (165_537, 65_536)];
        assert!(!maps_outside_range(&gapped, &range(1, 100_000, 131_072)));
        // An empty allocation covers nothing, and a zero-count entry is empty.
        assert!(!maps_outside_range(&[], &range(1, 100_000, 1)));
        assert!(!maps_outside_range(&[(100_000, 0)], &range(1, 100_000, 1)));
    }

    #[test]
    fn no_new_privs_defeats_the_subordinate_delegate_and_the_probe_says_so() {
        // The flag is a property of the thread, and setting it cannot be undone,
        // so it is set on a thread of the test's own that ends with the test.
        std::thread::spawn(|| {
            rustix::thread::set_no_new_privs(true).expect("no_new_privs can be set");
            let err = SubidMapper::new()
                .resolve(&IdentityMap::Subordinate)
                .unwrap_err();
            assert!(err.to_string().contains("no_new_privs"), "{err}");
            // A caller holding CAP_SETUID and CAP_SETGID writes maps directly,
            // and the flag is no obstacle to that; this test process holds
            // neither unless it runs as root.
            if !effective_capabilities().contains(rustix::thread::CapabilitySet::SETUID) {
                assert_eq!(
                    crate::host::range_map_blocker(),
                    Some(crate::host::RangeMapBlocker::NoNewPrivileges),
                );
            }
        })
        .join()
        .expect("the no_new_privs thread asserts");
    }

    /// Marks the child run of the helper test below, carrying the text the
    /// refusal must name.
    const HELPER_REFUSAL: &str = "FERRODAY_CAGE_TEST_HELPER_REFUSAL";

    /// A host whose shadow helpers cannot work refuses a range map at build and
    /// at a provisioner's preflight, naming the condition the probe names,
    /// rather than passing both and failing at the launch.
    ///
    /// `PATH` decides which helpers there are, and it is the process's own, so
    /// each case runs in a child process of this test binary with a `PATH` of
    /// the case's making.
    #[test]
    fn helpers_that_cannot_work_refuse_the_build_and_the_preflight() {
        if let Some(expected) = std::env::var_os(HELPER_REFUSAL) {
            let expected = expected.to_str().expect("the expectation is text");
            let blocker = crate::host::helper_blocker().expect("the helpers cannot work here");
            assert!(blocker.to_string().contains(expected), "{blocker}");
            if !effective_capabilities().contains(rustix::thread::CapabilitySet::SETUID) {
                assert_eq!(crate::host::range_map_blocker(), Some(blocker.clone()));
            }

            let ranges = IdentityMap::ranges(
                vec![range(0, rustix::process::geteuid().as_raw(), 1)],
                vec![range(0, rustix::process::getegid().as_raw(), 1)],
            );
            for request in [IdentityMap::Subordinate, ranges] {
                let refusal = SubidMapper::new()
                    .resolve(&request)
                    .expect_err("the delegate refuses what its helpers cannot write");
                assert_eq!(refusal.to_string(), blocker.to_string());
            }

            let err = crate::Cage::builder()
                .rootfs("/tmp")
                .command("/bin/true")
                .identity_map(IdentityMap::Subordinate)
                .build()
                .expect_err("the build refuses the map");
            assert!(
                matches!(
                    &err,
                    crate::Error::Config(ConfigError::IdentityMapUnavailable { reason, .. })
                        if reason.contains(expected)
                ),
                "{err}",
            );
            // What the Debian and Alpine provisioners ask before they download.
            #[cfg(any(feature = "debian", feature = "alpine"))]
            {
                let refusal = crate::idmap::establishable(&IdentityMap::Subordinate, None)
                    .expect_err("the preflight refuses the map");
                assert!(refusal.to_string().contains(expected), "{refusal}");
            }
            return;
        }

        // The flag stops every helper first, so neither case below is
        // reachable under it; the test above holds that case.
        if no_new_privs() {
            return;
        }
        let run = |path: &std::path::Path, expected: &str| {
            let output = ferroday_cage_testkit::process::run_bounded(
                ferroday_cage_testkit::process::rerun(
                    "idmap::subid::tests::helpers_that_cannot_work_refuse_the_build_and_the_preflight",
                )
                .env("PATH", path)
                .env(HELPER_REFUSAL, expected),
                std::time::Duration::from_secs(60),
            );
            assert!(
                output.status.success(),
                "the child refused otherwise:\n{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
        };

        // No helper on `PATH` at all.
        let missing = Scratch::new("helpers-missing");
        run(&missing, "newuidmap was not found on PATH");

        // Helpers that are present but hold no privilege, beside the real tools
        // the allocation query uses: the allocation answers as it does on this
        // host, so the helpers are all that can refuse.
        let stripped = Scratch::new("helpers-stripped");
        for helper in ["newuidmap", "newgidmap"] {
            let path = stripped.join(helper);
            std::fs::write(&path, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755))
                .unwrap();
        }
        for tool in ["id", "getsubids"] {
            if let Some(real) = crate::host::find_on_path(tool) {
                std::os::unix::fs::symlink(real, stripped.join(tool)).unwrap();
            }
        }
        run(
            &stripped,
            "is neither setuid-root nor granted a file capability",
        );
    }
}
