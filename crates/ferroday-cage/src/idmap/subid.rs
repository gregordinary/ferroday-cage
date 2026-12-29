//! The subordinate-id delegate: `newuidmap` and `newgidmap`.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::{IdMapError, IdMapper, IdRange, IdentityMap, ResolvedMap};
use crate::host::ShadowHelpers;
use crate::mechanism::{ToolOutput, run_tool};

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
/// directory. `resolve` judges a helper's privilege at the path the lookup
/// finds, and `apply` runs the helper at that path, so a `PATH` that changes
/// between the build and the launch runs nothing `resolve` did not judge. A
/// clone shares what `resolve` found, and an `apply` with no `resolve` before
/// it looks and judges for itself. The two auxiliary tools `resolve` consults —
/// `id` for the caller's user name, and `getsubids` for the allocation itself —
/// are looked up by the same rule.
///
/// Each of the four runs with nothing of the caller's environment but `PATH`,
/// in the `C` locale.
///
/// [`host::range_map_blocker`](crate::host::range_map_blocker) explains
/// a host on which this delegate cannot work.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct SubidMapper {
    /// The helpers the latest [`resolve`](IdMapper::resolve) judged, which
    /// [`apply`](IdMapper::apply) runs.
    helpers: Arc<Mutex<Option<ShadowHelpers>>>,
}

impl SubidMapper {
    /// Returns the subordinate-id delegate.
    pub fn new() -> SubidMapper {
        SubidMapper::default()
    }

    /// Finds and judges the helpers, and keeps them for
    /// [`apply`](IdMapper::apply).
    fn judge_helpers(&self) -> Result<ShadowHelpers, IdMapError> {
        let helpers = crate::host::shadow_helpers()
            .map_err(|blocker| IdMapError::unsatisfiable(blocker.to_string()))?;
        *self.held() = Some(helpers.clone());
        Ok(helpers)
    }

    /// The helpers kept. A thread that panicked holding them left them whole,
    /// since they are only ever replaced.
    fn held(&self) -> std::sync::MutexGuard<'_, Option<ShadowHelpers>> {
        self.helpers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl IdMapper for SubidMapper {
    fn resolve(&self, request: &IdentityMap) -> Result<ResolvedMap, IdMapError> {
        // A condition that stops the helpers themselves fails every map
        // they are asked to write, so it is a refusal here rather than an
        // `EPERM` or a missing binary at the launch.
        if !matches!(request, IdentityMap::Single) {
            self.judge_helpers()?;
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
                let caller = Caller::ask();
                let uid_alloc = caller.subordinate_ranges(Kind::Uid)?;
                let gid_alloc = caller.subordinate_ranges(Kind::Gid)?;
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
                let caller = std::cell::OnceCell::new();
                let allocated = |kind| caller.get_or_init(Caller::ask).subordinate_ranges(kind);
                check_allocated(Kind::Uid, euid, uid, allocated)?;
                check_allocated(Kind::Gid, egid, gid, allocated)?;
                Ok(ResolvedMap::new(uid.clone(), gid.clone()))
            }
        }
    }

    fn apply(&self, pid: u32, map: &ResolvedMap) -> Result<(), IdMapError> {
        let held = self.held().clone();
        let helpers = match held {
            Some(helpers) => helpers,
            None => self.judge_helpers()?,
        };
        run_helper("newuidmap", &helpers.newuidmap, pid, map.uid())?;
        run_helper("newgidmap", &helpers.newgidmap, pid, map.gid())
    }
}

/// Refuses the first extent of `ranges` whose outside ids the caller may not
/// map: neither its own id `own` alone, nor within what `allocated` answers it
/// was granted.
///
/// The allocation is asked for only where an extent needs one. The helpers map
/// the caller's own id without an allocation, so a map of that id alone is
/// theirs to write on a host that grants the caller none.
fn check_allocated(
    kind: Kind,
    own: u32,
    ranges: &[IdRange],
    allocated: impl Fn(Kind) -> Result<Vec<(u32, u32)>, IdMapError>,
) -> Result<(), IdMapError> {
    let mut beyond_own = ranges
        .iter()
        .filter(|range| range.count != 1 || range.outside != own)
        .peekable();
    if beyond_own.peek().is_none() {
        return Ok(());
    }
    let allocation = allocated(kind)?;
    match beyond_own.find(|range| !maps_outside_range(&allocation, range)) {
        None => Ok(()),
        Some(range) => Err(IdMapError::unsatisfiable(format!(
            "the {} extent {} {} {} is outside the caller's subordinate allocation",
            kind.noun(),
            range.inside,
            range.outside,
            range.count,
        ))),
    }
}

/// Runs the tool at `path` with nothing of the caller's environment but `PATH`,
/// which a tool that is a script needs, in the `C` locale.
///
/// A setuid helper's loader drops what would redirect it, and the other tools
/// are given what the helpers are left with: what they answer decides which
/// ids the caller is taken to hold, and what they say of a failure is carried
/// in an error.
///
/// Run through [`run_tool`] rather than [`std::process::Command`], whose wait a
/// caller that ignores `SIGCHLD` or reaps its children takes the outcome from.
fn tool(path: &Path, args: &[String]) -> std::io::Result<ToolOutput> {
    let search = std::env::var_os("PATH");
    let mut env = vec![("LC_ALL", OsStr::new("C"))];
    env.extend(search.as_deref().map(|search| ("PATH", search)));
    run_tool(path, args, &env)
}

/// Executes one helper, at the path it was judged at, with the extent triples
/// for one map file.
fn run_helper(
    helper: &'static str,
    path: &Path,
    pid: u32,
    ranges: &[IdRange],
) -> Result<(), IdMapError> {
    let mut args = vec![pid.to_string()];
    for range in ranges {
        args.extend([range.inside, range.outside, range.count].map(|id| id.to_string()));
    }
    let output = tool(path, &args).map_err(|err| {
        // A spawn failure with no OS error behind it is reported as
        // having none, rather than as errno zero.
        let carried = err.raw_os_error().is_some().then_some(err);
        IdMapError::helper_spawn(helper, carried)
    })?;
    if output.success {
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

/// Why the caller's subordinate allocation cannot be used.
///
/// The two are different diagnoses with different remedies, and the host
/// probe reports whichever applies rather than collapsing both into "no
/// allocation": on a host whose `nsswitch.conf` sources subordinate ids
/// from a directory service, the user may well have an allocation, and
/// adding `/etc/subuid` entries would not help because the files are not
/// the authority there.
#[derive(Debug)]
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

/// The calling user as an allocation query names it, and the tool that answers
/// one: what both id spaces' queries share, worked out once for the two.
struct Caller {
    /// The owners the caller's entries are kept under: its user name, where it
    /// has one, and its uid.
    ///
    /// The helpers honour a subordinate entry under the user name and one
    /// under the literal uid string alike, so the allocation is the entries
    /// of both keys.
    keys: Vec<String>,
    /// `getsubids`, where the host has it.
    getsubids: Option<PathBuf>,
}

impl Caller {
    /// Asks the host who the caller is.
    ///
    /// The name lookup is delegated to `id`, whose NSS-aware resolution covers
    /// directory-service users that /etc/passwd does not list.
    ///
    /// Both tools are resolved through
    /// [`find_on_path`](crate::host::find_on_path), the same lookup the helpers
    /// themselves go through, rather than by bare name: `Command`'s own search
    /// is `execvp`'s, which honours a relative or empty `PATH` entry and so
    /// would run whatever binary of that name the process's working directory
    /// happens to hold. What they answer decides what allocation the delegate
    /// believes the caller has. A lookup that finds no `getsubids` is the tool
    /// being absent, which is the case the files may still answer.
    fn ask() -> Caller {
        let mut keys: Vec<String> = Vec::new();
        if let Some(id) = crate::host::find_on_path("id")
            && let Ok(output) = tool(&id, &["-un".to_string()])
            && output.success
            && let Ok(name) = String::from_utf8(output.stdout)
        {
            let name = name.trim().to_string();
            if !name.is_empty() {
                keys.push(name);
            }
        }
        keys.push(rustix::process::geteuid().as_raw().to_string());
        Caller {
            keys,
            getsubids: crate::host::find_on_path("getsubids"),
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
    fn subordinate_ranges(&self, kind: Kind) -> Result<Vec<(u32, u32)>, IdMapError> {
        self.allocation(kind)
            .map_err(|unusable| IdMapError::unsatisfiable(unusable.to_string(kind)))
    }

    /// The caller's allocation for one id space, or why it could not be had.
    fn allocation(&self, kind: Kind) -> Result<Vec<(u32, u32)>, AllocationUnusable> {
        let modules = || Ok(host_file(NSSWITCH)?.and_then(|text| non_files_subid_modules(&text)));
        if let Some(getsubids) = &self.getsubids {
            match query_getsubids(getsubids, kind, &self.keys) {
                Ok(answer) => return judge(answer, modules()),
                Err(GetsubidsUnusable::Absent) => {}
                Err(GetsubidsUnusable::Failed(detail)) => {
                    return Err(AllocationUnusable::Unknown(format!(
                        "getsubids could not report the allocation: {detail}"
                    )));
                }
            }
        }

        if let Some(modules) = modules()? {
            return Err(AllocationUnusable::Unknown(format!(
                "nsswitch.conf sources subordinate ids from `{modules}` and getsubids is \
                         not installed, so the allocation cannot be determined; install getsubids \
                         (shadow 4.10 or later)",
            )));
        }

        finish(match host_file(kind.file())? {
            Some(text) => parse_subid_file(&text, &self.keys),
            None => Vec::new(),
        })
    }
}

/// The file that names the host's sources of subordinate ids.
const NSSWITCH: &str = "/etc/nsswitch.conf";

/// What the host's file at `path` holds, or `None` where there is none.
///
/// One that is there and cannot be read may hold an allocation, or name where
/// it comes from, so what the caller holds is then not known. The file is read
/// as bytes: a comment or another user's entry need not be UTF-8.
fn host_file(path: &str) -> Result<Option<Vec<u8>>, AllocationUnusable> {
    match std::fs::read(path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(AllocationUnusable::Unknown(format!(
            "{path} cannot be read: {err}"
        ))),
    }
}

/// What `getsubids` answered, over every key it was asked of.
#[derive(Debug, Default)]
struct Answer {
    /// The ranges it listed.
    ranges: Vec<(u32, u32)>,
    /// What it said where it exited as a failure, on its standard error.
    refused: Option<String>,
}

/// The allocation an `answer` of `getsubids` states, `modules` naming the
/// `subid` sources beyond the files that the host's `nsswitch.conf` lists, or
/// why it could not be read, which matters only to an answer of nothing.
///
/// `getsubids` exits alike for an owner with no allocation and for a source it
/// could not ask. The files are always there to ask, so where they alone are
/// the source a refusal is the first. Where a directory service is, either can
/// be, and an administrator told to add entries to the files would be told
/// wrong, so the answer is not known.
fn judge(
    answer: Answer,
    modules: Result<Option<String>, AllocationUnusable>,
) -> Result<Vec<(u32, u32)>, AllocationUnusable> {
    if answer.ranges.is_empty()
        && let Some(said) = answer.refused
        && let Some(modules) = modules?
    {
        return Err(AllocationUnusable::Unknown(format!(
            "getsubids reported no allocation for the calling user, from the subordinate-id \
             source `{modules}` that nsswitch.conf names, and it answers the same where that \
             source cannot be reached: {said}"
        )));
    }
    finish(answer.ranges)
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
    /// The tool is gone; the files may still be authoritative.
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
fn query_getsubids(
    getsubids: &Path,
    kind: Kind,
    keys: &[String],
) -> Result<Answer, GetsubidsUnusable> {
    let mut answer = Answer::default();
    for key in keys {
        let space = (kind == Kind::Gid).then(|| "-g".to_string());
        let args: Vec<String> = space.into_iter().chain([key.clone()]).collect();
        let output = tool(getsubids, &args).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                GetsubidsUnusable::Absent
            } else {
                GetsubidsUnusable::Failed(err.to_string())
            }
        })?;
        // A key with no allocation makes getsubids exit non-zero, and so does
        // a source it could not ask; `judge` tells what that says.
        if !output.success {
            let said = String::from_utf8_lossy(&output.stderr);
            answer.refused = Some(said.trim().to_string());
            continue;
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let mut fields = line.split_whitespace();
            let (_index, _owner) = (fields.next(), fields.next());
            answer.ranges.extend(entry(fields.next(), fields.next()));
        }
    }
    Ok(answer)
}

/// The `subid` modules the `nsswitch.conf` of this `text` names beyond `files`,
/// joined, or `None` when the files are the authority (no `subid` line, or a
/// line naming only `files`).
fn non_files_subid_modules(text: &[u8]) -> Option<String> {
    let modules = lines(text).find_map(|line| {
        let line = line.split(|&byte| byte == b'#').next()?;
        let mut parts = line.splitn(2, |&byte| byte == b':');
        let database = parts.next()?;
        parts.next().filter(|_| database.trim_ascii() == b"subid")
    })?;
    let foreign: Vec<_> = modules
        .split(u8::is_ascii_whitespace)
        .filter(|module| !module.is_empty() && *module != b"files")
        .map(String::from_utf8_lossy)
        .collect();
    (!foreign.is_empty()).then(|| foreign.join(" "))
}

/// The lines of a host file's `text`, without the space around them.
fn lines(text: &[u8]) -> impl Iterator<Item = &[u8]> {
    text.split(|&byte| byte == b'\n').map(<[u8]>::trim_ascii)
}

/// Reads the `text` of a subordinate file, collecting the ranges of every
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
/// [`Caller::subordinate_ranges`].
fn parse_subid_file(text: &[u8], keys: &[String]) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    for line in lines(text).filter(|line| !line.starts_with(b"#")) {
        let mut fields = line.split(|&byte| byte == b':');
        let owner = fields.next();
        if !keys.iter().any(|key| owner == Some(key.as_bytes())) {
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
fn entry<T: AsRef<[u8]>>(start: Option<T>, count: Option<T>) -> Option<(u32, u32)> {
    let start: u32 = crate::number::digits(start?)?;
    let count: u64 = crate::number::digits(count?)?;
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
    let caller = Caller::ask();
    for kind in [Kind::Uid, Kind::Gid] {
        if let Err(unusable) = caller.allocation(kind) {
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
    // A map file carries less than a page of text too, which a host with 4 KiB
    // pages can reach first.
    while super::excess_text(&ranges).is_some() {
        ranges.pop();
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
    use ferroday_cage_testkit::scratch::Scratch;

    use std::process::Command;

    use super::*;
    use crate::error::ConfigError;
    use crate::idmap::fixture::range;
    use crate::idmap::{effective_capabilities, no_new_privs};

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
        assert!(map.len() > 1 && map.len() <= super::super::MAX_EXTENTS);
        // As much of it as a map file takes: one more extent would be past the
        // ceiling on their count or past the length of the text.
        let mut more = map.clone();
        let last = map[map.len() - 1];
        more.push(range(last.inside + last.count, last.outside + 10, 5));
        assert!(
            map.len() == super::super::MAX_EXTENTS || super::super::excess_text(&more).is_some()
        );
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
        // A comment and another owner's entry need not be UTF-8.
        let text = b"alice:100000:65536\n\
                 bob:165536:65536\n\
                 # a comment of Andr\xe9's\n\
                 andr\xe9:200000:65536\n\
                 1000:231072:65536\n\
                 alice:300000:1000\n";
        let keys = ["alice".to_string(), "1000".to_string()];
        assert_eq!(
            parse_subid_file(text, &keys),
            [(100000, 65536), (231072, 65536), (300000, 1000)],
        );
    }

    #[test]
    fn a_host_file_that_cannot_be_read_leaves_the_allocation_unknown() {
        let dir = Scratch::new("subid-unread");
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        assert!(matches!(host_file(&path("absent")), Ok(None)));
        std::fs::write(path("subuid"), b"\xe9").unwrap();
        assert!(matches!(host_file(&path("subuid")), Ok(Some(text)) if text == b"\xe9"));
        // A directory opens, for root as well, and does not read.
        std::fs::create_dir(path("unread")).unwrap();
        match host_file(&path("unread")) {
            Err(AllocationUnusable::Unknown(reason)) => {
                assert!(reason.contains(&path("unread")), "{reason}");
            }
            other => panic!("expected an unknown allocation, got {other:?}"),
        }
    }

    #[test]
    fn the_subid_line_names_the_sources_beyond_the_files() {
        for (text, foreign) in [
            (&b"passwd: files sss\n"[..], None),
            (b"subid: files\n", None),
            (b"# subid: sss\nsubid:files  # sss\n", None),
            (b"# Andr\xe9\n subid :\tsss files ldap\n", Some("sss ldap")),
        ] {
            assert_eq!(non_files_subid_modules(text).as_deref(), foreign);
        }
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
        let text = b"alice:100000:8589934592\n\
             alice:8589934592:65536\n\
             alice:300000:10:more\n\
             alice:400000\n\
             alice:500000:\n";
        assert_eq!(
            parse_subid_file(text, &["alice".to_string()]),
            [(100_000, u32::MAX), (300_000, 10)],
        );
    }

    /// A sign Rust's own parser takes makes a line no entry, on either number.
    #[test]
    fn an_entry_s_numbers_are_digits_alone() {
        let text = b"alice:+100000:65536\n\
             alice:200000:+65536\n\
             alice:300000:65536\n";
        assert_eq!(
            parse_subid_file(text, &["alice".to_string()]),
            [(300_000, 65_536)],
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
    fn a_refusal_by_a_directory_service_is_not_an_absent_allocation() {
        let answer = |ranges: &[(u32, u32)], refused: Option<&str>| Answer {
            ranges: ranges.to_vec(),
            refused: refused.map(str::to_string),
        };
        let service = || Some("sss".to_string());
        // One key answered for and the other refused is an allocation, as a
        // user's name and its uid ordinarily are.
        let granted = [(100_000, 65_536)];
        for modules in [None, service()] {
            let allocation = judge(answer(&granted, Some("Error fetching ranges")), Ok(modules));
            assert!(matches!(allocation, Ok(ranges) if ranges == granted));
        }
        // Nothing for any key: no allocation where the files answered, and
        // unknown where a service was to.
        assert!(matches!(
            judge(answer(&[], Some("Error fetching ranges")), Ok(None)),
            Err(AllocationUnusable::Empty)
        ));
        match judge(answer(&[], Some("Error fetching ranges")), Ok(service())) {
            Err(AllocationUnusable::Unknown(reason)) => {
                assert!(reason.contains("`sss`"), "{reason}");
                assert!(reason.ends_with("Error fetching ranges"), "{reason}");
            }
            other => panic!("expected an unknown allocation, got {other:?}"),
        }
        // An answer of nothing at all is the service's word.
        assert!(matches!(
            judge(answer(&[], None), Ok(service())),
            Err(AllocationUnusable::Empty)
        ));
        // With no word on which it was, that is what is said. Ranges answered
        // are the allocation all the same.
        let unread = || Err(AllocationUnusable::Unknown("unread".to_string()));
        assert!(matches!(
            judge(answer(&[], Some("Error fetching ranges")), unread()),
            Err(AllocationUnusable::Unknown(reason)) if reason == "unread"
        ));
        assert!(matches!(
            judge(answer(&granted, None), unread()),
            Ok(ranges) if ranges == granted
        ));
    }

    #[test]
    fn the_caller_s_own_id_needs_no_allocation() {
        let none = |kind: Kind| Err(IdMapError::unsatisfiable(format!("no {}", kind.noun())));
        check_allocated(Kind::Gid, 1000, &[range(0, 1000, 1)], none)
            .expect("the caller's own id alone asks for no allocation");
        for beyond in [range(0, 1000, 2), range(0, 1001, 1), range(1, 100_000, 1)] {
            let refusal = check_allocated(Kind::Gid, 1000, &[range(5, 1000, 1), beyond], none)
                .expect_err("any other id needs one");
            assert_eq!(refusal.to_string(), "no gid");
        }
        let granted = |_| Ok(vec![(100_000, 10)]);
        let ranges = [range(0, 1000, 1), range(1, 100_000, 10)];
        check_allocated(Kind::Uid, 1000, &ranges, granted).expect("both extents are the caller's");
        let refusal = check_allocated(Kind::Uid, 1000, &[range(0, 100_009, 2)], granted)
            .expect_err("the extent runs past the allocation");
        assert!(
            refusal.to_string().contains("uid extent 0 100009 2"),
            "{refusal}"
        );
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

    /// An executable shell script named `name` in `dir`.
    ///
    /// Written by a process of its own. A process another test forks meanwhile
    /// holds this one's descriptors until it executes, and a script some
    /// process holds open for writing is one the kernel refuses to execute.
    fn script(dir: &Path, name: &str, text: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        let written = Command::new("/bin/sh")
            .args([
                "-c",
                "printf '#!/bin/sh\n%s' \"$1\" > \"$0\" && chmod 755 \"$0\"",
            ])
            .arg(&path)
            .arg(text)
            .status()
            .expect("the shell runs");
        assert!(written.success(), "{}: {written}", path.display());
        path
    }

    /// The build judges a helper, and the launch runs that one, whatever a
    /// search would find by then.
    #[test]
    fn the_helper_judged_is_the_one_that_runs() {
        let dir = Scratch::new("helpers-judged");
        let recorded = |name| script(&dir, name, "echo \"$@\" > \"$0.args\"\n");
        let helpers = ShadowHelpers {
            newuidmap: recorded("newuidmap"),
            newgidmap: recorded("newgidmap"),
        };
        let mapper = SubidMapper::new();
        *mapper.held() = Some(helpers);
        // A clone runs them as well, as the one delegate of a build and of its
        // launch may be two.
        let map = ResolvedMap::new(vec![range(0, 1000, 1)], vec![range(0, 2000, 1)]);
        mapper
            .clone()
            .apply(4_000_000, &map)
            .expect("the helpers judged run");
        let args = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(args("newuidmap.args"), "4000000 0 1000 1\n");
        assert_eq!(args("newgidmap.args"), "4000000 0 2000 1\n");

        // What a resolution keeps is what it judged.
        match crate::host::shadow_helpers() {
            Ok(judged) => {
                let _ = mapper.resolve(&IdentityMap::Subordinate);
                assert_eq!(*mapper.held(), Some(judged));
            }
            Err(blocker) => ferroday_cage_testkit::require::SUBID.skip(blocker),
        }
    }

    /// Marks the child run of the environment test below, carrying the
    /// directory its tools record in.
    const TOOL_ENVIRONMENT: &str = "FERRODAY_CAGE_TEST_TOOL_ENVIRONMENT";

    /// The tools that say what the caller's allocation is run in an
    /// environment that says nothing of the caller's but where to find
    /// programs.
    #[test]
    fn the_allocation_s_tools_see_nothing_of_the_caller_s_environment() {
        if let Some(dir) = std::env::var_os(TOOL_ENVIRONMENT) {
            let keys = [(100_000, 65_536)];
            let allocation = Caller::ask()
                .subordinate_ranges(Kind::Uid)
                .expect("the stand-in answers");
            assert!(allocation.starts_with(&keys), "{allocation:?}");
            for tool in ["id", "getsubids"] {
                let seen = std::fs::read_to_string(Path::new(&dir).join(format!("{tool}.env")))
                    .expect("the tool ran");
                assert!(seen.contains("LC_ALL='C'"), "{tool}: {seen}");
                assert!(seen.contains("PATH="), "{tool}: {seen}");
                for leaked in [TOOL_ENVIRONMENT, "LD_LIBRARY_PATH", "LANG"] {
                    assert!(!seen.contains(leaked), "{tool}: {seen}");
                }
            }
            return;
        }
        let dir = Scratch::new("tool-environment");
        script(&dir, "id", "export -p > \"$0.env\"\necho alice\n");
        script(
            &dir,
            "getsubids",
            "export -p > \"$0.env\"\necho \"0: $1 100000 65536\"\n",
        );
        let output = ferroday_cage_testkit::process::run_bounded(
            ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                the_allocation_s_tools_see_nothing_of_the_caller_s_environment
            ))
            .env("PATH", dir.path())
            .env("LANG", "C")
            .env("LD_LIBRARY_PATH", dir.path())
            .env(TOOL_ENVIRONMENT, dir.path()),
            std::time::Duration::from_secs(60),
        );
        assert!(
            output.status.success(),
            "the child's tools saw otherwise:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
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
            let blocker = crate::host::shadow_helpers().expect_err("the helpers cannot work here");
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
            // What a provisioner that runs its packages' scripts asks before it
            // downloads.
            let refusal =
                crate::provision::identity::Ownership::new(&IdentityMap::Subordinate, None)
                    .settle()
                    .expect_err("the preflight refuses the map");
            assert!(refusal.to_string().contains(expected), "{refusal}");
            return;
        }

        // The flag stops every helper first, so neither case below is
        // reachable under it; the test above holds that case.
        if no_new_privs() {
            return;
        }
        let run = |path: &std::path::Path, expected: &str| {
            let output = ferroday_cage_testkit::process::run_bounded(
                ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                    helpers_that_cannot_work_refuse_the_build_and_the_preflight
                ))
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
            script(&stripped, helper, "exit 1\n");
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
