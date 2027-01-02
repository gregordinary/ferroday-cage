//! The values the flags take, each read from its spelling on the command
//! line: paths, epochs, addresses and networks, identity maps and ranges,
//! resource limits, mirrors and repositories, key sets, a standard input's
//! source, ports, capabilities, durations, and environment variable names.

use std::ffi::{OsStr, OsString};
use std::fmt::Display;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ferroday_cage::provision::Protected;
use ferroday_cage::provision::debian::{DebianError, Repository, RepositoryRank};
use ferroday_cage::{
    Capability, IdRange, Identity, IdentityMap, LandlockScope, Limit, RawMount, Resource, Stdio,
};

use super::extend_comma;
use crate::launch::DNS_PORT;

/// A path relative to an apply's target that `flag` takes: one that names
/// something beneath the top, with no `..`.
pub(super) fn relative_value(flag: &str, value: OsString) -> Result<PathBuf, String> {
    let path = PathBuf::from(&value);
    let plain = !path.as_os_str().is_empty()
        && path
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)));
    if !plain {
        return Err(format!(
            "{flag} requires a path relative to the target's top, with no '..', and was \
             given {value:?}"
        ));
    }
    Ok(path)
}

/// The name `--protect-name` protects wherever it appears beneath an apply's
/// target: one path component, with no `/`, that [`relative_value`] accepts.
pub(super) fn protected_name(flag: &str, value: OsString) -> Result<Protected, String> {
    let one = !value.as_bytes().contains(&b'/') && relative_value(flag, value.clone()).is_ok();
    if !one {
        return Err(format!(
            "{flag} requires one path component, and was given {value:?}"
        ));
    }
    Ok(Protected::name(value))
}

/// `text` as a number of type `T`, where it is spelled as a flag spells one:
/// ASCII digits, after a `-` for a type with negative values, and nothing
/// else.
///
/// Rust's integer parsers also take a leading `+`, which no flag spells a
/// number with, and a value read past one is a second spelling of a number
/// the library's own grammars refuse. The library reads its numbers by the
/// same rule through a module that is not part of its interface, so `fcage`
/// answers the question again here, for its command line; the vocabulary
/// table names the two.
pub(super) fn number<T: FromStr>(text: &str) -> Option<T> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// `text` as an unsigned number written in `radix`, the digits of that base and
/// nothing else, by the rule [`number`] reads a decimal one by.
fn number_in(text: &str, radix: u32) -> Option<u64> {
    if text.is_empty() || !text.chars().all(|digit| digit.is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(text, radix).ok()
}

/// Reads `field` of what `flag` takes: a number, decimal or `0x`-prefixed
/// hexadecimal.
pub(super) fn parse_u64_literal(flag: &str, field: &str, raw: &str) -> Result<u64, String> {
    let (digits, radix) = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None => (raw, 10),
    };
    number_in(digits, radix)
        .ok_or_else(|| format!("{flag}: {field} must be a number (decimal or 0x hex), not {raw:?}"))
}

/// Parses the value `flag` takes, or one part of it, by the type's own
/// `FromStr`, naming the flag in what it refuses.
///
/// The grammar and the wording of a refusal are the type's, so a value is
/// spelled as a profile spells it, and a name the library gains is taken here
/// without a change.
pub(crate) fn parsed<T: FromStr<Err: Display>>(flag: &str, value: &str) -> Result<T, String> {
    value.parse().map_err(|error| format!("{flag}: {error}"))
}

/// The items of a comma-separated value, each trimmed, with the empty ones left
/// out.
pub(super) fn comma_items(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// Parses the size in bytes that `flag` takes. The library refuses a size it
/// cannot hold a mount to.
pub(super) fn parse_bytes(flag: &str, value: &str) -> Result<u64, String> {
    number::<u64>(value).ok_or_else(|| format!("{flag}: {value:?} is not a size in whole bytes"))
}

/// Parses the Unix timestamp in seconds that `flag` takes: `--clamp-mtime`'s
/// ceiling, or the date a bootstrap's `--*-source-date-epoch` gives it.
///
/// Signed, because the ceiling is a plain timestamp rather than a duration and
/// a tree may legitimately be pinned to an instant before the epoch.
pub(super) fn parse_epoch(flag: &str, value: &str) -> Result<i64, String> {
    number::<i64>(value)
        .ok_or_else(|| format!("{flag}: {value:?} is not a Unix timestamp in whole seconds"))
}

/// Parses the time `--since` names, a timestamp as [`parse_epoch`] reads one,
/// refusing one before the epoch or past what the clock holds: neither is a
/// time a run began at.
pub(super) fn parse_since(flag: &str, value: &str) -> Result<SystemTime, String> {
    let epoch = parse_epoch(flag, value)?;
    u64::try_from(epoch)
        .ok()
        .and_then(|seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds)))
        .ok_or_else(|| {
            format!(
                "{flag}: {epoch} is no time a run began at: it is before 1970 or past what the \
                 clock holds"
            )
        })
}

/// Parses the date a `--debian-source-date-epoch` or `--alpine-source-date-epoch`
/// gives a bootstrap: a timestamp, as [`parse_epoch`] reads one, that is not
/// negative.
///
/// A second answer to whether a bootstrap's date is acceptable, and a
/// deliberate one. The library's answer is each bootstrap builder's own
/// refusal of a negative date when it is built, which `fcage` meets only once
/// it has assembled the builder, as a failure to provision. Asked here, the
/// mistake is the usage error it is, naming the flag. The rule is the
/// library's, and so is the reason given for it, and the builder still refuses
/// a date this lets past. `tools/idioms.toml` records the pair.
pub(super) fn parse_source_date_epoch(flag: &str, value: &str) -> Result<i64, String> {
    let epoch = parse_epoch(flag, value)?;
    if epoch < 0 {
        return Err(format!(
            "{flag}: {epoch} is before 1970, and the tools that read SOURCE_DATE_EPOCH \
             date from the clock instead, as /etc/shadow records days since 1970"
        ));
    }
    Ok(epoch)
}

/// Parses `--gentoo-max-pointer-age`: a count of days, or `none` for no bound.
pub(super) fn parse_pointer_age(flag: &str, value: &str) -> Result<Option<u64>, String> {
    if value == "none" {
        return Ok(None);
    }
    let days: u64 = number(value)
        .ok_or_else(|| format!("{flag} expects a number of days or 'none', not {value:?}"))?;
    Ok(Some(days))
}

/// Parses the address a listener of `fcage`'s binds: the host half of
/// `--netstack-publish`, or the sandbox half of `--forward-loopback`. Either is
/// an `ADDRESS:PORT`, with an IPv6 address in brackets, or a bare `PORT`, which
/// listens on `127.0.0.1`.
///
/// The bare form is the loopback because a listener is reachable by whatever
/// reaches its address, and the address that reaches least is the one to fall
/// back on. Anything wider is spelled out.
pub(super) fn parse_host_address(flag: &str, value: &str) -> Result<SocketAddr, String> {
    if let Some(port) = number::<u16>(value) {
        return Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    }
    value
        .parse::<SocketAddr>()
        .map_err(|_| format!("{flag} expects ADDRESS:PORT or a bare PORT, not {value:?}"))
}

/// Parses the resolver `--netstack-upstream` names: an `ADDRESS:PORT`, with an
/// IPv6 address in brackets, or a bare `ADDRESS`, asked on port 53, the port
/// `resolv.conf` implies for every nameserver it names.
pub(super) fn parse_upstream(flag: &str, value: &str) -> Result<SocketAddr, String> {
    if let Ok(address) = value.parse::<IpAddr>() {
        return Ok(SocketAddr::new(address, DNS_PORT));
    }
    value
        .parse::<SocketAddr>()
        .map_err(|_| format!("{flag} expects ADDRESS or ADDRESS:PORT, not {value:?}"))
}

/// Parses what `--tar-list-disagreement` gives a member whose mode and access
/// control list disagree.
pub(super) fn parse_list_disagreement(
    flag: &str,
    value: &str,
) -> Result<ferroday_cage::provision::ListDisagreement, String> {
    use ferroday_cage::provision::ListDisagreement;
    match value {
        "refuse" => Ok(ListDisagreement::Refuse),
        "leave-list-out" => Ok(ListDisagreement::LeaveListOut),
        "list-wins" => Ok(ListDisagreement::ListWins),
        _ => Err(format!(
            "{flag} takes refuse, leave-list-out or list-wins, not {value:?}"
        )),
    }
}

/// Parses an interface MTU for `--netstack-mtu`.
pub(super) fn parse_mtu(flag: &str, value: &str) -> Result<u16, String> {
    number::<u16>(value).ok_or_else(|| format!("{flag}: {value:?} is not a valid MTU"))
}

/// Splits a space-separated `key=value` specification into its pairs.
///
/// The shape `--seccomp-allow-rule` already uses, shared by `--raw-mount`,
/// `--debian-repository`, and the range form of `--identity-map`. A bare word
/// with no `=` is a flag, reported with an empty value.
///
/// The keys in `bare` are fields whose presence is the whole of their
/// meaning, and each is accepted only as a bare word: one written with `=` is
/// refused, an empty value included. A value cannot be honoured by a field
/// that has no off state, and reading `trust-unsigned=false` as the field
/// being present turns archive signature verification off, the opposite of
/// what it says; `allow-stale-release=$UNSET` would turn the freshness check
/// off the same way. A caller who wants the setting off leaves the field out.
fn spec_pairs<'a>(
    flag: &str,
    spec: &'a str,
    bare: &[&str],
) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut pairs = Vec::new();
    for field in spec.split_whitespace() {
        match field.split_once('=') {
            Some((key, _)) if bare.contains(&key) => {
                return Err(format!(
                    "{flag}: {key} takes no value, and {field} does not turn it off; write {key} \
                     on its own, or leave it out"
                ));
            }
            Some((key, value)) if !key.is_empty() => pairs.push((key, value)),
            Some(_) => return Err(format!("{flag}: {field:?} has an empty key")),
            None => pairs.push((field, "")),
        }
    }
    if pairs.is_empty() {
        return Err(format!("{flag} requires at least one key=value field"));
    }
    Ok(pairs)
}

/// Parses a `--raw-mount` specification:
/// `target=/sys fstype=sysfs flags=0xE [source=...] [data=...]`.
pub(super) fn parse_raw_mount(flag: &str, spec: &str) -> Result<RawMount, String> {
    let mut target = None;
    let mut source = None;
    let mut fstype = None;
    let mut data = None;
    let mut flags = 0u64;
    for (key, value) in spec_pairs(flag, spec, &[])? {
        match key {
            "target" => target = Some(PathBuf::from(value)),
            "source" => source = Some(PathBuf::from(value)),
            "fstype" => fstype = Some(value.to_string()),
            "data" => data = Some(value.to_string()),
            "flags" => flags = parse_u64_literal(flag, "flags", value)?,
            other => {
                return Err(format!(
                    "{flag}: unknown field {other:?}; expected target, source, fstype, \
                     flags, or data"
                ));
            }
        }
    }
    let target = target.ok_or_else(|| format!("{flag} requires a target= field"))?;
    let mut mount = RawMount::new(target).flags(flags);
    if let Some(source) = source {
        mount = mount.source(source);
    }
    if let Some(fstype) = fstype {
        mount = mount.fstype(fstype);
    }
    if let Some(data) = data {
        mount = mount.data(data);
    }
    Ok(mount)
}

/// Parses an identity-map selector: `single`, `subordinate`, or the explicit
/// range form `uid=IN:OUT:COUNT[,...] gid=IN:OUT:COUNT[,...]`.
pub(super) fn parse_identity_map(flag: &str, spec: &str) -> Result<IdentityMap, String> {
    match spec.trim() {
        "single" => return Ok(IdentityMap::Single),
        "subordinate" => return Ok(IdentityMap::Subordinate),
        _ => {}
    }
    let mut uid = Vec::new();
    let mut gid = Vec::new();
    for (key, value) in spec_pairs(flag, spec, &[])? {
        let target = match key {
            "uid" => &mut uid,
            "gid" => &mut gid,
            other => {
                return Err(format!(
                    "{flag}: expected 'single', 'subordinate', or uid=/gid= extents, not {other:?}"
                ));
            }
        };
        for extent in comma_items(value) {
            target.push(parse_id_range(flag, extent)?);
        }
    }
    if uid.is_empty() || gid.is_empty() {
        return Err(format!(
            "{flag}: an explicit range map needs both uid= and gid= extents"
        ));
    }
    Ok(IdentityMap::ranges(uid, gid))
}

/// Parses one `INSIDE:OUTSIDE:COUNT` extent of an explicit range map.
fn parse_id_range(flag: &str, extent: &str) -> Result<IdRange, String> {
    let parts: Vec<&str> = extent.split(':').collect();
    let [inside, outside, count] = parts.as_slice() else {
        return Err(format!(
            "{flag}: {extent:?} is not an INSIDE:OUTSIDE:COUNT extent"
        ));
    };
    let field = |name: &str, text: &str| {
        number::<u32>(text).ok_or_else(|| format!("{flag}: {text:?} is not a valid {name}"))
    };
    Ok(IdRange {
        inside: field("inside id", inside)?,
        outside: field("outside id", outside)?,
        count: field("count", count)?,
    })
}

/// Parses a `--run-as` identity: `UID:GID[:GROUP[,GROUP...]]`.
pub(super) fn parse_run_as(flag: &str, spec: &str) -> Result<Identity, String> {
    let mut fields = spec.splitn(3, ':');
    let id = |name: &str, text: Option<&str>| match text {
        Some(text) => {
            number::<u32>(text).ok_or_else(|| format!("{flag}: {text:?} is not a valid {name}"))
        }
        None => Err(format!("{flag} requires UID:GID, not {spec:?}")),
    };
    let uid = id("uid", fields.next().filter(|field| !field.is_empty()))?;
    let gid = id("gid", fields.next())?;
    let identity = Identity::new(uid, gid);
    match fields.next().filter(|groups| !groups.is_empty()) {
        None => Ok(identity),
        Some(groups) => {
            let groups = comma_items(groups)
                .map(|group| {
                    number::<u32>(group)
                        .ok_or_else(|| format!("{flag}: {group:?} is not a valid group id"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Ok(identity.groups(groups))
        }
    }
}

/// Parses a `--rlimit` setting: `RESOURCE=SOFT[:HARD]`, where a value of
/// `unlimited` is the kernel's `RLIM_INFINITY` and an omitted hard limit
/// repeats the soft one.
pub(super) fn parse_rlimit(flag: &str, spec: &str) -> Result<(Resource, Limit, Limit), String> {
    let (name, values) = spec
        .split_once('=')
        .ok_or_else(|| format!("{flag} expects RESOURCE=SOFT[:HARD], not {spec:?}"))?;
    // The names a profile's `[rlimit]` keys use, which the refusal lists.
    let resource = parsed::<Resource>(flag, name.trim())?;
    let limit = |text: &str| -> Result<Limit, String> {
        text.parse::<Limit>()
            .map_err(|_| format!("{flag}: {text:?} is not a limit value or 'unlimited'"))
    };
    let (soft, hard) = match values.split_once(':') {
        Some((soft, hard)) => (limit(soft)?, limit(hard)?),
        None => {
            let both = limit(values)?;
            (both, both)
        }
    };
    Ok((resource, soft, hard))
}

/// The mirrors a repository specification names: its primary, and its backstops
/// in the order they were given.
///
/// The two fields are held apart rather than as one list, because neither a
/// repeated `mirror=` nor a lone `mirror-fallback=` is a spelling of something
/// the caller could have meant. One list read positionally makes both of them
/// mean something: a lone backstop becomes the primary, and a second `mirror=`
/// demotes the first to a backstop ahead of the declared ones. The first is the
/// one that matters — a repository's primary mirror is written into the finished
/// root, as `/etc/apk/repositories` or `sources.list`, so a typo-dropped
/// `mirror=` would leave that root permanently fetching from what the caller
/// meant as a fetch-time backstop.
#[derive(Debug, Default)]
struct MirrorSpec {
    primary: Option<String>,
    fallbacks: Vec<String>,
}

impl MirrorSpec {
    /// Records a `mirror=` field, refusing a second one.
    fn primary(&mut self, flag: &str, url: &str) -> Result<(), String> {
        if let Some(first) = &self.primary {
            return Err(format!(
                "{flag}: mirror= is given twice, as {first:?} and {url:?}; a repository has one \
                 primary mirror, and the rest are mirror-fallback="
            ));
        }
        self.primary = Some(fetchable_mirror(flag, url)?);
        Ok(())
    }

    /// Records a `mirror-fallback=` field.
    fn fallback(&mut self, flag: &str, url: &str) -> Result<(), String> {
        self.fallbacks.push(fetchable_mirror(flag, url)?);
        Ok(())
    }

    /// The primary and its backstops, refusing a spec that names only backstops.
    fn finish(self, flag: &str) -> Result<(Option<String>, Vec<String>), String> {
        if self.primary.is_none() && !self.fallbacks.is_empty() {
            return Err(format!(
                "{flag}: mirror-fallback= names a backstop for a mirror= that was not given; a \
                 repository is fetched from its primary mirror first"
            ));
        }
        Ok((self.primary, self.fallbacks))
    }
}

/// A mirror URL `fcage` can fetch from, refusing an `https://` one.
///
/// The library's own client speaks plain HTTP and reads `file://`, and an
/// `https://` mirror needs a fetcher that a program supplies as code, which a
/// command line cannot carry. Refused here, the mistake is a usage error naming
/// the flag, rather than a failure partway through a run that names a library
/// setting `fcage` has no flag for. Plain HTTP costs a signed archive nothing:
/// the signature authenticates whatever the transport delivers.
pub(super) fn fetchable_mirror(flag: &str, url: &str) -> Result<String, String> {
    if url
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
    {
        return Err(format!(
            "{flag}: {url:?} is an https:// mirror, which fcage cannot fetch from; name the \
             archive over http://, which its signature authenticates, or a local copy over \
             file://"
        ));
    }
    Ok(url.to_string())
}

/// A `--debian-repository` specification, read but not yet built.
///
/// Held in this shape because building one reads its keyring, which is this
/// machine's to supply rather than the command line's to spell, as an
/// [`AlpineRepositorySpec`]'s keys are.
#[derive(Debug, Clone)]
pub(crate) struct DebianRepositorySpec {
    pub(crate) suite: String,
    /// The primary mirror, absent where the spec named none, which the library
    /// refuses.
    pub(crate) mirror: Option<String>,
    /// The backstops, in the order they were given.
    pub(crate) fallbacks: Vec<String>,
    /// The backstops that serve a past state, tried after the others.
    pub(crate) snapshots: Vec<String>,
    pub(crate) components: Vec<String>,
    pub(crate) keyring: Option<PathBuf>,
    pub(crate) name: Option<String>,
    pub(crate) trust_unsigned: bool,
    pub(crate) allow_stale: bool,
    pub(crate) rank: Option<RepositoryRank>,
}

impl DebianRepositorySpec {
    /// The repository the specification spells, its keyring read.
    pub(crate) fn build(&self) -> Result<Repository, DebianError> {
        let mut builder = Repository::builder(&self.suite)
            .trust_unsigned(self.trust_unsigned)
            .allow_stale_release(self.allow_stale);
        if let Some(primary) = &self.mirror {
            builder = builder.mirror(primary);
        }
        for fallback in &self.fallbacks {
            builder = builder.mirror_fallback(fallback);
        }
        for snapshot in &self.snapshots {
            builder = builder.snapshot_fallback(snapshot);
        }
        if !self.components.is_empty() {
            builder = builder.components(self.components.clone());
        }
        if let Some(keyring) = &self.keyring {
            builder = builder.keyring(keyring);
        }
        if let Some(name) = &self.name {
            builder = builder.name(name);
        }
        if let Some(rank) = self.rank {
            builder = builder.rank(rank);
        }
        builder.build()
    }
}

/// Parses a `--debian-repository` specification:
/// `suite=S mirror=URL [mirror-fallback=URL] [snapshot-fallback=URL]
/// [components=a,b] [keyring=PATH] [name=NAME] [rank=RANK] [trust-unsigned]
/// [allow-stale-release]`.
///
/// A `snapshot-fallback=` backstop is tried after every `mirror-fallback=`
/// one, as `--debian-snapshot-fallback` is after `--debian-mirror-fallback`.
pub(super) fn parse_repository(flag: &str, spec: &str) -> Result<DebianRepositorySpec, String> {
    let mut suite = None;
    let mut mirrors = MirrorSpec::default();
    let mut snapshots: Vec<String> = Vec::new();
    let mut components: Vec<String> = Vec::new();
    let mut keyring = None;
    let mut name = None;
    let mut trust_unsigned = false;
    let mut allow_stale = false;
    let mut rank = None;
    let bare = ["trust-unsigned", "allow-stale-release"];
    for (key, value) in spec_pairs(flag, spec, &bare)? {
        match key {
            "suite" => suite = Some(value.to_string()),
            "mirror" => mirrors.primary(flag, value)?,
            "mirror-fallback" => mirrors.fallback(flag, value)?,
            "snapshot-fallback" => {
                snapshots.push(fetchable_mirror(flag, value)?);
            }
            "components" => extend_comma(&mut components, value),
            "keyring" => keyring = Some(PathBuf::from(value)),
            "name" => name = Some(value.to_string()),
            "rank" => rank = Some(parsed(flag, value)?),
            "trust-unsigned" => trust_unsigned = true,
            "allow-stale-release" => allow_stale = true,
            other => {
                return Err(format!(
                    "{flag}: unknown field {other:?}; expected suite, mirror, \
                     mirror-fallback, snapshot-fallback, components, keyring, name, \
                     rank, trust-unsigned, or allow-stale-release"
                ));
            }
        }
    }
    let suite = suite.ok_or_else(|| format!("{flag} requires a suite= field"))?;
    let (primary, fallbacks) = mirrors.finish(flag)?;
    if primary.is_none() && !snapshots.is_empty() {
        return Err(format!(
            "{flag}: snapshot-fallback= names a backstop for a mirror= that was not given; a \
             repository is fetched from its primary mirror first"
        ));
    }
    Ok(DebianRepositorySpec {
        suite,
        mirror: primary,
        fallbacks,
        snapshots,
        components,
        keyring,
        name,
        trust_unsigned,
        allow_stale,
        rank,
    })
}

/// Where an apk repository's trusted keys come from.
///
/// Resolved after the whole command line is read rather than as the flag is
/// parsed, because the bundled Alpine set is per architecture and
/// `--alpine-arch` may come later. The spelling is checked here; only the
/// lookup waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AlpineKeys {
    /// The bundled Alpine set for the bootstrap's architecture.
    Alpine,
    /// The bundled postmarketOS key, which serves every architecture it
    /// publishes.
    PostmarketOs,
    /// A directory of PEM public keys, each held under its file name.
    Dir(PathBuf),
}

/// A `--alpine-repository` specification, read but not yet built.
///
/// Held in this shape for the same reason [`AlpineKeys`] is: a repository is
/// built once the architecture its keys are chosen by is known.
#[derive(Debug, Clone)]
pub(crate) struct AlpineRepositorySpec {
    pub(crate) release: String,
    /// The primary mirror, absent where the spec named none — which the library
    /// refuses, and is left to it so the refusal reads the same however the
    /// repository was configured.
    pub(crate) mirror: Option<String>,
    /// The backstops, in the order they were given.
    pub(crate) fallbacks: Vec<String>,
    pub(crate) components: Vec<String>,
    pub(crate) keys: AlpineKeys,
}

/// Reads a key-set selector: `alpine`, `postmarketos`, or a directory path.
///
/// A path is accepted without being examined, since whether a directory holds
/// usable keys is `alpine_key_set`'s question and its answer names the file.
/// An empty selector is not a path, though: read as one it names the working
/// directory, and the run ends at an io failure about a directory the caller
/// never typed rather than at the usage error it is.
pub(super) fn parse_alpine_keys(flag: &str, value: &str) -> Result<AlpineKeys, String> {
    Ok(match value {
        "alpine" => AlpineKeys::Alpine,
        "postmarketos" => AlpineKeys::PostmarketOs,
        "" => {
            return Err(format!(
                "{flag}: keys= names no key set; write 'alpine', 'postmarketos', or a directory \
                 of PEM public keys"
            ));
        }
        path => AlpineKeys::Dir(PathBuf::from(path)),
    })
}

/// Parses an `--alpine-repository` specification:
/// `release=R mirror=URL keys=SOURCE [mirror-fallback=URL] [components=a,b]`.
pub(super) fn parse_alpine_repository(
    flag: &str,
    spec: &str,
) -> Result<AlpineRepositorySpec, String> {
    let mut release = None;
    let mut mirrors = MirrorSpec::default();
    let mut components: Vec<String> = Vec::new();
    let mut keys = None;
    for (key, value) in spec_pairs(flag, spec, &[])? {
        match key {
            "release" => release = Some(value.to_string()),
            "mirror" => mirrors.primary(flag, value)?,
            "mirror-fallback" => mirrors.fallback(flag, value)?,
            "components" => extend_comma(&mut components, value),
            "keys" => keys = Some(parse_alpine_keys(flag, value)?),
            other => {
                return Err(format!(
                    "{flag}: unknown field {other:?}; expected release, mirror, \
                     mirror-fallback, components, or keys"
                ));
            }
        }
    }
    let (primary, fallbacks) = mirrors.finish(flag)?;
    Ok(AlpineRepositorySpec {
        release: release.ok_or_else(|| format!("{flag} requires a release= field"))?,
        mirror: primary,
        fallbacks,
        components,
        // Unlike the primary, an additional repository has no default: its
        // signing key is its own, and the library refuses one without keys.
        keys: keys.ok_or_else(|| {
            format!(
                "{flag} requires a keys= field, one of 'alpine', 'postmarketos', or a directory \
                 of PEM public keys"
            )
        })?,
    })
}

/// Parses a `--stdin` mode.
pub(super) fn parse_stdin(flag: &str, value: &OsStr) -> Result<Stdio, String> {
    if value == "inherit" {
        Ok(Stdio::Inherit)
    } else if value == "null" {
        Ok(Stdio::Null)
    } else {
        Err(format!(
            "{flag} accepts 'inherit' or 'null', not {}",
            value.to_string_lossy()
        ))
    }
}

/// Parses a comma-separated `--landlock-scope` list into scopes; an empty
/// list is no scope at all.
pub(super) fn parse_scopes(flag: &str, value: &str) -> Result<Vec<LandlockScope>, String> {
    comma_items(value).map(|name| parsed(flag, name)).collect()
}

/// Parses a port number: a `--landlock-bind` or `--landlock-connect` grant's
/// TCP port, a `--netstack-host-port` mapping's TCP and UDP port, or the guest
/// side of a `--netstack-publish`.
///
/// The value is a decimal port in `0..=65535`. What port 0 means is each flag's
/// own: with `--landlock-bind` it permits binding to a kernel-assigned
/// ephemeral port.
pub(super) fn parse_port(flag: &str, value: &str) -> Result<u16, String> {
    number::<u16>(value)
        .ok_or_else(|| format!("{flag} requires a port in 0..=65535, not {value:?}"))
}

/// Parses a comma-separated `--keep-caps` list into capabilities.
///
/// Each name is parsed by the library's [`Capability`] `FromStr`, which
/// accepts the kebab or snake form with or without a `cap-`/`cap_` prefix
/// (`net-bind-service`, `CAP_SYS_ADMIN`). A list that names none is refused,
/// as an empty `keep-caps` in a profile is: keeping nothing is dropping every
/// capability, which `--drop-caps` says.
pub(super) fn parse_caps(flag: &str, value: &str) -> Result<Vec<Capability>, String> {
    let caps = comma_items(value)
        .map(|name| parsed(flag, name))
        .collect::<Result<Vec<_>, _>>()?;
    if caps.is_empty() {
        return Err(format!(
            "{flag} names no capability to keep; --drop-caps drops every one"
        ));
    }
    Ok(caps)
}

/// Parses a positive decimal duration in seconds.
///
/// Read as a floating-point number, so a fraction and an exponent are taken,
/// and a leading `+` is not, as [`number`] takes none.
pub(super) fn parse_seconds(name: &str, value: &OsStr) -> Result<Duration, String> {
    let seconds: f64 = value
        .to_str()
        .filter(|value| !value.starts_with('+'))
        .and_then(|value| value.parse().ok())
        .ok_or(format!("{name} requires a number of seconds"))?;
    duration_of_seconds(name, seconds)
}

/// `seconds` as a duration, where it is a positive number of seconds the clock
/// can hold and at least a nanosecond: what `--timeout` and `--kill-after` take,
/// and a session's exec request in its own `timeout` and `kill-after`. `name`
/// is what the refusal names.
pub(crate) fn duration_of_seconds(name: &str, seconds: f64) -> Result<Duration, String> {
    if !seconds.is_finite() || seconds <= 0.0 {
        return Err(format!("{name} requires a positive number of seconds"));
    }
    let duration =
        Duration::try_from_secs_f64(seconds).map_err(|_| format!("{name} is too large"))?;
    // A positive number below a nanosecond rounds to no time at all, which
    // would expire before the command started.
    if duration.is_zero() {
        return Err(format!("{name} requires at least a nanosecond"));
    }
    Ok(duration)
}

/// Refuses an environment variable name `flag` gives that the library would
/// refuse: an empty one, or one holding `=`.
///
/// Checked as the command line is read, so a bad name is the usage error it is
/// (exit 2), rather than the library's refusal when the command is built (exit
/// 125). The rule is the library's.
pub(super) fn check_env_name(flag: &str, name: &OsStr) -> Result<(), String> {
    if name.is_empty() || name.as_bytes().contains(&b'=') {
        return Err(format!(
            "{flag}: {name:?} is not a valid environment variable name (it is empty or contains \
             '=')"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ferroday_cage::provision::debian::Priority;

    use super::*;
    use crate::args::fixture::{parse_error, run_options};
    use crate::launch::fixture::flags_stack;

    #[test]
    fn an_alpine_key_set_that_names_nothing_is_a_usage_error() {
        // Read as a path, an empty selector names the working directory: the
        // run then ends at an io failure about a directory the caller never
        // typed, exit 125, rather than at the usage error it is.
        let error = parse_error(&[
            "--rootfs",
            "/r",
            "--alpine-repository",
            "release=v3.23 mirror=http://dl-cdn.alpinelinux.org/alpine keys=",
            "/bin/true",
        ]);
        assert!(error.contains("names no key set"), "{error}");
        // The three forms it does take still parse.
        assert_eq!(
            parse_alpine_keys("--flag", "alpine"),
            Ok(AlpineKeys::Alpine)
        );
        assert_eq!(
            parse_alpine_keys("--flag", "postmarketos"),
            Ok(AlpineKeys::PostmarketOs)
        );
        assert_eq!(
            parse_alpine_keys("--flag", "keys"),
            Ok(AlpineKeys::Dir(PathBuf::from("keys")))
        );
    }

    #[test]
    fn u64_literals_accept_decimal_and_hex() {
        assert_eq!(parse_u64_literal("--f", "value", "42").unwrap(), 42);
        assert_eq!(parse_u64_literal("--f", "value", "0x2a").unwrap(), 42);
        assert_eq!(parse_u64_literal("--f", "value", "0X2A").unwrap(), 42);
        // No sign is a digit in either base, though Rust's parsers take one.
        for bad in ["", "+42", "-42", "0x", "0xzz", "0x+2a", "2a"] {
            assert!(parse_u64_literal("--f", "value", bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rlimit_parses_a_shared_and_a_split_value() {
        let (resource, soft, hard) = parse_rlimit("--rlimit", "processes=64").unwrap();
        assert_eq!(resource, Resource::Processes);
        assert_eq!(soft, Limit::of(64));
        assert_eq!(
            hard,
            Limit::of(64),
            "an omitted hard limit repeats the soft"
        );

        let (resource, soft, hard) = parse_rlimit("--rlimit", "cpu-time=10:unlimited").unwrap();
        assert_eq!(resource, Resource::CpuTime);
        assert_eq!(soft, Limit::of(10));
        assert_eq!(hard, Limit::UNLIMITED);
    }

    #[test]
    fn rlimit_reads_a_name_trimmed_and_a_value_as_an_integer() {
        let (resource, soft, hard) = parse_rlimit("--rlimit", " processes =5").unwrap();
        assert_eq!(resource, Resource::Processes);
        assert_eq!((soft, hard), (Limit::of(5), Limit::of(5)));
        let refused = |spec: &str| parse_rlimit("--rlimit", spec).unwrap_err();
        assert_eq!(
            refused("processes"),
            "--rlimit expects RESOURCE=SOFT[:HARD], not \"processes\""
        );
        assert_eq!(
            refused("processes=+5"),
            "--rlimit: \"+5\" is not a limit value or 'unlimited'"
        );
        assert_eq!(
            refused("processes= 64"),
            "--rlimit: \" 64\" is not a limit value or 'unlimited'"
        );
        assert_eq!(
            refused("processes=1:UNLIMITED"),
            "--rlimit: \"UNLIMITED\" is not a limit value or 'unlimited'"
        );
        assert_eq!(
            refused("nonsense=1"),
            "--rlimit: unknown resource \"nonsense\", expected one of address-space, \
             core-dump, cpu-time, data, file-size, locked-memory, open-files, \
             pending-signals, processes, stack"
        );
    }

    #[test]
    fn rlimit_rejects_bad_input() {
        for bad in ["processes", "nonsense=1", "processes=x", "processes=1:x"] {
            assert!(
                parse_rlimit("--rlimit", bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn rlimit_names_the_resources_it_accepts() {
        // The list comes from the library's own `ParseResourceError`, so it
        // stays correct as resources are added rather than being restated here.
        let error = parse_rlimit("--rlimit", "nonsense=1").unwrap_err();
        assert!(error.contains("address-space"), "{error}");
        assert!(error.contains("stack"), "{error}");
    }

    #[test]
    fn run_as_parses_ids_and_groups() {
        let identity = parse_run_as("--run-as", "250:250").unwrap();
        assert_eq!(identity, Identity::new(250, 250));
        let with_groups = parse_run_as("--run-as", "250:250:10,20").unwrap();
        assert_eq!(with_groups, Identity::new(250, 250).groups([10, 20]));
        // A list is read as every flag's is, a space after a comma or not.
        let spaced = parse_run_as("--run-as", "250:250:10, 20").unwrap();
        assert_eq!(spaced, with_groups);
        for bad in ["", "250", "250:", "x:1", "250:250:x"] {
            assert!(
                parse_run_as("--run-as", bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn raw_mount_parses_its_fields() {
        let mount = parse_raw_mount("--raw-mount", "target=/sys fstype=sysfs flags=0xE").unwrap();
        assert_eq!(mount.get_target(), Path::new("/sys"));
        assert_eq!(mount.get_fstype(), Some("sysfs"));
        assert_eq!(mount.get_flags(), 0xE);
        assert_eq!(mount.get_source(), None);
        // A target is the one required field, and an unknown field is named.
        assert!(parse_raw_mount("--raw-mount", "fstype=sysfs").is_err());
        assert!(parse_raw_mount("--raw-mount", "target=/sys nonsense=1").is_err());
    }

    #[test]
    fn repository_requires_a_suite_and_orders_its_mirrors() {
        let repository = parse_repository(
            "--debian-repository",
            "suite=trixie mirror=file:///srv/pool mirror-fallback=file:///srv/snapshot \
             components=main,contrib trust-unsigned name=local",
        )
        .unwrap()
        .build()
        .expect("the library takes it");
        let rendered = format!("{repository:?}");
        assert!(rendered.contains("file:///srv/pool"), "{rendered}");
        assert!(rendered.contains("trust: Unsigned"), "{rendered}");
        assert!(parse_repository("--debian-repository", "mirror=file:///srv/pool").is_err());
    }

    #[test]
    fn a_snapshot_backstop_is_tried_after_the_others_and_needs_a_primary() {
        let repository = parse_repository(
            "--debian-repository",
            "suite=trixie mirror=file:///srv/live snapshot-fallback=file:///srv/snapshot \
             mirror-fallback=file:///srv/other trust-unsigned",
        )
        .unwrap()
        .build()
        .expect("the library takes it");
        let rendered = format!("{repository:?}");
        assert!(
            rendered.contains(
                "mirrors: [\"file:///srv/live\", \"file:///srv/other\", \"file:///srv/snapshot\"]"
            ),
            "{rendered}",
        );
        assert!(
            rendered.contains("snapshots: [\"file:///srv/snapshot\"]"),
            "{rendered}"
        );
        let refused = parse_repository(
            "--debian-repository",
            "suite=trixie snapshot-fallback=file:///srv/snapshot",
        )
        .unwrap_err();
        assert!(refused.contains("snapshot-fallback="), "{refused}");
    }

    #[test]
    fn a_repository_is_ranked_by_name() {
        let ranked = |rank: &str| {
            parse_repository(
                "--debian-repository",
                &format!("suite=forky mirror=file:///srv/pool trust-unsigned{rank}"),
            )
        };
        let spec = ranked(" rank=on-request").expect("the library names the rank");
        assert_eq!(spec.rank, Some(RepositoryRank::OnRequest));
        let repository = spec.build().expect("the library takes it");
        let rendered = format!("{repository:?}");
        assert!(rendered.contains("rank: Some(OnRequest)"), "{rendered}");
        assert_eq!(ranked("").expect("a rank is optional").rank, None);
        // A rank of apt's is a number, and the refusal lists what is taken.
        let refused = ranked(" rank=1").expect_err("a number names no rank");
        assert!(
            refused.contains("on-request") && refused.contains("automatic-upgrades"),
            "{refused}"
        );
    }

    #[test]
    fn a_field_that_takes_no_value_refuses_one() {
        // `trust-unsigned=false` reads as the field being present, so a value
        // meaning the opposite turned archive signature verification off. A
        // field with no off state cannot honour one, so it is a usage error,
        // and so is an empty value, which a variable that is not set makes.
        for spec in [
            "suite=trixie mirror=file:///srv/pool trust-unsigned=false",
            "suite=trixie mirror=file:///srv/pool allow-stale-release=no",
            "suite=trixie mirror=file:///srv/pool trust-unsigned=",
            "suite=trixie mirror=file:///srv/pool allow-stale-release=",
        ] {
            let error = parse_repository("--debian-repository", spec)
                .expect_err("a value on a bare field is refused");
            assert!(error.contains("takes no value"), "{error}");
        }
        // Bare is the spelling, and it still means what it says.
        let repository = parse_repository(
            "--debian-repository",
            "suite=trixie mirror=file:///srv/pool trust-unsigned",
        )
        .expect("the bare field parses");
        assert!(repository.trust_unsigned && !repository.allow_stale);
    }

    #[test]
    fn priority_parses_the_archive_bands() {
        assert_eq!(
            parsed::<Priority>("--debian-base-priority", "required").unwrap(),
            Priority::Required
        );
        assert_eq!(
            parsed::<Priority>("--debian-base-priority", "optional").unwrap(),
            Priority::Optional
        );
        assert!(parsed::<Priority>("--debian-base-priority", "urgent").is_err());
    }

    #[test]
    fn a_published_host_side_is_an_address_or_a_loopback_port() {
        // A bare port stays on loopback, the address that reaches least; any
        // wider exposure is written out.
        assert_eq!(
            parse_host_address("--netstack-publish", "8080").expect("a bare port"),
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
        );
        assert_eq!(
            parse_host_address("--netstack-publish", "0.0.0.0:8080").expect("an explicit wildcard"),
            "0.0.0.0:8080".parse::<SocketAddr>().unwrap(),
        );
        assert!(
            parse_host_address("--netstack-publish", "::1:8080").is_err(),
            "IPv6 needs brackets"
        );
        assert!(
            parse_host_address("--netstack-publish", "localhost:8080").is_err(),
            "no name lookup"
        );
        // The flag takes a host and a guest port.
        let err = parse_error(&[
            "--rootfs",
            "/r",
            "--netstack",
            "--netstack-publish",
            "8080",
            "/bin/true",
        ]);
        assert!(err.contains("--netstack-publish"), "{err}");
        // Port 0 asks the kernel for a free port on the host side, and means
        // nothing on the guest's: refused here, it is a usage error rather than
        // a stack that cannot be built.
        let err = parse_error(&[
            "--rootfs",
            "/r",
            "--netstack",
            "--netstack-publish",
            "0",
            "0",
            "/bin/true",
        ]);
        assert!(
            err.contains("--netstack-publish") && err.contains("guest port"),
            "{err}"
        );
        run_options(&[
            "--rootfs",
            "/r",
            "--netstack",
            "--netstack-publish",
            "0",
            "80",
            "/bin/true",
        ]);
    }

    #[test]
    fn netstack_subnet_and_mtu_reject_bad_values() {
        use ferroday_cage::{GuestSubnetV4, GuestSubnetV6};

        let v4 = |value: &str| parsed::<GuestSubnetV4>("--netstack-cidr", value);
        let v6 = |value: &str| parsed::<GuestSubnetV6>("--netstack-cidr6", value);
        assert_eq!(
            v4("10.0.2.0/24")
                .expect("a well-formed subnet parses")
                .to_string(),
            "10.0.2.0/24"
        );
        assert_eq!(
            v6("fd00::/64")
                .expect("a well-formed subnet parses")
                .to_string(),
            "fd00::/64"
        );
        // A subnet the stack would refuse to build on is the usage error it
        // is, naming the flag, as one past the family's width is.
        for (bad, says) in [
            ("10.0.2.0", "ADDRESS/LENGTH"),
            ("not-an-ip/24", "not an IPv4 address"),
            ("10.0.2.0/schwa", "not a prefix length"),
            ("10.0.2.0/+24", "not a prefix length"),
            ("10.0.2.0/28", "between 1 and 27"),
            ("10.0.2.0/33", "between 1 and 27"),
            ("10.0.2.5/24", "bits set past the prefix"),
            ("127.0.0.0/8", "ordinary unicast range"),
        ] {
            let error = v4(bad).expect_err(bad);
            assert!(
                error.starts_with("--netstack-cidr: ") && error.contains(says),
                "{bad:?}: {error}"
            );
        }
        for (bad, says) in [
            ("fd00::", "ADDRESS/LENGTH"),
            ("10.0.2.0/24", "not an IPv6 address"),
            ("fd00::/schwa", "not a prefix length"),
            ("fd00::/121", "between 1 and 120"),
            ("fd00::/129", "between 1 and 120"),
        ] {
            let error = v6(bad).expect_err(bad);
            assert!(
                error.starts_with("--netstack-cidr6: ") && error.contains(says),
                "{bad:?}: {error}"
            );
        }
        assert!(
            parse_mtu("--netstack-mtu", "70000").is_err(),
            "an MTU must fit a u16"
        );
        parse_mtu("--netstack-mtu", "1500").expect("a valid MTU parses");
    }

    #[test]
    fn the_nameserver_flags_reach_the_stack() {
        assert_eq!(
            parse_upstream("--netstack-upstream", "127.0.0.53").unwrap(),
            "127.0.0.53:53".parse::<SocketAddr>().unwrap(),
            "a bare address is asked on port 53",
        );
        assert_eq!(
            parse_upstream("--netstack-upstream", "[::1]:5353").unwrap(),
            "[::1]:5353".parse::<SocketAddr>().unwrap(),
        );
        // An IPv6 address and a port need the brackets: without them, the
        // value is an address of its own.
        assert_eq!(
            parse_upstream("--netstack-upstream", "::1:5353").unwrap(),
            "[::1:5353]:53".parse::<SocketAddr>().unwrap(),
        );
        for value in ["resolver.example", "[::1]", "127.0.0.1:"] {
            let err = parse_upstream("--netstack-upstream", value).unwrap_err();
            assert!(err.contains("ADDRESS:PORT"), "{err}");
        }

        let options = run_options(&[
            "--rootfs",
            "/r",
            "--netstack",
            "--netstack-upstream",
            "192.0.2.53",
            "/bin/true",
        ]);
        flags_stack(&options).expect("a stack asking that resolver");
        // The library refuses an upstream for a nameserver turned off, and the
        // flags reach it as they stand.
        let options = run_options(&[
            "--rootfs",
            "/r",
            "--netstack",
            "--netstack-no-nameserver",
            "--netstack-upstream",
            "192.0.2.53",
            "/bin/true",
        ]);
        let err = flags_stack(&options).expect_err("an upstream nothing asks");
        assert!(err.to_string().contains("turned off"), "{err}");
    }
}
