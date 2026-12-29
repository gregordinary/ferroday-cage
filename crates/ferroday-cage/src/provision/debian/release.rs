//! The release document: what an archive publishes about a suite, and the
//! digests every fetch below it is held to.
//!
//! Authenticity rests on the OpenPGP signature over the `InRelease` file, which
//! [`openpgp`](crate::provision::openpgp) establishes; this module reads what
//! that signature covered. The body names the suite, the architectures and
//! components on offer, a deadline, and the digests of every index, SHA-256,
//! SHA-512, or both — so every fetch below the release is checked against
//! digests that chain back to the signature.

use crate::number;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

use super::digests::{Digests, RECORDED};
use super::error::DebianError;
use crate::provision::clock::{MAX_FUTURE_SECONDS, not_valid_yet};
use crate::provision::digest::Algorithm;
use crate::provision::document::{Draft, Refused};
use crate::provision::durable::write_atomically;
use crate::provision::staging::lock_exclusive;
use crate::provision::{cache, document, now_epoch, read_within};

/// Why a release cannot be used: it is malformed, expired, or does not offer
/// what was asked.
///
/// A reason rather than an error, because the subject is the caller's: the
/// URL the release was fetched from, which this module never sees. The caller
/// reports it as [`DebianError::Release`] naming that URL.
pub(crate) type Refusal = String;

/// How a release's versions rank against another release's when a resolution
/// picks one version of a name: the default pin priority apt gives the release,
/// as `apt_preferences(5)` states it.
///
/// The order is the rank's. A version from a higher-ranked release is taken
/// over one from a lower-ranked release whatever the two versions are, and the
/// higher version wins only between releases of one rank. A release marks its
/// own rank, with `NotAutomatic` and `ButAutomaticUpgrades`, so a repository
/// added to reach a few packages does not replace everything else it carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ReleasePriority {
    /// `NotAutomatic: yes` alone, as `experimental` is marked: apt's
    /// priority of 1. Its version of a name is taken only where no other
    /// release offers the name, and never in place of a version the base has
    /// installed.
    NotAutomatic,
    /// `NotAutomatic: yes` and `ButAutomaticUpgrades: yes`, as a backports
    /// suite is marked: apt's priority 100. An installed version stands at
    /// this rank too, so such a release upgrades a package it supplied itself
    /// and no package a default release supplied.
    AutomaticUpgrades,
    /// Every other release: apt's priority 500.
    Default,
}

/// Each of `values` quoted with `{:?}`, joined with `, `, for a refusal naming
/// what a release lists.
fn quoted(values: &[String]) -> String {
    values
        .iter()
        .map(|value| format!("{value:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A parsed `Release` body: the index digests and the release's own claims.
pub(crate) struct Release {
    /// Index path (relative to `dists/<suite>/`) to its size and digests.
    hashes: HashMap<String, (u64, Digests)>,
    acquire_by_hash: bool,
    /// How the release ranks its versions, from its `NotAutomatic` and
    /// `ButAutomaticUpgrades` fields.
    priority: ReleasePriority,
    architectures: Vec<String>,
    /// Whether the release says its `Architecture: all` packages are in every
    /// architecture's own index, so that `binary-all` is not read.
    all_in_each: bool,
    components: Vec<String>,
    valid_until: Option<String>,
    /// The release's own `Date:` field, as written. Read for provenance, held
    /// to be no further ahead of the clock than apt allows
    /// ([`check_date`](Self::check_date)), and held to the moment a snapshot
    /// mirror serving the release was taken
    /// ([`check_snapshot`](Self::check_snapshot)); freshness is judged against
    /// `Valid-Until`.
    date: Option<String>,
    /// The release's own `Suite:` field (for example `stable`), if present.
    suite: Option<String>,
    /// The release's own `Codename:` field (for example `trixie`), if present.
    codename: Option<String>,
}

impl Release {
    /// Parses a release body (the verified `InRelease` text, or a trusted
    /// `Release`).
    ///
    /// The `SHA256` and `SHA512` sections are read alike, and an index listed
    /// in both carries both digests. An index the lists state two sizes for,
    /// or two digests of one algorithm for, whether across the sections or
    /// twice in one, is left out: one of the two is wrong, and nothing says
    /// which. A line naming an index again with the same size and digest is
    /// the same line.
    pub(crate) fn parse(body: &str) -> Result<Release, Refusal> {
        let stanza = document::parse(body)
            .next()
            .ok_or_else(|| "the release file is empty".to_string())?;

        // A line the reader cannot use is dropped rather than failing the
        // release: a real archive's list names files this crate never asks for
        // — `Contents-amd64.gz`, the translation catalogues — and one of those
        // being unreadable is no reason to refuse the suite. An index the
        // bootstrap does want then goes missing, which is reported where it is
        // asked for.
        //
        // The digest is checked for shape as well as presence, because it is
        // not only compared: where the release declares `Acquire-By-Hash` it
        // becomes a path segment of the URL the index is fetched from. Anything
        // but lowercase hex of the algorithm's width could climb out of the
        // mirror root there, and for a repository trusted unsigned nothing has
        // vouched for the text at all.
        //
        // An index stated two ways is dropped, as the function's documentation
        // sets out.
        let mut listed: HashMap<String, (u64, [Option<String>; 2])> = HashMap::new();
        let mut conflicting = Vec::new();
        for (at, (algorithm, section)) in RECORDED.into_iter().enumerate() {
            let Some(list) = stanza.get(section) else {
                continue;
            };
            for line in list.lines() {
                let mut fields = line.split_whitespace();
                if let (Some(digest), Some(size), Some(path)) =
                    (fields.next(), fields.next(), fields.next())
                    && algorithm.is_hex(digest)
                    && let Some(size) = number::digits::<u64>(size)
                {
                    let entry = listed
                        .entry(path.to_string())
                        .or_insert_with(|| (size, [None, None]));
                    let differs = entry.1[at]
                        .as_deref()
                        .is_some_and(|stated| stated != digest);
                    if entry.0 != size || differs {
                        conflicting.push(path.to_string());
                    }
                    entry.1[at] = Some(digest.to_string());
                }
            }
        }
        for path in &conflicting {
            listed.remove(path);
        }
        let hashes = listed
            .into_iter()
            .filter_map(|(path, (size, [sha256, sha512]))| {
                let digests = Digests::from_fields(sha256.as_deref(), sha512.as_deref());
                Some((path, (size, digests.ok()??)))
            })
            .collect();

        let marked = |field: &str| {
            stanza
                .get(field)
                .is_some_and(|value| value.eq_ignore_ascii_case("yes"))
        };
        // A plan records both dates on one line, and apt 2.8.4 reads one folded
        // over several as the date its words spell. A field with no value
        // states no date, as apt reads it.
        let dated = |field: &str| {
            stanza
                .get(field)
                .and_then(|value| document::on_one_line(&value))
        };
        // `ButAutomaticUpgrades` qualifies `NotAutomatic` and means nothing on
        // its own: a release that is not marked lower stays at the default.
        let priority = match (marked("NotAutomatic"), marked("ButAutomaticUpgrades")) {
            (true, true) => ReleasePriority::AutomaticUpgrades,
            (true, false) => ReleasePriority::NotAutomatic,
            (false, _) => ReleasePriority::Default,
        };
        Ok(Release {
            hashes,
            acquire_by_hash: marked("Acquire-By-Hash"),
            priority,
            architectures: document::list(stanza.get("Architectures").as_deref()),
            // A list of the index kinds it says this of, matched as apt 2.8.4
            // matches it: `yes` says nothing, and neither does `packages`.
            all_in_each: document::list(stanza.get("No-Support-for-Architecture-all").as_deref())
                .iter()
                .any(|kind| kind == "Packages"),
            components: document::list(stanza.get("Components").as_deref()),
            valid_until: dated("Valid-Until"),
            date: dated("Date"),
            suite: stanza.get("Suite").map(|value| value.trim().to_string()),
            codename: stanza.get("Codename").map(|value| value.trim().to_string()),
        })
    }

    /// The release's `Date` field, on one line, where it states one.
    pub(crate) fn date(&self) -> Option<&str> {
        self.date.as_deref()
    }

    /// The release's `Valid-Until` field, on one line, where it states one.
    pub(crate) fn valid_until(&self) -> Option<&str> {
        self.valid_until.as_deref()
    }

    /// How the release ranks its versions against another release's.
    pub(crate) fn priority(&self) -> ReleasePriority {
        self.priority
    }

    /// Checks that the release binds to the requested `suite`, offers
    /// `architecture` and every requested component, and — when
    /// `require_valid_until` is set — carries a parseable `Valid-Until` that
    /// has not passed.
    ///
    /// A release that lists no architectures, or no components, makes no claim
    /// about them, and is read as offering every one, as apt reads it.
    /// `apt-ftparchive release` writes neither field unless it is configured
    /// to, so a local archive whose release states only its codename lists
    /// neither. None of this widens what is fetched: an index is read only
    /// where the release lists its digest, and one it does not list is refused
    /// where it is asked for.
    ///
    /// A refusal quotes what the release lists with `{:?}`, as it quotes the
    /// release's suite and codename: a trusted-unsigned release is a mirror's
    /// text, and a control character in it is escaped rather than written to
    /// the terminal the error is printed on. The architecture and the
    /// components asked for are the caller's, held to their own alphabet, and
    /// named bare.
    pub(crate) fn check(
        &self,
        suite: &str,
        architecture: &str,
        components: &[String],
        require_valid_until: bool,
    ) -> Result<(), Refusal> {
        self.check_suite(suite)?;
        if self.index_architectures(architecture).next().is_none() {
            return Err(format!(
                "the suite does not offer architecture {architecture} (offers {})",
                quoted(&self.architectures),
            ));
        }
        for component in components {
            if !self.offers_component(component) {
                return Err(format!(
                    "the suite does not offer component {component} (offers {})",
                    quoted(&self.components),
                ));
            }
        }
        self.check_date()?;
        self.check_freshness(require_valid_until)?;
        Ok(())
    }

    /// Refuses a release dated more than [`MAX_FUTURE_SECONDS`] after the
    /// system clock, whichever mirror served it and whatever its freshness
    /// posture, as apt's `Check-Date` refuses one.
    ///
    /// Measured against apt 2.8.4: a signed release, or an unsigned one a
    /// source trusts, dated 10 seconds ahead of the clock is read, and one
    /// dated 11 seconds ahead is refused as "not valid yet", with or without
    /// `Check-Valid-Until`. A `Date` that is absent or does not parse is not
    /// refused here, as apt reads such a release after a warning: it states
    /// no moment to be ahead of the clock by.
    fn check_date(&self) -> Result<(), Refusal> {
        let Some(date) = self.date.as_deref() else {
            return Ok(());
        };
        let Some(dated) = parse_rfc5322(date) else {
            return Ok(());
        };
        let now = clock()?;
        if not_valid_yet(dated, now) {
            return Err(format!(
                "the release is dated {date:?}, more than {MAX_FUTURE_SECONDS} seconds after \
                 the system clock's {}, so it is not valid yet",
                format_rfc5322(now),
            ));
        }
        Ok(())
    }

    /// Whether the release offers `architecture`: one it lists, or any where it
    /// lists none.
    fn offers_architecture(&self, architecture: &str) -> bool {
        self.architectures.is_empty()
            || self
                .architectures
                .iter()
                .any(|offered| offered == architecture)
    }

    /// The architectures whose indexes a root for `architecture` is resolved
    /// from: its own where the release offers it, and [`ALL`] where the release
    /// offers that and does not say the packages in it are in every
    /// architecture's index as well.
    ///
    /// A repository may publish its `Architecture: all` packages in `binary-all`
    /// alone, and one whose packages are all of them list no other architecture.
    /// Debian's own archive repeats them in each architecture's index and says
    /// so, in `No-Support-for-Architecture-all: Packages`. All of it as apt
    /// 2.8.4 was measured to read a release, one that lists no architecture
    /// included.
    pub(crate) fn index_architectures<'a>(
        &self,
        architecture: &'a str,
    ) -> impl Iterator<Item = &'a str> {
        let own = self.offers_architecture(architecture);
        let apart = architecture != ALL && self.offers_architecture(ALL) && !self.all_in_each;
        [(own, architecture), (apart, ALL)]
            .into_iter()
            .filter_map(|(read, architecture)| read.then_some(architecture))
    }

    /// Whether the release offers `component`: one it lists, or any where it
    /// lists none.
    ///
    /// A listed component is offered under its own name and, where it carries
    /// a `/`, under the part after the last one, as apt reads the field in
    /// `debReleaseIndex::Load`. The Debian security archive is the case this
    /// exists for: its release lists `updates/main`, its indexes are hashed
    /// under `main/`, and every Debian system names it `main` in its sources.
    fn offers_component(&self, component: &str) -> bool {
        self.components.is_empty()
            || self.components.iter().any(|offered| {
                offered == component
                    || offered
                        .rsplit_once('/')
                        .is_some_and(|(_, last)| last == component)
            })
    }

    /// Requires the release to identify as the requested suite: its own
    /// `Suite:` equal to it, or its `Codename:` equal to it where its `Suite:`
    /// is not another suite of that series.
    ///
    /// A single archive key signs the release of every suite of an archive,
    /// so the signature alone does not establish which suite was delivered.
    /// Without this binding a mirror (or a man-in-the-middle on the default
    /// plaintext transport) could answer a request for one suite with a
    /// genuine, validly-signed release for another: a silent cross-suite or
    /// downgrade substitution. apt compares the same fields and only warns on
    /// a mismatch; this refuses one. A request for a name that moves from one
    /// series to the next, `stable`, is bound to the name alone: a release of an
    /// earlier series signed while it was `stable` states the same `Suite:`.
    /// [`Newest`] is what holds a later run to the series an earlier one met.
    ///
    /// A Codename names one suite on Debian, where `trixie-security` and
    /// `trixie-updates` carry Codenames of their own, and a whole series on
    /// Ubuntu, which states `Codename: noble` in `noble-updates`,
    /// `noble-security`, `noble-backports` and `noble-proposed` alike. So a
    /// Codename binds the request only where the release's `Suite:`, if it
    /// states one, is not the request followed by `-` and a pocket's name.
    ///
    /// A suite may be a path, as Debian's security archive named its own through
    /// buster: `buster/updates`, whose release states the series alone,
    /// `Suite: oldstable` and `Codename: buster`. Such a request is bound by the
    /// path above its last segment, where the release lists that segment as the
    /// path its components are under, `updates/main`. apt drops the segment
    /// without asking for the second, which is what tells the release of
    /// `buster/updates` from that of `buster` here.
    fn check_suite(&self, requested: &str) -> Result<(), Refusal> {
        let nested = requested.rsplit_once('/').filter(|(_, area)| {
            self.components.iter().any(|component| {
                component
                    .strip_prefix(*area)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        });
        match nested {
            Some((series, _)) if self.check_identity(requested).is_err() => {
                self.check_identity(series)
            }
            _ => self.check_identity(requested),
        }
    }

    /// Requires the release to state `requested` as its `Suite:`, or as its
    /// `Codename:` where that names the suite rather than its series; see
    /// [`check_suite`](Self::check_suite).
    fn check_identity(&self, requested: &str) -> Result<(), Refusal> {
        let stated = |field: &Option<String>| {
            field
                .as_deref()
                .map_or_else(|| "absent".to_string(), |value| format!("{value:?}"))
        };
        if self.suite.as_deref() == Some(requested) {
            return Ok(());
        }
        if self.codename.as_deref() == Some(requested) {
            let Some(pocket) = self.suite.as_deref().filter(|suite| {
                suite
                    .strip_prefix(requested)
                    .is_some_and(|rest| rest.starts_with('-'))
            }) else {
                return Ok(());
            };
            return Err(format!(
                "the release is suite {pocket:?}, another suite of the series {requested}, which \
                 states the series' Codename"
            ));
        }
        Err(format!(
            "the release does not identify as suite {requested} (its Suite is {}, its Codename is {})",
            stated(&self.suite),
            stated(&self.codename),
        ))
    }

    /// Enforces release freshness when `require_valid_until` is set: a
    /// `Valid-Until` the release carries must be parseable and not in the
    /// past.
    ///
    /// A present field is enforced strictly — an unparseable value is a hard
    /// failure rather than a silent skip, and a passed deadline is a rejection
    /// — so a stale (but validly-signed) release cannot be replayed to deliver
    /// superseded, potentially vulnerable packages, and a format quirk cannot
    /// quietly disable the check. A clock before the epoch cannot evaluate the
    /// deadline, and the release is rejected rather than trusted blind. Only a
    /// signed release is held to a deadline, and verifying its signature
    /// already refuses such a clock, so in a bootstrap that branch is never
    /// reached. It stays because this check's answer should not depend on what
    /// its caller happened to check first.
    ///
    /// An *absent* `Valid-Until` is accepted, as `apt` accepts it: the Debian
    /// stable suite deliberately omits the field so its release does not expire
    /// between point releases, and rejecting that would break bootstrapping
    /// stable. Such a release simply carries no freshness bound. The caller
    /// relaxes the check entirely on a trusted local mirror, or when
    /// deliberately pinning a historical snapshot whose deadline has passed.
    fn check_freshness(&self, require_valid_until: bool) -> Result<(), Refusal> {
        if !require_valid_until {
            return Ok(());
        }
        let Some(valid_until) = self.valid_until.as_deref() else {
            return Ok(());
        };
        let deadline = parse_rfc5322(valid_until)
            .ok_or_else(|| format!("the release Valid-Until {valid_until:?} is unparseable"))?;
        let now = clock()?;
        if now > deadline {
            return Err(format!("the release expired at {valid_until:?}"));
        }
        Ok(())
    }

    /// Holds a release a snapshot mirror served to the moment the snapshot was
    /// taken, `taken`, as [`snapshot_taken`] reads it from the mirror's URL:
    /// the release is dated no later than that moment, and where it states a
    /// `Valid-Until`, was still valid at it.
    ///
    /// A snapshot's release is accepted past its `Valid-Until`, so nothing
    /// else bounds which past release it is. Over a plain transport, whatever
    /// answers for the snapshot URL could otherwise serve any release of the
    /// suite the key signed, and every one of them verifies. The release
    /// current at the moment the URL names is dated before it and valid at it,
    /// and one older than its own `Valid-Until` allows is not.
    ///
    /// A release that states no `Valid-Until`, as Debian's stable suite does,
    /// is bounded from above alone: one signed before an earlier point release
    /// passes as the current one does.
    ///
    /// apt 2.8.4 holds a snapshot's release to neither bound: it compares the
    /// `Date` with the clock alone, refusing one in the future, and judges
    /// `Valid-Until` against the clock, which refuses every past snapshot of a
    /// suite that states one unless `Check-Valid-Until` is off. A release that
    /// states no `Date`, which apt accepts with a warning, is refused here, as
    /// an unreadable one is: without it the release cannot be placed before
    /// the snapshot.
    pub(crate) fn check_snapshot(&self, taken: i64) -> Result<(), Refusal> {
        let when = format_rfc5322(taken);
        let Some(date) = self.date.as_deref() else {
            return Err(format!(
                "the release states no Date, so it cannot be held to the snapshot taken at {when}"
            ));
        };
        let dated = parse_rfc5322(date)
            .ok_or_else(|| format!("the release Date {date:?} is unparseable"))?;
        if dated > taken {
            return Err(format!(
                "the release is dated {date:?}, after the snapshot serving it was taken at {when}"
            ));
        }
        let Some(valid_until) = self.valid_until.as_deref() else {
            return Ok(());
        };
        let deadline = parse_rfc5322(valid_until)
            .ok_or_else(|| format!("the release Valid-Until {valid_until:?} is unparseable"))?;
        if deadline < taken {
            return Err(format!(
                "the release expired at {valid_until:?}, before the snapshot serving it was taken \
                 at {when}"
            ));
        }
        Ok(())
    }

    /// The size and the digests recorded for an index path, if any.
    pub(crate) fn digest(&self, path: &str) -> Option<(u64, &Digests)> {
        self.hashes
            .get(path)
            .map(|(size, digests)| (*size, digests))
    }

    /// Whether the archive publishes indexes under `by-hash/<algorithm>/<digest>`.
    pub(crate) fn acquire_by_hash(&self) -> bool {
        self.acquire_by_hash
    }
}

/// The architecture of a package that runs on every one, and of the index a
/// repository may keep such packages in.
const ALL: &str = "all";

/// The newest release a package cache records one mirror having served for one
/// suite, which a later run keeping the same cache refuses a release dated
/// before.
///
/// A signed release verifies whenever it was signed, so a mirror, or whatever
/// answers for one over plain HTTP, can serve a superseded release and the
/// packages it names. [`check_freshness`](Release::check_freshness) bounds its
/// age where the release states a `Valid-Until`, and Debian's stable suite
/// states none. This bounds it by what the mirror served before. A mirror is
/// told apart by its URL, so two mirrors an update apart are each held to
/// their own date, and a mirror that has served nothing yet is held to none.
///
/// The record keeps the release's `Codename` too, and a release stating another
/// is refused, whatever its date. A suite such as `stable` is a name for one
/// series after another, and the signature says nothing of which: every release
/// the key signed as `stable` verifies. The series is the repository's rather
/// than one mirror's, and it changes once in years, so mirror lag does not move
/// it: a release is held to the `Codename` the record of every mirror of its
/// repository names ([`among`](Self::among)), so failing the primary over to a
/// backstop that has served nothing yet does not reach an earlier series. A
/// snapshot backstop is held to the series as well
/// ([`hold_series`](Self::hold_series)), though not to a date, since a past
/// state is what it serves. apt refuses the same change until it is accepted,
/// and removing the records that name the earlier series accepts it here.
///
/// The record is a hidden file in the cache directory, [`NEWEST_PREFIX`] and
/// the SHA-256 of the mirror and the suite, holding both, the date, as
/// [`format_rfc5322`] writes it, and the codename where the release states one,
/// in the field-and-stanza form. A release whose codename spans more than one
/// line, which that form cannot hold, is refused rather than recorded as
/// another. The record is read as a cache entry is, only where no other user
/// could write it. Where one could, and where the calling user cannot read it,
/// the release is refused rather than held to nothing: a package another user
/// could write is downloaded again, and nothing can fetch the date a record
/// held again, so a file planted at the name would otherwise let a superseded
/// release through. A run writes its record at a mode no other user can write,
/// so such a file is not one it left. One lock in the cache, [`NEWEST_LOCK`],
/// serializes every record's read and replacement, so two runs never record an
/// older date over a newer one.
///
/// The record is as good as the directory it is in: a user who can remove a
/// file from the cache can make a run forget a date, and no check of the record
/// can tell that from a cache that never held one.
pub(crate) struct Newest {
    /// The cache directory.
    cache: PathBuf,
    /// The suite.
    suite: String,
    /// The record of the mirror that served the release.
    own: Place,
    /// The records of the repository's other mirrors, whose `Codename` the
    /// release is held to as well.
    others: Vec<Place>,
}

/// Where one mirror's record for a suite is, and the mirror it is of.
struct Place {
    /// The mirror's URL.
    mirror: String,
    /// The record's path in the cache.
    path: PathBuf,
}

impl Place {
    /// The record `mirror` has for `suite` in the package cache `cache`.
    fn of(cache: &Path, mirror: &str, suite: &str) -> Place {
        let key = Algorithm::Sha256.hex_of(format!("{mirror}\n{suite}").as_bytes());
        Place {
            mirror: mirror.to_string(),
            path: cache.join(format!("{NEWEST_PREFIX}{key}")),
        }
    }
}

/// What a [`Newest`] record says of the release it was written for.
struct Recorded {
    /// The release's date, as a Unix timestamp.
    date: i64,
    /// Its `Codename`, where it states one.
    codename: Option<String>,
}

/// What a record's name begins with, before the digest of what it records.
const NEWEST_PREFIX: &str = ".fcage-release.";

/// The name of the lock beside the records.
const NEWEST_LOCK: &str = ".fcage-release.lock";

/// The most of a record read, past which it is refused: four short fields.
const NEWEST_MAX_BYTES: u64 = 4096;

impl Newest {
    /// The record of the newest release `mirror` served for `suite`, in the
    /// package cache `cache`.
    pub(crate) fn of(cache: &Path, mirror: &str, suite: &str) -> Newest {
        Newest {
            cache: cache.to_path_buf(),
            suite: suite.to_string(),
            own: Place::of(cache, mirror, suite),
            others: Vec::new(),
        }
    }

    /// The same record, beside those of `mirrors`, every mirror of the
    /// repository, whose `Codename` a release is held to as well. The mirror
    /// the record is of is passed over among them.
    pub(crate) fn among(mut self, mirrors: &[String]) -> Newest {
        self.others = mirrors
            .iter()
            .filter(|mirror| **mirror != self.own.mirror)
            .map(|mirror| Place::of(&self.cache, mirror, &self.suite))
            .collect();
        self
    }

    /// Holds `release`, which `subject` names, to the date and the codename
    /// recorded, and records its own where it is later.
    ///
    /// A release dated before the mirror's record is refused, and so is one
    /// stating no date the record can be held against, or a codename other than
    /// one the record of any mirror [`among`](Self::among) names. One dated as
    /// the record is, the mirror serving the same release again, is accepted.
    /// Where nothing is recorded, the release's date becomes the record, and a
    /// release stating none leaves nothing to record.
    ///
    /// # Errors
    ///
    /// [`DebianError::Release`] naming `subject` for a release the records
    /// refuse, and [`DebianError::Io`] for a record that cannot be read or
    /// written, one another user could write, or one that does not read as a
    /// record of its mirror and suite.
    pub(crate) fn hold(&self, release: &Release, subject: &str) -> Result<(), DebianError> {
        self.held(release, subject, true)
    }

    /// Holds `release`, which a snapshot backstop served and `subject` names,
    /// to the codename the record of every mirror [`among`](Self::among)
    /// names, and to no date, recording nothing.
    ///
    /// A snapshot serves a past state of the repository, so its release is
    /// older than the live mirrors' by design and a date proves nothing. Its
    /// series is still the repository's: a snapshot taken before the suite
    /// moved to a later series serves the earlier one, and answering for the
    /// suite with it is the same step back whoever made it.
    ///
    /// # Errors
    ///
    /// As [`hold`](Self::hold).
    pub(crate) fn hold_series(&self, release: &Release, subject: &str) -> Result<(), DebianError> {
        self.held(release, subject, false)
    }

    /// [`hold`](Self::hold), recording the release's date where `dated` says
    /// so, and [`hold_series`](Self::hold_series) where it does not.
    fn held(&self, release: &Release, subject: &str, dated: bool) -> Result<(), DebianError> {
        let date = release.date().and_then(parse_rfc5322);
        let refuse = |reason: String| DebianError::release(subject, reason);
        let lock = self.cache.join(NEWEST_LOCK);
        if !self.cache.is_dir() {
            // No cache holds no record to be held to, and one is made only for
            // a record to be written into it.
            if !dated || date.is_none() {
                return Ok(());
            }
            cache::create_dir(&self.cache)
                .map_err(DebianError::at("creating the package cache", &self.cache))?;
        }
        let _held = lock_exclusive(&lock).map_err(DebianError::at("locking", &lock))?;
        let recorded = self.read(&self.own)?;
        let codename = release.codename.as_deref();
        // Every record of the repository that names another series than the
        // release states, the mirror's own first.
        let mut other_series = Vec::new();
        let mut note = |place, series: Option<String>| {
            if let Some(series) = series.filter(|series| Some(series.as_str()) != codename) {
                other_series.push((place, series));
            }
        };
        note(
            &self.own,
            recorded.as_ref().and_then(|record| record.codename.clone()),
        );
        for place in &self.others {
            note(place, self.read(place)?.and_then(|record| record.codename));
        }
        if !other_series.is_empty() {
            let stated = codename.map_or_else(
                || "no Codename".to_string(),
                |codename| format!("the Codename {codename:?}"),
            );
            let recorded: Vec<String> = other_series
                .iter()
                .map(|(place, series)| format!("{} serving {series:?}", place.mirror))
                .collect();
            let paths: Vec<String> = other_series
                .iter()
                .map(|(place, _)| place.path.display().to_string())
                .collect();
            return Err(refuse(format!(
                "it states {stated}, where this cache records {} as the suite; remove {} to \
                 accept the change",
                recorded.join(", "),
                paths.join(", "),
            )));
        }
        if !dated {
            return Ok(());
        }
        match (recorded.map(|recorded| recorded.date), date) {
            (Some(recorded), Some(dated)) if dated < recorded => Err(refuse(format!(
                "it is dated {:?}, before the {:?} this cache records as the newest release \
                 the mirror served for the suite",
                release.date().unwrap_or_default(),
                format_rfc5322(recorded),
            ))),
            (Some(recorded), None) => Err(refuse(format!(
                "it states no Date to hold to the {:?} this cache records as the newest \
                 release the mirror served for the suite",
                format_rfc5322(recorded),
            ))),
            (Some(recorded), Some(dated)) if dated == recorded => Ok(()),
            (_, Some(dated)) => {
                let mut draft = Draft::new();
                draft.put("Mirror", &self.own.mirror);
                draft.put("Suite", &self.suite);
                draft.put("Date", &format_rfc5322(dated));
                // Empty where the release states it so, since that is what the
                // next release is compared with.
                if let Some(codename) = codename {
                    draft.put_allowing_empty("Codename", codename);
                }
                let mut record = String::new();
                draft.render(&mut record).map_err(|Refused(reason)| {
                    refuse(format!("this cache cannot record it: {reason}"))
                })?;
                write_atomically(&self.own.path, record.as_bytes()).map_err(DebianError::at(
                    "recording the release date in",
                    &self.own.path,
                ))
            }
            (None, None) => Ok(()),
        }
    }

    /// What the record at `place` holds, or `None` where there is none.
    fn read(&self, place: &Place) -> Result<Option<Recorded>, DebianError> {
        let unreadable = |err: io::Error| {
            DebianError::at("reading the release date recorded in", &place.path)(err)
        };
        let file = match cache::open_own_entry(&place.path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                return Err(unreadable(io::Error::new(
                    err.kind(),
                    format!(
                        "{err}; remove it to record the next release afresh, and keep the cache \
                         where no other user can write"
                    ),
                )));
            }
            Err(err) => return Err(unreadable(err)),
        };
        let held = read_within(file, NEWEST_MAX_BYTES)
            .map_err(unreadable)?
            .ok_or_else(|| {
                unreadable(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    format!(
                        "it holds more than the {NEWEST_MAX_BYTES} bytes a record is read to; \
                         remove it to record the next release afresh"
                    ),
                ))
            })?;
        // A record that is not text is refused as one of another mirror is.
        let text = String::from_utf8(held).unwrap_or_default();
        let stanza = document::parse(&text).next();
        let field = |name: &str| {
            stanza
                .as_ref()
                .and_then(|stanza| stanza.get(name))
                .map(|value| value.trim().to_string())
        };
        let ours = field("Mirror").as_deref() == Some(place.mirror.as_str())
            && field("Suite").as_deref() == Some(self.suite.as_str());
        match field("Date").as_deref().and_then(parse_rfc5322) {
            Some(date) if ours => Ok(Some(Recorded {
                date,
                codename: field("Codename"),
            })),
            _ => Err(unreadable(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "it is not a record of {:?} for {}; remove it to record the next release \
                     afresh",
                    place.mirror, self.suite,
                ),
            ))),
        }
    }
}

/// The system clock, as a Unix timestamp, for judging a release's dates.
///
/// A clock before the epoch cannot judge one, and the release is refused
/// rather than trusted blind.
fn clock() -> Result<i64, Refusal> {
    now_epoch().ok_or_else(|| {
        "the system clock is before the Unix epoch, so the release's dates cannot be judged"
            .to_string()
    })
}

/// The moment a snapshot mirror serves its repository at, as a Unix timestamp,
/// where the mirror's URL states one: a final path segment `YYYYMMDDTHHMMSSZ`,
/// as `http://snapshot.debian.org/archive/debian/20260101T000000Z/` and
/// `https://snapshot.ubuntu.com/ubuntu/20260101T000000Z` spell it, and as
/// apt's `Snapshot` option takes its id.
///
/// `None` for a URL ending in anything else, and for a segment of that shape
/// naming no instant, such as a thirteenth month: such a mirror's release is
/// held to no moment.
pub(crate) fn snapshot_taken(mirror: &str) -> Option<i64> {
    // The last segment that is not empty, so a URL ending in a `/` reads as
    // one that does not.
    let segment = mirror
        .rsplit('/')
        .find(|segment| !segment.is_empty())?
        .as_bytes();
    if segment.len() != 16 || segment[8] != b'T' || segment[15] != b'Z' {
        return None;
    }
    let field = |at: usize, width: usize| number::digits::<i64>(&segment[at..at + width]);
    let (year, month, day) = (field(0, 4)?, field(4, 2)?, field(6, 2)?);
    let (hour, minute, second) = (field(9, 2)?, field(11, 2)?, field(13, 2)?);
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    days_from_civil(year, month, day)?
        .checked_mul(86400)?
        .checked_add(hour * 3600 + minute * 60 + second)
}

/// Parses an RFC 5322 date (`Sat, 11 Jul 2026 09:02:23 UTC`) to a Unix
/// timestamp.
///
/// The trailing zone is honored: the Debian archive stamps `UTC`, but a
/// numeric offset such as `+0000` or `-0500` is applied so a format change
/// does not misread the time by the offset. A value that does not parse —
/// including one with an unrecognized zone — returns `None`, which the
/// caller treats as a freshness failure rather than a silent pass.
///
/// Reading is deliberately lenient about shape where the shape cannot change
/// which instant is named: field widths are not enforced, a signed day such as
/// `+11` is accepted, and anything following the zone is ignored. Every field is
/// still range-checked, so leniency about spelling never becomes leniency about
/// the deadline: a value this accepts names exactly one instant.
pub(super) fn parse_rfc5322(text: &str) -> Option<i64> {
    let mut fields = text.split_whitespace();
    // Optional "Dow," leader.
    let mut first = fields.next()?;
    if first.ends_with(',') {
        first = fields.next()?;
    }
    let day: i64 = first.parse().ok()?;
    let month = match fields.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = fields.next()?.parse().ok()?;
    let mut time = fields.next()?.split(':');
    let hour: i64 = time.next()?.parse().ok()?;
    let minute: i64 = time.next()?.parse().ok()?;
    let second: i64 = time.next().unwrap_or("0").parse().ok()?;
    // The civil-date arithmetic below is happy to roll an out-of-range field
    // over — `32 Jan` would land in February — which would read a malformed
    // deadline as a slightly wrong one instead of the documented hard failure.
    // A leap second is the one deliberate tolerance, since a stamp may carry
    // `:60`.
    if !(1..=days_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        // A stamp may carry a leap second, so 60 is the ceiling here.
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let offset = parse_zone(fields.next()?)?;
    // Checked throughout: an absurd year, hour, or minute overflows to `None`,
    // which the caller treats as a freshness failure rather than a wrapped,
    // bogus deadline.
    let local = days_from_civil(year, month, day)?
        .checked_mul(86400)?
        .checked_add(hour.checked_mul(3600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    // The parsed fields name a wall-clock time in the given zone; subtract the
    // zone's offset from UTC to reach the Unix timestamp.
    local.checked_sub(offset)
}

/// Parses an RFC 5322 zone into its offset from UTC in seconds. Handles the
/// `UTC`/`GMT`/`UT`/`Z` forms and a numeric `+HHMM`/`-HHMM` offset; any other
/// token is unrecognized and returns `None`, one with a sign inside the offset
/// among them: `+-905` names an instant by whichever half the sign is taken to
/// belong to.
fn parse_zone(token: &str) -> Option<i64> {
    match token {
        "UTC" | "GMT" | "UT" | "Z" => Some(0),
        _ => {
            let bytes = token.as_bytes();
            if bytes.len() != 5 {
                return None;
            }
            let sign = match bytes[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let hours: i64 = number::digits(&bytes[1..3])?;
            let minutes: i64 = number::digits(&bytes[3..5])?;
            if hours >= 24 || minutes >= 60 {
                return None;
            }
            Some(sign * (hours * 3600 + minutes * 60))
        }
    }
}

/// Formats a Unix timestamp as the RFC 5322 date a `Release` stamps, for
/// example `Sat, 11 Jul 2026 09:02:23 UTC`.
///
/// The zone is spelled `UTC` rather than `+0000`, which is what the Debian
/// archive stamps and what every client that reads one therefore accepts;
/// [`parse_rfc5322`] reads either. The result round-trips through it.
///
/// Every timestamp formats, including one before the epoch: the field records
/// when a pool was published rather than gating anything, so an odd clock
/// yields an odd date instead of failing the publish that carries it.
pub(super) fn format_rfc5322(epoch: i64) -> String {
    // Floored division throughout, so a pre-epoch timestamp borrows into the
    // previous day rather than truncating toward zero into the next one.
    let days = epoch.div_euclid(86400);
    let seconds = epoch.rem_euclid(86400);
    let (year, month, day) = civil_from_days(days);
    // 1970-01-01 was a Thursday, the fourth day of a week starting Sunday.
    let weekday =
        ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"][(days + 4).rem_euclid(7) as usize];
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(month - 1) as usize];
    format!(
        "{weekday}, {day:02} {month_name} {year:04} {:02}:{:02}:{:02} UTC",
        seconds / 3600,
        (seconds / 60) % 60,
        seconds % 60,
    )
}

/// The civil date for a count of days since the Unix epoch (Howard Hinnant's
/// algorithm), the inverse of [`days_from_civil`].
///
/// Total where its inverse is checked: the input is a day count derived from a
/// timestamp rather than parsed from a document, so there is no absurd year to
/// reject, and the arithmetic cannot overflow for any `i64` a clock produces.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719468;
    let era = shifted.div_euclid(146097);
    let day_of_era = shifted.rem_euclid(146097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    // The algorithm counts years from March, so January and February belong to
    // the following civil year.
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// The number of days in `month` of `year`, for bounding a parsed date. The
/// Gregorian leap rule applies, so February is 29 days only in a leap year.
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            if leap { 29 } else { 28 }
        }
    }
}

/// Days since the Unix epoch for a civil date (Howard Hinnant's algorithm), the
/// inverse of [`civil_from_days`], or `None` if the arithmetic overflows for an
/// absurd year — treated by the caller as an unparseable, and therefore stale,
/// date.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let year = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = if year >= 0 {
        year
    } else {
        year.checked_sub(399)?
    } / 400;
    let year_of_era = year.checked_sub(era.checked_mul(400)?)?;
    let month_index = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = ((153 * month_index + 2) / 5)
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era / 4)?
        .checked_sub(year_of_era / 100)?
        .checked_add(day_of_year)?;
    era.checked_mul(146097)?
        .checked_add(day_of_era)?
        .checked_sub(719468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_suite_that_changes_its_series_is_refused_until_the_record_is_removed() {
        // `stable` is one series and then the next, and the key signs both. A
        // change is refused whichever way it goes, as apt refuses one.
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("debian-newest-codename");
        let cache = scratch.join("cache");
        let newest = Newest::of(&cache, "http://deb.example/debian", "stable");
        let stable = |codename: &str, day: u32| {
            Release::parse(&format!(
                "Suite: stable\n{codename}Date: Sat, {day} May 2025 10:00:00 UTC\n"
            ))
            .unwrap()
        };
        newest
            .hold(&stable("Codename: trixie\n", 10), "first")
            .unwrap();
        newest
            .hold(&stable("Codename: trixie\n", 17), "point release")
            .unwrap();
        for other in ["Codename: forky\n", ""] {
            let Err(DebianError::Release { reason, .. }) = newest.hold(&stable(other, 24), "moved")
            else {
                panic!("{other:?} is another series");
            };
            assert!(
                reason.contains("\"trixie\"") && reason.contains(NEWEST_PREFIX),
                "{reason}"
            );
        }
        let record = std::fs::read_dir(&cache)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| *path == newest.own.path)
            .expect("the record the refusal names");
        std::fs::remove_file(record).unwrap();
        newest
            .hold(&stable("Codename: forky\n", 24), "accepted")
            .unwrap();
    }

    #[test]
    fn a_codename_no_record_can_hold_is_refused_as_it_arrives() {
        // A folded value would be written as two lines and read back as the
        // first, so the same release would be refused the next time as one of
        // another series.
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("debian-newest-folded");
        let newest = Newest::of(
            &scratch.join("cache"),
            "http://deb.example/debian",
            "stable",
        );
        let release = Release::parse(
            "Suite: stable\nCodename: tri\n xie\nDate: Sat, 10 May 2025 10:00:00 UTC\n",
        )
        .unwrap();
        let err = newest
            .hold(&release, "the release")
            .expect_err("a folded codename is refused");
        assert!(
            matches!(&err, DebianError::Release { reason, .. }
                if reason.contains("Codename") && reason.contains("more than one line")),
            "{err}",
        );
        assert!(!newest.own.path.exists(), "nothing is recorded");
    }

    /// A release of trixie dated `date`, or stating no date.
    fn dated(date: Option<&str>) -> Release {
        let date = date
            .map(|date| format!("Date: {date}\n"))
            .unwrap_or_default();
        Release::parse(&format!("Suite: trixie\n{date}")).unwrap()
    }

    #[test]
    fn a_release_older_than_the_newest_a_mirror_served_is_refused() {
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("debian-newest");
        let cache = scratch.join("cache");
        let mirror = "http://deb.example/debian";
        let newest = Newest::of(&cache, mirror, "trixie");
        let (older, newer, newest_yet) = (
            Some("Sat, 10 May 2025 10:00:00 UTC"),
            Some("Sat, 17 May 2025 10:00:00 UTC"),
            Some("Sat, 24 May 2025 10:00:00 UTC"),
        );

        // The first release is recorded, in a cache made for it, and the same
        // release again is accepted.
        newest.hold(&dated(newer), "newer").unwrap();
        newest.hold(&dated(newer), "newer").unwrap();
        let refused = |date| match newest.hold(&dated(date), "replayed") {
            Err(DebianError::Release { subject, reason }) => {
                assert_eq!(subject, "replayed");
                reason
            }
            other => panic!("{date:?} is refused: {other:?}"),
        };
        assert!(refused(older).contains("before"));
        assert!(refused(None).contains("no Date"));

        // A later release moves the record, and the one before it is refused.
        newest.hold(&dated(newest_yet), "newest").unwrap();
        refused(newer);

        // Another mirror, or another suite, is held to a record of its own.
        Newest::of(&cache, "http://mirror.example/debian", "trixie")
            .hold(&dated(older), "elsewhere")
            .unwrap();
        Newest::of(&cache, mirror, "bookworm")
            .hold(&dated(older), "bookworm")
            .unwrap();
    }

    #[test]
    fn a_record_that_cannot_be_trusted_is_not_read_as_none() {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = ferroday_cage_testkit::scratch::Scratch::new("debian-newest-shared");
        let newest = Newest::of(&scratch, "http://deb.example/debian", "trixie");
        let date = |date| dated(Some(date));
        newest
            .hold(&date("Sat, 24 May 2025 10:00:00 UTC"), "newer")
            .unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&newest.own.path, std::fs::Permissions::from_mode(mode))
                .unwrap();
        };
        // Refused with the record named, for a release older than what the
        // record held and for a newer one alike, and the file is left as it is.
        let refused = |released| match newest.hold(&date(released), "replayed") {
            Err(DebianError::Io { path, source, .. }) => {
                assert_eq!(path, newest.own.path);
                source
            }
            other => panic!("{released}: {other:?}"),
        };
        let held = std::fs::read(&newest.own.path).unwrap();
        for writable in [0o666, 0o664] {
            mode(writable);
            for released in [
                "Sat, 10 May 2025 10:00:00 UTC",
                "Sat, 31 May 2025 10:00:00 UTC",
            ] {
                let err = refused(released);
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
                assert!(err.to_string().contains("remove it"), "{err}");
            }
            assert_eq!(std::fs::read(&newest.own.path).unwrap(), held);
        }

        // A record of the run's own that does not read as one is refused
        // rather than read as no record.
        mode(0o644);
        std::fs::write(&newest.own.path, b"Mirror: elsewhere\n").unwrap();
        refused("Sat, 31 May 2025 10:00:00 UTC");

        // A record is read whole up to the bound, and refused past it, or where
        // it is not text, with what to do about it, rather than cut or misread.
        let bound = usize::try_from(NEWEST_MAX_BYTES).unwrap();
        let padded = |length| {
            let mut padded = held.clone();
            padded.resize(length, b'\n');
            padded
        };
        std::fs::write(&newest.own.path, padded(bound)).unwrap();
        newest
            .hold(&date("Sat, 31 May 2025 10:00:00 UTC"), "at the bound")
            .unwrap();
        std::fs::write(&newest.own.path, padded(bound + 1)).unwrap();
        let err = refused("Sat, 31 May 2025 10:00:00 UTC");
        assert_eq!(err.kind(), io::ErrorKind::FileTooLarge, "{err}");
        assert!(err.to_string().contains("remove it"), "{err}");
        let mut binary = held.clone();
        binary.push(0xff);
        std::fs::write(&newest.own.path, binary).unwrap();
        let err = refused("Sat, 31 May 2025 10:00:00 UTC");
        assert!(err.to_string().contains("remove it"), "{err}");

        // Removed, as the refusals say, the next release is recorded, at a mode
        // no other user can write.
        std::fs::remove_file(&newest.own.path).unwrap();
        newest
            .hold(&date("Sat, 31 May 2025 10:00:00 UTC"), "afresh")
            .unwrap();
        let mode = std::fs::metadata(&newest.own.path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o022, 0);
    }

    #[test]
    fn a_record_this_user_cannot_read_is_not_read_as_none() {
        use std::os::unix::fs::PermissionsExt as _;

        if !ferroday_cage_testkit::require::not_root("root reads a file of any mode") {
            return;
        }
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("debian-newest-unreadable");
        let newest = Newest::of(&scratch, "http://deb.example/debian", "trixie");
        std::fs::write(&newest.own.path, b"").unwrap();
        std::fs::set_permissions(&newest.own.path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let held = newest.hold(&dated(Some("Sat, 24 May 2025 10:00:00 UTC")), "released");
        assert!(
            matches!(
                &held,
                Err(DebianError::Io { path, source, .. })
                    if *path == newest.own.path && source.kind() == io::ErrorKind::PermissionDenied
            ),
            "{held:?}",
        );
    }

    #[test]
    fn an_index_listed_under_both_algorithms_carries_both_digests() {
        // Ubuntu's development series lists its indexes under SHA512 alone.
        let sha256 = "a".repeat(64);
        let sha512 = "b".repeat(128);
        let release = Release::parse(&format!(
            "\
Suite: tenacious
SHA256:
 {sha256} 111 main/binary-amd64/Packages
 {sha256} 333 main/binary-amd64/Packages.gz
SHA512:
 {sha512} 111 main/binary-amd64/Packages
 {sha512} 222 main/binary-amd64/Packages.xz
 {sha512} 334 main/binary-amd64/Packages.gz
 {sha256} 444 main/binary-arm64/Packages
",
        ))
        .unwrap();
        let listed = |path: &str| {
            release
                .digest(path)
                .map(|(size, digests)| (size, digests.sha256(), digests.sha512()))
        };
        assert_eq!(
            listed("main/binary-amd64/Packages"),
            Some((111, Some(sha256.as_str()), Some(sha512.as_str())))
        );
        assert_eq!(
            listed("main/binary-amd64/Packages.xz"),
            Some((222, None, Some(sha512.as_str())))
        );
        // Two sizes for one index are two claims, one of them wrong.
        assert_eq!(listed("main/binary-amd64/Packages.gz"), None);
        // A SHA-256 is not a SHA-512 because it sits in that section.
        assert_eq!(listed("main/binary-arm64/Packages"), None);
    }

    #[test]
    fn an_index_listed_twice_in_one_section_is_kept_only_where_the_lines_agree() {
        let (first, second) = ("a".repeat(64), "c".repeat(64));
        let release = Release::parse(&format!(
            "\
Suite: tenacious
SHA256:
 {first} 111 main/binary-amd64/Packages
 {first} 111 main/binary-amd64/Packages
 {first} 222 main/binary-amd64/Packages.xz
 {second} 222 main/binary-amd64/Packages.xz
",
        ))
        .unwrap();
        assert!(release.digest("main/binary-amd64/Packages").is_some());
        // Two digests at one size are two claims, one of them wrong.
        assert!(release.digest("main/binary-amd64/Packages.xz").is_none());
    }

    #[test]
    fn release_parses_hashes_and_claims() {
        let plain = "a".repeat(64);
        let compressed = "b".repeat(64);
        let body = format!(
            "\
Suite: stable
Codename: trixie
Architectures: all amd64 arm64
No-Support-for-Architecture-all: Packages
Components: main contrib
Acquire-By-Hash: yes
SHA256:
 {plain} 111 main/binary-amd64/Packages
 {compressed} 222 main/binary-amd64/Packages.xz
 not-a-digest 333 main/binary-amd64/Packages.gz
 ../../../../etc/passwd 444 main/binary-arm64/Packages
",
        );
        let release = Release::parse(&body).unwrap();
        assert!(release.acquire_by_hash());
        assert_eq!(
            release
                .digest("main/binary-amd64/Packages.xz")
                .map(|(size, digests)| (size, digests.sha256())),
            Some((222, Some(compressed.as_str()))),
        );
        // A digest that is not 64 lowercase hex characters is dropped rather
        // than carried: where the release declares Acquire-By-Hash it becomes a
        // path segment of the URL its index is fetched from, and for a
        // repository trusted unsigned nothing has vouched for the text. The
        // index then reads as absent, which is reported where it is asked for.
        assert_eq!(release.digest("main/binary-amd64/Packages.gz"), None);
        assert_eq!(release.digest("main/binary-arm64/Packages"), None);
        // The requested suite may match either the Suite or the Codename.
        release
            .check("stable", "amd64", &["main".to_string()], false)
            .unwrap();
        release
            .check("trixie", "amd64", &["main".to_string()], false)
            .unwrap();
        assert!(release.check("stable", "riscv64", &[], false).is_err());
        assert!(
            release
                .check("stable", "amd64", &["nonfree".to_string()], false)
                .is_err()
        );
    }

    #[test]
    fn a_folded_date_is_the_date_its_words_spell_and_an_empty_one_is_none() {
        // As apt 2.8.4 reads each: a `Valid-Until` folded over two lines
        // expires, and one stating nothing is one the release does not state.
        let release = |fields: &str| {
            Release::parse(&format!("Suite: trixie\n{fields}")).expect("the release parses")
        };
        for folded in [
            "Sat, 11 Jul\n 2026 09:02:23 UTC",
            "\n Sat, 11 Jul 2026\n\t09:02:23 UTC",
            "Sat, 11 Jul\r 2026 09:02:23 UTC",
        ] {
            let release = release(&format!("Date: {folded}\nValid-Until: {folded}\n"));
            for date in [release.date(), release.valid_until()] {
                assert_eq!(date, Some("Sat, 11 Jul 2026 09:02:23 UTC"), "{folded:?}");
            }
            let err = release.check_freshness(true).unwrap_err();
            assert!(err.contains("expired"), "{err}");
        }
        let undated = release("Date:\nValid-Until: \n");
        assert_eq!((undated.date(), undated.valid_until()), (None, None));
        undated
            .check_freshness(true)
            .expect("a release that states no deadline has not passed one");
    }

    #[test]
    fn a_release_ranks_itself_by_its_automatic_fields() {
        let rank = |fields: &str| {
            Release::parse(&format!("Suite: x\n{fields}"))
                .unwrap()
                .priority()
        };
        assert_eq!(rank(""), ReleasePriority::Default);
        // experimental's marking.
        assert_eq!(rank("NotAutomatic: yes\n"), ReleasePriority::NotAutomatic);
        // A backports suite's marking.
        assert_eq!(
            rank("NotAutomatic: yes\nButAutomaticUpgrades: yes\n"),
            ReleasePriority::AutomaticUpgrades,
        );
        // The qualifier alone, and a value other than yes, leave the default.
        assert_eq!(
            rank("ButAutomaticUpgrades: yes\n"),
            ReleasePriority::Default
        );
        assert_eq!(rank("NotAutomatic: no\n"), ReleasePriority::Default);
        assert_eq!(rank("NotAutomatic: Yes\n"), ReleasePriority::NotAutomatic);
        // The ranks order as apt's priorities do: 1, 100, 500.
        assert!(ReleasePriority::NotAutomatic < ReleasePriority::AutomaticUpgrades);
        assert!(ReleasePriority::AutomaticUpgrades < ReleasePriority::Default);
    }

    #[test]
    fn a_prefixed_component_is_offered_under_its_last_segment() {
        // The Debian security archive's release, as served: the components are
        // listed with an `updates/` prefix, and the indexes are hashed without
        // one. apt accepts `main` here, and so must the provisioner.
        let body = "\
Suite: testing-security
Codename: forky-security
Architectures: amd64 arm64
Components: updates/main updates/contrib updates/non-free-firmware updates/non-free
";
        let release = Release::parse(body).unwrap();
        let wanted = ["main", "contrib", "non-free", "non-free-firmware"].map(String::from);
        release
            .check("forky-security", "arm64", &wanted, false)
            .expect("each component is offered under its last segment");
        // The listed spelling is still offered as written.
        release
            .check(
                "forky-security",
                "arm64",
                &["updates/main".to_string()],
                false,
            )
            .expect("the advertised spelling is offered too");
        // A suffix that merely ends the same way is not the segment.
        let err = release
            .check("forky-security", "arm64", &["ain".to_string()], false)
            .unwrap_err();
        assert!(err.contains("does not offer component ain"), "{err}");
        // And an unprefixed component a release does not list stays refused.
        let err = release
            .check(
                "forky-security",
                "arm64",
                &["restricted".to_string()],
                false,
            )
            .unwrap_err();
        assert!(
            err.contains(r#"offers "updates/main", "updates/contrib""#),
            "the refusal quotes the release's own spelling: {err}"
        );
    }

    #[test]
    fn a_release_listing_no_architectures_or_components_offers_every_one() {
        // A release naming only its codename, as `apt-ftparchive release`
        // writes one configured with nothing else.
        let release = Release::parse("Codename: local\n").unwrap();
        let wanted = ["main", "contrib"].map(String::from);
        release
            .check("local", "arm64", &wanted, false)
            .expect("a release listing neither field offers every one");
        // A listed field is a claim, and what it does not name stays refused.
        let release = Release::parse("Codename: local\nArchitectures: amd64\n").unwrap();
        let err = release.check("local", "arm64", &wanted, false).unwrap_err();
        assert!(
            err.contains(r#"does not offer architecture arm64 (offers "amd64")"#),
            "{err}"
        );
        let release = Release::parse("Codename: local\nComponents: main\n").unwrap();
        let err = release.check("local", "arm64", &wanted, false).unwrap_err();
        assert!(
            err.contains(r#"does not offer component contrib (offers "main")"#),
            "{err}"
        );
    }

    #[test]
    fn a_release_for_the_wrong_suite_is_rejected() {
        // A genuine, well-formed release whose Suite and Codename are both a
        // different suite than requested is refused: a single archive key
        // signs every suite, so only this binding stops a cross-suite swap.
        let body = "\
Suite: oldstable
Codename: bookworm
Architectures: amd64
Components: main
";
        let release = Release::parse(body).unwrap();
        let err = release
            .check("trixie", "amd64", &["main".to_string()], false)
            .unwrap_err();
        assert!(err.contains("does not identify as suite trixie"), "{err}");
        // The matching suite passes the same check.
        release
            .check("bookworm", "amd64", &["main".to_string()], false)
            .unwrap();
    }

    #[test]
    fn a_codename_does_not_bind_another_pocket_of_its_series() {
        // Ubuntu states the series' Codename in every pocket of it, and one
        // key signs them all, so a pocket's genuine release answering a
        // request for the series is refused, whichever pocket it is.
        let wanted = ["main".to_string()];
        for pocket in ["proposed", "updates", "security", "backports"] {
            let body = format!("Suite: noble-{pocket}\nCodename: noble\n");
            let release = Release::parse(&body).unwrap();
            let err = release.check("noble", "amd64", &wanted, false).unwrap_err();
            assert!(
                err.contains(&format!(
                    r#"the release is suite "noble-{pocket}", another suite of the series noble"#
                )),
                "{err}"
            );
            // The pocket asked for by its own name binds.
            release
                .check(&format!("noble-{pocket}"), "amd64", &wanted, false)
                .unwrap();
        }
        // The series' own release binds by either field.
        let release = Release::parse("Suite: noble\nCodename: noble\n").unwrap();
        release.check("noble", "amd64", &wanted, false).unwrap();
        // Debian names each suite's Codename apart, and a release binds by its
        // Codename where its Suite is the alias it is known by.
        let release = Release::parse("Suite: stable\nCodename: trixie\n").unwrap();
        release.check("trixie", "amd64", &wanted, false).unwrap();
        release.check("stable", "amd64", &wanted, false).unwrap();
        let release =
            Release::parse("Suite: stable-security\nCodename: trixie-security\n").unwrap();
        release
            .check("trixie-security", "amd64", &wanted, false)
            .unwrap();
        assert!(release.check("trixie", "amd64", &wanted, false).is_err());
        // A release stating only its Codename binds by it.
        let release = Release::parse("Codename: noble\n").unwrap();
        release.check("noble", "amd64", &wanted, false).unwrap();
    }

    #[test]
    fn a_suite_that_is_a_path_binds_by_the_series_above_its_last_segment() {
        // As Debian's security archive published buster's: the release states
        // the series, by either of its names, and lists the segment as the path
        // its components are under.
        let wanted = ["main".to_string()];
        let body = "Suite: oldstable\nCodename: buster\nComponents: updates/main updates/contrib\n";
        let release = Release::parse(body).unwrap();
        for suite in ["buster/updates", "oldstable/updates"] {
            release.check(suite, "amd64", &wanted, false).unwrap();
        }
        // Another series' is refused, and so is a path the components are not
        // under: the series' own release, which the same key signs.
        let err = release
            .check("bullseye/updates", "amd64", &wanted, false)
            .unwrap_err();
        assert!(err.contains("bullseye"), "{err}");
        let own = Release::parse("Suite: oldstable\nCodename: buster\nComponents: main\n").unwrap();
        let err = own
            .check("buster/updates", "amd64", &wanted, false)
            .unwrap_err();
        assert!(err.contains("suite buster/updates"), "{err}");
        // A release that states the whole path binds as any suite does.
        let whole = Release::parse("Suite: buster/updates\nComponents: main\n").unwrap();
        whole
            .check("buster/updates", "amd64", &wanted, false)
            .unwrap();
    }

    #[test]
    fn a_release_without_a_suite_identity_is_rejected() {
        // A release that names neither Suite nor Codename cannot be bound to
        // the request, so it is refused rather than trusted.
        let body = "\
Architectures: amd64
Components: main
";
        let release = Release::parse(body).unwrap();
        assert!(
            release
                .check("trixie", "amd64", &["main".to_string()], false)
                .is_err()
        );
    }

    #[test]
    fn the_index_of_every_architecture_is_read_where_apt_reads_it() {
        // Each as apt 2.8.4 reads a release that lists both indexes, for an
        // amd64 root.
        for (fields, expected) in [
            ("Architectures: amd64 all\n", &["amd64", "all"][..]),
            ("Architectures: all\n", &["all"]),
            ("Architectures: amd64\n", &["amd64"]),
            ("", &["amd64", "all"]),
            (
                "Architectures: amd64 all\nNo-Support-for-Architecture-all: Packages\n",
                &["amd64"],
            ),
            (
                "Architectures: amd64 all\nNo-Support-for-Architecture-all: Contents Packages\n",
                &["amd64"],
            ),
            (
                "Architectures: amd64 all\nNo-Support-for-Architecture-all: yes\n",
                &["amd64", "all"],
            ),
            (
                "Architectures: all\nNo-Support-for-Architecture-all: Packages\n",
                &[],
            ),
            ("Architectures: arm64\n", &[]),
        ] {
            let release = Release::parse(&format!("Suite: s\n{fields}")).unwrap();
            let read: Vec<&str> = release.index_architectures("amd64").collect();
            assert_eq!(read, expected, "{fields:?}");
            assert_eq!(
                release.check("s", "amd64", &[], false).is_ok(),
                !expected.is_empty(),
                "{fields:?}",
            );
        }
    }

    #[test]
    fn civil_dates_match_known_epochs() {
        // 1970-01-01 and 2000-01-01.
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(days_from_civil(2000, 1, 1), Some(10957));
        // 2026-07-11 09:02:23 UTC.
        assert_eq!(
            parse_rfc5322("Sat, 11 Jul 2026 09:02:23 UTC"),
            Some(1_783_760_543)
        );
        // A leading day-of-week is optional.
        assert_eq!(
            parse_rfc5322("11 Jul 2026 09:02:23 GMT"),
            Some(1_783_760_543)
        );
        assert_eq!(parse_rfc5322("not a date"), None);
    }

    #[test]
    fn formatting_names_the_instant_the_parser_reads_back() {
        // The dates a pool stamps, spelled the way the Debian archive spells
        // them. The cases are the ones the civil-date arithmetic can get wrong:
        // the epoch itself, a leap day, the day after a century that is not a
        // leap year, and a pre-epoch instant, where flooring toward the
        // previous day is what keeps the time of day from running backwards.
        for (epoch, text) in [
            (0, "Thu, 01 Jan 1970 00:00:00 UTC"),
            (1_709_210_096, "Thu, 29 Feb 2024 12:34:56 UTC"),
            (4_107_542_400, "Mon, 01 Mar 2100 00:00:00 UTC"),
            (-1, "Wed, 31 Dec 1969 23:59:59 UTC"),
            (1_783_760_543, "Sat, 11 Jul 2026 09:02:23 UTC"),
        ] {
            assert_eq!(format_rfc5322(epoch), text);
            // The pair is a round trip: what the writer stamps is what the
            // reader — this crate's own, and apt's — resolves back to.
            assert_eq!(parse_rfc5322(text), Some(epoch));
        }
        // The date is caller-supplied, so the extremes are reachable. Dividing
        // to days bounds every intermediate well inside i64, and each formats
        // rather than overflowing one — however absurd the year it names.
        for extreme in [i64::MIN, i64::MAX] {
            assert!(format_rfc5322(extreme).ends_with(" UTC"));
        }
    }

    #[test]
    fn every_civil_date_round_trips_through_both_directions() {
        // A day-by-day sweep either side of the epoch, across the 2024 leap
        // day, and across 2100 — a century that is not a leap year. Those are
        // where an off-by-one in either direction of the conversion shows up
        // and a spot check does not.
        let spans = [-400..400, 19_650..20_150, 47_300..47_800];
        for day in spans.into_iter().flatten() {
            let epoch = day * 86400 + 3661;
            let (year, month, date) = civil_from_days(day);
            assert_eq!(days_from_civil(year, month, date), Some(day));
            assert_eq!(parse_rfc5322(&format_rfc5322(epoch)), Some(epoch));
        }
    }

    #[test]
    fn an_absurd_year_does_not_overflow() {
        // A year large enough to overflow the day arithmetic parses to None
        // rather than panicking or wrapping to a bogus deadline.
        assert_eq!(days_from_civil(i64::MAX, 7, 11), None);
        // A 19-digit year within i64's range parses, then overflows the day
        // arithmetic; the checked path returns None rather than wrapping.
        assert_eq!(parse_rfc5322("11 Jul 9000000000000000000 UTC"), None);
    }

    #[test]
    fn an_out_of_range_field_does_not_roll_over() {
        // The civil-date arithmetic would happily read `32 Jan` as 1 February
        // and `25:00` as the next day, turning a malformed Valid-Until into a
        // deadline that is merely wrong. A malformed stamp is a freshness
        // failure instead.
        for text in [
            "32 Jan 2026 09:02:23 UTC",
            "0 Jan 2026 09:02:23 UTC",
            "30 Feb 2026 09:02:23 UTC",
            "29 Feb 2026 09:02:23 UTC",
            "31 Apr 2026 09:02:23 UTC",
            "11 Jul 2026 24:02:23 UTC",
            "11 Jul 2026 09:60:23 UTC",
            "11 Jul 2026 09:02:61 UTC",
            "11 Jul 2026 09:02:23 +2400",
        ] {
            assert_eq!(parse_rfc5322(text), None, "{text}");
        }
        // The boundaries that are legal stay legal: a leap day in a leap year,
        // and the leap second a stamp may carry.
        assert!(parse_rfc5322("29 Feb 2028 09:02:23 UTC").is_some());
        assert!(parse_rfc5322("31 Dec 2026 23:59:60 UTC").is_some());
    }

    #[test]
    fn rfc5322_applies_the_zone_offset() {
        // A numeric +0000 offset is the same instant as UTC.
        assert_eq!(
            parse_rfc5322("Sat, 11 Jul 2026 09:02:23 +0000"),
            Some(1_783_760_543)
        );
        // A positive offset names an earlier UTC instant, a negative one a
        // later instant, each by the offset.
        assert_eq!(
            parse_rfc5322("Sat, 11 Jul 2026 09:02:23 +0100"),
            Some(1_783_760_543 - 3600)
        );
        assert_eq!(
            parse_rfc5322("Sat, 11 Jul 2026 09:02:23 -0530"),
            Some(1_783_760_543 + 5 * 3600 + 30 * 60)
        );
        // A missing or unrecognized zone does not parse, so freshness fails
        // loudly rather than silently reading the time as UTC.
        assert_eq!(parse_rfc5322("11 Jul 2026 09:02:23"), None);
        assert_eq!(parse_rfc5322("11 Jul 2026 09:02:23 EST"), None);
        for zone in ["+-9-9", "+-905", "-+905", "+01+2", "--1-2", "+01-2"] {
            assert_eq!(
                parse_rfc5322(&format!("11 Jul 2026 09:02:23 {zone}")),
                None,
                "{zone}"
            );
        }
    }

    #[test]
    fn what_a_release_lists_reaches_a_refusal_with_its_control_characters_escaped() {
        // A trusted-unsigned release is the mirror's text, and the date parser
        // reads a weekday by its comma and ignores what follows the zone, so a
        // deadline it accepts can still carry a control character.
        let hostile = ferroday_cage_testkit::hostile::TEXT;
        let release = Release::parse(&format!(
            "Suite: trixie\nArchitectures: {hostile}\nComponents: {hostile}\n\
             Valid-Until: {hostile}, 01 Jan 1990 00:00:00 UTC {hostile}\n"
        ))
        .unwrap();
        // Refused for the architecture it lists, then for the components: the
        // second asks for the one architecture the release does list.
        for architecture in ["amd64", hostile] {
            let err = release
                .check("trixie", architecture, &["main".to_string()], false)
                .unwrap_err();
            ferroday_cage_testkit::hostile::assert_escaped(&err);
        }
        let release = Release::parse(&format!(
            "Suite: trixie\nValid-Until: {hostile}, 01 Jan 1990 00:00:00 UTC {hostile}\n"
        ))
        .unwrap();
        let err = release
            .check("trixie", "amd64", &["main".to_string()], true)
            .unwrap_err();
        assert!(err.contains("expired"), "{err}");
        ferroday_cage_testkit::hostile::assert_escaped(&err);
    }

    #[test]
    fn an_expired_release_is_rejected_when_freshness_is_required() {
        let body = "\
Suite: trixie
Architectures: amd64
Components: main
Valid-Until: Mon, 01 Jan 1990 00:00:00 UTC
";
        let release = Release::parse(body).unwrap();
        let err = release
            .check("trixie", "amd64", &["main".to_string()], true)
            .unwrap_err();
        assert!(err.contains("expired"), "{err}");
        // The same stale release is accepted when freshness is not required
        // (a trusted local mirror, or a deliberately pinned snapshot).
        release
            .check("trixie", "amd64", &["main".to_string()], false)
            .unwrap();
    }

    #[test]
    fn a_snapshot_url_states_the_moment_it_was_taken() {
        let taken = |url: &str| snapshot_taken(url);
        let expected = parse_rfc5322("Thu, 01 Jan 2026 03:04:05 UTC");
        for url in [
            "http://snapshot.debian.org/archive/debian/20260101T030405Z",
            "http://snapshot.debian.org/archive/debian-security/20260101T030405Z/",
            "https://snapshot.ubuntu.com/ubuntu/20260101T030405Z",
        ] {
            assert_eq!(taken(url), expected, "{url}");
        }
        for url in [
            "http://deb.debian.org/debian",
            "http://snapshot.debian.org/archive/debian/20260101T030405Z/pool",
            "http://snapshot.debian.org/archive/debian/20260101",
            "http://snapshot.debian.org/archive/debian/20261301T000000Z",
            "http://snapshot.debian.org/archive/debian/20260230T000000Z",
            "http://snapshot.debian.org/archive/debian/20260101T240000Z",
            "http://snapshot.debian.org/archive/debian/2026+101T000000Z",
            "http://snapshot.debian.org/archive/debian/20260101t000000z",
        ] {
            assert_eq!(taken(url), None, "{url}");
        }
    }

    #[test]
    fn a_snapshot_s_release_is_dated_before_it_and_valid_at_it() {
        let release = |fields: &str| Release::parse(&format!("Suite: sid\n{fields}")).unwrap();
        let at = |text: &str| parse_rfc5322(text).unwrap();
        let dated = release(
            "Date: Thu, 01 Jan 2026 00:00:00 UTC\nValid-Until: Thu, 08 Jan 2026 00:00:00 UTC",
        );
        for moment in [
            "Thu, 01 Jan 2026 00:00:00 UTC",
            "Thu, 08 Jan 2026 00:00:00 UTC",
        ] {
            dated.check_snapshot(at(moment)).expect(moment);
        }
        let early = dated
            .check_snapshot(at("Wed, 31 Dec 2025 23:59:59 UTC"))
            .unwrap_err();
        assert!(early.contains("after the snapshot"), "{early}");
        let late = dated
            .check_snapshot(at("Thu, 08 Jan 2026 00:00:01 UTC"))
            .unwrap_err();
        assert!(late.contains("expired"), "{late}");

        // Stable states no Valid-Until, and is held to its Date alone.
        let stable = release("Date: Thu, 01 Jan 2026 00:00:00 UTC");
        stable
            .check_snapshot(at("Thu, 01 Jan 2027 00:00:00 UTC"))
            .expect("no deadline to pass");
        // A Date that is absent or unreadable places the release nowhere.
        for fields in ["", "Date: sometime"] {
            assert!(
                release(fields)
                    .check_snapshot(at("Thu, 01 Jan 2026 00:00:00 UTC"))
                    .is_err(),
                "{fields:?}",
            );
        }
    }

    #[test]
    fn a_release_dated_ahead_of_the_clock_is_refused_past_apt_s_margin() {
        let dated = |offset: i64| {
            let now = now_epoch().unwrap();
            Release::parse(&format!(
                "Suite: sid\nDate: {}\n",
                format_rfc5322(now + offset)
            ))
            .unwrap()
        };
        // The clock reads again inside the check, so the margin is held a
        // second clear of either side of the boundary.
        for offset in [-86_400, 0, MAX_FUTURE_SECONDS - 1] {
            dated(offset)
                .check("sid", "amd64", &[], false)
                .unwrap_or_else(|err| panic!("{offset}: {err}"));
        }
        for require_valid_until in [false, true] {
            let err = dated(MAX_FUTURE_SECONDS + 2)
                .check("sid", "amd64", &[], require_valid_until)
                .unwrap_err();
            assert!(err.contains("not valid yet"), "{err}");
        }
        // A date apt warns about and reads is read here too.
        for fields in ["Suite: sid\n", "Suite: sid\nDate: next week\n"] {
            Release::parse(fields)
                .unwrap()
                .check("sid", "amd64", &[], false)
                .expect(fields);
        }
    }

    #[test]
    fn a_missing_valid_until_is_accepted() {
        // The Debian stable suite omits Valid-Until so its release does not
        // expire between point releases; an absent field is accepted (it
        // carries no freshness bound), even on the required path, as apt
        // accepts it. Only a present field is enforced.
        let body = "\
Suite: trixie
Architectures: amd64
Components: main
";
        let release = Release::parse(body).unwrap();
        release
            .check("trixie", "amd64", &["main".to_string()], true)
            .unwrap();
    }

    #[test]
    fn an_unparseable_valid_until_is_rejected_when_freshness_is_required() {
        let body = "\
Suite: trixie
Architectures: amd64
Components: main
Valid-Until: sometime next week
";
        let release = Release::parse(body).unwrap();
        assert!(
            release
                .check("trixie", "amd64", &["main".to_string()], true)
                .is_err()
        );
    }
}
