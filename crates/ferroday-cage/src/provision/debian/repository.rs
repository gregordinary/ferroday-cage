//! An archive source: a suite reached through one or more interchangeable
//! mirror URLs, with its own components and trust anchor.
//!
//! A bootstrap resolves against one or more [`Repository`] values. The first is
//! the primary — configured through the [`DebianBuilder`](super::DebianBuilder)
//! setters, so a single-mirror bootstrap needs no repository at all — and any
//! further ones are merged in through
//! [`DebianBuilder::repository`](super::DebianBuilder::repository). Each carries
//! its own trust anchor and freshness posture, so every authenticity check runs
//! once per source. The package names are shared, though: any repository can
//! supersede any name, so each one configured is trusted with the whole root.
//!
//! One repository can list several mirror URLs. They are interchangeable views
//! of the *same* source — a live mirror and a `snapshot.debian.org` backstop,
//! say — tried in order when an earlier one reports a resource missing. Several
//! repositories are several distinct sources; several URLs in one repository are
//! one source reached several ways. Freshness is per mirror: a snapshot
//! backstop's release is accepted past its `Valid-Until`, and a live mirror's
//! is still held to it.

use std::fmt;
use std::path::{Path, PathBuf};

use super::bootstrap::{self, PACKAGE_KEYRING_STEM, TRUST_ANCHOR_STEM};
use super::error::DebianError;
use super::keyring::EMBEDDED_KEYRING;
use super::release::{Release, ReleasePriority};
use crate::provision::coordinate::Nesting;
use crate::provision::openpgp::{CertificateHorizon, Keyring};
use crate::provision::{compose_mirrors, coordinate, read_within};
use crate::roster::{roster_enum, roster_text};

roster_enum! {
    /// A rank a caller gives a [`Repository`] below the one its release claims,
    /// set with [`RepositoryBuilder::rank`].
    ///
    /// A version of a package from a higher-ranked repository is taken over one
    /// from a lower-ranked repository, whatever the two versions are. A release
    /// claims the ordinary rank unless it marks itself `NotAutomatic`, as
    /// `experimental` and the backports suites do. Each value here is the rank
    /// one of those markings claims.
    ///
    /// At either rank, a repository supplies a package no higher-ranked one
    /// offers, and what an
    /// [`include`](super::DebianBuilder::include) entry written `name/release`
    /// asks of it. The two differ where a layered build upgrades a package its
    /// base has installed.
    ///
    /// [`ALL`](Self::ALL) lists every rank, lowest first.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum RepositoryRank {
        /// The rank's name, which [`FromStr`](std::str::FromStr) reads back.
        fn as_str;

        /// As a release marked `NotAutomatic: yes` ranks, which `experimental`
        /// is: apt's priority 1. The repository never replaces a version a
        /// layered build's base has installed, one it supplied itself included.
        OnRequest => "on-request",
        /// As a release also marked `ButAutomaticUpgrades: yes` ranks, which a
        /// backports suite is: apt's priority 100. A layered build can take
        /// this repository's newer version of a package the repository
        /// supplied to the base.
        AutomaticUpgrades => "automatic-upgrades",
    }
}

roster_text! {
    RepositoryRank;
    /// Writes the rank's name, which is what
    /// [`FromStr`](std::str::FromStr) reads back.
    fn fmt = as_str;
    /// Parses a rank's name, exactly as [`Display`](std::fmt::Display) writes
    /// it.
    fn from_str(value) = as_str, |name| value == name;
    /// The error from parsing an unrecognized [`RepositoryRank`] name.
    pub struct ParseRepositoryRankError = "repository rank", listing as_str;
}

impl From<RepositoryRank> for ReleasePriority {
    fn from(rank: RepositoryRank) -> ReleasePriority {
        match rank {
            RepositoryRank::OnRequest => ReleasePriority::NotAutomatic,
            RepositoryRank::AutomaticUpgrades => ReleasePriority::AutomaticUpgrades,
        }
    }
}

/// A repository's trust anchor: the keyring its signature is verified against,
/// or an explicit decision to trust it unsigned.
///
/// A keyring is parsed when the repository is built, and every release is
/// verified against what that parse made, so a keyring that is not one fails
/// the build that names it rather than the first fetch.
#[derive(Clone)]
pub(crate) enum Trust {
    /// The release signature is verified against the Debian archive keyring
    /// this library embeds: the primary repository's anchor when the caller
    /// names no keyring of their own.
    ///
    /// Told apart from [`Signed`](Self::Signed) because the finished root has
    /// a better anchor for it than a copy: the `debian-archive-keyring` package
    /// ships the same keys and keeps them current as the archive rotates them.
    Archive(Keyring),
    /// The release signature is verified against a caller's own keyring.
    Signed {
        /// The keyring as the caller gave it, which an additional repository's
        /// anchor in the finished root is.
        bytes: Vec<u8>,
        /// What it parsed to.
        keyring: Keyring,
    },
    /// The release is trusted without a signature, apt's `[trusted=yes]`.
    Unsigned,
}

impl Trust {
    /// The embedded archive keyring, parsed.
    ///
    /// # Errors
    ///
    /// [`DebianError::Config`] where the keyring this library ships does not
    /// parse, which says the library was built wrong.
    pub(crate) fn archive() -> Result<Trust, DebianError> {
        Keyring::parse(EMBEDDED_KEYRING)
            .map(Trust::Archive)
            .map_err(|err| {
                DebianError::config(format!(
                    "the archive keyring this library ships is not usable as a trust anchor: {err}"
                ))
            })
    }
}

impl fmt::Debug for Trust {
    /// Names the anchor rather than dumping it. A keyring is bulky and its
    /// bytes say nothing a reader of a rendering can act on; its length is kept
    /// because a truncated or empty keyring is a real misconfiguration and is
    /// otherwise indistinguishable from a whole one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Trust::Archive(_) => write!(f, "Archive({} bytes)", EMBEDDED_KEYRING.len()),
            Trust::Signed { bytes, .. } => write!(f, "Signed({} bytes)", bytes.len()),
            Trust::Unsigned => f.write_str("Unsigned"),
        }
    }
}

/// An archive source: a suite, its components, an ordered list of mirror URLs,
/// and a trust anchor.
///
/// Built with [`Repository::builder`] for an additional source, or produced
/// internally from the [`DebianBuilder`](super::DebianBuilder) setters for the
/// primary. Several repositories contribute to one merged resolution; see the
/// module documentation for how the two axes — distinct sources and
/// interchangeable URLs — fall out of this one type.
///
/// `Clone` so a caller that assembles a set of repositories once can hand the
/// same set to more than one provisioner; the clone copies the keyring bytes.
/// `Debug` names the trust anchor by its form and length rather than dumping it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Repository {
    /// The mirror URLs, the primary first and any backstops after it. A fetch
    /// tries them in order, advancing past one that reports the resource
    /// missing or fails at the transport.
    pub(crate) mirrors: Vec<String>,
    /// The suite (`trixie`, `stable`) this repository publishes.
    pub(crate) suite: String,
    /// The archive components to read.
    pub(crate) components: Vec<String>,
    /// How the repository's authenticity is established.
    pub(crate) trust: Trust,
    /// Whether a signed-but-expired release is accepted, from every mirror.
    pub(crate) allow_stale: bool,
    /// The backstops among [`mirrors`](Self::mirrors) that serve a past state
    /// of the repository, whose release is accepted signed but expired whatever
    /// [`allow_stale`](Self::allow_stale) says.
    pub(crate) snapshots: Vec<String>,
    /// The `sources.list.d` entry and trust-anchor file name, for an additional
    /// repository written into the finished rootfs. `None` for the primary,
    /// which owns `sources.list` and the canonical keyring path.
    pub(crate) name: Option<String>,
    /// The rank the caller gives the repository, where it is lower than the
    /// release's own. `None` for the primary.
    pub(crate) rank: Option<RepositoryRank>,
}

impl Repository {
    /// Returns a builder for a repository publishing `suite`.
    ///
    /// A mirror URL is required; the components default to `main`, and the
    /// repository must declare its trust anchor with either
    /// [`keyring`](RepositoryBuilder::keyring) or
    /// [`trust_unsigned`](RepositoryBuilder::trust_unsigned).
    pub fn builder(suite: impl Into<String>) -> RepositoryBuilder {
        RepositoryBuilder {
            suite: suite.into(),
            mirror: None,
            fallbacks: Vec::new(),
            snapshots: Vec::new(),
            components: Vec::new(),
            keyring_path: None,
            trust_unsigned: false,
            allow_stale: false,
            name: None,
            rank: None,
        }
    }

    /// The file-name stem this repository's `sources.list.d` entry and keyring
    /// take in the finished rootfs: the caller's
    /// [`name`](RepositoryBuilder::name) when given, or one generated from its
    /// position in the set otherwise.
    ///
    /// Only an additional repository takes a stem; the primary owns
    /// `sources.list` and the canonical trust-anchor path. `index` is the
    /// repository's position in the resolved set, the primary at zero.
    pub(crate) fn entry_stem(&self, index: usize) -> String {
        self.name
            .clone()
            .unwrap_or_else(|| format!("fcage-repo-{index}"))
    }

    /// What each certificate of the keyring this repository's releases are
    /// verified against can still be trusted to do, and until when, in the order
    /// the keyring holds them; `None` for a repository trusted unsigned.
    ///
    /// A keyring is a trust anchor with a shelf life. The Debian archive signs
    /// each stable release with keys it adds to `debian-archive-keyring` years
    /// ahead and retires as they expire, so the keyring this library ships,
    /// the primary's anchor where the caller names none, ages as the library
    /// does. This is how a caller learns the anchor is ageing before a fetch
    /// is refused. [`CertificateHorizon`] says why the list does not reduce to
    /// one date.
    ///
    /// The judgement is the verification's own, as of the system clock.
    pub fn keyring_horizon(&self) -> Option<Vec<CertificateHorizon>> {
        self.keyring().map(Keyring::horizon)
    }

    /// How the versions in `release`, which the repository served, rank
    /// against another repository's: the lower of what the release claims and
    /// what the caller [gave](RepositoryBuilder::rank) the repository.
    pub(crate) fn priority(&self, release: &Release) -> ReleasePriority {
        let claimed = release.priority();
        self.rank
            .map_or(claimed, |given| claimed.min(ReleasePriority::from(given)))
    }

    /// Whether the repository is trusted without a signature.
    pub(crate) fn trust_unsigned(&self) -> bool {
        matches!(self.trust, Trust::Unsigned)
    }

    /// The keyring the release is verified against, or `None` when the
    /// repository is trusted unsigned.
    pub(crate) fn keyring(&self) -> Option<&Keyring> {
        match &self.trust {
            Trust::Archive(keyring) | Trust::Signed { keyring, .. } => Some(keyring),
            Trust::Unsigned => None,
        }
    }

    /// Whether freshness is enforced on the release `mirror` served: the
    /// repository [holds its series](Self::holds_series), and `mirror` is not
    /// one of its snapshots. An unsigned repository is never
    /// freshness-checked.
    pub(crate) fn require_fresh(&self, mirror: &str) -> bool {
        self.holds_series() && !self.snapshots.iter().any(|snapshot| snapshot == mirror)
    }

    /// Whether a release any mirror serves is held to the `Codename` a package
    /// cache records for the repository: it is signed, and accepts no stale
    /// release from any mirror, so it publishes a live suite. A snapshot
    /// backstop's release is held to the series too, though not to freshness
    /// ([`require_fresh`](Self::require_fresh)).
    pub(crate) fn holds_series(&self) -> bool {
        !self.trust_unsigned() && !self.allow_stale
    }

    /// Rejects a configuration the repository cannot be addressed by, or that
    /// would install unauthenticated packages.
    ///
    /// The suite and each component become path segments of every URL this
    /// repository is fetched through, and words of the `deb` line written into
    /// the finished rootfs's apt sources, so both pass the archive-coordinate
    /// check: a `..` segment climbs out of the mirror root — a local read for a
    /// `file://` mirror — and a control character splits the request line the
    /// value is interpolated into, or adds a source line to the rootfs that the
    /// caller never wrote. It is the same check [`Pool`](super::Pool) makes of
    /// the coordinates it publishes under, so a pool this crate writes and a
    /// repository this crate reads agree on what an archive may be called.
    ///
    /// A mirror URL becomes one word of that `deb` line too, so it may hold no
    /// whitespace, which would split it into two, and no control character, a
    /// newline among them, which would end the line and start one the caller
    /// never wrote. A local path holding either is spelled with percent escapes
    /// instead, which is what [`file_url`](crate::provision::file_url) writes
    /// and what apt reads back.
    ///
    /// `trust_unsigned` skips the archive signature, so authenticity rests on
    /// the transport alone, and the check is that the transport provides some:
    /// every mirror of an unsigned repository must be `file://` — local, under
    /// the caller's control — or `https://`, which authenticates the server it
    /// came from. The check is per-URL.
    ///
    /// It is an allow-list rather than a refusal of `http://`, because a
    /// refusal names only the plaintext scheme the crate happened to think of:
    /// a caller-supplied fetcher speaking any other unauthenticated transport
    /// would pass, and the pairing would install wholly unverified packages
    /// over an unauthenticated wire. Schemes are case-insensitive (RFC 3986
    /// §3.1), so the comparison is too — a refusal that read `http://`
    /// literally would let `HTTP://` name the same plaintext transport and slip
    /// past.
    fn validate(&self) -> Result<(), DebianError> {
        coordinate::check("the repository's suite", &self.suite, Nesting::Nested)
            .map_err(DebianError::config)?;
        for component in &self.components {
            coordinate::check("the repository's component", component, Nesting::Nested)
                .map_err(DebianError::config)?;
        }
        if self.trust_unsigned() {
            for mirror in &self.mirrors {
                if !is_authenticated_transport(mirror) {
                    return Err(DebianError::config(format!(
                        "trust_unsigned cannot be used with the mirror {mirror}: skipping the \
                         archive signature leaves authenticity to the transport alone, and only \
                         file:// (local, under your control) and https:// (which authenticates the \
                         server) supply any; use one of those, or drop trust_unsigned so the \
                         signature is checked"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Builder for a [`Repository`].
///
/// The keyring is held as the path it will be read from, so a rendering of a
/// builder names the trust anchor without ever holding it.
#[derive(Debug)]
pub struct RepositoryBuilder {
    pub(super) suite: String,
    mirror: Option<String>,
    fallbacks: Vec<String>,
    /// The backstops among `fallbacks` that serve a past state of the
    /// repository.
    snapshots: Vec<String>,
    components: Vec<String>,
    keyring_path: Option<PathBuf>,
    trust_unsigned: bool,
    allow_stale: bool,
    name: Option<String>,
    rank: Option<RepositoryRank>,
}

impl RepositoryBuilder {
    /// Sets the primary mirror URL, the first one every fetch tries.
    ///
    /// The default transport speaks `http://` and `file://` only, so an
    /// `https://` mirror needs a fetcher of the caller's own, set with
    /// [`DebianBuilder::fetcher`]; without one the URL is refused when the
    /// solve first reaches for it. Carrying a TLS stack is the consumer's
    /// decision, not the crate's — the archive signature, not the transport, is
    /// what authenticates a package.
    ///
    /// [`DebianBuilder::fetcher`]: super::DebianBuilder::fetcher
    pub fn mirror(mut self, url: impl Into<String>) -> Self {
        self.mirror = Some(url.into());
        self
    }

    /// Adds a backstop mirror URL, tried in order after the primary when a
    /// fetch reports the resource missing or fails at the transport.
    ///
    /// A backstop serves the same suite and the same content through a second
    /// URL, and its release is held to the freshness the primary's is. One that
    /// serves a past state of the repository, such as a `snapshot.debian.org`
    /// timestamp, is added with [`snapshot_fallback`](Self::snapshot_fallback)
    /// instead.
    ///
    /// A fallback is fetched through the same transport as the primary, so the
    /// scheme constraint of [`mirror`](Self::mirror) applies to it too.
    pub fn mirror_fallback(mut self, url: impl Into<String>) -> Self {
        self.fallbacks.push(url.into());
        self
    }

    /// Adds a backstop mirror URL that serves a past state of the repository,
    /// such as a `snapshot.debian.org` timestamp, tried in order with the
    /// [`mirror_fallback`](Self::mirror_fallback) backstops.
    ///
    /// A snapshot's release is past its `Valid-Until` by design, so a release
    /// this mirror serves is accepted as
    /// [`allow_stale_release`](Self::allow_stale_release) accepts one: its
    /// signature is still verified, and the key that made it must still be in
    /// force. Every other mirror's release is still held to its freshness, so a
    /// live mirror, or whatever answers in its place, cannot deliver an
    /// expired release.
    ///
    /// A mirror whose URL ends in the moment it was taken, as a
    /// `snapshot.debian.org` URL does in `20260101T000000Z`, has its release
    /// held to that moment: dated no later than it, and where the release
    /// states a `Valid-Until`, valid at it. So whatever answers for the URL
    /// cannot serve a release signed after the snapshot was taken, nor, for a
    /// suite that states a `Valid-Until`, one that had expired by then. A suite
    /// that states none, as Debian's stable suite does, is bounded from above
    /// alone: any earlier release the key signed passes, as it does from a live
    /// mirror. A URL ending in anything else holds the release to no moment.
    ///
    /// Where the bootstrap keeps a package cache, the release is held to the
    /// `Codename` the cache records any mirror of the repository serving, as a
    /// live mirror's is, so a snapshot taken before the suite moved to its
    /// current series does not answer for it.
    pub fn snapshot_fallback(mut self, url: impl Into<String>) -> Self {
        let url = url.into();
        self.snapshots.push(url.clone());
        self.fallbacks.push(url);
        self
    }

    /// Sets the archive components. The default is `main`.
    pub fn components<I, S>(mut self, components: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.components = components.into_iter().map(Into::into).collect();
        self
    }

    /// Verifies the repository's release against the binary OpenPGP keyring
    /// read from `path`.
    ///
    /// A signed repository must declare a keyring: unlike the primary, an
    /// additional repository has no embedded default, since its signing key is
    /// its own. A keyring alongside
    /// [`trust_unsigned`](Self::trust_unsigned) is refused at
    /// [`build`](Self::build), as is a file of more than 16 MiB, far past any
    /// keyring.
    pub fn keyring(mut self, path: impl AsRef<Path>) -> Self {
        self.keyring_path = Some(path.as_ref().to_path_buf());
        self
    }

    /// Trusts the repository without verifying its signature, apt's
    /// `[trusted=yes]`.
    ///
    /// Appropriate for a local or `file://` repository under the caller's
    /// control — a build's own freshly-signed-nothing `.deb` pool — never for a
    /// remote one. With no signature, authenticity rests on the transport
    /// alone, so [`build`](Self::build) requires one that supplies some: every
    /// mirror must be `file://` or `https://`, and any other scheme —
    /// `http://` included — is refused. So is a [`keyring`](Self::keyring)
    /// named alongside it.
    pub fn trust_unsigned(mut self, trust: bool) -> Self {
        self.trust_unsigned = trust;
        self
    }

    /// Accepts a signed release that is past its `Valid-Until`, from every
    /// mirror.
    ///
    /// For a repository that is itself a past state, such as one whose primary
    /// mirror is a `snapshot.debian.org` timestamp, whose release is held to
    /// the moment the URL names, as
    /// [`snapshot_fallback`](Self::snapshot_fallback) describes. A live mirror
    /// with a snapshot backstop waives freshness for the backstop alone,
    /// through [`snapshot_fallback`](Self::snapshot_fallback). The signature is
    /// still verified, and the key that made it must still be in force. It has
    /// no effect on a [`trust_unsigned`](Self::trust_unsigned) repository,
    /// which is never freshness-checked. Nor is the release held to the newest
    /// one the bootstrap's cache records its mirror serving. The repository's
    /// source in the finished rootfs carries `check-valid-until=no`, so the
    /// root's `apt` accepts what the bootstrap accepted.
    pub fn allow_stale_release(mut self, allow: bool) -> Self {
        self.allow_stale = allow;
        self
    }

    /// Names the repository, for its `/etc/apt/sources.list.d/<name>.list`
    /// entry and, when signed, its `/usr/share/keyrings/<name>.gpg` trust
    /// anchor in the finished rootfs. A repository reached through a `file://`
    /// mirror writes neither, since the root cannot see the host path it names.
    ///
    /// Choose one no package names its own keyring by, as `ubuntu-keyring` names
    /// `ubuntu-archive-keyring.gpg`: a package installed later, or upgraded,
    /// would replace the anchor. The archive keyring that Debian's own package
    /// ships, `debian-archive-keyring`, is refused. The package's other names,
    /// one for each of a release's keys, are not.
    ///
    /// The name must be a portable file-name stem — ASCII letters, digits, and
    /// `.`, `-`, `_` — so it cannot escape those directories. It must not begin
    /// with a `.`, since `apt` passes over a hidden file. Without one, a
    /// generated stem is used, which is enough for provisioning but rarely what
    /// a caller wants in the finished sources.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Ranks the repository below the others, so it supplies a package only
    /// where no higher-ranked repository offers the name, or where an
    /// [`include`](super::DebianBuilder::include) entry written `name/release`
    /// asks for it.
    ///
    /// Without a rank the repository has the one its release claims. Most
    /// releases claim the ordinary one, so each package the repository carries
    /// at a higher version replaces the primary's. Give a rank to an archive
    /// added for a few packages: a newer Debian release, or a vendor's archive.
    ///
    /// The rank only lowers. A release that already claims a lower one keeps
    /// it.
    ///
    /// It covers what this library resolves, a layered build's increment
    /// included, and nothing is written into the finished rootfs for it. The
    /// root's own `apt` ranks the repository as its release claims, unless a
    /// file the caller adds under `/etc/apt/preferences.d` says otherwise.
    pub fn rank(mut self, rank: RepositoryRank) -> Self {
        self.rank = Some(rank);
        self
    }

    /// Validates the configuration and freezes it into a [`Repository`].
    ///
    /// # Errors
    ///
    /// Returns a [`DebianError::Config`] when no mirror was set, when a mirror
    /// URL carries whitespace or a control character, when a signed repository
    /// names no keyring, when the keyring is not an OpenPGP keyring holding a
    /// usable key, when a keyring is named for a repository trusted unsigned,
    /// when an unsigned repository is reached over `http://`, when
    /// a supplied name is not a portable file-name stem, or when the suite or a
    /// component is one the repository cannot be addressed by: an empty value,
    /// one carrying whitespace, a control character, or another character a
    /// URL path cannot carry as written (such as `%`, `?`, `#`, or one outside
    /// ASCII), or one that would resolve outside the mirror root through a
    /// leading `/`, a `..` segment, or an empty or `.` segment. Either may
    /// otherwise contain slashes, since both may name a subtree.
    ///
    /// Returns [`DebianError::Io`] when the keyring cannot be read.
    pub fn build(self) -> Result<Repository, DebianError> {
        self.anchored("reading the repository keyring", || {
            Err(DebianError::config(
                "a signed repository needs a keyring; set one with keyring(), or \
                         trust it unsigned with trust_unsigned(true)",
            ))
        })
    }

    /// As [`build`](Self::build), for the primary repository a
    /// [`DebianBuilder`](super::DebianBuilder) holds the settings of: one that
    /// names no keyring is verified against the embedded archive keyring.
    ///
    /// The primary owns `sources.list` and the canonical keyring path rather
    /// than a named `sources.list.d` entry, so it carries no name.
    pub(super) fn build_primary(self) -> Result<Repository, DebianError> {
        self.anchored("reading the keyring", Trust::archive)
    }

    /// The repository, its trust anchor settled by [`trust_anchor`], which is
    /// given `op` and `neither`.
    fn anchored(
        self,
        op: &'static str,
        neither: impl FnOnce() -> Result<Trust, DebianError>,
    ) -> Result<Repository, DebianError> {
        let Some(primary) = self.mirror else {
            return Err(DebianError::config(
                "a repository needs a mirror URL; set one with mirror()",
            ));
        };
        let mirrors = compose_mirrors(primary, self.fallbacks).map_err(DebianError::config)?;

        let components = if self.components.is_empty() {
            vec!["main".to_string()]
        } else {
            self.components
        };

        if let Some(name) = &self.name {
            validate_name(name)?;
        }

        let trust = trust_anchor(
            self.keyring_path.as_deref(),
            self.trust_unsigned,
            op,
            neither,
        )?;

        let repository = Repository {
            mirrors,
            suite: self.suite,
            components,
            trust,
            allow_stale: self.allow_stale,
            snapshots: self.snapshots,
            name: self.name,
            rank: self.rank,
        };
        repository.validate()?;
        Ok(repository)
    }
}

/// Settles a repository's trust anchor from what its builder was given: the
/// path of a keyring, the decision to trust it unsigned, or neither.
///
/// Both at once is a contradiction, and is refused before the keyring is read
/// rather than resolved by letting one silently win: a caller who named a
/// keyring expects the release to be verified against it. `neither` answers for
/// an anchor the caller left unstated, which is the embedded archive keyring
/// for the primary and a refusal for an additional repository, whose signing
/// key is its own.
///
/// `op` names the read in the error a failure to read the keyring reports.
fn trust_anchor(
    keyring: Option<&Path>,
    trust_unsigned: bool,
    op: &'static str,
    neither: impl FnOnce() -> Result<Trust, DebianError>,
) -> Result<Trust, DebianError> {
    match keyring {
        Some(path) if trust_unsigned => Err(DebianError::config(format!(
            "the keyring {} and trust_unsigned(true) were both given, so it is not clear \
                 whether the release is to be verified; drop one of the two",
            path.display()
        ))),
        Some(path) => {
            let (bytes, keyring) = read_keyring(path, op)?;
            Ok(Trust::Signed { bytes, keyring })
        }
        None if trust_unsigned => Ok(Trust::Unsigned),
        None => neither(),
    }
}

/// The most of a keyring a caller names that is read, past which it is
/// refused. An archive keyring is tens of kilobytes, and one of a few hundred
/// keys with their signatures a few megabytes; a path naming something else,
/// `/dev/zero` or a disk image, is refused rather than read into memory.
const MAX_KEYRING_BYTES: u64 = 16 << 20;

/// Reads a keyring a caller named, refusing one longer than
/// [`MAX_KEYRING_BYTES`] and one that does not parse, and returns its bytes and
/// what they parse to.
///
/// Every release is verified against the keyring parsed here, so a file that is
/// not a keyring, or one holding no key whose signatures can be verified, fails
/// the build that named it rather than the first fetch, after a release has been
/// downloaded. A revoked key is judged only when it signs, so a keyring of
/// nothing else fails at that first fetch, naming the revocation.
///
/// `op` names the read in the error a failure to read the file reports.
pub(crate) fn read_keyring(
    path: &Path,
    op: &'static str,
) -> Result<(Vec<u8>, Keyring), DebianError> {
    let bytes = std::fs::File::open(path)
        .and_then(|file| read_within(file, MAX_KEYRING_BYTES))
        .map_err(DebianError::at(op, path))?
        .ok_or_else(|| {
            DebianError::config(format!(
                "the keyring {} is not usable as a trust anchor: it holds more than {} MiB, \
                 the most read of a keyring",
                path.display(),
                MAX_KEYRING_BYTES >> 20,
            ))
        })?;
    let keyring = Keyring::parse(&bytes).map_err(|err| {
        DebianError::config(format!(
            "the keyring {} is not usable as a trust anchor: {err}",
            path.display()
        ))
    })?;
    Ok((bytes, keyring))
}

/// The mirror schemes that authenticate what they serve, and so are the ones an
/// unsigned repository may be reached through.
///
/// `file://` is a local path under the caller's own control; `https://`
/// authenticates the server the bytes came from. Nothing else does, whether it
/// is `http://` or a scheme this crate has never heard of, so nothing else may
/// carry an archive whose signature is not checked.
const AUTHENTICATED_SCHEMES: [&str; 2] = ["file", "https"];

/// Whether `url` names a transport that authenticates what it serves.
///
/// A URL naming no scheme at all is not one: the built-in fetcher and every
/// caller-supplied one address a mirror by scheme, so a bare path is a
/// misconfiguration rather than a transport with a known posture.
fn is_authenticated_transport(url: &str) -> bool {
    crate::provision::fetch::scheme_of(url).is_some_and(|scheme| {
        AUTHENTICATED_SCHEMES
            .iter()
            .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
    })
}

/// Rejects a repository name that is not a portable file-name stem, so it
/// cannot traverse out of `sources.list.d` or the keyrings directory when the
/// finished rootfs's sources are written.
///
/// The name is one directory entry, so it passes [`coordinate::check`] as a
/// [`Nesting::Single`] value first: that is where the empty name, the traversal,
/// the separator, and the shapes a deb822 field cannot carry are refused, and
/// refusing them here as well would be a second answer to a question already
/// settled. What remains is the narrower rule this name alone needs — an
/// allow-list, because the stem also becomes a shell-visible file name in a
/// finished rootfs, where a caller's locale-dependent or shell-significant
/// character is a liability rather than merely unusual. A leading dot is
/// refused too: apt passes over a hidden file in `sources.list.d` without a
/// word, so the finished root would get no updates from the repository.
fn validate_name(name: &str) -> Result<(), DebianError> {
    coordinate::check("the repository name", name, Nesting::Single).map_err(DebianError::config)?;
    if name.starts_with('.') {
        return Err(DebianError::config(format!(
            "the repository name {name:?} begins with a '.', and apt ignores a hidden file in \
             sources.list.d"
        )));
    }
    if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        Ok(())
    } else {
        Err(DebianError::config(format!(
            "the repository name {name:?} is not a portable file-name stem: use ASCII letters, \
             digits, and '.', '-', '_'"
        )))
    }
}

/// Rejects a repository set whose repositories would write over each other in
/// the finished rootfs.
///
/// Each additional repository writes `sources.list.d/<stem>.list` and its own
/// `<stem>.gpg` keyring, so two sharing a stem leave only the last one's source
/// line and keyring behind — the earlier repository would be silently absent
/// from the installed system's apt configuration even though its packages were
/// installed. Collisions arise between two caller-supplied names, and between a
/// caller-supplied name and another repository's generated stem.
///
/// The primary repository takes no stem of its own — it owns `sources.list`
/// rather than an entry under `sources.list.d` — but its trust anchor lands in
/// the same keyrings directory under [`TRUST_ANCHOR_STEM`], so that name is in
/// the set from the start. It is the one collision that matters most: the
/// primary's `sources.list` still names the anchor by path, so an additional
/// repository claiming the name would leave the finished rootfs verifying the
/// primary archive against a third party's key.
///
/// [`PACKAGE_KEYRING_STEM`] is refused too, though no repository writes it: it
/// is the `debian-archive-keyring` package's own, which every root with `apt`
/// holds, whose upgrade would replace a repository's keyring written there, and
/// which a default primary's `sources.list` names.
pub(crate) fn validate_distinct_entries(repositories: &[Repository]) -> Result<(), DebianError> {
    let mut seen: Vec<String> = Vec::with_capacity(repositories.len());
    seen.push(TRUST_ANCHOR_STEM.to_string());
    for (index, repository) in repositories.iter().enumerate().skip(1) {
        let stem = repository.entry_stem(index);
        if stem == PACKAGE_KEYRING_STEM {
            return Err(DebianError::config(format!(
                "the keyring {:?} belongs to the debian-archive-keyring package, whose \
                     upgrades would replace the repository's: give the repository another name",
                bootstrap::keyring_path(&stem)
            )));
        }
        if seen.contains(&stem) {
            return Err(DebianError::config(format!(
                "two repositories would both write the keyring {:?}: \
                     give each repository a distinct name",
                bootstrap::keyring_path(&stem)
            )));
        }
        seen.push(stem);
    }
    Ok(())
}

/// Repositories for the layer's unit tests.
#[cfg(test)]
pub(super) mod fixture {
    use std::sync::{Arc, Mutex};

    use super::{Repository, Trust};
    use crate::provision::debian::{Debian, DebianBuilder};
    use crate::provision::digest::Algorithm;
    use crate::provision::fetch::fixture::Canned;

    /// Every URL a transport was asked for, in order.
    pub(in crate::provision::debian) type Asked = Arc<Mutex<Vec<String>>>;

    /// The one index of [`unsigned_mirror`]'s suite, where its release lists it.
    pub(in crate::provision::debian) const PACKAGES: &str =
        "https://mirror.example/debian/dists/trixie/main/binary-amd64/Packages";

    /// The release body of `suite`, offering one uncompressed amd64 index,
    /// `index`, with the `fields` lines beside it.
    pub(in crate::provision::debian) fn release_of(
        suite: &str,
        fields: &str,
        index: impl AsRef<[u8]>,
    ) -> String {
        listing(
            &format!("Suite: {suite}\nArchitectures: amd64\nComponents: main\n{fields}"),
            index.as_ref(),
        )
    }

    /// The release `fields` begin, listing `index` as its uncompressed amd64
    /// index of `main`.
    pub(in crate::provision::debian) fn listing(fields: &str, index: &[u8]) -> String {
        format!(
            "{fields}SHA256:\n {} {} main/binary-amd64/Packages\n",
            Algorithm::Sha256.hex_of(index),
            index.len(),
        )
    }

    /// A bootstrap of `trixie` on amd64 from one mirror trusted unsigned, which
    /// answers with `release` and what `serve` gives by URL.
    pub(in crate::provision::debian) fn unsigned_mirror(
        release: String,
        serve: impl IntoIterator<Item = (String, Vec<u8>)>,
    ) -> (DebianBuilder, Asked) {
        let asked = Asked::default();
        let release = (
            "https://mirror.example/debian/dists/trixie/Release".to_string(),
            release.into_bytes(),
        );
        let bodies = serve.into_iter().chain([release]).collect();
        let debian = Debian::builder("trixie")
            .architecture("amd64")
            .mirror("https://mirror.example/debian")
            .trust_unsigned(true)
            .fetcher(Canned::recording(bodies, &asked));
        (debian, asked)
    }

    /// A signed repository over the given mirror, suite, and components, whose
    /// anchor's bytes are `keyring`.
    ///
    /// Its keyring is the embedded archive keyring, parsed, whatever the
    /// bytes: the tests that take one write a repository's anchor into a root
    /// and verify no release, so the bytes may be a stand-in a reader can
    /// recognize.
    pub(in crate::provision::debian) fn signed_repo(
        mirror: &str,
        suite: &str,
        components: &[&str],
        keyring: &[u8],
        name: Option<&str>,
    ) -> Repository {
        Repository {
            mirrors: vec![mirror.to_string()],
            suite: suite.to_string(),
            components: components.iter().map(|c| c.to_string()).collect(),
            trust: Trust::Signed {
                bytes: keyring.to_vec(),
                keyring: match Trust::archive().expect("the embedded keyring parses") {
                    Trust::Archive(keyring) => keyring,
                    _ => unreachable!("the embedded keyring is the archive's anchor"),
                },
            },
            allow_stale: false,
            snapshots: Vec::new(),
            name: name.map(str::to_string),
            rank: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An additional repository carrying `name`, otherwise minimal.
    fn named(name: Option<&str>) -> Repository {
        let mut builder = Repository::builder("trixie")
            .mirror("file:///srv/debs")
            .trust_unsigned(true);
        if let Some(name) = name {
            builder = builder.name(name);
        }
        builder.build().expect("the repository should build")
    }

    #[test]
    fn two_repositories_sharing_a_name_are_refused() {
        let set = [named(None), named(Some("local")), named(Some("local"))];
        let err = validate_distinct_entries(&set).unwrap_err();
        assert!(
            matches!(&err, DebianError::Config { reason } if reason.contains("local")),
            "{err}"
        );
    }

    #[test]
    fn a_name_apt_would_pass_over_as_a_hidden_file_is_refused() {
        let err = Repository::builder("trixie")
            .mirror("https://deb.example.org/debian")
            .name(".local")
            .build()
            .expect_err("a hidden file's name");
        assert!(err.to_string().contains("begins with a '.'"), "{err}");
        validate_name("local.example").expect("a dot elsewhere is ordinary");
    }

    #[test]
    fn a_name_colliding_with_a_generated_stem_is_refused() {
        // The unnamed repository at index 2 generates `fcage-repo-2`, which the
        // named one at index 1 already claimed.
        let set = [named(None), named(Some("fcage-repo-2")), named(None)];
        assert!(matches!(
            validate_distinct_entries(&set),
            Err(DebianError::Config { .. })
        ));
    }

    #[test]
    fn a_name_colliding_with_the_primarys_trust_anchor_is_refused() {
        // The primary writes its keyring under this stem and its sources.list
        // names that path, so an additional repository claiming the name would
        // leave the finished rootfs verifying the primary archive against this
        // repository's key.
        let set = [named(None), named(Some(TRUST_ANCHOR_STEM))];
        let err = validate_distinct_entries(&set).unwrap_err();
        assert!(
            matches!(&err, DebianError::Config { reason } if reason.contains(TRUST_ANCHOR_STEM)),
            "{err}"
        );
    }

    #[test]
    fn a_name_a_package_owns_the_keyring_of_is_refused() {
        // Every finished root installs debian-archive-keyring, and its next
        // upgrade would put Debian's keys back where this repository's were.
        let set = [named(None), named(Some(PACKAGE_KEYRING_STEM))];
        let err = validate_distinct_entries(&set).unwrap_err();
        assert!(
            matches!(&err, DebianError::Config { reason } if reason.contains("debian-archive-keyring package")),
            "{err}"
        );
    }

    #[test]
    fn distinct_names_and_generated_stems_are_accepted() {
        let set = [named(None), named(Some("local")), named(None), named(None)];
        assert!(validate_distinct_entries(&set).is_ok());
    }

    #[test]
    fn a_rank_lowers_what_a_release_claims_and_never_raises_it() {
        let ranked = |rank: Option<RepositoryRank>, fields: &str| {
            let repository = Repository {
                rank,
                ..named(Some("added"))
            };
            let release = Release::parse(&format!("Suite: x\n{fields}")).unwrap();
            repository.priority(&release)
        };
        let (on_request, upgrades) = (
            Some(RepositoryRank::OnRequest),
            Some(RepositoryRank::AutomaticUpgrades),
        );
        let experimental = "NotAutomatic: yes\n";
        let backports = "NotAutomatic: yes\nButAutomaticUpgrades: yes\n";

        assert_eq!(ranked(None, ""), ReleasePriority::Default);
        assert_eq!(ranked(on_request, ""), ReleasePriority::NotAutomatic);
        assert_eq!(ranked(upgrades, ""), ReleasePriority::AutomaticUpgrades);
        assert_eq!(ranked(on_request, backports), ReleasePriority::NotAutomatic);
        assert_eq!(
            ranked(upgrades, experimental),
            ReleasePriority::NotAutomatic
        );
    }

    #[test]
    fn a_rank_is_read_by_the_name_it_writes() {
        for rank in RepositoryRank::ALL {
            assert_eq!(rank.to_string().parse(), Ok(*rank));
        }
        let error = "1".parse::<RepositoryRank>().unwrap_err();
        assert_eq!(
            error.to_string(),
            "unknown repository rank \"1\", expected one of on-request, automatic-upgrades"
        );
    }

    #[test]
    fn a_keyring_that_does_not_parse_is_refused_when_the_repository_is_built() {
        // Refused here rather than after the first release has been fetched,
        // which is where the keyring is next read.
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("repository-bad-keyring");
        let path = scratch.join("not-a-keyring.gpg");
        std::fs::write(&path, b"this is not an OpenPGP keyring").unwrap();
        let err = Repository::builder("trixie")
            .mirror("https://example.invalid/debian")
            .keyring(&path)
            .build()
            .unwrap_err();
        assert!(
            matches!(&err, DebianError::Config { reason } if reason.contains("not-a-keyring.gpg")),
            "{err}",
        );

        // A file far past any keyring is refused without being read whole: a
        // sparse file the size of a disk takes no space.
        let huge = scratch.join("huge.gpg");
        std::fs::File::create(&huge)
            .unwrap()
            .set_len(MAX_KEYRING_BYTES + 1)
            .unwrap();
        let err = Repository::builder("trixie")
            .mirror("https://example.invalid/debian")
            .keyring(&huge)
            .build()
            .unwrap_err();
        assert!(
            matches!(&err, DebianError::Config { reason }
                if reason.contains("huge.gpg") && reason.contains("more than 16 MiB")),
            "{err}",
        );

        // And a keyring that cannot be read at all is a host failure, naming it.
        let missing = Repository::builder("trixie")
            .mirror("https://example.invalid/debian")
            .keyring(scratch.join("absent.gpg"))
            .build()
            .unwrap_err();
        assert!(matches!(missing, DebianError::Io { .. }), "{missing}");
    }

    #[test]
    fn a_mirror_url_a_sources_line_cannot_carry_is_refused() {
        // The mirror is one word of the `deb` line the finished root's apt
        // reads: a space splits it, and a newline writes a line of its own.
        for mirror in [
            "file:///srv/My Pool",
            "https://example.invalid/debian\ndeb [trusted=yes] http://evil.invalid/ x main",
            "https://example.invalid/de\tbian",
            "https://example.invalid/debian\u{85}",
        ] {
            let err = Repository::builder("trixie")
                .mirror("file:///srv/debs")
                .mirror_fallback(mirror)
                .trust_unsigned(true)
                .build()
                .unwrap_err();
            assert!(
                matches!(&err, DebianError::Config { reason } if reason.contains("percent-encode")),
                "{mirror:?}: {err}",
            );
        }
        // The percent-encoded spelling of the same pool is accepted.
        Repository::builder("trixie")
            .mirror("file:///srv/My%20Pool")
            .trust_unsigned(true)
            .build()
            .expect("an encoded space is one word");
    }

    #[test]
    fn a_mirror_is_required() {
        assert!(matches!(
            Repository::builder("trixie").trust_unsigned(true).build(),
            Err(DebianError::Config { .. })
        ));
    }

    #[test]
    fn a_keyring_named_for_a_repository_trusted_unsigned_is_refused() {
        // A caller who named a keyring expects the release to be verified
        // against it, so trusting the repository unsigned as well is a
        // contradiction rather than a precedence. It is refused before the
        // keyring is read, so a path that does not exist reports the
        // contradiction rather than the missing file.
        let err = Repository::builder("trixie")
            .mirror("file:///srv/debs")
            .keyring("/nonexistent/vendor.gpg")
            .trust_unsigned(true)
            .build()
            .unwrap_err();
        assert!(
            matches!(&err, DebianError::Config { reason }
                if reason.contains("trust_unsigned") && reason.contains("vendor.gpg")),
            "{err}",
        );
    }

    #[test]
    fn a_signed_repository_needs_a_keyring() {
        // Neither a keyring nor trust_unsigned: the trust anchor is undeclared.
        let err = Repository::builder("trixie")
            .mirror("https://example.invalid/debian")
            .build()
            .unwrap_err();
        assert!(matches!(err, DebianError::Config { .. }));
    }

    #[test]
    fn an_unsigned_repository_on_an_unauthenticated_transport_is_refused() {
        // Only file:// and https:// authenticate what they serve. Everything
        // else is refused by name, including a scheme spelled in a case the
        // guard is not written in — URI schemes are case-insensitive, so a
        // literal `http://` comparison would let `HTTP://` name the same
        // plaintext transport and pass — and including a scheme only a
        // caller-supplied fetcher would speak.
        for mirror in [
            "http://example.invalid/debian",
            "HTTP://example.invalid/debian",
            "Http://example.invalid/debian",
            "ftp://example.invalid/debian",
            "s3://bucket/debian",
            "/srv/debs",
        ] {
            let err = Repository::builder("trixie")
                .mirror(mirror)
                .trust_unsigned(true)
                .build()
                .unwrap_err();
            assert!(matches!(err, DebianError::Config { .. }), "{mirror}");
        }
    }

    #[test]
    fn an_unsigned_repository_on_an_authenticated_transport_is_accepted() {
        for mirror in [
            "file:///srv/debs",
            "FILE:///srv/debs",
            "https://packages.example/debian",
            "HTTPS://packages.example/debian",
        ] {
            assert!(
                Repository::builder("trixie")
                    .mirror(mirror)
                    .trust_unsigned(true)
                    .build()
                    .is_ok(),
                "{mirror}",
            );
        }
    }

    #[test]
    fn an_unsigned_unauthenticated_fallback_is_refused() {
        // The transport check is per-URL: an authenticated primary does not
        // excuse a plaintext backstop.
        let err = Repository::builder("trixie")
            .mirror("file:///srv/debs")
            .mirror_fallback("http://example.invalid/debian")
            .trust_unsigned(true)
            .build()
            .unwrap_err();
        assert!(matches!(err, DebianError::Config { .. }));
    }

    #[test]
    fn mirrors_are_ordered_primary_first() {
        let repo = Repository::builder("trixie")
            .mirror("file:///primary")
            .mirror_fallback("file:///backstop")
            .trust_unsigned(true)
            .build()
            .expect("the repository validates");
        assert_eq!(repo.mirrors, ["file:///primary", "file:///backstop"]);
        assert_eq!(repo.components, ["main"]);
        assert!(repo.trust_unsigned());
        assert!(repo.keyring().is_none());
    }

    #[test]
    fn a_traversing_name_is_refused() {
        // The name is one directory entry, so it is refused for every reason a
        // single-segment coordinate is — traversal, the separator, the empty
        // name, and the shapes a deb822 field or a request line cannot carry —
        // and additionally for a character that is not a portable file-name
        // stem.
        for name in [
            "../evil", "a/b", "", "   ", ".", "..", "my repo", "a\nb", "/abs", "star*",
        ] {
            match Repository::builder("trixie")
                .mirror("file:///srv/debs")
                .trust_unsigned(true)
                .name(name)
                .build()
            {
                Err(DebianError::Config { .. }) => {}
                Err(other) => panic!("{name:?} was refused as {other}"),
                Ok(_) => panic!("{name:?} was accepted"),
            }
        }
    }

    #[test]
    fn a_portable_name_is_accepted() {
        let repo = Repository::builder("trixie")
            .mirror("file:///srv/debs")
            .trust_unsigned(true)
            .name("local-debs")
            .build()
            .expect("the repository validates");
        assert_eq!(repo.name.as_deref(), Some("local-debs"));
    }
}
