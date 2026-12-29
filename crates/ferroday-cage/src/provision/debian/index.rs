//! Parsing of the Debian control format and the package index.
//!
//! The archive publishes metadata in the deb822 control format: stanzas
//! separated by blank lines, each a set of `Field: value` lines with
//! continuation lines folded in. The same parser reads a `Release` file (one
//! stanza) and a `Packages` index (one stanza per package). The syntax itself
//! is [`crate::provision::document`], which every layer's plan documents are
//! written in as well; [`Index`] is the package set built from a `Packages`
//! file, deduplicated to the highest version of each name.
//!
//! An archive offers tens of thousands of packages, and a resolution reads the
//! relations of a few hundred. So an [`Index`] borrows the text it was merged
//! from and holds an [`Offer`] for each stanza it keeps: what the merge ranks
//! and seeds by, and the stanza itself. The [`Package`] a stanza states is read
//! when it is first asked for. Whether a stanza can be read as one is settled as
//! the index is merged, so nothing is refused or left out later than that.

use crate::number;
use std::borrow::Cow;
use std::cell::OnceCell;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;

use super::digests::Digests;
use super::pin::{PinMatch, Pins, UnheldPin};
use super::release::ReleasePriority;
use super::version::{self, Constraint};
use crate::provision::Available;
use crate::provision::document::{self, Stanza};
use crate::provision::fetch::percent_decode;
use crate::roster::{roster_enum, roster_text};

/// One package's metadata from a `Packages` index, every field of its stanza
/// this layer acts on.
#[derive(Debug, Clone)]
pub(crate) struct Package {
    /// The package's name, one [`is_package_name`] admits.
    pub name: String,
    /// The package's version, one [`version::is_version`] admits.
    pub version: String,
    pub architecture: String,
    /// The pool path (`Filename:`), relative to the mirror root.
    pub filename: String,
    /// The archive's `Size:` — the length of the `.deb` on the wire, in bytes —
    /// when the stanza carries a usable one. It bounds what the download may
    /// spend before its digest is checked, so it is read from the index whose
    /// own digest the verified release records.
    pub size: Option<u64>,
    /// The digests the stanza records for the `.deb`: its `SHA256`, its
    /// `SHA512`, or both.
    pub digests: Digests,
    pub depends: Vec<Dependency>,
    pub pre_depends: Vec<Dependency>,
    /// The virtual package names this package provides, each with the version
    /// it is provided at when the stanza declares one.
    pub provides: Vec<Provided>,
    /// What the package cannot be installed beside: its `Conflicts`, then its
    /// `Breaks`, each entry naming this bootstrap's architecture, or any.
    pub clashes: Vec<Clash>,
    /// Whether the stanza declares `Multi-Arch: allowed`, the one value that
    /// lets a relation qualified `:any` name the package.
    pub multi_arch_allowed: bool,
    pub essential: bool,
    /// Whether the stanza declares `Important: yes` or `Protected: yes`, which
    /// apt ranks a provider by after `Essential`.
    pub important: bool,
    pub priority: StatedPriority,
    /// The archive's `Installed-Size:` in kibibytes, when the stanza carries
    /// one. Kept in the archive's own unit rather than normalized to bytes, so
    /// the value can be compared against a mirror's directly.
    pub installed_size: Option<u64>,
    /// The source package this binary package was built from, when the stanza
    /// names one that differs from [`name`](Self::name). `None` is the common
    /// case, and means the source package carries the same name.
    pub source: Option<String>,
    /// The index of the repository this package was retained from, so its
    /// bytes are fetched from that repository's own mirrors rather than a
    /// single global one. The resolver ignores it.
    pub origin: usize,
}

/// One dependency relationship: a group of alternatives, any one of which
/// satisfies it. `a | b` parses to two atoms; a plain dependency to one.
pub(crate) type Dependency = Vec<DepAtom>;

/// One alternative within a dependency: a package name, what its
/// architecture qualifier leaves it naming, and, when the relationship
/// declares one, the version constraint it must meet.
///
/// Build-profile restriction lists are parsed away, since they say *when* a
/// dependency applies rather than what satisfies it.
///
/// The constraint itself is [`version::Constraint`], which lives beside the
/// comparison it is evaluated under. A layered resolve
/// ([`resolve_seeded`](super::resolve::resolve_seeded)) closes over an
/// increment against a base that was provisioned earlier, possibly from an
/// older archive, so `libc6 (>= 2.43)` is a question the base's actual version
/// has to answer.
#[derive(Debug, Clone)]
pub(crate) struct DepAtom {
    pub name: String,
    /// What the architecture qualifier (`python3:any`, `libc6:i386`) leaves the
    /// name meaning.
    pub qualifier: Qualifier,
    /// The declared version constraint, when there is one. `None` is an
    /// unversioned dependency, which any version of the name satisfies.
    pub constraint: Option<Constraint>,
}

impl fmt::Display for DepAtom {
    /// Writes the alternative as a relation field states it, `perl:any (>=
    /// 5.36)`, with a qualifier naming the native architecture left out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        match &self.qualifier {
            Qualifier::Native => {}
            Qualifier::Any => f.write_str(":any")?,
            Qualifier::Foreign(arch) => write!(f, ":{arch}")?,
        }
        match &self.constraint {
            Some(constraint) => write!(f, " ({constraint})"),
            None => Ok(()),
        }
    }
}

/// What an architecture qualifier leaves a relation entry naming, in a
/// resolution of one architecture, as apt 2.8.4 reads it.
///
/// Measured with `apt-get --simulate install` for `Depends`, for a
/// `Provides` answering one, and for `Conflicts` and `Breaks`: the native
/// architecture's own name and `:native` name what an unqualified entry
/// names, `:any` names only a package `Multi-Arch: allowed`, whether the name
/// is its own or one it provides (`foreign` does not answer it), and any other
/// architecture, `all` included, names nothing such a resolution holds. A
/// dependency on `libc6:i386` is therefore one nothing answers, and a
/// `Conflicts` on it one nothing breaks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Qualifier {
    /// No qualifier, `:native`, or the native architecture's name.
    #[default]
    Native,
    /// `:any`.
    Any,
    /// Any other architecture, as written.
    Foreign(String),
}

impl Qualifier {
    /// Reads the qualifier of the entry `text`, for a resolution installing
    /// the `native` architecture.
    fn of(text: &str, native: &str) -> Qualifier {
        match qualifier(text) {
            None | Some("native") => Qualifier::Native,
            Some("any") => Qualifier::Any,
            Some(arch) if arch == native => Qualifier::Native,
            Some(arch) => Qualifier::Foreign(arch.to_string()),
        }
    }

    /// Whether an entry so qualified names a package that does, or does not,
    /// declare `Multi-Arch: allowed`, by its own name or by one it provides.
    pub(crate) fn admits(&self, multi_arch_allowed: bool) -> bool {
        match self {
            Qualifier::Native => true,
            Qualifier::Any => multi_arch_allowed,
            Qualifier::Foreign(_) => false,
        }
    }
}

/// A virtual package name a real package provides, and the version it provides
/// it at.
///
/// Debian Policy 7.5 gives the version its meaning: a bare `Provides: foo`
/// satisfies only an *unversioned* dependency on `foo`, while
/// `Provides: foo (= 1.2)` additionally satisfies a versioned one that 1.2
/// meets. Carrying the version is what lets the resolver keep those apart
/// instead of treating every provider as satisfying everything.
#[derive(Debug, Clone)]
pub(crate) struct Provided {
    /// The virtual name.
    pub name: String,
    /// The version it is provided at, or `None` for a bare `Provides`.
    pub version: Option<String>,
}

/// One entry of a package's `Conflicts` or `Breaks`: a name, and the versions
/// of it, that the stating package cannot be installed beside.
///
/// The two fields differ in how dpkg orders an unpack around them, and in
/// nothing a resolution asks: apt keeps a package out of a resolution beside
/// what it `Breaks` exactly as beside what it `Conflicts` with, so both are
/// held here as one shape and the [`ClashField`] says which one stated it.
///
/// An entry names a real package or a virtual one, and answers as a dependency
/// on the same name would: a version the constraint accepts, or a `Provides`
/// at one, and an unversioned entry every provider. A package never clashes
/// with itself, which is what lets the idiom `Conflicts: mta`, `Provides: mta`,
/// `Replaces: mta` keep every other provider of `mta` out and leave the package
/// stating it alone.
#[derive(Debug, Clone)]
pub(crate) struct Clash {
    /// Which field states it.
    pub field: ClashField,
    /// The name, and the versions of it, the entry names.
    pub atom: DepAtom,
}

/// The field a [`Clash`] is stated in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClashField {
    /// `Conflicts`: the two packages are never unpacked together.
    Conflicts,
    /// `Breaks`: the stating package is not configured beside the other.
    Breaks,
}

impl ClashField {
    /// The field's name as a control file spells it.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            ClashField::Conflicts => "Conflicts",
            ClashField::Breaks => "Breaks",
        }
    }
}

impl fmt::Display for Clash {
    /// Writes the entry as its field states it, `Breaks: libfoo (<< 2)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field.as_str(), self.atom)
    }
}

roster_enum! {
    /// A Debian package priority, the `Priority:` field of the archive's control
    /// data.
    ///
    /// The archive assigns every package a priority. A bootstrap seeds its base
    /// system from the most essential bands, and
    /// [`base_priority`](super::DebianBuilder::base_priority) selects the least
    /// essential band the seed still reaches. The variants are ordered from most to
    /// least essential, so a smaller value is the higher priority: a floor of
    /// [`Important`](Self::Important) admits [`Required`](Self::Required) and
    /// [`Important`](Self::Important) packages but not [`Standard`](Self::Standard)
    /// ones.
    ///
    /// [`ALL`](Self::ALL) lists every band, most essential first.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[non_exhaustive]
    pub enum Priority {
        /// The archive's own spelling of the band, which
        /// [`FromStr`](std::str::FromStr) reads back.
        fn as_str;

        /// Packages without which the system does not function or cannot be
        /// installed. The base of every bootstrap.
        Required => "required",
        /// Packages present on all but the most minimal systems, expected to be
        /// installed.
        Important => "important",
        /// The result of a standard, reasonably small character-mode install.
        Standard => "standard",
        /// Packages outside the base selection, the archive's bulk.
        Optional => "optional",
        /// A deprecated band the archive folds into [`Optional`](Self::Optional);
        /// recognized for completeness.
        Extra => "extra",
    }
}

roster_text! {
    Priority;
    /// Writes the archive's own spelling, which is what
    /// [`FromStr`](std::str::FromStr) reads back.
    fn fmt = as_str;
    /// Parses a Debian `Priority:` field value case-insensitively.
    ///
    /// The archive writes the field in lower case, but a caller naming a
    /// priority on a command line or in a profile writes whatever it likes, and
    /// one name means one band whichever way it is spelled.
    fn from_str(value) = as_str, |name| value.eq_ignore_ascii_case(name);
    /// The error from parsing an unrecognized [`Priority`] name.
    pub struct ParsePriorityError = "priority", listing as_str;
}

/// What a stanza's `Priority` field states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatedPriority {
    /// The stanza has no such field.
    Unstated,
    /// The band the field names.
    Band(Priority),
    /// The field names none of the bands.
    Unknown,
}

impl StatedPriority {
    /// Reads the field's value, where the stanza has the field.
    fn of(value: Option<&str>) -> StatedPriority {
        match value.map(str::parse) {
            None => StatedPriority::Unstated,
            Some(Ok(band)) => StatedPriority::Band(band),
            Some(Err(_)) => StatedPriority::Unknown,
        }
    }

    /// How apt 2.8.4 ranks the priority among providers of one name, the lower
    /// first: `required` 1 through `extra` 5.
    ///
    /// A stanza stating no priority ranks 0, ahead of `required`, and one
    /// stating a value apt does not know ranks with `extra`. Both were measured:
    /// a provider with no `Priority` field is taken over a `required` one, and
    /// one stating `Priority: weird` ties with an `extra` one.
    pub(crate) fn rank(self) -> usize {
        match self {
            StatedPriority::Unstated => 0,
            StatedPriority::Band(band) => Priority::ALL
                .iter()
                .position(|each| *each == band)
                .map_or(Priority::ALL.len(), |at| at + 1),
            StatedPriority::Unknown => Priority::ALL.len(),
        }
    }

    /// Whether the field names a band at least as essential as `floor`.
    fn reaches(self, floor: Priority) -> bool {
        matches!(self, StatedPriority::Band(band) if band <= floor)
    }
}

/// The fields a stanza has to state, each in a form this layer can act on, for
/// it to be read as a package at all.
struct Required<'a> {
    /// The name, one [`is_package_name`] admits.
    name: &'a str,
    /// The version, one [`version::is_version`] admits.
    version: &'a str,
    architecture: Cow<'a, str>,
    /// The pool path, one [`is_safe_pool_path`] admits.
    filename: &'a str,
    digests: Digests,
}

impl<'a> Required<'a> {
    /// The fields [`read`](Self::read) takes, in its order.
    const FIELDS: [&'static str; 6] = [
        "Package",
        "Version",
        "Architecture",
        "Filename",
        "SHA256",
        "SHA512",
    ];

    /// Reads the values of [`FIELDS`](Self::FIELDS), or `None` where one a
    /// package cannot do without is missing or malformed.
    ///
    /// A digest becomes a cache filename and a value the fetch is verified
    /// against, and the pool path becomes a fetch URL and (for a `file://`
    /// mirror) a local path. Neither is trusted until the archive signature is
    /// checked, so their shape is validated here, at the boundary where the
    /// index is parsed, rather than at each use site: a stanza stating no
    /// SHA-256 and no SHA-512, stating either other than as lowercase hex of its
    /// width, or whose pool path could traverse out of a mirror root is
    /// malformed.
    fn read(
        [name, version, architecture, filename, sha256, sha512]: [Option<Cow<'a, str>>; 6],
    ) -> Option<Required<'a>> {
        // A folded value holds a newline, which none of the three alphabets
        // admits, so each of these borrows the index or is malformed.
        let admitted = |value: Option<Cow<'a, str>>, admits: fn(&str) -> bool| match value? {
            Cow::Borrowed(value) if admits(value) => Some(value),
            _ => None,
        };
        Some(Required {
            name: admitted(name, is_package_name)?,
            version: admitted(version, version::is_version)?,
            architecture: architecture?,
            filename: admitted(filename, is_safe_pool_path)?,
            digests: Digests::from_fields(sha256.as_deref(), sha512.as_deref()).ok()??,
        })
    }
}

impl Package {
    /// Builds a package from a `Packages` stanza of the repository at `origin`,
    /// or `None` where [`Required::read`] refuses it.
    ///
    /// `native` is the architecture the bootstrap installs, which an
    /// architecture qualifier on a `Conflicts` or `Breaks` entry is read
    /// against.
    fn from_stanza(stanza: &Stanza<'_>, native: &str, origin: usize) -> Option<Package> {
        let Required {
            name,
            version,
            architecture,
            filename,
            digests,
        } = Required::read(stanza.get_each(Required::FIELDS))?;
        let [
            size,
            installed_size,
            source,
            depends,
            pre_depends,
            provides,
            conflicts,
            breaks,
            multi_arch,
            essential,
            important,
            protected,
            priority,
        ] = stanza.get_each([
            "Size",
            "Installed-Size",
            "Source",
            "Depends",
            "Pre-Depends",
            "Provides",
            "Conflicts",
            "Breaks",
            "Multi-Arch",
            "Essential",
            "Important",
            "Protected",
            "Priority",
        ]);
        // A stanza that states no size, or states one that does not parse,
        // leaves the download bounded by the fetcher's own ceiling rather than
        // being dropped: the digest is what decides whether the bytes are the
        // package, and a missing bound is a weaker fetch, not a wrong one.
        let size = size.and_then(|value| number::digits::<u64>(value.as_bytes()));
        // Neither this nor the source name is required: a stanza missing or
        // malforming one is reported as carrying no value rather than dropped,
        // since nothing the bootstrap does depends on either.
        let installed_size =
            installed_size.and_then(|value| number::digits::<u64>(value.as_bytes()));
        let source = source.and_then(|value| source_name(&value, name));
        Some(Package {
            name: name.to_string(),
            version: version.to_string(),
            architecture: architecture.into_owned(),
            filename: filename.to_string(),
            size,
            digests,
            depends: depends
                .as_deref()
                .map(|value| parse_relations(value, native))
                .unwrap_or_default(),
            pre_depends: pre_depends
                .as_deref()
                .map(|value| parse_relations(value, native))
                .unwrap_or_default(),
            provides: provides.as_deref().map(parse_provides).unwrap_or_default(),
            clashes: parse_clashes(conflicts.as_deref(), breaks.as_deref(), native),
            multi_arch_allowed: multi_arch.is_some_and(|value| is_multi_arch_allowed(&value)),
            essential: essential.is_some_and(|value| value.eq_ignore_ascii_case("yes")),
            important: [important, protected]
                .into_iter()
                .flatten()
                .any(|value| value.eq_ignore_ascii_case("yes")),
            priority: StatedPriority::of(priority.as_deref()),
            installed_size,
            source,
            origin,
        })
    }
}

/// Whether `name` is a package name Debian policy permits.
///
/// Policy 5.6.1 gives the alphabet: lowercase letters, digits, `+`, `-`, and
/// `.`, at least two characters, starting with a letter or a digit. The archive
/// software of Debian and of Ubuntu refuses an upload outside it, so every name
/// their archives publish is within it.
///
/// A name is held to it wherever one arrives to be reported. A stanza naming a
/// package outside it is malformed and dropped as the index is read, a plan
/// naming one is refused
/// ([`PlannedPackage::unaddressable`](super::plan::PlannedPackage::unaddressable)),
/// and the pool refuses a `.deb` whose control file names one
/// (`pool::checked_name`). An admitted name reaches progress reports and errors
/// as written, and a published one becomes two segments of a pool path. The
/// alphabet holds no control character, so a name carries no escape sequence
/// onto the terminal a report is printed on, and no separator, so it stays one
/// path segment.
///
/// dpkg itself installs a little more: an upper-case name, which it folds to
/// lower case, a name holding `_`, and a single character. None occurs in an
/// archive, and this layer compares names as written, so a name it read in
/// upper case would not be the one dpkg records.
pub(super) fn is_package_name(name: &str) -> bool {
    let lowercase_or_digit = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    name.len() >= 2
        && name.starts_with(lowercase_or_digit)
        && name
            .chars()
            .all(|c| lowercase_or_digit(c) || matches!(c, '+' | '-' | '.'))
}

/// Whether `filename` is a safe pool path: a relative path naming a file, with
/// no traversal component, no leading slash, and no byte that is outside the
/// printable ASCII range or that a URL does not carry as part of a path — as
/// written, and as a server that percent-decodes it would read it.
///
/// A `Filename:` becomes a fetch URL suffix and, for a `file://` mirror, a local
/// path, so this keeps an index-supplied pool path from escaping a mirror root.
/// The character rule is what makes that claim hold for the whole shape rather
/// than the path components alone: deb822 folds a continuation line into its
/// value joined with a newline, so a value can carry `\r` and `\n` through the
/// parser, and the pool path is interpolated verbatim into the built-in HTTP
/// client's request line. Admitting only printable ASCII leaves nothing that
/// could end a request line or start a header of its own, no space to split the
/// request line's three fields, and no NUL to truncate a local path. Real pool
/// paths — `pool/main/h/hello/hello_2.10-3_amd64.deb` — are within it.
///
/// Three printable characters are refused besides, since each asks for
/// something other than the path: a `?` begins a query and a `#` a fragment,
/// which end the path where a URL is read, and a `\` is a separator to a server
/// that reads one as `/`, so `..\` would traverse where no component is `..`.
///
/// A `.` component and an empty one between two slashes are admitted, and
/// asked for as written, as apt 2.8.4 asks for them: `dpkg-scanpackages .`
/// and `apt-ftparchive packages .` write `./hello_2.10-3_amd64.deb`, and an
/// archive generator given a directory ending in a slash writes `pool//hello`.
/// Each resolves to the path without it. At the end of a path either names a
/// directory, which no package is, and is refused.
///
/// The decoded form is checked because the literal one is not what an HTTP
/// server resolves: `pool/%2e%2e/%2e%2e/etc/passwd` carries no `..` component
/// as written, and a server that decodes before resolving may serve something
/// above the mirror root. Applying the same rules to the decoded bytes closes
/// that without narrowing what a legitimate path may contain, since a real pool
/// path decodes to itself. An escape that is malformed, or that decodes to
/// another `%`, is refused outright: neither occurs in a real path, and
/// refusing the second means no amount of re-encoding can hide a traversal from
/// this single decoding pass.
pub(super) fn is_safe_pool_path(filename: &str) -> bool {
    if !is_safe_pool_shape(filename.as_bytes()) {
        return false;
    }
    // Every `%` the written form holds begins an escape, so a `%` in the decoded
    // form is one an escape produced: the byte a second pass would decode.
    match percent_decode(filename.as_bytes()) {
        Some(decoded) => !decoded.contains(&b'%') && is_safe_pool_shape(&decoded),
        None => false,
    }
}

/// The shape rule both the written and the decoded form must satisfy.
fn is_safe_pool_shape(path: &[u8]) -> bool {
    let components: Vec<&[u8]> = path.split(|byte| *byte == b'/').collect();
    components
        .last()
        .is_some_and(|named| !matches!(*named, b"" | b"."))
        && !components.contains(&&b".."[..])
        && path[0] != b'/'
        && path
            .iter()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'?' | b'#' | b'\\'))
}

/// One index a merge reads: its repository's place in the configured list, the
/// release the repository publishes, and one component's `Packages` text.
pub(crate) struct Source<'a> {
    /// The repository's index in the configured list, the primary at zero,
    /// which every package it supplies is tagged with.
    pub(crate) origin: usize,
    /// The suite the repository is configured with, which an install list
    /// entry written `name/release` names it by.
    pub(crate) suite: &'a str,
    /// How the release ranks its versions against another release's.
    pub(crate) priority: ReleasePriority,
    /// The `Packages` text.
    pub(crate) text: &'a str,
}

/// One package an index offers: a stanza [`Required::read`] admits, with what the
/// merge ranks and seeds by taken out of it, and the rest read when it is first
/// asked for.
pub(crate) struct Offer<'a> {
    name: &'a str,
    pub(crate) version: &'a str,
    /// The index of the repository the stanza came from.
    pub(crate) origin: usize,
    essential: bool,
    priority: StatedPriority,
    /// Whether the stanza has a `Provides`, `Conflicts` or `Breaks` field, whose
    /// names the index lists the package under.
    listed: bool,
    stanza: Stanza<'a>,
    /// The package the stanza states, once something has asked for it.
    package: OnceCell<Box<Package>>,
}

impl Offer<'_> {
    /// The package the stanza states, for a bootstrap installing the `native`
    /// architecture.
    fn package(&self, native: &str) -> &Package {
        self.package.get_or_init(|| {
            let package = Package::from_stanza(&self.stanza, native, self.origin);
            Box::new(package.expect("an offer is made only of a stanza that reads as a package"))
        })
    }
}

/// The package set the configured repositories offer: every version kept of
/// each real name, at most one per repository, with the one a resolution takes
/// by default first; plus a virtual-package index mapping each provided name to
/// its providers.
///
/// The first version of a name is its *candidate*, chosen as apt chooses one
/// for a system that has nothing installed: the highest [`ReleasePriority`],
/// then the highest version, then the earlier repository. The others are kept
/// because an install list may ask for a name from a particular release, and a
/// layered build may upgrade a name its base has installed, and each of those
/// can settle on a version other than the candidate.
///
/// The index keeps the pin it was merged under, and every version it answers
/// with honours it: a name the pin holds is answered with its pinned version
/// by [`get`](Self::get), [`in_release`](Self::in_release), and
/// [`upgrade_over`](Self::upgrade_over) alike.
///
/// The index borrows the texts it was merged from, for `'a`.
pub(crate) struct Index<'a> {
    by_name: HashMap<&'a str, Vec<Offer<'a>>>,
    /// The real packages one of whose versions provides each name, in name
    /// order.
    providers: HashMap<String, Vec<&'a str>>,
    /// The real packages one of whose versions states a [`Clash`] on each
    /// name, in name order.
    clashing: HashMap<String, Vec<&'a str>>,
    /// Where each name is first mentioned in the indexes, as [`mentions`]
    /// counts it.
    mentioned: HashMap<String, usize>,
    /// The suite and the rank of each repository, by origin.
    releases: HashMap<usize, (&'a str, ReleasePriority)>,
    /// The architecture the bootstrap installs.
    architecture: String,
    /// The pin the index was merged under.
    pins: Pins,
    /// How many stanzas were read but not kept, as [`merge`](Self::merge)
    /// counts them.
    skipped: usize,
}

impl<'a> Index<'a> {
    /// Parses a single `Packages` index, keeping the highest version of each
    /// name and filtering to the requested architecture plus `all`. Every
    /// package is tagged with origin zero, of a default-ranked release.
    #[cfg(any(test, fuzzing))]
    pub(crate) fn parse(text: &'a str, architecture: &str) -> Index<'a> {
        Index::merge(sources([(0, text)]), architecture, &Pins::none())
    }

    /// Parses and merges several repositories' `Packages` indexes into one set,
    /// tagging each retained package with the origin it came from.
    ///
    /// Each index is a source of its own: one for each component of a repository,
    /// and two where the repository keeps its `Architecture: all` packages in an
    /// index apart. Each is read on its own, so an index that ends with the last
    /// field of its last stanza leaves the next one's first stanza whole. Within
    /// one repository the highest version of a name is kept. Across repositories
    /// each name's versions are ranked for its candidate: the higher
    /// [`ReleasePriority`] first, then the higher version, and an exact tie
    /// resolves to the repository that comes first in the configured list.
    ///
    /// A name `pins` holds selects the pinned version instead, whatever the
    /// rank of the release offering it, preferring a repository that records
    /// the pinned bytes for it and otherwise taking the first repository that
    /// offers it. Where no repository offers the pinned version the ranking
    /// above decides, so [`Pins::check`] can report what the archives carry
    /// rather than only that something is missing; that check runs before
    /// anything resolves against the index.
    ///
    /// A stanza this layer cannot act on, one [`Required::read`] refuses, is left
    /// out and counted in [`skipped`](Self::skipped) rather than refusing the
    /// index: a package the closure needs and the mirror malformed is still
    /// refused, by name, when nothing else answers it, and one it does not need
    /// costs nothing. A stanza this layer can read that is
    /// for another architecture is neither kept nor counted, since it is not
    /// this bootstrap's. One it cannot read is counted whatever architecture it
    /// states, since the architecture is one of the fields it could not read.
    pub(crate) fn merge(
        sources: impl IntoIterator<Item = Source<'a>>,
        architecture: &str,
        pins: &Pins,
    ) -> Index<'a> {
        let mut by_name: HashMap<&'a str, Vec<Offer<'a>>> = HashMap::new();
        let mut releases = HashMap::new();
        let mut skipped = 0;
        let mut mentioned: HashMap<String, usize> = HashMap::new();
        for source in sources {
            releases.insert(source.origin, (source.suite, source.priority));
            for stanza in document::parse(source.text) {
                let read = Read::of(stanza, source.origin, architecture, |name| {
                    // Most mentions are of a name already met, so the name is
                    // copied only where it is not.
                    if !mentioned.contains_key(name) {
                        mentioned.insert(name.to_string(), mentioned.len());
                    }
                });
                let offer = match read {
                    Read::Offered(offer) => offer,
                    Read::Foreign => continue,
                    Read::Malformed => {
                        skipped += 1;
                        continue;
                    }
                };
                // Room for one: most names have one version, and a list that
                // grows on its own starts with room for four.
                let offers = by_name
                    .entry(offer.name)
                    .or_insert_with(|| Vec::with_capacity(1));
                match offers.iter_mut().find(|held| held.origin == offer.origin) {
                    None => offers.push(offer),
                    // One repository, so one rank: the entry closest to the
                    // pin is kept, and otherwise the higher version.
                    Some(held) => {
                        if pin_closer(pins, &offer, held, architecture)
                            .unwrap_or_else(|| higher(&offer, held))
                        {
                            *held = offer;
                        }
                    }
                }
            }
        }

        let rank = |offer: &Offer<'_>| {
            releases
                .get(&offer.origin)
                .map_or(ReleasePriority::Default, |(_, priority)| *priority)
        };
        for offers in by_name.values_mut() {
            // Repository order first, so a tie below goes to the earlier one
            // and the versions after the candidate read in a stable order.
            offers.sort_by_key(|offer| offer.origin);
            let candidate = (1..offers.len()).fold(0, |best, at| {
                let (offered, held) = (&offers[at], &offers[best]);
                // The entry closest to the pin is the candidate whatever its
                // rank: the pinned version with the pinned bytes, then the
                // pinned version. A later repository displaces an earlier one
                // only by being closer, so among equals the first is kept.
                let displaces = pin_closer(pins, offered, held, architecture)
                    .unwrap_or_else(|| outranks((rank(offered), offered), (rank(held), held)));
                if displaces { at } else { best }
            });
            let candidate = offers.remove(candidate);
            offers.insert(0, candidate);
        }

        // Every version's provides, not only the candidates': a version an
        // install list asks for by release can provide what its candidate does
        // not. The resolver asks each provider's own version whether it
        // supplies the name, so listing a name here promises nothing.
        let mut providers: HashMap<String, Vec<&'a str>> = HashMap::new();
        // The same for what states a clash on each name, which the resolver
        // asks about a candidate before it selects one.
        let mut clashing: HashMap<String, Vec<&'a str>> = HashMap::new();
        for offer in by_name.values().flatten().filter(|offer| offer.listed) {
            let [provides, conflicts, breaks] =
                offer.stanza.get_each(["Provides", "Conflicts", "Breaks"]);
            for provided in provides.as_deref().map(parse_provides).unwrap_or_default() {
                providers.entry(provided.name).or_default().push(offer.name);
            }
            for clash in parse_clashes(conflicts.as_deref(), breaks.as_deref(), architecture) {
                clashing
                    .entry(clash.atom.name)
                    .or_default()
                    .push(offer.name);
            }
        }
        // The lists are built by iterating a HashMap, so their order is not
        // reproducible; sort each into a stable order, so what is built from
        // them reads alike across runs. The resolver ranks the providers it
        // chooses among itself.
        for names in providers.values_mut().chain(clashing.values_mut()) {
            names.sort_unstable();
            names.dedup();
        }

        Index {
            by_name,
            providers,
            clashing,
            mentioned,
            releases,
            architecture: architecture.to_string(),
            pins: pins.clone(),
            skipped,
        }
    }

    /// Reads the package of every offer, as a resolution reads those it walks,
    /// holding each to what the merge took out of its stanza.
    #[cfg(any(test, fuzzing))]
    pub(crate) fn read_all(&self) {
        for (name, offer) in self
            .by_name
            .iter()
            .flat_map(|(name, offers)| offers.iter().map(move |offer| (name, offer)))
        {
            let package = self.package(offer);
            assert_eq!(package.name, *name);
            assert_eq!(package.version, offer.version);
            assert_eq!(package.essential, offer.essential);
            assert_eq!(package.priority, offer.priority);
            for provided in &package.provides {
                assert!(self.providers(&provided.name).contains(name));
            }
            for clash in &package.clashes {
                assert!(self.clashing(&clash.atom.name).contains(name));
            }
        }
    }

    /// How many packages the index offers, each name counted once.
    pub(crate) fn package_count(&self) -> usize {
        self.by_name.len()
    }

    /// How many stanzas were read but not kept, because this layer cannot act
    /// on them.
    pub(crate) fn skipped(&self) -> usize {
        self.skipped
    }

    /// The candidate for `name`, if it is a real package in this index: the
    /// version a resolution takes when nothing asks for another.
    pub(crate) fn get(&self, name: &str) -> Option<&Package> {
        self.offers(name).first().map(|offer| self.package(offer))
    }

    /// The package `offer`, one of this index's, states.
    pub(crate) fn package<'i>(&'i self, offer: &'i Offer<'a>) -> &'i Package {
        offer.package(&self.architecture)
    }

    /// Every version kept of `name`, the candidate first and then the others
    /// in repository order. Empty for a name no repository offers.
    pub(crate) fn offers(&self, name: &str) -> &[Offer<'a>] {
        self.by_name.get(name).map_or(&[], Vec::as_slice)
    }

    /// The real packages whose versions provide the virtual package `name`.
    pub(crate) fn providers(&self, name: &str) -> &[&'a str] {
        self.providers.get(name).map_or(&[], Vec::as_slice)
    }

    /// The real packages whose versions state a `Conflicts` or `Breaks` entry
    /// naming `name`, in name order.
    pub(crate) fn clashing(&self, name: &str) -> &[&'a str] {
        self.clashing.get(name).map_or(&[], Vec::as_slice)
    }

    /// Where `name` is first mentioned in the indexes the index was merged
    /// from, as [`mentions`] counts it, and zero for a name none mentions.
    ///
    /// apt 2.8.4 numbers a package as its cache first meets the name, and among
    /// providers it ranks no other way takes the one numbered last.
    pub(crate) fn mentioned(&self, name: &str) -> usize {
        self.mentioned.get(name).copied().unwrap_or(0)
    }

    /// The suite the repository at `origin` publishes, as configured.
    pub(crate) fn suite(&self, origin: usize) -> &str {
        self.releases.get(&origin).map_or("", |(suite, _)| suite)
    }

    /// The pin the index was merged under, for the resolver to hold a
    /// dependency nothing answers to.
    pub(super) fn pins(&self) -> &Pins {
        &self.pins
    }

    /// The version of `name` that a repository publishing the suite `release`
    /// offers, as apt's `name/release` selects it: the highest, or for a name
    /// the pin holds, the pinned version alone.
    ///
    /// `Ok(None)` where no repository publishing `release` offers the name at
    /// all.
    ///
    /// # Errors
    ///
    /// The refusal of the pin, for a name it holds that the release offers only
    /// at another version or over other bytes. Taking the release's version
    /// would resolve the name around its pin, and taking the pinned version
    /// from another release would ignore the release the entry names, so
    /// neither is an answer.
    pub(crate) fn in_release(
        &self,
        name: &str,
        release: &str,
    ) -> Result<Option<&Package>, UnheldPin> {
        // Ranked as a merge ranks one repository's entries: the closest to
        // the pin, and otherwise the higher version.
        let Some(offered) = self
            .offers(name)
            .iter()
            .filter(|offer| self.suite(offer.origin) == release)
            .fold(None, |best: Option<&Offer<'a>>, offer| match best {
                Some(held)
                    if !pin_closer(&self.pins, offer, held, &self.architecture)
                        .unwrap_or_else(|| higher(offer, held)) =>
                {
                    Some(held)
                }
                _ => Some(offer),
            })
            .map(|offer| self.package(offer))
        else {
            return Ok(None);
        };
        match self.pins.refuse_release(offered, release) {
            Some(unheld) => Err(unheld),
            None => Ok(Some(offered)),
        }
    }

    /// The version a name installed at `installed` is upgraded to, where a
    /// dependency the installed version does not meet asks for one, or `None`
    /// where apt would keep the installed version.
    ///
    /// apt never downgrades without a pin above 1000, so only versions above
    /// the installed one are considered, ranked as a candidate is. The installed
    /// version stands at [`ReleasePriority::AutomaticUpgrades`], or at the rank
    /// of a release still offering it where that is higher, and is replaced
    /// only by a version ranked at least as high. A default release's newer
    /// version therefore replaces it. A backports suite's replaces it only
    /// where no default release offers the installed version, which is a
    /// package backports supplied. An `experimental` version never does.
    ///
    /// A name the pin holds is upgraded to the pinned version alone, where it
    /// is above the installed one, whatever the rank of the release offering
    /// it: that is the version a pin selects for the name anywhere else, and
    /// [`merge`](Self::merge) makes it the candidate the same way. A pinned
    /// version at or below the installed one is no upgrade, so a dependency the
    /// installed version does not meet is then the pin's to refuse.
    pub(crate) fn upgrade_over(&self, name: &str, installed: &str) -> Option<&Package> {
        let offers = self.offers(name);
        if self.pins.names(name) {
            return offers
                .iter()
                .map(|offer| self.package(offer))
                .find(|package| self.pins.matching(package) == PinMatch::VersionAndBytes)
                .filter(|pinned| {
                    version::compare(&pinned.version, installed) == Ordering::Greater
                });
        }
        let standing = offers
            .iter()
            .filter(|offer| version::compare(offer.version, installed).is_eq())
            .map(|offer| self.priority(offer.origin))
            .fold(ReleasePriority::AutomaticUpgrades, Ord::max);
        offers
            .iter()
            .filter(|offer| version::compare(offer.version, installed) == Ordering::Greater)
            .fold(None, |best: Option<&Offer<'a>>, offer| match best {
                Some(held)
                    if !outranks(
                        (self.priority(offer.origin), offer),
                        (self.priority(held.origin), held),
                    ) =>
                {
                    Some(held)
                }
                _ => Some(offer),
            })
            .filter(|best| self.priority(best.origin) >= standing)
            .map(|best| self.package(best))
    }

    /// The rank of the release the repository at `origin` publishes.
    fn priority(&self, origin: usize) -> ReleasePriority {
        self.releases
            .get(&origin)
            .map_or(ReleasePriority::Default, |(_, priority)| *priority)
    }

    /// Projects the index into the names it offers, consuming it.
    ///
    /// The texts go: what a caller asking about availability wants is the name
    /// set and the provider map, and retaining tens of megabytes of stanzas to
    /// back a membership question would be the wrong trade.
    /// A virtual name is offered where a candidate provides it, since a name
    /// asked for without a release resolves to its candidate.
    pub(crate) fn into_available(self) -> Available {
        let mut providers: HashMap<String, Vec<String>> = HashMap::new();
        let candidates = self.by_name.values().filter_map(|offers| offers.first());
        for offer in candidates.filter(|offer| offer.listed) {
            let provides = offer.stanza.get("Provides");
            for provided in provides.as_deref().map(parse_provides).unwrap_or_default() {
                providers
                    .entry(provided.name)
                    .or_default()
                    .push(offer.name.to_string());
            }
        }
        let names = self.by_name.into_keys().map(str::to_string);
        Available::new(names.collect(), providers)
    }

    /// The base seed: every essential package and every package whose priority
    /// is at least `floor` (that is, at least as essential as it), as the
    /// primary repository describes them. With the default floor
    /// [`Priority::Required`] this is `debootstrap`'s minbase set; a less
    /// essential floor such as [`Priority::Important`] additionally seeds that
    /// band, matching the corresponding bootstrap variant. `apt` and the
    /// caller's includes are added on top by the caller.
    ///
    /// The primary is origin zero, and only its stanzas are read, as
    /// `debootstrap` seeds from one archive: a pool or a vendor repository
    /// marking a package essential or required does not draw it into every
    /// bootstrap that names the repository. A seeded name still resolves to its
    /// candidate, so a higher version another repository ships of it is the
    /// one installed.
    pub(crate) fn base_seed(&self, floor: Priority) -> Vec<String> {
        let mut seed: Vec<String> = self
            .by_name
            .iter()
            .filter(|(_, offers)| {
                offers
                    .iter()
                    .find(|offer| offer.origin == 0)
                    .is_some_and(|offer| offer.essential || offer.priority.reaches(floor))
            })
            .map(|(name, _)| name.to_string())
            .collect();
        seed.sort();
        seed
    }
}

/// Hands `meet` the names one stanza mentions, in the order apt 2.8.4's cache
/// meets them: the package's own, then each relation field's in turn,
/// `Pre-Depends`, `Depends`, `Conflicts`, `Breaks`, `Recommends`, `Suggests`,
/// `Replaces`, `Enhances`, then `Provides`, each left to right. `Built-Using`
/// names a source and mentions nothing.
///
/// `name` is the value of the stanza's `Package` field, and `relations` those of
/// the other nine, in that order. The order is apt's whatever order the stanza
/// writes its fields in, and was measured pair by pair, as the name a provider
/// is ranked by ([`Index::mentioned`]).
fn mentions(name: Option<&str>, relations: &[Option<Cow<'_, str>>; 9], mut meet: impl FnMut(&str)) {
    if let Some(name) = name {
        meet(name.trim());
    }
    for value in relations.iter().flatten() {
        value
            .split([',', '|'])
            .filter_map(atom_name)
            .for_each(&mut meet);
    }
}

/// What a merge makes of one stanza.
enum Read<'a> {
    /// A package for the architecture the bootstrap installs, or for every one.
    Offered(Offer<'a>),
    /// A package for another architecture.
    Foreign,
    /// A stanza [`Required::read`] refuses, whatever architecture it states.
    Malformed,
}

impl<'a> Read<'a> {
    /// Reads `stanza` of the repository at `origin`, for a bootstrap installing
    /// `architecture`, handing `meet` the names it [`mentions`]. A stanza that
    /// offers nothing mentions names all the same.
    ///
    /// One walk of the stanza answers all of it, and nothing a kept stanza
    /// states beyond what an [`Offer`] holds is read.
    fn of(
        stanza: Stanza<'a>,
        origin: usize,
        architecture: &str,
        meet: impl FnMut(&str),
    ) -> Read<'a> {
        let [
            name,
            version,
            of_architecture,
            filename,
            sha256,
            sha512,
            essential,
            priority,
            relations @ ..,
        ] = stanza.get_each([
            "Package",
            "Version",
            "Architecture",
            "Filename",
            "SHA256",
            "SHA512",
            "Essential",
            "Priority",
            // What `mentions` takes, in its order.
            "Pre-Depends",
            "Depends",
            "Conflicts",
            "Breaks",
            "Recommends",
            "Suggests",
            "Replaces",
            "Enhances",
            "Provides",
        ]);
        mentions(name.as_deref(), &relations, meet);
        let required = [name, version, of_architecture, filename, sha256, sha512];
        let Some(required) = Required::read(required) else {
            return Read::Malformed;
        };
        if required.architecture != architecture && required.architecture != "all" {
            return Read::Foreign;
        }
        let [_, _, conflicts, breaks, .., provides] = &relations;
        Read::Offered(Offer {
            name: required.name,
            version: required.version,
            origin,
            essential: essential.is_some_and(|value| value.eq_ignore_ascii_case("yes")),
            priority: StatedPriority::of(priority.as_deref()),
            listed: [conflicts, breaks, provides]
                .into_iter()
                .any(Option::is_some),
            stanza,
            package: OnceCell::new(),
        })
    }
}

/// Whether `offered` is a higher version than `held`.
fn higher(offered: &Offer<'_>, held: &Offer<'_>) -> bool {
    version::compare(offered.version, held.version) == Ordering::Greater
}

/// Whether `offered`, from a release of the given rank, is preferred to `held`
/// as a name's candidate: a higher rank, or the same rank and a higher
/// version. Neither is preferred in an exact tie, so the one held stays.
fn outranks(offered: (ReleasePriority, &Offer<'_>), held: (ReleasePriority, &Offer<'_>)) -> bool {
    offered.0 > held.0 || (offered.0 == held.0 && higher(offered.1, held.1))
}

/// Whether `offered` answers a pin on its name more closely than `held`, or
/// `None` where the pin does not decide: a name it does not hold, or two
/// entries neither of which is at the pinned version. `native` is the
/// architecture the bootstrap installs.
fn pin_closer(pins: &Pins, offered: &Offer<'_>, held: &Offer<'_>, native: &str) -> Option<bool> {
    if !pins.names(offered.name) {
        return None;
    }
    let (offered, held) = (
        pins.matching(offered.package(native)),
        pins.matching(held.package(native)),
    );
    (offered != PinMatch::Neither || held != PinMatch::Neither).then_some(offered > held)
}

/// The sources of single-component, default-ranked repositories, from
/// `(origin, text)` pairs, for a test that is about something other than
/// ranking.
#[cfg(any(test, fuzzing))]
pub(crate) fn sources<'a>(
    texts: impl IntoIterator<Item = (usize, &'a str)>,
) -> impl Iterator<Item = Source<'a>> {
    texts.into_iter().map(|(origin, text)| Source {
        origin,
        suite: "",
        priority: ReleasePriority::Default,
        text,
    })
}

/// Parses a `Depends`/`Pre-Depends` value into a list of relationships, as an
/// index states one or a status database records it, each alternative's
/// qualifier read for a resolution installing the `native` architecture.
///
/// An alternative a foreign qualifier leaves naming nothing is kept, as one
/// nothing answers, rather than dropped: a group of it alone would otherwise
/// vanish, and a dependency apt cannot meet would be met by nothing at all.
pub(super) fn parse_relations(value: &str, native: &str) -> Vec<Dependency> {
    value
        .split(',')
        .filter_map(|group| {
            let atoms: Vec<DepAtom> = group
                .split('|')
                .filter_map(|text| parse_atom(text, native))
                .collect();
            (!atoms.is_empty()).then_some(atoms)
        })
        .collect()
}

/// Parses a `Provides` value into the virtual names and the versions they are
/// provided at.
///
/// Only `=` carries meaning in a `Provides` — Policy 7.5 permits no other
/// relation there, and dpkg refuses a package stating one — so an entry with
/// any other operator provides nothing, as apt 2.8.4 reads it: `vv (>= 1)`
/// answers neither `vv` nor `vv (>= 1)`. A version with no operator is `=`, as
/// in a dependency.
pub(crate) fn parse_provides(value: &str) -> Vec<Provided> {
    // A qualifier means nothing on a name a package provides, so the one it
    // would be read against is immaterial.
    value
        .split(',')
        .filter_map(|text| parse_atom(text, ""))
        .filter_map(|atom| {
            let version = match &atom.constraint {
                None => None,
                Some(constraint) => Some(constraint.exact_version()?.to_string()),
            };
            Some(Provided {
                name: atom.name,
                version,
            })
        })
        .collect()
}

/// Parses a package's `Conflicts` and `Breaks` values into what it cannot be
/// installed beside, as an index states them or a status database records
/// them, for a bootstrap installing the `native` architecture.
///
/// An entry's architecture qualifier is read as a dependency's is
/// ([`Qualifier`]). Neither field admits alternatives, and dpkg refuses a `|`
/// in either; an entry written with one is read as each of its alternatives,
/// which is the reading that keeps every package it names out.
pub(super) fn parse_clashes(
    conflicts: Option<&str>,
    breaks: Option<&str>,
    native: &str,
) -> Vec<Clash> {
    let fields = [
        (ClashField::Conflicts, conflicts),
        (ClashField::Breaks, breaks),
    ];
    let mut clashes = Vec::new();
    for (field, value) in fields {
        let Some(value) = value else {
            continue;
        };
        for text in value.split([',', '|']) {
            if let Some(atom) = parse_atom(text, native) {
                clashes.push(Clash { field, atom });
            }
        }
    }
    clashes
}

/// The name one relation entry starts with, `libc6` in
/// `libc6:arm64 (>= 2.36)`, or `None` where it starts with none.
fn atom_name(text: &str) -> Option<&str> {
    let text = text.trim();
    let end = text
        .find(|c: char| c.is_whitespace() || matches!(c, '(' | ':' | '[' | '<'))
        .unwrap_or(text.len());
    (end > 0).then_some(&text[..end])
}

/// The architecture qualifier of one relation entry, `arm64` in
/// `libc6:arm64 (>= 2.36)`, where it carries one.
fn qualifier(text: &str) -> Option<&str> {
    let text = text.trim();
    let rest = text[atom_name(text)?.len()..].strip_prefix(':')?;
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '(' | '[' | '<'))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Whether a `Multi-Arch` value is `allowed`, which lets a relation qualified
/// `:any` name the package.
pub(super) fn is_multi_arch_allowed(value: &str) -> bool {
    value.trim() == "allowed"
}

/// Parses a `Source:` field into the source package's name, or `None` when it
/// names the binary package's own.
///
/// The field may carry a version the source was built at — `Source: foo
/// (1.2-3)` — which belongs to the source package rather than to this binary
/// one, and is dropped. Debian encodes "the source has the same name" by
/// omitting the field entirely, so a stanza that states it anyway is read the
/// same way, leaving one representation of that case rather than two.
fn source_name(value: &str, package: &str) -> Option<String> {
    let name = value
        .trim()
        .split(|c: char| c.is_whitespace() || c == '(')
        .next()?;
    (!name.is_empty() && name != package).then(|| name.to_string())
}

/// Parses one dependency alternative into its package name, its architecture
/// qualifier as a resolution installing `native` reads it, and its version
/// constraint, dropping any restriction lists.
///
/// A constraint that cannot be read — an operator dpkg does not define, or a
/// parenthesis with no version in it — yields `None` for the constraint rather
/// than failing the parse, leaving an unversioned dependency on the name. The
/// alternative would be to drop the whole atom, which turns a malformed
/// constraint into a silently missing dependency; the resolver's job is to
/// report what it cannot satisfy, not to lose the relationship.
fn parse_atom(text: &str, native: &str) -> Option<DepAtom> {
    Some(DepAtom {
        name: atom_name(text)?.to_string(),
        qualifier: Qualifier::of(text, native),
        constraint: parse_constraint(text),
    })
}

/// Reads the `(<relation> <version>)` clause of a dependency atom, when it has
/// one that parses.
///
/// The restriction list (`<!nocheck>`) and the architecture list (`[!armhf]`)
/// are not version clauses, so only a parenthesised group is considered, and
/// only the first: Policy allows one per alternative. What is inside the
/// parentheses is the version grammar's to read, so
/// [`Constraint::parse`](version::Constraint::parse) reads it.
fn parse_constraint(text: &str) -> Option<Constraint> {
    let open = text.find('(')?;
    let close = text[open..].find(')')? + open;
    Constraint::parse(&text[open + 1..close])
}

/// The build dependencies of a source package, read from a `debian/control`
/// file, as they apply to a build for `architecture`.
///
/// Parses the `Build-Depends`, `Build-Depends-Arch`, and `Build-Depends-Indep`
/// fields of the control text's first stanza — the source stanza — and returns
/// the package names each relationship may need. Names are returned in field
/// order and deduplicated, keeping the first appearance. A line beginning with
/// `#` is a comment, as Debian Policy 5.1 allows in this file alone: it is
/// dropped before the fields are read, so it neither becomes a field nor ends
/// the continuation it interrupts.
///
/// Each alternative's architecture restriction is evaluated against
/// `architecture`, as Debian Policy 7.1 defines it: an alternative whose list
/// excludes the architecture is ignored, a relationship whose every alternative
/// is ignored contributes nothing, and the first alternative left is the name
/// returned, as the archive's build daemons choose it. A list term is a
/// literal architecture name, `any`, or an `<os>-<cpu>` wildcard with either
/// half `any` (`linux-any`, `any-amd64`). A term this does not recognize —
/// a three- or four-part wildcard naming an ABI or a C library — keeps the
/// alternative rather than dropping it.
///
/// Build profiles are not evaluated, since which ones a build activates is not
/// in the control file, so the result is a superset that is safe to install
/// into a build environment. An alternative carrying a profile restriction
/// (`<!nocheck>`) is returned, and because some build may exclude it, so is the
/// alternative after it, up to the first that carries none. Version
/// constraints and architecture qualifiers (`:native`) are stripped.
///
/// The names are meant for
/// [`DebianBuilder::include`](crate::provision::debian::DebianBuilder::include),
/// which bakes them into the bootstrap so a package build runs without
/// resolving its build dependencies at build time; `architecture` is the one
/// that bootstrap targets. The caller supplies the control text from wherever
/// the source lives — a working tree, a git checkout, or an archive `Sources`
/// stanza — so the source of the metadata is the caller's to choose.
pub fn build_depend_names(control: &str, architecture: &str) -> Vec<String> {
    // The comment rule is this file's alone: an archive's `Packages` and
    // `Release` documents, which the shared reader also reads, have no
    // comments, and a line there beginning with `#` is a field like any other.
    let uncommented: String = control
        .lines()
        .filter(|line| !line.starts_with('#'))
        .flat_map(|line| [line, "\n"])
        .collect();
    let Some(source) = document::parse(&uncommented).next() else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for field in ["Build-Depends", "Build-Depends-Arch", "Build-Depends-Indep"] {
        let Some(value) = source.get(field) else {
            continue;
        };
        for group in value.split(',') {
            let alternatives = group
                .split('|')
                .filter(|alternative| applies_to(alternative, architecture));
            for alternative in alternatives {
                let Some(atom) = parse_atom(alternative, architecture) else {
                    continue;
                };
                if seen.insert(atom.name.clone()) {
                    names.push(atom.name);
                }
                // An alternative no profile can exclude is the one a build
                // takes whenever it gets this far, so nothing after it is.
                if !restricts_profiles(alternative) {
                    break;
                }
            }
        }
    }
    names
}

/// Whether a relationship alternative carries a build-profile restriction, a
/// `<...>` formula that a build may not satisfy.
///
/// The formula follows the version clause, whose own relations (`<<`, `<=`)
/// are not one, so only what lies outside the parentheses is looked at.
fn restricts_profiles(alternative: &str) -> bool {
    let after_version = match (alternative.find('('), alternative.find(')')) {
        (Some(open), Some(close)) if open < close => {
            format!("{}{}", &alternative[..open], &alternative[close + 1..])
        }
        _ => alternative.to_string(),
    };
    after_version.contains('<')
}

/// Whether a relationship alternative's architecture restriction admits
/// `architecture`.
///
/// An alternative with no list admits every architecture. A list of plain terms
/// admits the architectures any term matches, and a list of negated ones the
/// architectures none matches; Policy forbids mixing the two, and a list that
/// does is not read as excluding anything. Where a term is one [`arch_matches`]
/// cannot decide, the answer leans to keeping the alternative: an unneeded
/// build dependency costs space, and a missing one fails the build.
fn applies_to(alternative: &str, architecture: &str) -> bool {
    let Some(open) = alternative.find('[') else {
        return true;
    };
    let Some(close) = alternative[open..].find(']') else {
        return true;
    };
    let terms: Vec<&str> = alternative[open + 1..open + close]
        .split_whitespace()
        .collect();
    let negated = terms.iter().filter(|term| term.starts_with('!')).count();
    if terms.is_empty() || (negated != 0 && negated != terms.len()) {
        return true;
    }
    if negated == 0 {
        terms
            .iter()
            .any(|term| arch_matches(architecture, term) != Some(false))
    } else {
        terms
            .iter()
            .all(|term| arch_matches(architecture, &term[1..]) != Some(true))
    }
}

/// Whether the architecture restriction term `term` names `architecture`, or
/// `None` where the term is a wildcard of a shape this does not decide.
///
/// A term without an `any` part is a literal architecture name. Of the
/// wildcards, `any` names every architecture, and a two-part `<os>-<cpu>`
/// names those whose operating system and CPU match its halves, either of
/// which may be `any`. An architecture name carries its operating system as a
/// prefix, `hurd-amd64` or `musl-linux-amd64`, except on Linux, where it
/// carries none; its CPU is dpkg's, so `armhf` and `armel` are both `arm`.
fn arch_matches(architecture: &str, term: &str) -> Option<bool> {
    if term == architecture {
        return Some(true);
    }
    let parts: Vec<&str> = term.split('-').collect();
    if !parts.contains(&"any") {
        return Some(false);
    }
    match parts[..] {
        ["any"] => Some(true),
        [os, cpu] => {
            let (own_os, own_cpu) = os_and_cpu(architecture);
            Some((os == "any" || os == own_os) && (cpu == "any" || cpu == own_cpu))
        }
        _ => None,
    }
}

/// The operating system and the CPU an architecture name stands for, as dpkg
/// names them.
fn os_and_cpu(architecture: &str) -> (&str, &str) {
    let (prefix, cpu) = match architecture.rsplit_once('-') {
        Some((prefix, cpu)) => (prefix, cpu),
        None => ("linux", architecture),
    };
    // A prefix may name a C library ahead of the system: `musl-linux`.
    let os = prefix.rsplit('-').next().unwrap_or(prefix);
    let cpu = match cpu {
        "armhf" | "armel" => "arm",
        "x32" => "amd64",
        other => other,
    };
    (os, cpu)
}

/// Index stanzas for the layer's unit tests, as an archive's `Packages`
/// spells them.
#[cfg(test)]
pub(crate) mod fixture {
    use super::{Index, Source};
    use crate::provision::debian::pin::Pins;
    use crate::provision::debian::release::ReleasePriority;

    /// A stanza offering `name` at `version` for amd64, whose SHA-256 is
    /// `sha256`, with `fields` after it, one or more lines, where there are
    /// any, and the blank line that ends a stanza.
    pub(crate) fn stanza(name: &str, version: &str, sha256: &str, fields: &str) -> String {
        let mut text = format!(
            "Package: {name}\nVersion: {version}\nArchitecture: amd64\n\
             Filename: pool/{name}_{version}_amd64.deb\nSHA256: {sha256}\n"
        );
        if !fields.is_empty() {
            text.push_str(fields);
            text.push('\n');
        }
        text.push('\n');
        text
    }

    /// A copy of `text` that lives as long as the process, for an index over
    /// text a test writes where it asks for the index.
    pub(crate) fn kept(text: &str) -> &'static str {
        text.to_string().leak()
    }

    /// A digest standing in for a real SHA-256: `seed`'s bytes in hex, cut or
    /// padded with zeros to the 64 lowercase hex characters the index takes.
    /// The same seed gives the same digest, and two short seeds two digests.
    pub(crate) fn digest_of(seed: &str) -> String {
        let mut digest = crate::provision::digest::hex(seed.as_bytes());
        digest.truncate(64);
        while digest.len() < 64 {
            digest.push('0');
        }
        digest
    }

    /// An index over the primary trixie (origin 0) and, at origins 1 and 2, a
    /// backports suite and experimental, ranked as their releases mark them.
    pub(crate) fn ranked(primary: &str, backports: &str, experimental: &str) -> Index<'static> {
        ranked_under(primary, backports, experimental, &Pins::none())
    }

    /// [`ranked`], merged under `pins`.
    pub(crate) fn ranked_under(
        primary: &str,
        backports: &str,
        experimental: &str,
        pins: &Pins,
    ) -> Index<'static> {
        Index::merge(
            [
                Source {
                    origin: 0,
                    suite: "trixie",
                    priority: ReleasePriority::Default,
                    text: kept(primary),
                },
                Source {
                    origin: 1,
                    suite: "trixie-backports",
                    priority: ReleasePriority::AutomaticUpgrades,
                    text: kept(backports),
                },
                Source {
                    origin: 2,
                    suite: "experimental",
                    priority: ReleasePriority::NotAutomatic,
                    text: kept(experimental),
                },
            ],
            "amd64",
            pins,
        )
    }
}

#[cfg(test)]
mod tests;
