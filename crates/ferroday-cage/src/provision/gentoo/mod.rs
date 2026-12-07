//! The Gentoo userland provisioner: bootstrap a rootfs from a signed stage3,
//! and install prebuilt packages into it.
//!
//! A run is two waves, and a run that asks for no package is the first alone,
//! byte for byte:
//!
//! 1. Resolve a stage3 variant to the build the archive currently publishes,
//!    verify the signed documents that vouch for it, and extract the tarball.
//! 2. Read the extracted root's own package database, resolve the caller's
//!    atoms against it and the binary-package index, and fetch, verify and
//!    merge what is missing.
//!
//! # Resolution starts from a populated root
//!
//! That is the shape neither of the other two userlands has, and it decides the
//! resolver's inputs rather than being a detail of them. Debian and Alpine
//! bootstrap from nothing, so their resolvers start with an empty root and the
//! archive is the only source of truth. A stage3 arrives with 296 packages
//! already installed and a database describing them, so resolution here asks
//! what is *missing* — and it is measurably load-bearing, because one of those
//! 296 has no binary package in the archive at all.
//!
//! # What binds the archive together
//!
//! One key, vouching for cleartext-signed documents that vouch for the bytes:
//!
//! ```text
//! vendored release certificates
//!   -> latest-stage3.txt      (cleartext-signed)  the variants, their sizes
//!   -> <tarball>.DIGESTS      (cleartext-signed)  the tarball's SHA-512
//!   -> <tarball>              (bytes)             verified, then extracted
//!
//! vendored release certificates
//!   -> <package>/Manifest     (cleartext-signed)  each member's SHA-512
//!   -> the members            (bytes)             verified, then read
//! ```
//!
//! The release certificates are the part of Gentoo's vendored service-key
//! bundle that Gentoo's own tooling trusts for these documents: the ones
//! `sec-keys/openpgp-keys-gentoo-release` installs.
//!
//! The subkey that signs a package's `Manifest` is the one that signs the
//! pointer and the digest documents, so the binary-package half adds no trust
//! anchor: the crate's OpenPGP verification is called on one more document.
//!
//! That is the same shape Debian's release chain has, and it is verified with
//! the same machinery: the crate's OpenPGP verification establishes each
//! document's authenticity, and the digest it carries is what the fetched bytes
//! are held to. A `.sha256` sidecar sits beside every tarball and is never read
//! — nothing signs it, and a chain resting on an unauthenticated file is not a
//! chain.
//!
//! What no signature covers is the binary-package index, in any form, so a
//! mirror decides which builds a resolution chooses and what it is told about
//! them. A `Manifest` carries no field naming the package, so without more a
//! genuine, correctly signed *other* package would pass every check. Each
//! container is therefore held, after its `Manifest` verifies, to the plan
//! entry the resolution produced. Its signed metadata must name the package and
//! build the entry names. It must state the slot, USE flags, dependencies and
//! build time the index stated, which the resolution acted on. It must be built
//! for a target the root's own packages were built for. The container must also
//! have the MD5 the index stated, so a plan pins the exact containers it
//! resolved.
//!
//! Two gaps stay open, and both are facts about the archive rather than about
//! this layer. Nothing Gentoo signs names the binhost, and binhosts that share a
//! target differ only in compiler flags. A mirror serving one such binhost's
//! index and containers in place of another's, `x86-64-v3` for `x86-64`, passes
//! every check a live resolution makes. A plan resolved from the right binhost
//! is not open to it on replay, since the MD5s it records are that binhost's.
//! And nothing vouches for the index's own freshness, so the rollback the
//! stage3's signed timestamp shuts is open here.

mod atom;
mod digests;
mod gpkg;
mod index;
mod installed;
mod plan;
mod pointer;
mod resolve;
mod vdb;
mod version;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub use super::openpgp::Expiry;
pub use index::Catalogue;
pub use installed::{Installed, InstalledPackage, installed};
pub use plan::{Plan, PlannedPackage};

use pointer::Pointer;

use super::cache;
use super::compress;
use super::coordinate::{self, Nesting};
use super::digest::{self, Digest};
use super::layer::{BuildLayer, Staging};
use super::layer_error::layer_error;
use super::observe::layer_observer;
use super::openpgp::{Keyring, OpenPgpError};
use super::rooted::Rooted;
use super::{
    Delegate, Failover, Fetch, FetchError, Fetched, HttpFetch, PackageCache, ProvisionError,
    ProvisionRequest, Provisioner, Tarball, compose_mirrors, fetch_first, mirror_url, no_mirror,
    walk_mirrors,
};
use crate::IdentityMap;

/// The archive the layer reads unless the caller names another.
const DEFAULT_MIRROR: &str = "http://distfiles.gentoo.org";

/// How old a pointer may be before the layer refuses to act on it, unless the
/// caller says otherwise.
///
/// About four regeneration cycles. The document is rebuilt for every
/// architecture on a weekly schedule whether or not new builds landed in it, so
/// a live archive never approaches this; what it bounds is a mirror replaying a
/// correctly signed document long after it stopped being current.
const DEFAULT_MAX_POINTER_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The ceiling on a pointer document, which declares no size of its own.
///
/// Tighter than [`MAX_SIGNED_DOCUMENT_BYTES`], the ceiling every signed
/// document is held to, which is sized for the largest release file any
/// archive serves. The pointer is one line per stage3 variant of one
/// architecture, 2.3 KB for amd64's, so this is about thirty times what it
/// holds and still a sixteenth of what the shared ceiling would let a mirror
/// make the layer buffer and verify.
///
/// [`MAX_SIGNED_DOCUMENT_BYTES`]: super::openpgp::MAX_SIGNED_DOCUMENT_BYTES
const MAX_POINTER_BYTES: u64 = 64 * 1024;

/// The ceiling on a digest document, which declares no size of its own.
///
/// Tighter than [`MAX_SIGNED_DOCUMENT_BYTES`] for the reason
/// [`MAX_POINTER_BYTES`] is: a digest document lists one build's few files,
/// about 1.4 KB for an amd64 stage3.
///
/// [`MAX_SIGNED_DOCUMENT_BYTES`]: super::openpgp::MAX_SIGNED_DOCUMENT_BYTES
const MAX_DIGESTS_BYTES: u64 = 64 * 1024;

/// The ceiling on a binary-package index, which declares no size of its own.
///
/// The largest binhost's index decompresses to 21 MB, `amd64`'s `x86-64` when
/// this was measured, and this is three times that, room for the archive to
/// grow. It applies to the plain and the compressed form alike -- for the
/// compressed one, to the decompressed stream too, since that is what a
/// decompression bomb inflates. An index past it is refused rather than read
/// as far as the ceiling.
///
/// Nothing signs the index, so this is also what bounds the memory an index
/// can make a run spend before any signature is consulted. Reading one holds
/// its text and the records parsed out of it, and a record holds its own
/// text and a few words, so that is a small multiple of this however a mirror
/// lays the text out. A resolution against it holds the builds it chooses, the
/// atoms they state and the refusals it meets, each held to a bound of the
/// resolver's own, and the text the refusals name is held to one too, since one
/// blocker matching many builds is named again in each refusal it makes.
const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;

/// The ceiling on a binary package's metadata archive, which the container
/// declares no length for until its Manifest has been read.
///
/// The largest a real one runs to is a few tens of kilobytes; this is far above
/// that and far below a bound that means nothing. It applies to the compressed
/// member, and again to the contents of every entry it inflates to, those the
/// layer does not keep included, since a decompression bomb spends its bytes
/// in the second.
const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;

/// The most paths one binary package may ship.
///
/// Every one becomes a line of the database entry's `CONTENTS`, held in memory
/// until the entry is written. The largest package Gentoo publishes ships tens
/// of thousands; this is an order above that, and it bounds what a container
/// whose length passed the index's `SIZE` can still make the merge spend.
const MAX_CONTENTS_ENTRIES: usize = 1_000_000;

/// The suffix of the cache binary packages are downloaded into when the caller
/// named no directory of their own.
const PACKAGE_CACHE: &str = ".fcage-binpkgs";

/// Where portage keeps its database inside a root.
///
/// Here rather than in either half that names it, because the pair is what must
/// agree: [`vdb`] writes an entry under this path and [`installed`] reads one
/// back, and a spelling that moved in one alone would register packages where
/// the layer will not find them — resolution would report a populated root as
/// empty and install every dependency it already had.
pub(super) const DB_DIR: &str = "var/db/pkg";

/// The file inside a database entry holding the ordinal the package's merge
/// was stamped with.
///
/// Here for the reason [`DB_DIR`] is: [`vdb`] writes it and [`installed`]
/// reads it back, and the merge ordinal continues from the greatest one the
/// entries record. A spelling that moved in one alone would have a merge
/// reissue an ordinal an entry already carries.
pub(super) const COUNTER_FILE: &str = "COUNTER";

/// The file inside a database entry naming the MD5 of the binary package it was
/// merged from, where it was merged from one.
///
/// Here for the reason [`COUNTER_FILE`] is: [`vdb`] writes it, and
/// [`installed`] reads it back to tell which build a replayed plan finds the
/// root already holding.
pub(super) const BINPKGMD5_FILE: &str = "BINPKGMD5";

/// The metadata file in which a package states the phase functions its ebuild
/// defines, space-separated without their `pkg_` or `src_` prefix.
const DEFINED_PHASES_FILE: &str = "DEFINED_PHASES";

/// The ceiling on a stage3 tarball where nothing declares its size.
///
/// A fetch is normally bounded by the exact size the signed enumeration
/// recorded. One path has no such number: a build id pin, which skips the
/// enumeration -- and, with it, a [`Stage3`] carried over from a pinned
/// resolution, which is that same answer again. The largest stage3 published
/// today is 796 MB, so this is far above anything real and far below a bound
/// that means nothing.
///
/// It is this layer's own ceiling rather than the effective one. A transport
/// applies whatever bound it has of its own, and the bundled client's is half
/// this, so a default build stops a pinned download at 2 GiB. Both are far above
/// any published stage3; where they differ, the smaller wins, as a ceiling
/// should.
const MAX_STAGE3_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The ceiling on one binary package, over and above the size the index
/// published for it.
///
/// The index's own `SIZE` bounds the download, and for an understated one that
/// is enough: the fetch stops short and fails closed. An *overstated* one only
/// relaxes the bound, because a transport caps at the smaller of the declared
/// size and its own ceiling — so an index declaring `SIZE:
/// 18446744073709551615` for each of a hundred packages buys whatever the
/// transport's ceiling is, a hundred times over, before anything is verified.
///
/// Nothing signs the index, ever, which puts the binary-package path
/// permanently where a build-id pin puts the stage3 path: holding a number no
/// signature stands behind. [`MAX_STAGE3_BYTES`] is that path's answer and this
/// is this one's.
///
/// The value is this layer's judgement rather than a measurement of the
/// archive. What it has to be is smaller than the transport's own ceiling —
/// the bundled client's is 2 GiB, and a bound above it would never bind — and
/// larger than any package the archive publishes. A stage3 is a whole base
/// system at 796 MB, and this is above that, so a single package reaching it
/// would be a bound to raise rather than a package to refuse.
const MAX_PACKAGE_BYTES: u64 = 1024 * 1024 * 1024;

/// The suffix of the cache a run downloads into when the caller named no
/// directory of their own.
const STAGE3_CACHE: &str = ".fcage-stage3";

/// The Gentoo service keyring shipped with the crate, mirroring what Gentoo
/// publishes at `qa-reports.gentoo.org/output/service-keys.gpg`.
///
/// Vendored rather than fetched, and that is a security property rather than a
/// saved round trip: a trust anchor fetched over the same channel as the
/// artifact it authenticates authenticates nothing, because whoever can serve a
/// forged stage3 can serve the key that signs it.
///
/// Mirrored mechanically, certificates this layer never meets included, so a
/// drift check can compare it byte for byte with what Gentoo publishes. What
/// the layer trusts of it is [`RELEASE_CERTIFICATES`], and that is Gentoo's
/// own rule rather than a selection made here.
const EMBEDDED_KEYRING: &[u8] = include_bytes!("keyring/service-keys.gpg");

/// The certificates of [`EMBEDDED_KEYRING`] whose signatures vouch for what
/// this layer reads, by primary fingerprint: Gentoo's release certificates.
///
/// Gentoo's own tooling trusts these for the documents this layer reads, and
/// no others: they are what `sec-keys/openpgp-keys-gentoo-release` installs as
/// `gentoo-release.asc`. `getuto` sets portage up to verify a binary package
/// against them, and the handbook verifies a stage3 against them. Gentoo's
/// release media signatures page lists the same four as what its releases are
/// signed with. The service-key bundle holds others besides, which sign
/// security advisories and infrastructure, and a signature by one of those on
/// a stage3 or a package is one Gentoo's own tools refuse, so this layer
/// refuses it too.
///
/// The pointer, a digest document and a binary package's `Manifest` are all
/// signed today by a subkey of the first. The second and third sign the ebuild
/// repository's snapshots and its mirrors, and the fourth is the 2004 DSA
/// release key, which can sign nothing this crate accepts.
const RELEASE_CERTIFICATES: [&str; 4] = [
    // Gentoo Linux Release Engineering (Automated Weekly Release Key)
    "13EBBDBEDE7A12775DFDB1BABB572E0E2D182910",
    // Gentoo ebuild repository signing key (Automated Signing Key)
    "DCD05B71EAB94199527F44ACDB6B8C1F96D8BF6D",
    // Gentoo repository mirrors (automated git signing key)
    "EF9538C9E8E64311A52CDEDFA13D0EF1914E7A72",
    // Gentoo Linux Release Engineering (Gentoo Linux Release Signing Key)
    "D99EAC7379A850BCE47DA5F29E6438C817072058",
];

/// A failure provisioning a Gentoo rootfs.
#[derive(Debug)]
#[non_exhaustive]
pub enum GentooError {
    /// The configuration cannot be provisioned from as it stands.
    #[non_exhaustive]
    Config {
        /// What is wrong with it, and what to do instead.
        reason: String,
    },
    /// A signed document was not accepted: it did not verify against the
    /// keyring, or the keyring itself could not be read.
    #[non_exhaustive]
    Signature {
        /// What was being verified: the URL a document was served from, the
        /// cache entry a digest document was kept at, a binary package's
        /// `Manifest`, or the keyring.
        subject: String,
        /// Why it was not accepted.
        reason: String,
    },
    /// A signed document verified but does not say what the layer needs.
    ///
    /// The signature held; what it covers is not a document this crate can act
    /// on — a pointer naming no addressable stage3, or a digest document
    /// recording no usable SHA-512 for the tarball beside it.
    #[non_exhaustive]
    Document {
        /// Where the document came from: the URL it was served from, mirror
        /// included, so a walk over several of them names the one that
        /// answered, or the cache entry a digest document was kept at.
        subject: String,
        /// What was wrong with it.
        reason: String,
    },
    /// The pointer verified but is too old to act on.
    ///
    /// Gentoo publishes no `Valid-Until` and no signature expiration, so the
    /// regeneration timestamp inside the signed body is the only bound on how
    /// stale a correctly signed document may be. Without it, a mirror could
    /// replay a months-old pointer indefinitely and pass every other check.
    /// Clear the bound with
    /// [`max_pointer_age`](GentooBuilder::max_pointer_age) to provision from a
    /// deliberately archived mirror.
    #[non_exhaustive]
    Stale {
        /// The epoch the pointer states it was regenerated at, or `None` where
        /// it states none — which is refused rather than read as permission,
        /// since deleting a line would otherwise disable the check.
        published: Option<i64>,
        /// How long ago that was, where it said.
        age: Option<Duration>,
        /// The bound it exceeded.
        limit: Duration,
    },
    /// The binary-package index was fetched but does not say what the layer
    /// needs.
    ///
    /// Nothing signs the index, so this is not a signature failure and never
    /// can be: no `Packages.gpg`, `.asc`, `.sig`, `Manifest` or `.DIGESTS` is
    /// published beside it in any form. What it reports is a document that
    /// arrived and could not be read as one — an empty index, or one whose
    /// stanzas this layer could not act on.
    #[non_exhaustive]
    Index {
        /// The URL the index was served from, mirror included.
        subject: String,
        /// What was wrong with it.
        reason: String,
        /// The decoder's own failure, where the index is a compressed stream it
        /// refused. `None` where nothing beneath the reason failed.
        source: Option<io::Error>,
    },
    /// A plan document cannot be read, or cannot be written.
    ///
    /// Reading: the document is not one this library reads, or it states
    /// something an index would never have published — a name that is not a
    /// package, a version this format does not define, a path that would not
    /// stay inside the archive. Writing: the plan holds a value the format
    /// cannot carry back unchanged, which is refused rather than written as
    /// something that reads back differently.
    #[non_exhaustive]
    PlanDocument {
        /// What was wrong with it.
        reason: String,
    },
    /// The closure the binhost offers is not one that can be installed.
    ///
    /// An atom nothing published answers, or a blocker that matches something
    /// the root has or the resolution chose. Both sides of every refusal are
    /// named: which atom, who asked for it, and what stopped it.
    #[non_exhaustive]
    Resolve {
        /// What could not be resolved, and what the binhost offers instead.
        reason: String,
    },
    /// A binary package's container is not one this layer will read or merge.
    ///
    /// Not a signature failure and not a digest one: those have variants of
    /// their own. This is a container whose *shape* is wrong: no format marker,
    /// more entries than the format has room for, a member its Manifest does
    /// not list or one it lists that is absent, no image or metadata archive,
    /// or a path the root's database cannot record. Or it is one whose signed
    /// metadata disagrees with the plan entry it was fetched for.
    ///
    /// That last is the one worth naming. A Manifest carries no field saying
    /// which package it is, and GLEP 78 forbids trusting the container's
    /// directory prefix for it, so a hostile mirror answering a request for one
    /// package with a genuine, correctly signed *other* package passes every
    /// signature check there is. What closes that is the metadata inside: it
    /// must name the planned package and build, be built for a target the root
    /// runs, and state what the index stated about the build. The container
    /// must also have the MD5 the plan records. A disagreement is reported
    /// here, naming both sides.
    #[non_exhaustive]
    Container {
        /// The container concerned, in the cache.
        subject: String,
        /// What was wrong with it.
        reason: String,
    },
    /// A root's own package database holds an entry that names a package and
    /// does not describe one, costs more to read than the layer reads of one,
    /// or states a merge counter too near its largest value for the merges a
    /// plan needs.
    ///
    /// The database is read to learn what a root already has, so an entry that
    /// cannot be read is a gap in that answer rather than a detail to pass
    /// over: resolving against a set that is missing a package asks the archive
    /// for something the root already satisfies, or -- where the archive does
    /// not publish it -- refuses an install that would have worked. An entry
    /// directory whose names spell no package is the exception, passed over as
    /// portage passes it over and counted in [`Installed::skipped`]: there is
    /// no package it could be said to describe.
    #[non_exhaustive]
    Database {
        /// The root whose database was being read.
        root: PathBuf,
        /// What was wrong with it.
        reason: String,
    },
    /// The tarball does not have the digest the signed document recorded for
    /// it, or a binary package's member the digest its signed `Manifest`
    /// records.
    ///
    /// The chain held as far as the document; what a mirror served is not what
    /// the document vouched for. The bytes are not extracted. A download that
    /// does not match is never published into the cache, and a cached file that
    /// does not match is downloaded again.
    #[non_exhaustive]
    Digest {
        /// What the digest was taken over: the tarball, or the member.
        subject: String,
        /// The SHA-512 the signed document recorded.
        expected: Digest,
        /// The SHA-512 the bytes actually have.
        actual: Digest,
    },
    /// An observer asked the bootstrap to stop: the sink bound with
    /// [`Gentoo::observe`], or the run's own.
    ///
    /// Surfaces to a caller as [`super::ProvisionError::Cancelled`].
    Cancelled,
    /// Fetching from the archive failed.
    Fetch(FetchError),
    /// A host I/O operation failed.
    #[non_exhaustive]
    Io {
        /// What the operation was doing.
        op: &'static str,
        /// The path concerned.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
}

impl GentooError {
    /// A refused signature, naming what was being verified and why it was not
    /// accepted.
    ///
    /// Arguments run subject, then cause, which is the order every constructor
    /// in the crate takes them in.
    pub(crate) fn signature(subject: impl Into<String>, err: OpenPgpError) -> GentooError {
        GentooError::Signature {
            subject: subject.into(),
            reason: err.to_string(),
        }
    }

    /// A verified document that does not say what the layer needs, naming what
    /// was being read and what was wrong.
    pub(crate) fn document(subject: impl Into<String>, reason: impl Into<String>) -> GentooError {
        GentooError::Document {
            subject: subject.into(),
            reason: reason.into(),
        }
    }

    /// A package database holding something that is not an entry, naming the
    /// root and what was wrong.
    pub(crate) fn database(root: impl Into<PathBuf>, reason: impl Into<String>) -> GentooError {
        GentooError::Database {
            root: root.into(),
            reason: reason.into(),
        }
    }

    /// A binary package's container that this layer will not read or merge,
    /// naming it and what was wrong.
    pub(crate) fn container(path: &Path, reason: impl Into<String>) -> GentooError {
        GentooError::Container {
            subject: path.display().to_string(),
            reason: reason.into(),
        }
    }

    /// An index that arrived and could not be read, naming where it came from
    /// and what was wrong.
    pub(crate) fn index(subject: impl Into<String>, reason: impl Into<String>) -> GentooError {
        GentooError::Index {
            subject: subject.into(),
            reason: reason.into(),
            source: None,
        }
    }
}

layer_error!(GentooError);

impl fmt::Display for GentooError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GentooError::Config { reason } => {
                write!(f, "the Gentoo provisioner is misconfigured: {reason}")
            }
            GentooError::Signature { subject, reason } => {
                write!(f, "{subject} was not accepted: {reason}")
            }
            GentooError::Document { subject, reason } => {
                write!(f, "{subject} verified but {reason}")
            }
            GentooError::Index {
                subject, reason, ..
            } => {
                write!(f, "the index at {subject} {reason}")
            }
            GentooError::PlanDocument { reason } => {
                write!(f, "the plan document cannot be used: {reason}")
            }
            GentooError::Resolve { reason } => {
                write!(f, "the binhost cannot satisfy what was asked for: {reason}")
            }
            GentooError::Container { subject, reason } => {
                write!(f, "the package at {subject} {reason}")
            }
            GentooError::Database { root, reason } => write!(
                f,
                "the package database of the root at {} cannot be read: {reason}",
                root.display(),
            ),
            GentooError::Stale {
                published,
                age,
                limit,
            } => match (published, age) {
                (Some(published), Some(age)) => write!(
                    f,
                    "the pointer was regenerated at {published}, which is {} days ago, past the \
                     {} days this provisioner accepts",
                    age.as_secs() / 86_400,
                    limit.as_secs() / 86_400,
                ),
                _ => write!(
                    f,
                    "the pointer states no regeneration timestamp, which is the only bound on how \
                     old it may be; clear the bound with max_pointer_age to accept one anyway",
                ),
            },
            GentooError::Digest {
                subject,
                expected,
                actual,
            } => write!(
                f,
                "{subject} does not have the {} digest the archive recorded for it: the signed \
                 document states {}, the bytes are {}",
                expected.algorithm().name(),
                expected.hex(),
                actual.hex(),
            ),
            GentooError::Cancelled => f.write_str("the bootstrap was cancelled"),
            GentooError::Fetch(_) => f.write_str("the Gentoo bootstrap could not fetch a resource"),
            GentooError::Io { op, path, .. } => write!(
                f,
                "a Gentoo bootstrap step failed while {op} {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for GentooError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GentooError::Fetch(err) => Some(err),
            GentooError::Index {
                source: Some(source),
                ..
            } => Some(source),
            GentooError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// What one certificate this layer trusts can still be trusted to do, and
/// until when.
///
/// The vendored keyring is a trust anchor with a shelf life, and nothing makes
/// its certificates lapse together. Reporting per certificate rather than as a
/// single earliest expiry is what keeps a keyring whose signing key is good for
/// years from reading as nearly expired because a certificate it never meets
/// is.
///
/// There is no sound reduction of the list to one date. Every certificate
/// reported is an equally trusted anchor and this layer accepts a signature
/// from any of them, so which one the archive signs with is not recorded here,
/// and an earliest-expiry number is pulled down by whichever short-dated
/// certificate the set happens to hold. A caller wanting the date its own
/// provisioning rests on reads it from the certificate that verified a document
/// it fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateHorizon {
    /// The primary key's fingerprint, uppercase hex and undelimited, as the
    /// OpenPGP tools present one.
    pub fingerprint: String,
    /// The certificate's primary user id, as it spells itself, or `None` where
    /// it carries none that is UTF-8, or none this crate can verify the
    /// certificate's own key certified.
    pub user_id: Option<String>,
    /// When the certificate's authority lapses: at an epoch, or
    /// [`Expiry::Never`] where nothing bounds it.
    ///
    /// Where the certificate can sign, this is the last moment at which a
    /// signature from it would still be accepted — which is not simply the
    /// primary's own expiry, since a subkey's binding may lapse first and a
    /// certificate whose primary may not sign is worth only what its subkeys
    /// are. Where it cannot sign, this is when the certificate itself lapses,
    /// whether or not that ever mattered: the primary's expiry, or a
    /// self-signature's own where that comes first.
    ///
    /// A certificate that cannot sign reports [`Expiry::Unknown`] where no date
    /// of it can be established, because this crate cannot verify the
    /// self-signatures that state one. Gentoo's 2004 DSA-1024 release key is
    /// such a certificate, and reports no user id either.
    pub expires: Expiry,
    /// Whether any key under the certificate could make a signature this crate
    /// would accept.
    ///
    /// `false` for a certificate that is trusted but can vouch for nothing: its
    /// primary rests on an algorithm this crate refuses and it delegates to no
    /// signing subkey that does. Gentoo's release certificates include one
    /// such, a DSA-1024 release key from 2004. It is harmless — nothing
    /// rests on a key until it produces a signature that passes the gates — but
    /// its expiry says nothing about how long the keyring remains usable.
    ///
    /// This is a property of the key material and not a statement about what
    /// the archive signs with. Every certificate here is an equally trusted
    /// anchor, and this layer accepts a signature from any of them, so a `true`
    /// says the certificate *could* produce an accepted signature rather than
    /// that anything currently rests on it. A caller wanting the date its own
    /// provisioning depends on takes it from the certificate that verified a
    /// document it actually read, not by reducing this list.
    pub signs: bool,
}

/// The stage3 a resolution chose: which build, and the digest its bytes are
/// held to.
///
/// This layer's answer to the other userlands' plan, and deliberately a record
/// rather than a document format. A single tarball does not need a versioned
/// serialization, and one would outlive what it describes: the archive keeps
/// about five weeks of builds and publishes no snapshot service, so a document
/// naming a build id would routinely name a build that is gone. A caller who
/// wants to provision the same root again records the
/// [`build_id`](Self::build_id) and [`variant`](Self::variant) however they
/// already record configuration, and
/// [`GentooBuilder::build_id`] takes them back; within one process,
/// [`GentooBuilder::stage3`] carries the whole answer over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage3 {
    /// The architecture it was resolved for, whose tree [`path`](Self::path)
    /// is under. Kept so a builder for another refuses the record rather than
    /// fetching this one's tarball for it.
    architecture: String,
    build_id: String,
    variant: String,
    path: String,
    size: u64,
    sha512: Digest,
    certificate: String,
}

impl Stage3 {
    /// The build directory the tarball sits in, such as `20260810T204554Z`.
    pub fn build_id(&self) -> &str {
        &self.build_id
    }

    /// The variant, as the pointer document spells it.
    pub fn variant(&self) -> &str {
        &self.variant
    }

    /// The tarball's path under the architecture's `autobuilds/` tree.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The most bytes the tarball may weigh, and what the download is bounded
    /// by.
    ///
    /// A mirror that answers with more than this is not serving the resource
    /// that was asked for, and the digest that would catch the substitution runs
    /// only after the bytes have been spent.
    ///
    /// Where the resolution read the signed enumeration, this is the exact
    /// length it recorded. Where it acted on a
    /// [`build_id`](GentooBuilder::build_id) pin it is a fixed ceiling instead,
    /// several times the largest stage3 Gentoo publishes: a pin names the build
    /// directly, and nothing Gentoo signs states the length of a tarball inside
    /// one. So this is a bound in both cases and a size in one, and a caller
    /// showing a download's size or preallocating for it wants the resolution
    /// they got it from to be an unpinned one.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The SHA-512 the signed digest document records for the tarball, which
    /// the download is held to.
    pub fn sha512(&self) -> &Digest {
        &self.sha512
    }

    /// The tarball's file name, which is what the digest document names it by
    /// and what the cache holds it under.
    fn file_name(&self) -> &str {
        file_name_of(&self.path)
    }

    /// The fingerprint of the certificate that vouched for the digest document,
    /// uppercase hex.
    ///
    /// The stable identity of the key the chain rests on: it names a keyring
    /// entry, it is what a policy pinning the archive would pin, and it does not
    /// move when the certificate rotates its signing subkey.
    pub fn certificate(&self) -> &str {
        &self.certificate
    }
}

/// The file name at the end of an archive-relative path.
///
/// The tarball is named by its file name in two places that have to agree: the
/// digest document records it that way, and the cache holds it under it.
fn file_name_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The stage3 variants an architecture publishes.
///
/// Produced by [`Gentoo::variants`], and read out of the signed pointer
/// document, so this is what Gentoo publishes now rather than what this crate
/// was compiled knowing. It is a snapshot: the archive regenerates the document
/// on a schedule, so a build id reported here is the one that was current when
/// it was read.
pub struct Variants {
    published: Option<i64>,
    entries: Vec<pointer::Entry>,
}

impl fmt::Debug for Variants {
    /// Renders how many variants were read and when the document was
    /// regenerated, rather than the whole enumeration: an architecture can
    /// publish forty of them, and the counts are what a reader of a rendering
    /// can act on.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Variants")
            .field("variants", &self.entries.len())
            .field("published", &self.published)
            .finish()
    }
}

impl Variants {
    /// Every variant the architecture publishes, as the document spells them,
    /// in the order it lists them.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.variant.as_str())
    }

    /// Whether `variant` is one of them, matched exactly.
    pub fn contains(&self, variant: &str) -> bool {
        self.entries.iter().any(|entry| entry.variant == variant)
    }

    /// The build `variant` currently points at, such as `20260810T204554Z`.
    ///
    /// Not one build id for the architecture: a sub-architecture is built on its
    /// own cadence, so one document routinely points different variants at
    /// different builds.
    pub fn build_id(&self, variant: &str) -> Option<&str> {
        self.entry(variant).map(|entry| entry.build_id.as_str())
    }

    /// The size in bytes of the tarball `variant` currently points at.
    pub fn size(&self, variant: &str) -> Option<u64> {
        self.entry(variant).map(|entry| entry.size)
    }

    /// The epoch the pointer states it was regenerated at, or `None` where it
    /// states none.
    ///
    /// Gentoo's only published measure of how current the enumeration is. It
    /// measures the document rather than the builds it names, being rebuilt on a
    /// schedule whether or not anything new landed.
    pub fn published(&self) -> Option<i64> {
        self.published
    }

    /// The entry for `variant`.
    fn entry(&self, variant: &str) -> Option<&pointer::Entry> {
        self.entries.iter().find(|entry| entry.variant == variant)
    }
}

/// A Gentoo stage3 bootstrap, configured then run.
///
/// The architecture is the tree the archive publishes under — `amd64`, `arm64`,
/// `x86` — and names a directory in every URL the layer fetches.
///
/// # Example
///
/// ```
/// use ferroday_cage::provision::gentoo::Gentoo;
///
/// # fn main() -> Result<(), ferroday_cage::provision::gentoo::GentooError> {
/// let gentoo = Gentoo::builder("amd64").build()?;
/// // Every certificate the crate would verify a document against, with the
/// // date its authority lapses.
/// assert!(gentoo.keyring_horizon().iter().any(|held| held.signs));
/// # Ok(())
/// # }
/// ```
pub struct Gentoo {
    /// The architecture every document is read for, and a directory in each
    /// URL the layer fetches.
    architecture: String,
    /// The variant to resolve, where the caller named one.
    variant: Option<String>,
    /// The binhost sub-architecture to install binary packages from, where the
    /// caller named one.
    binhost: Option<String>,
    /// The atoms to install from the binhost, parsed at build time so a
    /// misspelled one is refused before anything is fetched.
    install: Vec<atom::Atom>,
    /// The USE flags the caller would rather a build carried, in the order they
    /// were named.
    prefer_use: Vec<resolve::Preference>,
    /// A resolution to install instead of performing one, where the caller
    /// supplied a plan.
    plan: Option<Plan>,
    /// The root a layered build stages its increment over, where the caller
    /// named one.
    base_layer: Option<PathBuf>,
    /// The build directory to resolve within instead of the one the pointer
    /// currently names, where the caller pinned one.
    build_id: Option<String>,
    /// A resolution to act on instead of performing one, where the caller
    /// carried one over from an earlier call.
    stage3: Option<Stage3>,
    /// How old a pointer may be, or `None` where the caller cleared the bound.
    max_pointer_age: Option<Duration>,
    /// The archives to read, the primary first.
    mirrors: Vec<String>,
    /// Where the tarball is kept across runs, where the caller named a place.
    cache_dir: Option<PathBuf>,
    /// The certificates every signed document is verified against.
    keyring: Keyring,
    /// The transport every fetch goes through.
    fetcher: Box<dyn Fetch>,
}

impl fmt::Debug for Gentoo {
    /// Renders the configuration. The keyring is not rendered: it is a fixed
    /// trust anchor, and what a reader can act on about it is
    /// [`keyring_horizon`](Gentoo::keyring_horizon) rather than its bytes. The
    /// transport is named by neither its type nor its state, a `Fetch` being a
    /// caller's value this crate knows nothing renderable about.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gentoo")
            .field("architecture", &self.architecture)
            .field("variant", &self.variant)
            .field("binhost", &self.binhost)
            .field("install", &self.install)
            .field("prefer_use", &self.prefer_use)
            .field("plan", &self.plan)
            .field("base_layer", &self.base_layer)
            .field("build_id", &self.build_id)
            .field("stage3", &self.stage3)
            .field("max_pointer_age", &self.max_pointer_age)
            .field("mirrors", &self.mirrors)
            .field("cache_dir", &self.cache_dir)
            .field("fetcher", &Delegate("dyn Fetch"))
            .finish_non_exhaustive()
    }
}

impl Gentoo {
    /// Returns a builder for a bootstrap of `architecture` — the tree the
    /// archive publishes under, such as `amd64`, `arm64` or `x86`.
    pub fn builder(architecture: impl Into<String>) -> GentooBuilder {
        GentooBuilder {
            architecture: architecture.into(),
            variant: None,
            binhost: None,
            install: Vec::new(),
            prefer_use: Vec::new(),
            plan: None,
            base_layer: None,
            build_id: None,
            stage3: None,
            max_pointer_age: Some(DEFAULT_MAX_POINTER_AGE),
            mirror: None,
            fallbacks: Vec::new(),
            cache_dir: None,
            fetcher: None,
        }
    }

    /// The architecture the layer reads the archive for.
    pub fn architecture(&self) -> &str {
        &self.architecture
    }

    /// What each certificate this layer trusts can still be trusted to do, and
    /// until when, in the order the keyring holds them.
    ///
    /// The certificates are Gentoo's release certificates, those
    /// `sec-keys/openpgp-keys-gentoo-release` installs, which are the ones
    /// Gentoo's own tooling verifies its releases and binary packages against.
    /// The vendored keyring holds Gentoo's whole service-key bundle, and a
    /// signature by any other certificate in it is refused, so none is
    /// reported.
    ///
    /// Gentoo publishes no deadline on the keyring itself, and nothing makes
    /// its certificates lapse together, so this is how a caller learns the
    /// anchor is ageing before an archive fetch tells them. The judgement is the
    /// verification's own rather than a second reading of the same certificates,
    /// so what is reported here is what a signature would actually be held to.
    ///
    /// The list does not reduce to one date, and
    /// [`CertificateHorizon`] says why: the keyring records which certificates
    /// could sign, never which one the archive signs with. A caller acting on a
    /// single number takes it from the certificate that verified a document it
    /// actually read.
    ///
    /// The judgement is made as of the system clock. One that reads before the
    /// Unix epoch judges every certificate as of the epoch, before any of them
    /// existed, so each reports that it cannot sign; on such a clock every
    /// document's verification is refused.
    pub fn keyring_horizon(&self) -> Vec<CertificateHorizon> {
        self.keyring
            .horizon()
            .into_iter()
            .map(|held| CertificateHorizon {
                fingerprint: held.fingerprint,
                user_id: held.user_id,
                expires: held.expires,
                signs: held.signs,
            })
            .collect()
    }

    /// The stage3 variants the architecture publishes, from the signed
    /// enumeration.
    ///
    /// The read half of a resolution: it fetches the pointer document, verifies
    /// it against the keyring, and reports what it names. Nothing is downloaded.
    ///
    /// # Errors
    ///
    /// Returns [`GentooError::Fetch`] when no mirror serves the pointer,
    /// [`GentooError::Signature`] when what one served does not verify,
    /// [`GentooError::Stale`] when the pointer is older than
    /// [`max_pointer_age`](GentooBuilder::max_pointer_age), and
    /// [`GentooError::Document`] when it names no stage3 this crate can address.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ferroday_cage::provision::gentoo::Gentoo;
    ///
    /// # fn main() -> Result<(), ferroday_cage::provision::gentoo::GentooError> {
    /// let mut gentoo = Gentoo::builder("amd64").build()?;
    /// let variants = gentoo.variants()?;
    /// assert!(variants.contains("amd64-openrc"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn variants(&mut self) -> Result<Variants, GentooError> {
        self.observe(&mut Silent).variants()
    }

    /// What the configured binhost publishes.
    ///
    /// The read half of an install: it fetches the binary-package index,
    /// parses it, and reports the names and versions it names. Nothing is
    /// downloaded, so this serves an architecture the host could never run.
    ///
    /// Nothing signs the index, and no amount of asking would change that —
    /// Gentoo publishes no signature over it in any form. Every package it
    /// names carries a cleartext-signed `Manifest` of its own, which is what an
    /// install verifies; the index decides which package is asked for, and a
    /// hostile mirror can therefore decide that. An install holds each
    /// container's signed metadata to what the index said about it, which
    /// [`GentooError::Container`] describes.
    ///
    /// # Errors
    ///
    /// Returns [`GentooError::Config`] when no binhost sub-architecture was
    /// named, [`GentooError::Fetch`] when no mirror serves the index, and
    /// [`GentooError::Index`] when what one served could not be read as one.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ferroday_cage::provision::gentoo::Gentoo;
    ///
    /// # fn main() -> Result<(), ferroday_cage::provision::gentoo::GentooError> {
    /// let mut gentoo = Gentoo::builder("amd64").binhost("x86-64").build()?;
    /// let catalogue = gentoo.packages()?;
    /// println!("{} packages in {} builds", catalogue.len(), catalogue.builds());
    /// # Ok(())
    /// # }
    /// ```
    pub fn packages(&mut self) -> Result<Catalogue, GentooError> {
        self.observe(&mut Silent).packages()
    }

    /// What installing the configured atoms into the root at `root` would
    /// install.
    ///
    /// The read half of an install wave: it fetches the index, reads what
    /// `root` already has, resolves the two against each other and reports the
    /// [`Plan`]. Nothing is downloaded and nothing is merged.
    ///
    /// # Why this takes a root
    ///
    /// Because on this archive the answer has no meaning without one, and that
    /// is the shape neither of the other userlands has. A stage3 arrives with
    /// 296 packages already installed, and one of them — `app-crypt/pinentry` —
    /// the binhost does not publish in any version. It is in `dev-vcs/git`'s
    /// runtime closure, so resolving git against an empty root does not merely
    /// produce a larger plan: it fails, on an atom the real root answers.
    ///
    /// So `root` is the root the packages would be installed into: the one a
    /// bootstrap has already published, or the base of a layered build. A
    /// resolution against a root that does not exist yet is a resolution
    /// against nothing, which this archive does not support and which a
    /// signature that defaulted the root would quietly produce.
    ///
    /// # Errors
    ///
    /// Returns [`GentooError::Config`] when no binhost or no atom was named,
    /// [`GentooError::Fetch`] or [`GentooError::Index`] for an index that
    /// cannot be read, [`GentooError::Database`] for a root whose own database
    /// cannot be, and [`GentooError::Resolve`] for a request the binhost cannot
    /// satisfy — naming every atom it could not answer and every conflict it
    /// met, rather than only the first.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ferroday_cage::provision::gentoo::Gentoo;
    ///
    /// # fn main() -> Result<(), ferroday_cage::provision::gentoo::GentooError> {
    /// let mut gentoo = Gentoo::builder("amd64")
    ///     .binhost("x86-64")
    ///     .install(["dev-vcs/git"])
    ///     .build()?;
    /// let plan = gentoo.resolve_packages("/var/lib/machines/gentoo")?;
    /// for package in &plan.packages {
    ///     println!("{}-{} build {}", package.name, package.version, package.build_id);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A resolution reports which atom blocked which, which packages form a
    /// cycle, and which slot two builds contended for. Those are events rather
    /// than part of the plan, so a caller that wants them binds a sink with
    /// [`observe`](Self::observe) and calls
    /// [`Observed::resolve_packages`] instead.
    pub fn resolve_packages(&mut self, root: impl AsRef<Path>) -> Result<Plan, GentooError> {
        self.observe(&mut Silent).resolve_packages(root)
    }

    /// The resolution, with somewhere to report to.
    ///
    /// Shared by [`resolve_packages`](Self::resolve_packages) and the install
    /// wave, so the answer a caller previews and the answer a run installs come
    /// from one code path -- and, since both reach it with an observer, say the
    /// same things about how they got there. A preview taken through
    /// [`Gentoo::observe`] sees every [`GentooEvent::Conflict`],
    /// [`GentooEvent::DependencyCycle`] and [`GentooEvent::Occupied`] the
    /// resolution met, which is the half a preview is for.
    fn resolve_install(
        &mut self,
        installed: &Installed,
        to: Reporting<'_>,
    ) -> Result<Plan, GentooError> {
        to.progress(GentooEvent::Database {
            packages: installed.len(),
            skipped: installed.skipped(),
        });
        // A plan is a caller saying what to install, so there is nothing to
        // resolve and no index to fetch. What the root already holds as the
        // build the plan names is not installed again, as a resolution would
        // not install it; the rest is held to the root once the containers say
        // what they are, which only the install wave reads.
        if let Some(plan) = &self.plan {
            let mut replay = plan.clone();
            replay.packages = resolve::missing(installed, &plan.packages);
            return Ok(replay);
        }
        let Some(binhost) = self.binhost.clone() else {
            return Err(GentooError::config(
                "no binhost sub-architecture was named; call GentooBuilder::binhost with one of \
                 the trees the architecture publishes, such as \"x86-64\"",
            ));
        };
        if self.install.is_empty() {
            return Err(GentooError::config(
                "no package was asked for; call GentooBuilder::install with an atom such as \
                 \"dev-vcs/git\"",
            ));
        }
        let index = self.read_index(to)?;
        to.progress(GentooEvent::Index {
            builds: index.records().len(),
            skipped: index.skipped(),
            generated: index.preamble().generated,
        });
        let (resolved, refusals) =
            resolve::resolve(&index, installed, &self.install, &self.prefer_use);
        for cycle in &resolved.cycles {
            to.progress(GentooEvent::DependencyCycle { packages: cycle });
        }
        if !refusals.is_empty() {
            return Err(refused(&refusals, to));
        }
        Ok(Plan::project(
            &self.architecture,
            &binhost,
            index.preamble().generated,
            &resolved.packages,
        ))
    }

    /// Fetches and parses the binary-package index.
    fn read_index(&mut self, to: Reporting<'_>) -> Result<index::Index, GentooError> {
        let Some(binhost) = self.binhost.clone() else {
            return Err(GentooError::config(
                "no binhost sub-architecture was named; call GentooBuilder::binhost with one of \
                 the trees the architecture publishes, such as \"x86-64\"",
            ));
        };
        let directory = index::directory(&self.architecture, &binhost);
        // The compressed form first and the plain one behind it, each walked
        // across every mirror: a mirror that publishes only the plain form is a
        // mirror to fall back to rather than one to give up on. This is the
        // walk rule one level up from the mirrors, which is why it is the same
        // call.
        walk_mirrors(
            &index::NAMES,
            |name| {
                let Fetched { url, body, .. } = fetch_first(
                    &mut self.fetcher,
                    &self.mirrors,
                    &format!("{directory}/{name}"),
                    MAX_INDEX_BYTES,
                    to,
                    || GentooError::Cancelled,
                )?;
                read_index_body(&url, body, MAX_INDEX_BYTES)
            },
            || GentooError::Fetch(no_mirror(&directory)),
        )
    }

    /// Resolves the configured variant to a build, and that build to the digest
    /// its bytes will be held to.
    ///
    /// The whole read half of a bootstrap: it fetches and verifies the pointer,
    /// matches the variant against what that names, then fetches and verifies
    /// the digest document beside the chosen build and reads the SHA-512 out of
    /// it. Where the [`cache_dir`](GentooBuilder::cache_dir) holds a copy of
    /// that document a provision kept, the copy is verified and read instead.
    /// Nothing is downloaded and nothing is written, so this serves an
    /// architecture the host could never run.
    ///
    /// A [`build_id`](GentooBuilder::build_id) resolves within that build
    /// directory instead of the one the pointer names, and skips the pointer
    /// entirely: a pin is a caller saying which build they want, and asking the
    /// archive which is current would not change the answer.
    ///
    /// # Errors
    ///
    /// As [`variants`](Self::variants), plus [`GentooError::Config`] when no
    /// variant was named or the named one is not in the enumeration — which
    /// names what the architecture does offer — and when a
    /// [`base_layer`](GentooBuilder::base_layer) is set, since a layered build
    /// downloads no stage3: [`resolve_packages`](Self::resolve_packages) over
    /// the base is its read half.
    pub fn resolve(&mut self) -> Result<Stage3, GentooError> {
        self.observe(&mut Silent).resolve()
    }

    /// The resolution, with somewhere to report to.
    ///
    /// Shared by [`resolve`](Self::resolve) and the bootstrap, so the answer a
    /// caller previews and the answer a bootstrap installs come from one code
    /// path and cannot drift apart.
    fn resolve_reporting(&mut self, to: Reporting<'_>) -> Result<Resolution, GentooError> {
        if let Some(stage3) = &self.stage3 {
            return Ok(Resolution {
                stage3: stage3.clone(),
                fetched: None,
            });
        }
        let Some(variant) = self.variant.clone() else {
            return Err(GentooError::config(
                "no variant was named; call GentooBuilder::variant with one of the names \
                 Gentoo::variants reports, such as \"amd64-openrc\"",
            ));
        };
        // A pinned build id is the caller saying which build they want, so the
        // enumeration -- which only ever reports the current one -- has no say.
        // The tarball's name is composed rather than read from a document, and
        // it is the one shape the archive publishes; it is checked on the way
        // out for the same reason every other segment is.
        let (build_id, path, size) = match &self.build_id {
            Some(build_id) => {
                let file = format!("stage3-{variant}-{build_id}.tar.xz");
                let path = format!("{build_id}/{file}");
                coordinate::check("the pinned stage3 path", &path, Nesting::Nested)
                    .map_err(GentooError::config)?;
                (build_id.clone(), path, MAX_STAGE3_BYTES)
            }
            None => {
                let pointer = self.read_pointer(to)?;
                let Some(entry) = pointer.entry(&variant) else {
                    return Err(GentooError::config(format!(
                        "the architecture {} publishes no stage3 variant {variant:?}; it offers {}",
                        self.architecture,
                        pointer.variants().join(", "),
                    )));
                };
                (entry.build_id.clone(), entry.path.clone(), entry.size)
            }
        };

        let digested = self.read_digests(&path, to)?;
        Ok(Resolution {
            stage3: Stage3 {
                architecture: self.architecture.clone(),
                build_id,
                variant,
                path,
                size,
                sha512: digested.sha512,
                certificate: digested.certificate,
            },
            fetched: digested.fetched,
        })
    }

    /// Reads the digest document beside the build at `path`, and the SHA-512 it
    /// records for the tarball.
    ///
    /// From the copy a provision kept in the [`cache_dir`](GentooBuilder::cache_dir)
    /// where there is one that verifies, and otherwise from the archive. The
    /// copy is the document Gentoo signed, and it is verified on every read as a
    /// fetched one is: against the keyring, at the current time. So it is
    /// accepted while the key that signed it is in force, and no longer.
    ///
    /// That is what lets a pinned build resolve after the archive has dropped
    /// it. A copy that does not verify is passed over for the archive's own.
    /// Where no mirror serves one either, the copy's refusal is the one
    /// reported, since that is why the build no longer resolves.
    fn read_digests(&mut self, path: &str, to: Reporting<'_>) -> Result<Digested, GentooError> {
        let file = file_name_of(path);
        let mut passed_over = None;
        if let Some(dir) = self.cache_dir.as_deref() {
            let entry = kept_digests(dir, file);
            // A cache not made yet keeps no document, as one without it does.
            let kept = Rooted::open(dir).map_or(Ok(None), |cache| {
                cache.read_if_present(entry.strip_prefix(dir).unwrap_or(&entry), MAX_DIGESTS_BYTES)
            });
            match kept {
                Ok(Some(bytes)) => match self.read_kept_digests(&bytes, &entry, file) {
                    Ok(digested) => return Ok(digested),
                    Err(err) => passed_over = Some(err),
                },
                Ok(None) => {}
                Err(err) => {
                    passed_over = Some(GentooError::at(
                        "reading the digest document kept at",
                        &entry,
                    )(err));
                }
            }
        }
        let suffix = self.url(&format!("{path}.DIGESTS"));
        let served = match self.read_signed(&suffix, MAX_DIGESTS_BYTES, to) {
            Ok(served) => served,
            Err(err) => {
                return Err(match passed_over {
                    Some(kept) if err.is_failover() => kept,
                    _ => err,
                });
            }
        };
        Ok(Digested {
            sha512: digests::sha512_of(&served.url, &served.body, file)?,
            certificate: served.certificate,
            fetched: Some(served.document),
        })
    }

    /// Verifies the digest document kept at `entry` and reads the SHA-512 it
    /// records for the tarball `file`.
    fn read_kept_digests(
        &self,
        bytes: &[u8],
        entry: &Path,
        file: &str,
    ) -> Result<Digested, GentooError> {
        let subject = entry.display().to_string();
        let verified = self
            .keyring
            .verify(bytes, true)
            .map_err(|err| GentooError::signature(&subject, err))?;
        Ok(Digested {
            sha512: digests::sha512_of(&subject, &verified.body, file)?,
            certificate: verified.certificate,
            fetched: None,
        })
    }

    /// Fetches the pointer document, verifies it, and holds it to the age bound.
    fn read_pointer(&mut self, to: Reporting<'_>) -> Result<Pointer, GentooError> {
        let suffix = self.url("latest-stage3.txt");
        let served = self.read_signed(&suffix, MAX_POINTER_BYTES, to)?;
        let pointer = Pointer::parse(&served.url, &served.body)?;
        self.check_fresh(&pointer)?;
        Ok(pointer)
    }

    /// Refuses a pointer older than the configured bound.
    ///
    /// A pointer stating no timestamp is refused on the same terms rather than
    /// waved through: it is the only bound the layer has, so reading its absence
    /// as permission would let whoever serves the document disable the check by
    /// deleting a line. That is the reasoning the signature checks apply to a
    /// missing creation time, arrived at from the same direction.
    ///
    /// When the clock cannot be read the bound is not applied, since a deadline
    /// evaluated against an unreadable clock decides nothing.
    fn check_fresh(&self, pointer: &Pointer) -> Result<(), GentooError> {
        let Some(limit) = self.max_pointer_age else {
            return Ok(());
        };
        let stale = |age| GentooError::Stale {
            published: pointer.published(),
            age,
            limit,
        };
        let Some(published) = pointer.published() else {
            return Err(stale(None));
        };
        let Some(now) = super::now_epoch() else {
            return Ok(());
        };
        let age = Duration::from_secs(now.saturating_sub(published).max(0) as u64);
        if age > limit {
            return Err(stale(Some(age)));
        }
        Ok(())
    }

    /// Fetches a cleartext-signed document from the first mirror that serves
    /// it ([`fetch_first`]) and verifies it.
    ///
    /// A mirror that serves something that does not verify is fatal rather than
    /// a reason to try the next: what it served was answered for by the URL
    /// that was asked for, and the answer to a refused signature is never to
    /// ask somewhere else.
    fn read_signed(
        &mut self,
        suffix: &str,
        limit: u64,
        to: Reporting<'_>,
    ) -> Result<Served, GentooError> {
        let Fetched { url, body, .. } =
            fetch_first(&mut self.fetcher, &self.mirrors, suffix, limit, to, || {
                GentooError::Cancelled
            })?;
        let verified = self
            .keyring
            .verify(&body, true)
            .map_err(|err| GentooError::signature(&url, err))?;
        Ok(Served {
            url,
            body: verified.body,
            certificate: verified.certificate,
            document: body,
        })
    }

    /// The mirror-relative path of something in this architecture's autobuilds
    /// tree.
    fn url(&self, suffix: &str) -> String {
        format!("releases/{}/autobuilds/{suffix}", self.architecture)
    }
}

/// Reads a fetched index body into a parsed index, refusing one that
/// decompresses to more than `limit` bytes.
///
/// The compression is selected from the bytes rather than from the file name,
/// so the plain form and the compressed one go through one path — and a mirror
/// serving one under the other's name is read for what it is rather than for
/// what it is called. Only gzip and plain text are read, because that is all
/// the archive publishes this document as, on every architecture. Nothing signs
/// the index, so a body in another format is refused before its decoder runs
/// rather than handed to one this document never needs.
///
/// The decompressed stream is bounded as well as the fetch: the fetch's ceiling
/// bounds what arrived, and this one bounds what that inflates to, which is the
/// only place a decompression bomb could spend anything. A stream past the
/// ceiling is refused rather than cut at it. A cut index parses perfectly as a
/// smaller archive, and its own package count cannot be relied on to notice,
/// since the count is optional and the mirror's to write.
///
/// What arrived is let go once it is decompressed, and the text once it is
/// parsed, so what reading an index holds at once is its text and the records
/// parsed out of it.
fn read_index_body(url: &str, served: Vec<u8>, limit: u64) -> Result<index::Index, GentooError> {
    let refused = match compress::Codec::of(&served) {
        compress::Codec::Gzip | compress::Codec::Plain => None,
        compress::Codec::Xz => Some("xz"),
        compress::Codec::Zstd => Some("zstd"),
    };
    if let Some(codec) = refused {
        return Err(GentooError::index(
            url,
            format!(
                "is compressed with {codec}, and the archive publishes the index only as gzip or \
                 as plain text"
            ),
        ));
    }
    let bytes = compress::inflate(&served, limit).map_err(|refused| match refused {
        compress::Inflate::Undecodable(err) => GentooError::Index {
            subject: url.to_string(),
            reason: "does not decompress".to_string(),
            source: Some(err),
        },
        compress::Inflate::Overlong => GentooError::index(
            url,
            format!("holds more than the {limit} bytes this layer reads of an index"),
        ),
    })?;
    drop(served);
    // Lossy rather than strict: the index is fifteen thousand stanzas of which
    // this layer reads a dozen fields, and one package's description holding a
    // byte sequence that is not UTF-8 is not a reason to refuse the archive.
    // Every field this layer acts on is held to its own grammar afterwards.
    let text = String::from_utf8(bytes)
        .unwrap_or_else(|invalid| String::from_utf8_lossy(invalid.as_bytes()).into_owned());
    let parsed = index::Index::parse(&text);
    drop(text);
    if parsed.records().is_empty() {
        return Err(GentooError::index(
            url,
            "names no package this layer can act on",
        ));
    }
    // The index's own count against what arrived. Not a security property --
    // the count is in the same unsigned document as the stanzas, so a mirror
    // composing one composes both -- but a plain-text index cut short otherwise
    // parses perfectly and resolves against a silently smaller archive, and
    // this is the only thing that would notice.
    let read = (parsed.records().len() + parsed.skipped()) as u64;
    if let Some(declared) = parsed.preamble().declared
        && read < declared
    {
        return Err(GentooError::index(
            url,
            format!("states that it holds {declared} packages and carries {read}"),
        ));
    }
    Ok(parsed)
}

/// A verified document, and the URL that served it.
///
/// The URL is the whole one, mirror included, rather than the archive-relative
/// path the walk was asked for: it is what tells a caller reading a refusal
/// which mirror answered, and a walk over several of them is exactly when that
/// matters.
struct Served {
    /// The URL the document arrived from.
    url: String,
    /// The cleartext the signature covers.
    body: String,
    /// The verifying certificate's primary-key fingerprint, uppercase hex.
    certificate: String,
    /// The document as the mirror served it, signature and all.
    document: Vec<u8>,
}

/// A resolution, and the digest document it fetched to reach it.
struct Resolution {
    /// The build, and the digest its tarball is held to.
    stage3: Stage3,
    /// The digest document as a mirror served it, where the resolution fetched
    /// it rather than reading a copy the cache kept: what a provision keeps
    /// beside the tarball.
    fetched: Option<Vec<u8>>,
}

/// What a build's digest document says about its tarball, once verified.
struct Digested {
    /// The SHA-512 the document records for the tarball.
    sha512: Digest,
    /// The verifying certificate's primary-key fingerprint, uppercase hex.
    certificate: String,
    /// The document as a mirror served it, where it was fetched rather than
    /// read from the cache.
    fetched: Option<Vec<u8>>,
}

/// Where the cache under `dir` keeps the digest document for the tarball
/// `file`: beside the tarball, under its name.
///
/// Named in two places that have to agree: a provision keeps the document
/// there, and a resolution reads it back.
fn kept_digests(dir: &Path, file: &str) -> PathBuf {
    dir.join(format!("{file}.DIGESTS"))
}

impl Provisioner for Gentoo {
    /// Provisions the configured variant into the request's staging directory.
    ///
    /// Reached through [`provision::ensure`](super::ensure), which supplies the
    /// staging directory, serializes concurrent callers, publishes the finished
    /// tree atomically and removes it on any failure — exactly as it does for
    /// every other provisioner.
    ///
    /// A run that has not resolved resolves as its first step, so a caller who
    /// only wants a root never has to.
    ///
    /// [`ProvisionRequest::cancelled`] is consulted at every step boundary and
    /// while the tarball is being written, which is where the time goes: one
    /// file of several hundred megabytes, with no package boundary to break it
    /// up.
    fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
        self.provision_reporting(request, &mut Unbound { request })
    }
}

impl Gentoo {
    /// Binds a [`GentooObserver`] for one call, returning a view that reports
    /// to it.
    ///
    /// A closure is an observer, so a caller that only wants events writes one
    /// and never names the trait; a caller that also wants to *stop* the work
    /// implements [`GentooObserver`] and answers its
    /// [`cancelled`](GentooObserver::cancelled).
    ///
    /// The sink is borrowed for the returned value's lifetime, not the
    /// provisioner's, so a `Gentoo` outlives every observed call and whatever
    /// the sink borrows is free again as soon as the call ends:
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use ferroday_cage::provision::gentoo::{Gentoo, GentooEvent};
    ///
    /// let mut gentoo = Gentoo::builder("amd64")
    ///     .binhost("x86-64")
    ///     .install(["dev-vcs/git"])
    ///     .build()?;
    /// let mut refused: Vec<String> = Vec::new();
    ///
    /// let mut sink = |event: GentooEvent<'_>| {
    ///     if let GentooEvent::Conflict { atom, blocks, .. } = event {
    ///         refused.push(format!("{atom} blocks {blocks}"));
    ///     }
    /// };
    /// let plan = gentoo.observe(&mut sink).resolve_packages("/var/lib/machines/gentoo");
    /// drop(sink);
    ///
    /// // `refused` is free here, and `gentoo` is still usable.
    /// println!("{} conflicts on the way to {:?}", refused.len(), plan.is_ok());
    /// # Ok(())
    /// # }
    /// ```
    pub fn observe<'o>(&'o mut self, sink: &'o mut dyn GentooObserver) -> Observed<'o> {
        Observed { gentoo: self, sink }
    }

    /// The body of [`Provisioner::provision`], reporting to `to`.
    fn provision_reporting(
        &mut self,
        request: &ProvisionRequest<'_>,
        to: Reporting<'_>,
    ) -> Result<(), ProvisionError> {
        super::layer::whole_root_preflight(
            self.base_layer.is_some(),
            "provision::ensure",
            "Gentoo::stage_layer",
        )
        .map_err(|reason| ProvisionError::from(GentooError::config(reason)))?;
        let Resolution { stage3, fetched } = self.resolve_reporting(to)?;
        to.progress(GentooEvent::Resolved { stage3: &stage3 });
        // The resolution is two small documents and the download is not, so a
        // caller who cancelled during it should not be committed to the
        // download by having asked what would be downloaded.
        stop_if_cancelled(to)?;

        // The cache is the caller's if they named one, and otherwise a sibling
        // of the tree being built that goes with this frame however it ends: a
        // half-gigabyte download beside a root that was never published is not
        // something a later run would find and clear.
        let cache =
            PackageCache::beside(request.staging(), self.cache_dir.as_deref(), STAGE3_CACHE)?;
        let tarball = cache.path().join(stage3.file_name());
        // The digest document beside the tarball it vouches for, so a later
        // resolution of this build reads it back rather than asking an archive
        // that keeps a build for about five weeks.
        if let Some(document) = &fetched {
            let kept = kept_digests(cache.path(), stage3.file_name());
            super::write_atomically(&kept, document)
                .map_err(GentooError::at("keeping the digest document at", &kept))?;
        }

        // The bytes are verified before the extractor sees them, rather than
        // streamed through it as they arrive: an archive that turns out not to
        // be the one the signed document named would otherwise already have
        // written most of a root filesystem. The size the signed enumeration
        // recorded bounds what the download may spend.
        let suffix = self.url(&stage3.path);
        let verified = cached_or_fetched(
            self.fetcher.as_mut(),
            &self.mirrors,
            &suffix,
            cache::Entry {
                path: &tarball,
                dir: None,
                size: Some(stage3.size),
            },
            to,
            |file, to| {
                to.progress(GentooEvent::Verifying {
                    path: tarball.as_path(),
                });
                verify(file, &tarball, stage3.sha512())
            },
        )?;

        to.progress(GentooEvent::Extracting {
            path: tarball.as_path(),
        });
        // From the descriptor the digest pass read, rather than from the path
        // opened again. The cache is a caller's to share between runs, and
        // another run publishes its download by renaming a file over this name,
        // so a second open reads whatever the name binds by then: bytes nothing
        // verified, after a digest pass that reported success.
        Tarball::from_file(verified, &tarball).provision(request)?;
        // The stage3 is down, and the second wave neither reads the tarball nor
        // keeps its downloads here, so a cache that is the run's own goes now
        // rather than holding half a gigabyte or more through the install.
        drop(cache);

        // The second wave. A run that asked for no package stops here and has
        // done exactly what a stage3 bootstrap does, byte for byte.
        if self.install.is_empty() && self.plan.is_none() {
            return Ok(());
        }
        self.install_wave(request.staging(), None, to)?;
        Ok(())
    }

    /// Stages the configured install as a disposable overlay upper over the
    /// [`base_layer`](GentooBuilder::base_layer).
    ///
    /// A layered build provisions one base and stages each increment over it:
    /// the base is read-only, the increment lives in `upper`, and the
    /// [`BuildLayer`] returned removes the upper when it is dropped. Root a
    /// cage on
    /// [`overlay_rootfs(base, layer.path())`](crate::CageBuilder::overlay_rootfs)
    /// to build against the merged view.
    ///
    /// Resolution reads the merged view — the base's own database and whatever
    /// the upper already holds — so an increment installs what the base is
    /// missing and no more. The entries it writes land in the upper, and
    /// portage reading the merged root sees the base's and the increment's
    /// together.
    ///
    /// `upper` is created where it is absent, and any missing directory above it
    /// owner-only, since what the increment holds is live on the host. A call
    /// that fails and created it removes it, since a failure hands the caller no handle to drop. An
    /// `upper` that already existed is the caller's, and a failure leaves it in
    /// place, holding whatever the call merged into it. A resolution or a plan
    /// that is refused is refused before anything is merged.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError`] wrapping [`GentooError::Config`] when no base
    /// layer is set, and the same failures an install wave reports otherwise.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ferroday_cage::provision::gentoo::Gentoo;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let mut increment = Gentoo::builder("amd64")
    ///     .binhost("x86-64")
    ///     .install(["dev-vcs/git"])
    ///     .base_layer("/var/lib/machines/gentoo")
    ///     .build()?;
    /// let layer = increment.stage_layer("/var/tmp/build-upper")?;
    /// // Root a cage on the merged view; drop `layer` to revert the increment.
    /// # let _ = layer;
    /// # Ok(())
    /// # }
    /// ```
    pub fn stage_layer(&mut self, upper: impl AsRef<Path>) -> Result<BuildLayer, ProvisionError> {
        self.stage_layer_reporting(upper.as_ref(), &mut Silent)
    }

    /// The body of [`stage_layer`](Self::stage_layer), reporting to `to`.
    fn stage_layer_reporting(
        &mut self,
        upper: &Path,
        to: Reporting<'_>,
    ) -> Result<BuildLayer, ProvisionError> {
        let Some(base) = self.base_layer.clone() else {
            return Err(GentooError::config(
                "no base layer was named; call GentooBuilder::base_layer with the Gentoo root the \
                 increment is staged over",
            )
            .into());
        };
        // The guard is taken as the upper is created, not on the way out, so a
        // failure below disposes of a partly-installed increment instead of
        // orphaning it: there is no handle in an `Err` for the caller to drop.
        // It disposes only of an upper this call created. One that was already
        // there is the caller's, and may hold an earlier increment.
        //
        // Nothing here runs in a sandbox, so the increment was written by the
        // caller under no map but its own, and no delegate established one.
        let staging = Staging::begin(upper, IdentityMap::Single, None)?;
        self.install_wave(upper, Some(&base), to)?;
        Ok(staging.finish())
    }

    /// Installs the configured atoms into `root`, merging each package and
    /// registering its database entry.
    ///
    /// `over` is the base an increment is staged over, where this is a layered
    /// build: resolution then describes the merged view rather than the upper
    /// alone, because that is what a package manager inside the finished
    /// sandbox sees.
    ///
    /// Cancellation is consulted between packages, between batches of
    /// downloads, and while a package the batch did not deliver is downloaded.
    /// A wave installing a hundred packages is the longest thing this layer
    /// does, and a check that ran only around it would answer a caller who
    /// asked to stop once all of it had arrived.
    fn install_wave(
        &mut self,
        root: &Path,
        over: Option<&Path>,
        to: Reporting<'_>,
    ) -> Result<(), ProvisionError> {
        let installed = match over {
            Some(base) => installed::merged(base, root)?,
            None => installed::installed(root)?,
        };
        let plan = self.resolve_install(&installed, to)?;
        to.progress(GentooEvent::Planned {
            packages: plan.packages.len(),
            bytes: planned_bytes(&plan.packages),
        });
        // The resolution is one document and the downloads are not, so a caller
        // who cancelled during it is not committed to them by having asked what
        // would be installed.
        stop_if_cancelled(to)?;
        if plan.packages.is_empty() {
            return Ok(());
        }

        let cache = PackageCache::beside(root, self.cache_dir.as_deref(), PACKAGE_CACHE)?;
        let directory = index::directory(&self.architecture, &plan.binhost);
        // A layered build's database entries are written into the upper over
        // the base, so a directory one creates never hides a link the base
        // holds.
        let below = over
            .map(|base| Rooted::open(base).map_err(GentooError::at("opening the base", base)))
            .transpose()?;
        let rooted = Rooted::open(root)
            .and_then(|rooted| rooted.over(below.as_ref()))
            .map_err(GentooError::at("opening the root", root))?;
        // The merge ordinal continues the root's own sequence, and for a
        // layered build that sequence is the base's: an increment that started
        // again at one would give two packages the same ordinal, and the
        // database could no longer say which was merged first. Portage
        // continues from the greater of its counter file and every ordinal its
        // database records, so a counter file removed or rolled back does not
        // reissue one, and so does this.
        let mut counter = vdb::counter_of(root, &rooted)?;
        if let (Some(base), Some(below)) = (over, &below) {
            counter = counter.max(vdb::counter_of(base, below)?);
        }
        counter = counter.max(installed.last_counter());
        // What every package merged here must be built for: the targets the
        // root's own packages were built for. A root whose database states none
        // takes the first package's, which is what its database states once
        // that package is registered.
        let mut targets = installed.targets();
        // Every ordinal the wave stamps, settled before anything is merged. The
        // counter is read out of a root this crate does not own, so it can
        // stand anywhere, and a wave that ran out of ordinals part way would
        // leave a root holding half of what was asked for.
        let Some(last) = counter.checked_add(plan.packages.len() as u64) else {
            return Err(GentooError::database(
                root,
                format!(
                    "its merge counter stands at {counter}, and {} more merges would carry it \
                     past the largest value it can hold",
                    plan.packages.len(),
                ),
            )
            .into());
        };
        // The cache pass, before anything is fetched: the paths a merge will
        // read, and which of them are not there yet.
        //
        // This flow is the layer's own rather than `cache::acquire`'s, which
        // checks each entry before announcing and fetching what is missing.
        // Here the check is the merge's: a container is held to the targets
        // the root's packages were built for, which the wave settles as it
        // goes, so it is verified as it is merged, and one that does not
        // verify there is fetched again. Nothing is announced,
        // since this layer has no download event. Each entry's directory is
        // held as the chain's creation resolved it, without following a link,
        // and the entry is downloaded into it and read from it, refusing a
        // link at the entry itself, so a link put on the chain since leads
        // nowhere this run writes or reads.
        let mut cached: Vec<(PathBuf, OwnedFd)> = Vec::with_capacity(plan.packages.len());
        for planned in &plan.packages {
            let path = cache_entry(cache.path(), &directory, planned);
            let dir = cache::create_within(cache.path(), crate::path::parent_of(&path))?;
            cached.push((path, dir));
        }
        let missing: Vec<(&PlannedPackage, &Path, &OwnedFd)> = plan
            .packages
            .iter()
            .zip(&cached)
            .filter(|(_, (path, dir))| {
                path.file_name().is_none_or(|name| {
                    rustix::fs::statat(dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).is_err()
                })
            })
            .map(|(planned, (path, dir))| (planned, path.as_path(), dir))
            .collect();

        // Fetched several at a time first, each from the first mirror, which is
        // the one the walk would ask first too; what does not arrive the merge
        // below fetches, and a container the check refuses ends the run, as the
        // walk would once it fetched it again. A container the batch publishes has passed
        // the check a merge holds it to, and the merge reads it again through a
        // descriptor of its own, which is what keeps the batch's descriptors to
        // one batch's worth.
        if let Some(mirror) = self.mirrors.first() {
            let jobs: Vec<cache::Job<'_>> = missing
                .iter()
                .map(|(planned, path, dir)| cache::Job {
                    url: mirror_url(mirror, &format!("{directory}/{}", planned.path)),
                    entry: package_entry(path, dir.as_fd(), planned),
                })
                .collect();
            let keyring = &self.keyring;
            let targets = &targets;
            cache::prefetch(self.fetcher.as_mut(), &jobs, to, |job, file| {
                let (planned, path, _) = missing[job];
                gpkg::Package::read(file, path, planned, targets, keyring).map(drop)
            })
            .map_err(|failure| failure.into_provision(ProvisionError::from))?;
        }

        // A replayed plan was resolved against another root -- normally an
        // older stage3 -- so its builds are held to this one before any is
        // merged, with the checks a resolution holds its own choices to. Each
        // build is judged by what its verified metadata says it is, the
        // database entry its merge would write, which the read has already held
        // the plan's own record to. A root that states no target takes the
        // first build's here rather than at its merge, so a plan naming two
        // targets is refused before anything is merged.
        if self.plan.is_some() {
            let mut arriving = Vec::with_capacity(plan.packages.len());
            for (planned, (cached, dir)) in plan.packages.iter().zip(&cached) {
                stop_if_cancelled(to)?;
                let entry = package_entry(cached, dir.as_fd(), planned);
                let package = self.package(&directory, planned, entry, &targets, to)?;
                if targets.is_empty() {
                    targets.insert(package.chost().to_string());
                }
                let files: BTreeMap<&str, &[u8]> = package.metadata_files().collect();
                let (described, requires) =
                    InstalledPackage::from_metadata(&planned.name, &planned.version, |name| {
                        files.get(name).copied()
                    })
                    .map_err(|reason| GentooError::Container {
                        subject: cached.display().to_string(),
                        reason,
                    })?;
                arriving.push(resolve::Arriving {
                    package: described,
                    build_id: planned.build_id,
                    requires,
                });
            }
            let refusals = resolve::admit(&installed, arriving);
            if !refusals.is_empty() {
                return Err(refused(&refusals, to).into());
            }
        }

        // `last` is `counter` plus a non-empty plan's length, so the first
        // ordinal does not overflow either.
        let ordinals = counter + 1..=last;
        for ((planned, (cached, dir)), ordinal) in plan.packages.iter().zip(&cached).zip(ordinals) {
            stop_if_cancelled(to)?;
            let entry = package_entry(cached, dir.as_fd(), planned);
            let package = self.package(&directory, planned, entry, &targets, to)?;
            to.progress(GentooEvent::Merging {
                package: &planned.name,
                version: &planned.version,
            });
            let replaced = vdb::merge(
                root,
                over,
                &rooted,
                cached,
                &package,
                planned,
                ordinal,
                &mut || to.cancelled(),
            )?;
            if !replaced.is_empty() {
                to.progress(GentooEvent::Replaced {
                    package: &planned.name,
                    version: &planned.version,
                    paths: &replaced,
                });
            }
            let defined = package
                .metadata_files()
                .find(|(name, _)| *name == DEFINED_PHASES_FILE)
                .map_or(&[][..], |(_, bytes)| bytes);
            let phases = merge_phases_defined(defined);
            if !phases.is_empty() {
                to.progress(GentooEvent::PhasesNotRun {
                    package: &planned.name,
                    version: &planned.version,
                    phases: &phases,
                });
            }
            if targets.is_empty() {
                targets.insert(package.chost().to_string());
            }
        }
        Ok(())
    }

    /// The verified container `planned` names: the one the cache holds at
    /// `entry`, or the one the mirrors publish under `directory`, downloaded
    /// into the cache there. It is held to `targets`, the `CHOST`s the root's
    /// own packages were built for.
    fn package(
        &mut self,
        directory: &str,
        planned: &PlannedPackage,
        entry: cache::Entry<'_>,
        targets: &BTreeSet<String>,
        to: Reporting<'_>,
    ) -> Result<gpkg::Package, ProvisionError> {
        let keyring = &self.keyring;
        let cached = entry.path;
        cached_or_fetched(
            self.fetcher.as_mut(),
            &self.mirrors,
            &format!("{directory}/{}", planned.path),
            entry,
            to,
            |file, _| gpkg::Package::read(file, cached, planned, targets, keyring),
        )
    }
}

/// The cache entry a binary package fills, bounded by the length the index
/// published for it *and* by [`MAX_PACKAGE_BYTES`].
///
/// Both, because the index's number can be wrong in both directions and only
/// one of them fails closed. Understated, it stops the download short and the
/// container fails its digest. Overstated, it merely relaxes the bound — a
/// transport caps at the smaller of the declared size and its own ceiling — so
/// a hostile or damaged index buys whatever that ceiling is, once per package.
/// Nothing signs the index, so this layer keeps a ceiling of its own and the
/// smaller of the two wins.
fn package_entry<'a>(
    path: &'a Path,
    dir: std::os::fd::BorrowedFd<'a>,
    planned: &PlannedPackage,
) -> cache::Entry<'a> {
    cache::Entry {
        path,
        dir: Some(dir),
        size: Some(planned.size.min(MAX_PACKAGE_BYTES)),
    }
}

/// Where the cache under `cache` holds the container `planned` names, which
/// `directory` publishes.
///
/// At the path the archive publishes it under, binhost directory included:
/// `releases/<arch>/binpackages/<generation>/<binhost>/<category>/<name>/<file>`.
/// The binhost-relative path alone is not an identity. Two binhosts of one
/// architecture publish builds of a package under one relative path, every
/// `Manifest` is signed by the same key, and a build id is a small counter each
/// binhost keeps for itself. So `x86-64` and `x86-64-v3` publish distinct
/// containers that pass the signature, identity and target checks under each
/// other's name. Only the MD5 and build time a plan records tell them apart,
/// and a cache keyed by that name alone would hold one binhost's build where
/// the other's is asked for, refusing and fetching it again at every switch.
///
/// `planned.path` came out of an index or a plan document and passed
/// `coordinate::check` either way, and `directory` is composed of coordinates
/// checked at build time, so the result names something under the cache and
/// nothing else.
fn cache_entry(cache: &Path, directory: &str, planned: &PlannedPackage) -> PathBuf {
    cache.join(directory).join(&planned.path)
}

/// What the cache holds at `entry`, verified; or, where it holds nothing that
/// verifies, what the mirror walk fetches into it, verified before it is
/// published there.
///
/// The one rule both of this layer's caches keep. A cache entry is bytes on a
/// disk this crate does not own, so it is verified on the read rather than
/// trusted for having been verified once. One that does not verify is not the
/// archive's file, or not the one asked for: a body a crash cut short,
/// something put there by hand, or a build another record names. It is a
/// download waiting to happen rather than a refusal, so the mirror walk fetches
/// the entry again, through [`cache::download`] and the same `verify`, and
/// publishes what verifies by renaming it over the entry. The entry is left
/// where nothing verifies: what is refused for one record may be another's
/// valid build. A fresh download that does not verify is a refusal, and is
/// never published.
///
/// `suffix` is the entry's path below a mirror. `verify` reads the file from its
/// start and hands back what the caller goes on with, the descriptor it read
/// through among it, so what is extracted or merged is what was verified.
fn cached_or_fetched<T>(
    fetcher: &mut dyn Fetch,
    mirrors: &[String],
    suffix: &str,
    entry: cache::Entry<'_>,
    to: Reporting<'_>,
    mut verify: impl FnMut(File, Reporting<'_>) -> Result<T, GentooError>,
) -> Result<T, ProvisionError> {
    // Anything at the name that is not a regular file, a link or a pipe, is not
    // the archive's file either, and the download publishes over it by renaming.
    if let Ok(file) = entry.open_own() {
        // Verifying is a long read of a complete file in a cache that outlives
        // the run, so stopping ahead of it costs nothing.
        stop_if_cancelled(to)?;
        if let Ok(verified) = verify(file, to) {
            return Ok(verified);
        }
    }
    cache::download(
        fetcher,
        mirrors,
        |mirror| mirror_url(mirror, suffix),
        entry,
        to,
        |file, _, to| verify(file, to),
        || no_mirror(suffix),
    )
    .map_err(|failure| failure.into_provision(ProvisionError::from))
}

/// Holds a tarball to the SHA-512 the signed document recorded, reading `file`
/// from its start, and returns the descriptor the digest was taken through.
///
/// The descriptor is the result, rather than a yes, because what is verified
/// is the file it reads: the extractor reads it again from the start, and a
/// path opened a second time names whatever the cache holds by then. `tarball`
/// names it in a refusal.
fn verify(mut file: File, tarball: &Path, expected: &Digest) -> Result<File, GentooError> {
    let (actual, _) = digest::stream(expected.algorithm(), &mut file)
        .map_err(GentooError::at("digesting", tarball))?;
    if actual != *expected {
        return Err(GentooError::Digest {
            subject: tarball.display().to_string(),
            expected: expected.clone(),
            actual,
        });
    }
    Ok(file)
}

/// Something the Gentoo provisioner is doing, reported to a [`GentooObserver`].
///
/// [`Gentoo::observe`] binds the sink that receives these, on a run and on the
/// read-half calls no run drives alike.
#[derive(Debug)]
#[non_exhaustive]
pub enum GentooEvent<'a> {
    /// A URL is being fetched: a signed document, the stage3 tarball, the
    /// binary-package index, or a binary package.
    #[non_exhaustive]
    Fetching {
        /// The URL.
        url: &'a str,
    },
    /// The variant has been resolved to a build, carrying what a bootstrap will
    /// install.
    ///
    /// Emitted mid-bootstrap, once the resolution has produced an answer and
    /// before the tarball is downloaded, so a consumer sees exactly what
    /// [`provision::ensure`](super::ensure) chose without a separate
    /// [`Gentoo::resolve`] pass. Where the caller carried a [`Stage3`] over with
    /// [`GentooBuilder::stage3`] that answer is the one they supplied, and
    /// nothing was fetched or verified to arrive at it.
    #[non_exhaustive]
    Resolved {
        /// The stage3 the bootstrap will install.
        stage3: &'a Stage3,
    },
    /// A tarball is being digested and compared against the signed document.
    ///
    /// Reported for a fresh download and a cache hit alike, both going through
    /// the same check: a file in the cache is bytes on a disk this crate does
    /// not own, so it is verified on the read rather than trusted for having
    /// been verified once. A cache hit that does not verify is downloaded
    /// again, so this is followed by a [`Fetching`](Self::Fetching) and a
    /// second `Verifying`.
    #[non_exhaustive]
    Verifying {
        /// The tarball, in the cache.
        path: &'a Path,
    },
    /// A verified tarball is being extracted into the root.
    #[non_exhaustive]
    Extracting {
        /// The tarball, in the cache.
        path: &'a Path,
    },
    /// The binary-package index has been read.
    #[non_exhaustive]
    Index {
        /// How many published builds it names.
        builds: usize,
        /// How many stanzas were read and not kept: a record missing a field a
        /// build needs, or stating one this layer cannot act on or a plan
        /// cannot record. That is a `CPV` it cannot split or a name the
        /// specification does not permit, a path that would not stay inside
        /// the archive, an MD5, build id or size that is not one, dependency
        /// classes it cannot read, an empty slot, a value folded over several
        /// lines, or a field longer than a record may state. A live archive
        /// reports zero.
        skipped: usize,
        /// The epoch the index states it was generated at, where it states one.
        ///
        /// Nothing signs the index, so this is a mirror's claim rather than a
        /// verified fact.
        generated: Option<i64>,
    },
    /// A runtime-dependency cycle was broken to produce an install order.
    ///
    /// Gentoo's runtime graph has them, and portage breaks them too. Each cycle
    /// is reported once. It is broken only once nothing else can merge, and
    /// only where it waits on nothing outside itself. The rule is stable — the
    /// first of its packages in name order merges first — so a cycle broken in
    /// one run is broken the same way in the next.
    #[non_exhaustive]
    DependencyCycle {
        /// The packages that form the cycle, in name order, as
        /// `category/name-version`: each depends on every other, directly or
        /// through the rest.
        packages: &'a [String],
    },
    /// An atom nothing published can satisfy.
    ///
    /// Reported for every such atom before the run fails, so a caller fixing an
    /// install list sees the whole list rather than the first entry of it.
    #[non_exhaustive]
    Unsatisfiable {
        /// The atom, as it was written.
        atom: &'a str,
        /// Who asked for it: the install list, or the package whose dependency
        /// it is.
        wanted_by: &'a str,
        /// What the wall was, in the sentence "no build ...": the name, the
        /// version, the slot, or a USE flag.
        reason: &'a str,
    },
    /// The install set has been resolved, and the wave is about to download it.
    #[non_exhaustive]
    Planned {
        /// How many packages it holds, which is what the root is missing rather
        /// than what the request names: a stage3 already answers most of a
        /// closure.
        packages: usize,
        /// What they weigh on the wire in total, from the sizes the index
        /// published. Saturating: the figures are a mirror's, and nothing
        /// bounds their sum.
        bytes: u64,
    },
    /// A verified package is being merged into the root and registered.
    #[non_exhaustive]
    Merging {
        /// The package, as `category/name`.
        package: &'a str,
        /// The version being merged.
        version: &'a str,
    },
    /// A blocker matched something the root has or the resolution chose.
    ///
    /// The blocker is one a chosen build states, or one a package the root
    /// already has states against a chosen build. Portage refuses either.
    #[non_exhaustive]
    Conflict {
        /// The blocker atom, as it was written.
        atom: &'a str,
        /// The package that states it, as `category/name-version`.
        stated_by: &'a str,
        /// Whether the package that states it is already in the root, rather
        /// than a build this same resolution chose.
        stated_in_root: bool,
        /// What it matched, as `category/name-version`.
        blocks: &'a str,
        /// Whether what it matched is already in the root, rather than
        /// something this same resolution would install.
        installed: bool,
    },
    /// A build the resolution would have chosen occupies a slot of a package
    /// something already holds.
    ///
    /// Portage keeps one instance per `(package, slot)` and reports a root
    /// holding two as a conflict, so this is refused rather than merged. It is
    /// reached whenever the closure constrains one package from two directions
    /// at once — an atom holding it below a version and another holding it at or
    /// above one — and whenever an atom is answered only by a version later
    /// than the one the root already has in that slot, since merging installs
    /// beside what is there rather than replacing it.
    #[non_exhaustive]
    Occupied {
        /// The package, as `category/name`.
        package: &'a str,
        /// The slot both would occupy, without a sub-slot.
        slot: &'a str,
        /// What holds the slot, as `category/name-version` — and `build N` as
        /// well, where it is a build this same resolution chose.
        held: &'a str,
        /// The build that would have joined it, as `category/name-version
        /// build N`.
        second: &'a str,
        /// Whether what holds the slot is already in the root or would be
        /// installed by this same resolution.
        installed: bool,
        /// The atom that asked for the second, as it was written.
        atom: &'a str,
        /// Who asked for it: the caller, or the package whose dependency it is.
        wanted_by: &'a str,
    },
    /// The root's own package database has been read, before a resolution or
    /// a replayed plan is held to it.
    #[non_exhaustive]
    Database {
        /// How many installed packages it describes.
        packages: usize,
        /// How many entry directories it holds that name no package, which
        /// were left out as portage leaves them out; see
        /// [`Installed::skipped`]. A root portage built reports zero.
        skipped: usize,
    },
    /// A package was merged whose phase functions a binary install runs, and
    /// which this layer does not run.
    ///
    /// Portage runs a binary package's `pkg_setup`, `pkg_preinst` and
    /// `pkg_postinst` as it merges one. Those are bash functions of the
    /// package's ebuild environment, which need the guest's package manager, so
    /// a merge here lays the image down and registers the entry without them.
    /// This names the ones the package defines, from the `DEFINED_PHASES` its
    /// own metadata states, so a caller can tell which merged packages still
    /// want them run, such as an `acct-user` package whose account does not
    /// exist yet. Running them takes portage inside the sandbox, as the
    /// guide's Gentoo chapter sets out.
    #[non_exhaustive]
    PhasesNotRun {
        /// The package, as `category/name`.
        package: &'a str,
        /// The version merged.
        version: &'a str,
        /// The phases it defines that a binary install runs, without their
        /// `pkg_` prefix, in the order portage runs them.
        phases: &'a [&'a str],
    },
    /// A package was merged over paths the root already held something other
    /// than a directory at, which its merge replaced.
    ///
    /// Portage's default `protect-owned` refuses a merge whose files another
    /// package owns. This layer replaces them, as a tar extraction does, and
    /// the entry that owned one keeps its `CONTENTS` line, so two entries claim
    /// it. A plan that merges two packages shipping one file therefore builds a
    /// root whose file is the later one's, and this names the paths.
    #[non_exhaustive]
    Replaced {
        /// The package, as `category/name`.
        package: &'a str,
        /// The version merged.
        version: &'a str,
        /// The paths it replaced, relative to the root, as its image names
        /// them, in the order it laid them down.
        paths: &'a [String],
    },
}

/// The phase functions portage runs as it merges a binary package, without
/// their `pkg_` prefix, in the order it runs them, which a merge here does not.
const MERGE_PHASES: [&str; 3] = ["setup", "preinst", "postinst"];

/// The phases among [`MERGE_PHASES`] that a package's `DEFINED_PHASES`
/// metadata file names.
fn merge_phases_defined(defined: &[u8]) -> Vec<&'static str> {
    let named: Vec<&[u8]> = defined
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty())
        .collect();
    MERGE_PHASES
        .into_iter()
        .filter(|phase| named.contains(&phase.as_bytes()))
        .collect()
}

/// What a plan's packages weigh on the wire in total.
///
/// Saturating, because the figures are a mirror's own: `SIZE` is read as a
/// `u64` and nothing bounds a sum of them, so an index publishing two packages
/// at the largest one overflows the total — a panic in a debug build and a
/// wrapped figure in a release one, from a number that only ever reaches a
/// progress event. Reported as the largest total there is, which says exactly
/// as much as the arithmetic could.
fn planned_bytes(packages: &[PlannedPackage]) -> u64 {
    packages
        .iter()
        .map(|package| package.size)
        .fold(0, u64::saturating_add)
}

/// Reports every refusal a resolution or a replayed plan met, each as its own
/// event, and returns the failure they come to.
///
/// Every one rather than the first, so a caller fixing an install list or a
/// plan sees the whole of what stands in the way.
fn refused(refusals: &resolve::Refusals, to: Reporting<'_>) -> GentooError {
    for unmet in &refusals.unsatisfied {
        to.progress(GentooEvent::Unsatisfiable {
            atom: &unmet.atom,
            wanted_by: &unmet.wanted_by,
            reason: &unmet.reason,
        });
    }
    for conflict in &refusals.conflicts {
        to.progress(GentooEvent::Conflict {
            atom: &conflict.atom,
            stated_by: &conflict.stated_by,
            stated_in_root: conflict.stated_in_root,
            blocks: &conflict.blocks,
            installed: conflict.installed,
        });
    }
    for taken in &refusals.occupied {
        to.progress(GentooEvent::Occupied {
            package: &taken.name,
            slot: &taken.slot,
            held: &taken.held,
            second: &taken.second,
            installed: taken.installed,
            atom: &taken.atom,
            wanted_by: &taken.wanted_by,
        });
    }
    GentooError::Resolve {
        reason: refusals.describe(),
    }
}

/// Receives progress from a Gentoo resolution or bootstrap, and decides whether
/// it should stop.
///
/// Bound for one call with [`Gentoo::observe`]. A closure is an observer, so a
/// caller that only wants events writes one and never names the trait; a caller
/// that also wants to *stop* the work implements this and answers its
/// [`cancelled`](GentooObserver::cancelled).
///
/// Every method has a default body, so a later release adding one does not
/// break an implementation.
pub trait GentooObserver {
    /// Receives one progress event.
    fn progress(&mut self, event: GentooEvent<'_>) {
        let _ = event;
    }

    /// Whether the work should stop.
    ///
    /// Consulted at the boundaries where stopping is clean — a mirror in a
    /// walk, a package boundary, a batch of downloads, either side of a long
    /// download — and on each write of a download's body. Returning
    /// `true` aborts with [`GentooError::Cancelled`], and a run driven through
    /// [`provision::ensure`](super::ensure) then removes the staging tree, so a
    /// cancelled bootstrap leaves no destination behind.
    ///
    /// The default is `false`: work that is never cancelled.
    fn cancelled(&mut self) -> bool {
        false
    }
}

layer_observer! {
    observer: GentooObserver,
    event: GentooEvent,
    layer: Gentoo,
    field: gentoo,
}

impl Observed<'_> {
    /// Reports what the architecture publishes. See [`Gentoo::variants`].
    pub fn variants(&mut self) -> Result<Variants, GentooError> {
        let pointer = self.gentoo.read_pointer(self.sink)?;
        Ok(Variants {
            published: pointer.published(),
            entries: pointer.entries().to_vec(),
        })
    }

    /// Reports what the binhost publishes. See [`Gentoo::packages`].
    pub fn packages(&mut self) -> Result<Catalogue, GentooError> {
        Ok(self.gentoo.read_index(self.sink)?.into_catalogue())
    }

    /// Resolves the install closure against `root`, reporting every refusal it
    /// met on the way. See [`Gentoo::resolve_packages`].
    pub fn resolve_packages(&mut self, root: impl AsRef<Path>) -> Result<Plan, GentooError> {
        let installed = installed::installed(root)?;
        self.gentoo.resolve_install(&installed, self.sink)
    }

    /// Resolves the configured variant to a build. See [`Gentoo::resolve`].
    pub fn resolve(&mut self) -> Result<Stage3, GentooError> {
        super::layer::whole_root_preflight(
            self.gentoo.base_layer.is_some(),
            "Gentoo::resolve",
            "Gentoo::resolve_packages",
        )
        .map_err(GentooError::config)?;
        Ok(self.gentoo.resolve_reporting(self.sink)?.stage3)
    }

    /// Stages the configured install over the base layer. See
    /// [`Gentoo::stage_layer`].
    pub fn stage_layer(&mut self, upper: impl AsRef<Path>) -> Result<BuildLayer, ProvisionError> {
        self.gentoo.stage_layer_reporting(upper.as_ref(), self.sink)
    }
}

/// Where a step reports to.
///
/// A step never asks whether anything is listening: [`Silent`] is what an
/// unobserved call passes, [`Unbound`] is what a run through
/// [`provision::ensure`](super::ensure) with no sink bound passes, and a
/// caller's own sink is what [`Gentoo::observe`] passes.
type Reporting<'a> = &'a mut dyn GentooObserver;

/// Stops where the observer has cancelled the work.
///
/// Consulted at the boundaries where stopping is clean: nothing has been
/// published, and the staging tree [`provision::ensure`](super::ensure) removes
/// on any failure is what a partial bootstrap amounts to.
fn stop_if_cancelled(to: Reporting<'_>) -> Result<(), GentooError> {
    if to.cancelled() {
        return Err(GentooError::Cancelled);
    }
    Ok(())
}

/// A [`Gentoo`] under construction.
///
/// It takes no identity map and no identity-map delegate, where the Debian and
/// Alpine builders take both. Those layers run package scripts in sandboxes,
/// under the map the root is built for. This one runs nothing in a sandbox: the
/// stage3 and every binary package are extracted by the calling user, and a
/// staged layer is removed under the single-identity map.
pub struct GentooBuilder {
    architecture: String,
    variant: Option<String>,
    binhost: Option<String>,
    /// The atoms as the caller wrote them, parsed at
    /// [`build`](GentooBuilder::build) so a refusal names the whole
    /// configuration rather than the call that added a line to it.
    install: Vec<String>,
    prefer_use: Vec<String>,
    plan: Option<Plan>,
    base_layer: Option<PathBuf>,
    build_id: Option<String>,
    stage3: Option<Stage3>,
    max_pointer_age: Option<Duration>,
    /// The archive to read, or `None` for the default one.
    ///
    /// Kept apart from the backstops, as the other two userlands keep theirs,
    /// so that the two methods compose whichever order a caller writes them in.
    /// The walk list is assembled in [`build`](GentooBuilder::build).
    mirror: Option<String>,
    fallbacks: Vec<String>,
    cache_dir: Option<PathBuf>,
    fetcher: Option<Box<dyn Fetch>>,
}

impl fmt::Debug for GentooBuilder {
    /// Renders the configuration, with the transport named by its presence
    /// rather than its contents.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GentooBuilder")
            .field("architecture", &self.architecture)
            .field("variant", &self.variant)
            .field("binhost", &self.binhost)
            .field("install", &self.install)
            .field("prefer_use", &self.prefer_use)
            .field("plan", &self.plan)
            .field("base_layer", &self.base_layer)
            .field("build_id", &self.build_id)
            .field("stage3", &self.stage3)
            .field("max_pointer_age", &self.max_pointer_age)
            .field("mirror", &self.mirror)
            .field("fallbacks", &self.fallbacks)
            .field("cache_dir", &self.cache_dir)
            .field(
                "fetcher",
                &self.fetcher.as_ref().map(|_| Delegate("dyn Fetch")),
            )
            .finish_non_exhaustive()
    }
}

impl GentooBuilder {
    /// The variant to provision, as the pointer document spells it —
    /// `amd64-openrc`, `amd64-hardened-systemd`, `x32-openrc`.
    ///
    /// The spelling is the whole compound the archive publishes, not a variant
    /// relative to the architecture: amd64's own document lists `amd64-openrc`
    /// and `x32-openrc` as siblings, so a name relative to `amd64` could not
    /// reach the second at all.
    ///
    /// It is matched exactly against the signed enumeration once the pointer
    /// document is read. An unknown one is refused there, before the digest
    /// document or the tarball is fetched, naming what the architecture does
    /// offer; [`Gentoo::variants`] lists them. Under a
    /// [`build_id`](Self::build_id) pin nothing is enumerated: the variant
    /// names the tarball inside the pinned build, and one the build does not
    /// hold is a digest document no mirror serves.
    pub fn variant(mut self, variant: impl Into<String>) -> GentooBuilder {
        self.variant = Some(variant.into());
        self
    }

    /// Install binary packages from the binhost for this sub-architecture, such
    /// as `x86-64`, `x86-64-v3` or `x86-64_hardened`.
    ///
    /// The binhost publishes one tree per sub-architecture under the
    /// architecture's own, and there is no default: the set changes over time,
    /// and the only thing that enumerates it is an unsigned directory listing.
    /// Reading that listing as discovery would put an unauthenticated document
    /// at the head of the trust chain, which is the reason the keyring is
    /// vendored, so the sub-architecture is the caller's and a wrong one is a
    /// 404 rather than a silently different userland.
    ///
    /// This selects the archive to read. What to install from it is
    /// [`install`](Self::install), and a builder that names a binhost and asks
    /// for no package bootstraps exactly as one that names neither.
    pub fn binhost(mut self, sub_architecture: impl Into<String>) -> GentooBuilder {
        self.binhost = Some(sub_architecture.into());
        self
    }

    /// Install these atoms and their runtime dependencies from the binhost.
    ///
    /// An atom is the dependency grammar Gentoo itself writes:
    /// `dev-vcs/git`, `>=dev-lang/python-3.12`, `dev-libs/openssl:0`,
    /// `dev-vcs/git[keyring]`. Repeating this adds to the list.
    ///
    /// **A USE dependency in an atom is a constraint.** `dev-vcs/git[keyring]`
    /// removes every build that was not compiled with the flag, and if the
    /// binhost publishes none the atom is unsatisfiable and says so. That is
    /// the difference from [`prefer_use`](Self::prefer_use), which reorders the
    /// candidates and can never refuse: state a flag the install *must* have
    /// here, and a flag you would rather it had there.
    ///
    /// A blocker — an atom written `!` or `!!` — is refused. It says what must
    /// not be installed alongside a package rather than what to install, and
    /// this layer installs into a root it is building rather than removing from
    /// one.
    ///
    /// Resolution starts from what the root already has, so an atom the stage3
    /// already satisfies costs nothing and pulls nothing.
    pub fn install<I, S>(mut self, atoms: I) -> GentooBuilder
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.install.extend(atoms.into_iter().map(Into::into));
        self
    }

    /// Prefer builds carrying these USE flags, and builds without the ones
    /// written `-flag`.
    ///
    /// A preference, never a constraint. The archive publishes a version more
    /// than once — up to twenty-four times — and the builds differ in the flags
    /// they were compiled with; this reorders those candidates and removes
    /// none, so it provably cannot turn a resolvable request into an
    /// unresolvable one. Measured over four hundred package names, the count of
    /// unsatisfiable atoms is the same under every preference as under none.
    ///
    /// What a broad preference does cost is a larger closure, and a larger
    /// closure meets more of the archive's own conflicts: preferring `X`,
    /// `gtk`, `qt6` and `systemd` together doubles them. A narrow one costs
    /// nothing measurable.
    ///
    /// State a flag an install must have in the atom instead, where
    /// [`install`](Self::install) explains why.
    pub fn prefer_use<I, S>(mut self, flags: I) -> GentooBuilder
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.prefer_use.extend(flags.into_iter().map(Into::into));
        self
    }

    /// Stage the install as an increment over the Gentoo root at `base`,
    /// rather than into a root being bootstrapped.
    ///
    /// The base is never written to. [`Gentoo::stage_layer`] installs into an
    /// overlay upper over it, and a cage rooted on the merged view sees the
    /// base's own files and the increment's together.
    ///
    /// Resolution then describes that merged view rather than the upper alone,
    /// which is not a detail: an increment resolving against an empty upper
    /// would ask the archive for everything the base already has, and would
    /// fail on the packages the binhost does not publish at all.
    ///
    /// This is the only way to add packages to a root a caller already has,
    /// since [`provision::ensure`](super::ensure) reports a directory that
    /// exists as `Existing` and does not touch it.
    ///
    /// A [`Gentoo`] built with a base layer is used through `stage_layer`, and
    /// read through [`Gentoo::resolve_packages`] over the base, and never as a
    /// whole-root provisioner: a bootstrap through `ensure` and
    /// [`Gentoo::resolve`] each refuse it with [`GentooError::Config`], rather
    /// than lay a stage3 down and ignore the base.
    pub fn base_layer(mut self, base: impl AsRef<Path>) -> GentooBuilder {
        self.base_layer = Some(base.as_ref().to_path_buf());
        self
    }

    /// Install what this plan names, resolving nothing.
    ///
    /// A [`Plan`] carries the build id, path, size and MD5 of every package,
    /// what the index stated about each build, and the order they merge in. A
    /// run given one fetches no index and makes no choice, and holds each
    /// container to its entry. That is the reproducibility story for a root
    /// built from binaries: the binhost keeps a published version far longer
    /// than the five weeks the stage3 autobuilds tree keeps a build. A plan
    /// replays for as long as the archive carries what it names and the key
    /// that signs its Manifests is in force. Each Manifest is verified at the
    /// time of the install, so a plan stops replaying when that key lapses,
    /// 2028-07-01 for the subkey Gentoo signs with today.
    ///
    /// A plan is normally replayed over a newer root than the one it was
    /// resolved against, so it is held to the root it installs into. A package
    /// the root already has at the version the plan names is skipped, as a
    /// resolution would skip it. The rest are verified before anything is
    /// merged, and their own metadata is held to the root with the checks a
    /// resolution applies. A build whose slot the root or an earlier entry
    /// already holds, a blocker either side states against the other, or a
    /// dependency neither the root nor the plan answers refuses the run with
    /// [`GentooError::Resolve`] and merges nothing.
    ///
    /// # Errors
    ///
    /// [`build`](Self::build) refuses a plan the configuration cannot install,
    /// with [`GentooError::Config`]: one resolved for another architecture or
    /// another binhost, and one naming a package no index could have published.
    /// It also refuses the combinations that would silently drop half of what
    /// was asked for. [`install`](Self::install) and
    /// [`prefer_use`](Self::prefer_use) both describe a resolution, and a plan
    /// is one already.
    pub fn plan(mut self, plan: Plan) -> GentooBuilder {
        self.plan = Some(plan);
        self
    }

    /// Resolves within a named build directory instead of the one the pointer
    /// currently names — `20260810T204554Z`.
    ///
    /// What a caller records to provision the same root again later. It skips
    /// the enumeration entirely, so the digest document beside that build is
    /// what vouches for the tarball.
    ///
    /// The archive keeps about five weeks of builds and publishes no snapshot
    /// service, so a pin resolves against the archive for roughly a month.
    /// Past that the build id answers 404, which is a fact about Gentoo rather
    /// than about this layer. A provision keeps the digest document beside the
    /// tarball in the [`cache_dir`](Self::cache_dir), and a pin resolves from
    /// that copy once the archive has dropped the build.
    ///
    /// Either way it resolves only while the key that signed the document is
    /// in force. The copy is verified at every use as a fetched document is, at
    /// the current time, so a pin stops resolving when that key lapses:
    /// 2028-07-01 for the subkey Gentoo signs with today.
    pub fn build_id(mut self, build_id: impl Into<String>) -> GentooBuilder {
        self.build_id = Some(build_id.into());
        self
    }

    /// Provisions a resolution already in hand, performing none.
    ///
    /// A [`Stage3`] carries everything a provision needs, digest included, so a
    /// caller who has resolved once can provision several roots from that one
    /// answer without fetching the pointer again.
    ///
    /// It is the answer for one architecture, variant and build, and the
    /// builder has to agree with it. [`build`](Self::build) refuses one
    /// resolved for another architecture than the builder's, and one whose
    /// variant or build id is not the one the builder names, where it names
    /// one.
    pub fn stage3(mut self, stage3: Stage3) -> GentooBuilder {
        self.stage3 = Some(stage3);
        self
    }

    /// How old the pointer document may be before it is refused, or `None` to
    /// accept one of any age.
    ///
    /// Defaults to thirty days, about four of the weekly regeneration cycles.
    /// Gentoo publishes no `Valid-Until` and no signature expiration, so the
    /// timestamp inside the signed pointer is the only thing that says when the
    /// document stopped being current; without a bound on it, a mirror can
    /// replay a correctly signed but months-old pointer forever and pass every
    /// other check the crate makes.
    ///
    /// Clearing the bound gives that up, and is the right answer for a
    /// deliberately archived mirror where a stale pointer is the point. It also
    /// accepts a pointer that states no timestamp at all, which is otherwise
    /// refused: reading its absence as permission would let whoever serves the
    /// document disable the check by deleting a line.
    ///
    /// It does not relax the signature. Every document is verified at the
    /// current time, so the key that signed an archived pointer must still be
    /// in force when it is read.
    pub fn max_pointer_age(mut self, age: impl Into<Option<Duration>>) -> GentooBuilder {
        self.max_pointer_age = age.into();
        self
    }

    /// The archive to read, replacing the default `distfiles.gentoo.org`.
    ///
    /// The URL names the root the `releases/` tree sits under. Repeating this
    /// takes the last value; the backstops are
    /// [`mirror_fallback`](Self::mirror_fallback)'s and are unaffected.
    pub fn mirror(mut self, url: impl Into<String>) -> GentooBuilder {
        self.mirror = Some(url.into());
        self
    }

    /// Adds a backstop mirror, tried after the primary and after the backstops
    /// already added.
    ///
    /// The list is walked in order, advancing past a mirror that could not serve
    /// a document. A mirror that serves one that does not verify is fatal rather
    /// than a reason to try the next: what it served was answered for by the URL
    /// that was asked for, and the answer to a refused signature is never to ask
    /// somewhere else.
    pub fn mirror_fallback(mut self, url: impl Into<String>) -> GentooBuilder {
        self.fallbacks.push(url.into());
        self
    }

    /// Where downloads are kept across runs: the stage3 tarball, and the binary
    /// packages an install merges.
    ///
    /// A directory the caller owns and that survives the run. Without one the
    /// downloads land beside the tree being built and are removed with it,
    /// which costs a re-download on the next provision of the same build.
    ///
    /// The tarball is held under its file name, which names the variant and
    /// the build, and the digest document that vouches for it beside it, under
    /// the same name with `.DIGESTS` added; [`build_id`](Self::build_id) says
    /// what that is for. A binary package is held under the path the archive
    /// publishes it at, such as
    /// `releases/amd64/binpackages/23.0/x86-64/dev-vcs/git/git-2.54.0-5.gpkg.tar`,
    /// which names the architecture and the binhost as well. So one directory
    /// serves several architectures and binhosts without one serving another's
    /// build. Every entry is verified each time it is read, and one that does
    /// not verify is downloaded again.
    pub fn cache_dir(mut self, dir: impl AsRef<std::path::Path>) -> GentooBuilder {
        self.cache_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// The transport every fetch goes through, replacing the bundled HTTP
    /// client.
    ///
    /// The archive serves plain HTTP with no redirect to HTTPS, so the bundled
    /// client suffices; a caller wanting TLS, a proxy, or a private mirror
    /// protocol supplies their own.
    ///
    /// The transport is taken by value and kept for the provisioner's whole
    /// life; [`Fetch`] says why.
    pub fn fetcher(mut self, fetcher: impl Fetch + 'static) -> GentooBuilder {
        self.fetcher = Some(Box::new(fetcher));
        self
    }

    /// Builds the provisioner.
    ///
    /// # Errors
    ///
    /// Returns [`GentooError::Config`] for an architecture, a binhost or a build
    /// id a request line or a path cannot carry, for a mirror URL carrying
    /// whitespace or a control character, for an install list or a
    /// preference that does not parse, and for a [`plan`](Self::plan) or a
    /// [`stage3`](Self::stage3) the configuration contradicts: a plan given
    /// with an install list or a preference, or one the
    /// [`plan`](Self::plan) documentation says cannot be installed, and a
    /// stage3 resolved for another architecture, variant or build. Returns [`GentooError::Signature`] if the keyring the crate
    /// vendors does not parse — which is a defect in this crate rather than
    /// anything a caller did.
    pub fn build(self) -> Result<Gentoo, GentooError> {
        // Both become directory segments in every URL the layer fetches, so
        // both are checked before they can reach one. The build id is the one
        // worth naming: a pin skips the signed enumeration, so it is a caller's
        // string with nothing between it and a request line.
        coordinate::check(
            "the archive's architecture",
            &self.architecture,
            Nesting::Single,
        )
        .map_err(GentooError::config)?;
        if let Some(build_id) = &self.build_id {
            coordinate::check("the archive's build id", build_id, Nesting::Single)
                .map_err(GentooError::config)?;
        }
        if let Some(binhost) = &self.binhost {
            coordinate::check("the archive's binhost", binhost, Nesting::Single)
                .map_err(GentooError::config)?;
        }
        // The install list and the preferences are parsed here rather than
        // where they were set, so a misspelled atom is refused before anything
        // is fetched and the refusal names the whole configuration rather than
        // one call. It is also what makes an atom's USE dependency a real
        // constraint: it is part of the grammar the resolver matches with, so
        // parsing it is the only thing that has to happen for it to apply.
        let install = self
            .install
            .iter()
            .map(|text| atom::parse(text))
            .collect::<Result<Vec<_>, String>>()
            .map_err(GentooError::config)?;
        if let Some(blocked) = install.iter().find(|atom| atom.blocker().is_some()) {
            return Err(GentooError::config(format!(
                "the install list holds the blocker {blocked}; a blocker says what must not be \
                 installed alongside a package rather than what to install, and this layer \
                 installs into a root it is building rather than removing from one",
            )));
        }
        let prefer_use = self
            .prefer_use
            .iter()
            .map(|text| resolve::Preference::parse(text))
            .collect::<Result<Vec<_>, String>>()
            .map_err(GentooError::config)?;
        if let Some(plan) = &self.plan {
            // A plan describes a resolution that already happened, so a setting
            // shaping one is a contradiction rather than a refinement, and
            // letting either win in silence would install something the caller
            // did not describe. The Debian and Alpine layers refuse their pairs
            // the same way.
            if !install.is_empty() {
                return Err(GentooError::config(
                    "a plan already names every package to install, so install() has nothing \
                     to add; drop one of the two",
                ));
            }
            if !prefer_use.is_empty() {
                return Err(GentooError::config(
                    "a plan already names the build of every package, so prefer_use() has no \
                     candidates to rank; drop one of the two",
                ));
            }
            if let Some(reason) = plan.unusable() {
                return Err(GentooError::config(reason));
            }
            // A plan names the architecture and the binhost it was resolved
            // for, and the install wave composes a URL from the builder's
            // architecture and the plan's binhost. Left unchecked, a plan
            // resolved for one architecture and replayed through a builder for
            // another fetches `releases/<builder>/binpackages/23.0/<plan>/...`
            // and 404s against a mirror that was spelled correctly -- and where
            // the two happen to publish a tree of the same name, it does not
            // fail at all. Refusing the pair here is the diagnostic that names
            // what is actually wrong.
            if plan.architecture != self.architecture {
                return Err(GentooError::config(format!(
                    "the plan was resolved for the architecture {:?} and this builder provisions \
                     {:?}; build the plan's own architecture, or resolve a plan for this one",
                    plan.architecture, self.architecture,
                )));
            }
            if let Some(binhost) = &self.binhost
                && *binhost != plan.binhost
            {
                return Err(GentooError::config(format!(
                    "the plan names the binhost {:?} and this builder names {:?}; a plan installs \
                     the containers it resolved, so the two cannot differ",
                    plan.binhost, binhost,
                )));
            }
        }
        if let Some(stage3) = &self.stage3 {
            // A stage3 is a resolution already made, and a provision acts on
            // it rather than on the builder's coordinates, so a builder naming
            // others is a contradiction rather than a refinement. The tarball
            // is fetched from under the builder's architecture by the
            // stage3's path, so another's would be a 404 from a mirror that
            // was spelled correctly -- or, from a cache holding the other
            // architecture's tarball, a root silently built for it.
            let disagree = |what: &str, carried: &str, named: &str| {
                GentooError::config(format!(
                    "the stage3 was resolved for the {what} {carried:?} and this builder names \
                     {named:?}; resolve the stage3 with this builder, or name what it was \
                     resolved for",
                ))
            };
            if stage3.architecture != self.architecture {
                return Err(disagree(
                    "architecture",
                    &stage3.architecture,
                    &self.architecture,
                ));
            }
            if let Some(variant) = &self.variant
                && *variant != stage3.variant
            {
                return Err(disagree("variant", &stage3.variant, variant));
            }
            if let Some(build_id) = &self.build_id
                && *build_id != stage3.build_id
            {
                return Err(disagree("build id", &stage3.build_id, build_id));
            }
        }
        let keyring = Keyring::parse(EMBEDDED_KEYRING)
            .map_err(|err| GentooError::signature("the vendored Gentoo keyring", err))?
            .retaining(|fingerprint| RELEASE_CERTIFICATES.contains(&fingerprint));
        // The walk list is the primary followed by its backstops, composed
        // here so that neither method can undo the other.
        let mirrors = compose_mirrors(
            self.mirror.unwrap_or_else(|| DEFAULT_MIRROR.to_string()),
            self.fallbacks,
        )
        .map_err(GentooError::config)?;
        Ok(Gentoo {
            architecture: self.architecture,
            variant: self.variant,
            binhost: self.binhost,
            install,
            prefer_use,
            plan: self.plan,
            base_layer: self.base_layer,
            build_id: self.build_id,
            stage3: self.stage3,
            max_pointer_age: self.max_pointer_age,
            mirrors,
            cache_dir: self.cache_dir,
            keyring,
            fetcher: self
                .fetcher
                .unwrap_or_else(|| Box::new(HttpFetch::new()) as Box<dyn Fetch>),
        })
    }
}

/// Reads `bytes` as a gpkg container, for a fuzz target.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_container(bytes: &[u8]) {
    gpkg::exercise(bytes);
}

/// Reads `text` as a runtime dependency class of an index record or a
/// database entry, for a fuzz target: it may not panic, and a class it reads
/// names no more atoms than its text has bytes.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise_dependencies(text: &[u8]) {
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    if let Ok(class) = index::read_class(text) {
        let atoms: usize = class.iter().map(atom::Dependency::atoms).sum();
        assert!(atoms <= text.len(), "{atoms} atoms from {text:?}");
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use pgp::composed::SignedSecretKey;
    use pgp::types::KeyDetails as _;

    use super::*;
    use crate::ErrorChain;
    use crate::provision::digest::Algorithm;
    use crate::provision::fetch::fixture::{Canned, Unreachable};
    use crate::provision::openpgp::fixture;
    use crate::scratch::Scratch;

    /// A planned package weighing `size`, otherwise minimal.
    fn weighing(size: u64) -> PlannedPackage {
        let stanza = format!(
            "BUILD_ID: 1\nCPV: sys-libs/zlib-1.3.1\n\
             MD5: d41d8cd98f00b204e9800998ecf8427e\n\
             PATH: sys-libs/zlib/zlib-1.3.1-1.gpkg.tar\nSIZE: {size}\n"
        );
        let index = index::Index::parse(&format!("TIMESTAMP: 1\n\n{stanza}"));
        Plan::project("amd64", "amd64", None, index.records())
            .packages
            .pop()
            .expect("the fixture publishes one build")
    }

    #[test]
    fn a_planned_total_saturates_rather_than_overflowing() {
        // `SIZE` is a mirror's own number, read as a u64 and bounded by nothing
        // else. Two packages at the largest one overflow the sum, which panics
        // a debug build over a figure that only ever reaches a progress event.
        assert_eq!(planned_bytes(&[weighing(2), weighing(3)]), 5);
        assert_eq!(
            planned_bytes(&[weighing(u64::MAX), weighing(u64::MAX)]),
            u64::MAX,
        );
        assert_eq!(planned_bytes(&[]), 0);
    }

    /// The architecture every test below reads.
    const ARCH: &str = "amd64";

    /// The build the fixture pointer names.
    const BUILD: &str = "20260810T204554Z";

    /// A one-file tar archive, as the layer will extract it.
    fn tarball_bytes() -> Vec<u8> {
        tarball_marking(b"a provisioned root\n")
    }

    /// A one-file tar archive whose `etc/marker` holds `body`.
    fn tarball_marking(body: &[u8]) -> Vec<u8> {
        ferroday_cage_testkit::tar::Tar::new()
            .dir("etc/", 0o755)
            .file("etc/marker", 0o644, body)
            .finish()
    }

    /// The digest the fixture digest document records for the tarball.
    fn tarball_sha512() -> String {
        Algorithm::Sha512.hex_of(&tarball_bytes())
    }

    /// A pointer body naming two variants of one build, stamped `published`.
    fn pointer_body(published: Option<i64>) -> String {
        let stamp = match published {
            Some(epoch) => format!("# ts={epoch}\n"),
            None => String::new(),
        };
        format!(
            "# Latest as of some time\n{stamp}\
             {BUILD}/stage3-amd64-openrc-{BUILD}.tar.xz 495865168\n\
             {BUILD}/stage3-amd64-openrc-splitusr-{BUILD}.tar.xz 494479304\n",
        )
    }

    /// A digest document for a variant's tarball, recording the sidecar's
    /// SHA-512 first so a reader keying on the algorithm alone takes the wrong
    /// one.
    fn digests_body(variant: &str) -> String {
        format!(
            "# SHA512 HASH\n{sidecar}  stage3-{variant}-{BUILD}.tar.xz.CONTENTS.gz\n\
             # SHA512 HASH\n{tarball}  stage3-{variant}-{BUILD}.tar.xz\n\
             # BLAKE2B HASH\n{blake}  stage3-{variant}-{BUILD}.tar.xz\n",
            sidecar = "b".repeat(128),
            tarball = tarball_sha512(),
            blake = "c".repeat(128),
        )
    }

    /// The archive as the fixtures publish it, signed by `key`.
    fn archive(key: &SignedSecretKey, published: Option<i64>) -> Canned {
        let at = |suffix: &str| format!("{DEFAULT_MIRROR}/releases/{ARCH}/autobuilds/{suffix}");
        let mut served = HashMap::from([(
            at("latest-stage3.txt"),
            fixture::clearsign(key, &pointer_body(published)).into_bytes(),
        )]);
        for variant in ["amd64-openrc", "amd64-openrc-splitusr"] {
            served.insert(
                at(&format!("{BUILD}/stage3-{variant}-{BUILD}.tar.xz.DIGESTS")),
                fixture::clearsign(key, &digests_body(variant)).into_bytes(),
            );
            served.insert(
                at(&format!("{BUILD}/stage3-{variant}-{BUILD}.tar.xz")),
                tarball_bytes(),
            );
        }
        Canned::new(served)
    }

    /// A provisioner trusting `key` alone and reading `fetcher`.
    ///
    /// Built as the value rather than through the builder, because what the
    /// tests need is a keyring holding a key generated in the test, and the
    /// public surface deliberately offers no way to replace the vendored one.
    fn provisioner(key: &SignedSecretKey, fetcher: Box<dyn Fetch>) -> Gentoo {
        Gentoo {
            architecture: ARCH.to_string(),
            variant: Some("amd64-openrc".to_string()),
            binhost: None,
            install: Vec::new(),
            prefer_use: Vec::new(),
            plan: None,
            base_layer: None,
            build_id: None,
            stage3: None,
            max_pointer_age: Some(DEFAULT_MAX_POINTER_AGE),
            mirrors: vec![DEFAULT_MIRROR.to_string()],
            cache_dir: None,
            keyring: fixture::keyring(key),
            fetcher,
        }
    }

    /// A provisioner over a freshly stamped archive signed by a fresh key.
    fn current() -> (SignedSecretKey, Gentoo) {
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = crate::provision::now_epoch().expect("the clock is after the epoch");
        let gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
        (key, gentoo)
    }

    /// The provisioner every test below reads the keyring through.
    fn gentoo() -> Gentoo {
        Gentoo::builder("amd64")
            .build()
            .expect("amd64 is an ordinary architecture and the keyring is vendored")
    }

    #[test]
    fn the_vendored_keyring_parses_whole() {
        // `Keyring::parse` passes over a certificate irongall cannot read, so
        // the count is what asserts every certificate Gentoo publishes is one
        // irongall reads. It is also the shape of the published set: a refresh
        // that changes it is a change worth seeing in a diff.
        assert_eq!(bundle().horizon().len(), 11);
    }

    /// The vendored keyring whole, before the layer keeps its release
    /// certificates.
    fn bundle() -> Keyring {
        Keyring::parse(EMBEDDED_KEYRING).expect("the vendored keyring parses")
    }

    #[test]
    fn only_the_release_certificates_vouch_for_what_the_layer_reads() {
        // Every release certificate is in the bundle, and they are what a
        // provisioner trusts: no other is reported, and none other verifies.
        let mut trusted: Vec<String> = gentoo()
            .keyring_horizon()
            .into_iter()
            .map(|held| held.fingerprint)
            .collect();
        trusted.sort();
        let mut release = RELEASE_CERTIFICATES.map(str::to_string).to_vec();
        release.sort();
        assert_eq!(trusted, release);

        // The one certificate besides them that could sign is GLSAMaker's,
        // whose subkey signs security advisories. A refresh of the bundle that
        // adds another fails here, which is the moment to ask whether Gentoo's
        // release package installs it.
        let others: Vec<String> = bundle()
            .horizon()
            .into_iter()
            .filter(|held| held.signs && !RELEASE_CERTIFICATES.contains(&held.fingerprint.as_str()))
            .map(|held| held.fingerprint)
            .collect();
        assert_eq!(others, ["BA9A03F6BE9C0CA405C17BFE079BA8929AF1275A"]);

        // A certificate left out vouches for nothing, as one never held does.
        let release = fixture::signing_key("releng <releng@test.invalid>");
        let advisories = fixture::signing_key("advisories <glsa@test.invalid>");
        let keyring = fixture::keyring_of([release.to_public_key(), advisories.to_public_key()]);
        let kept = keyring
            .verify(fixture::clearsign(&release, "kept\n").as_bytes(), true)
            .expect("the kept certificate verifies")
            .certificate;
        let keyring = keyring.retaining(|fingerprint| fingerprint == kept);
        keyring
            .verify(fixture::clearsign(&release, "kept\n").as_bytes(), true)
            .expect("the kept certificate still verifies");
        assert!(
            keyring
                .verify(
                    fixture::clearsign(&advisories, "left out\n").as_bytes(),
                    true
                )
                .is_err(),
            "a certificate left out verified",
        );
    }

    #[test]
    fn the_horizon_names_each_certificate_and_its_expiry() {
        // The releng certificate is the one this layer actually meets: it signs
        // the pointer and the digest documents, through a signing subkey. Both
        // it and that subkey run to 2028-07-01.
        let horizon = gentoo().keyring_horizon();
        let releng = horizon
            .iter()
            .find(|held| held.fingerprint == "13EBBDBEDE7A12775DFDB1BABB572E0E2D182910")
            .expect("the Automated Weekly Release Key is in the vendored keyring");
        assert_eq!(releng.expires, Expiry::At(1_846_022_400), "2028-07-01");
        assert!(releng.signs);
        assert_eq!(
            releng.user_id.as_deref(),
            Some(
                "Gentoo Linux Release Engineering (Automated Weekly Release Key) <releng@gentoo.org>"
            ),
        );

        // Every certificate a date can be read from is bounded: Gentoo
        // publishes no perpetual key, and one appearing would be worth noticing
        // rather than passing over. The one a date cannot be read from is the
        // 2004 DSA release key, whose self-signatures this crate cannot verify,
        // so neither its expiry nor its user id is established.
        assert!(
            horizon.iter().all(|held| held.expires != Expiry::Never),
            "Gentoo publishes no perpetual key",
        );
        let unread: Vec<&CertificateHorizon> = horizon
            .iter()
            .filter(|held| held.expires == Expiry::Unknown)
            .collect();
        assert_eq!(
            unread.len(),
            1,
            "every other Gentoo certificate carries an expiry"
        );
        assert_eq!(
            unread[0].fingerprint,
            "D99EAC7379A850BCE47DA5F29E6438C817072058"
        );
        assert_eq!(
            (unread[0].user_id.as_deref(), unread[0].signs),
            (None, false)
        );
    }

    #[test]
    fn a_certificate_that_can_vouch_for_nothing_says_so() {
        // Seven of the bundle's eleven certificates can sign nothing. The 2004
        // release signing key is DSA-1024, which the public-key floor refuses.
        // The other six are certify-only primaries with no signing subkey: the
        // authority keys, and the two infrastructure keys whose only subkeys
        // encrypt. Each of the six reports an expiry like every other
        // certificate's, so without this flag it is indistinguishable from a
        // working anchor. Of the release certificates the layer trusts, the
        // DSA key is the one.
        let trusted: Vec<String> = gentoo()
            .keyring_horizon()
            .into_iter()
            .filter(|held| !held.signs)
            .map(|held| held.fingerprint)
            .collect();
        assert_eq!(trusted, ["D99EAC7379A850BCE47DA5F29E6438C817072058"]);
        let horizon = bundle().horizon();
        let unusable: Vec<&str> = horizon
            .iter()
            .filter(|held| !held.signs)
            .map(|held| held.fingerprint.as_str())
            .collect();
        assert_eq!(
            unusable,
            [
                "D99EAC7379A850BCE47DA5F29E6438C817072058", // Release Signing Key, DSA
                "ABD00913019D6354BA1D9A132839FE0D796198B1", // Authority Key L1
                "2C13823B8237310FA213034930D132FF0FF50EEB", // Authority Key L2, Developers
                "18F703D702B1B9591373148C55D3238EC050396E", // Authority Key L2, Services
                "ABA5E4E7F4E407ABE9CA7EC7422C9066E21F705A", // Authority Key L2, Infrastructure
                "A4C2DA3DB804FE238938F9A3F8F17B35278B92DD", // Infra petrel
                "404024B21B2B39E9868A6E77AD990531CBE7DB75", // Infra finch
            ],
        );
    }

    #[test]
    fn the_certificates_do_not_share_one_expiry() {
        // The finding the per-certificate report exists for, read over the
        // whole bundle. Two certificates lapse about twenty months before the
        // rest, and the archive signs with neither, so a single earliest-expiry
        // number over a set holding them would report it as nearly stale while
        // the key that matters is good for years. The release certificates
        // share one date today, and nothing makes them keep doing so.
        let horizon = bundle().horizon();
        let mut dates: Vec<i64> = horizon
            .iter()
            .filter_map(|held| held.expires.epoch())
            .collect();
        dates.sort_unstable();
        dates.dedup();
        assert_eq!(
            dates,
            [
                1_795_718_963, // 2026-11-26, Gentoo Infra (finch)
                1_795_719_147, // 2026-11-26, Gentoo Infra (petrel)
                1_814_427_500, // 2027-07-01, GLSAMaker
                1_846_022_400, // 2028-07-01, the remaining seven
            ],
        );
    }

    #[test]
    fn a_user_id_comes_from_a_certification_the_key_actually_made() {
        // A certificate reports one user id, always the same one, and it is one
        // the certificate itself certified -- an unverified packet must not be
        // able to relabel a key in a report a caller reads. Gentoo's ebuild
        // repository key carries two user ids, flags neither primary, and last
        // certified both in the same second, so it is the case where a rule that
        // did not decide the tie would report differently between runs.
        let ebuild = |horizon: Vec<CertificateHorizon>| {
            horizon
                .into_iter()
                .find(|held| held.fingerprint == "DCD05B71EAB94199527F44ACDB6B8C1F96D8BF6D")
                .expect("the ebuild repository signing key is in the vendored keyring")
                .user_id
        };
        let reported = ebuild(gentoo().keyring_horizon());
        assert!(
            [
                "Gentoo ebuild repository signing key (Automated Signing Key) \
                 <infrastructure@gentoo.org>",
                "Gentoo Portage Snapshot Signing Key (Automated Signing Key)",
            ]
            .contains(&reported.as_deref().expect("a UTF-8 user id")),
            "an unexpected user id: {reported:?}",
        );
        assert_eq!(reported, ebuild(gentoo().keyring_horizon()));
    }

    #[test]
    fn an_architecture_a_url_cannot_carry_is_refused_before_anything_is_fetched() {
        // The architecture becomes a directory in every URL the layer fetches,
        // so a traversal in it is refused at the boundary rather than resolved
        // against the archive root.
        for architecture in ["../etc", "/etc", "amd64/x32", "", "amd 64"] {
            let err = Gentoo::builder(architecture)
                .build()
                .expect_err("the architecture is refused");
            assert!(
                matches!(err, GentooError::Config { .. }),
                "{architecture:?}: {err}",
            );
        }
        Gentoo::builder("arm64")
            .build()
            .expect("an ordinary architecture is accepted");
    }

    #[test]
    fn a_resolution_reads_the_digest_the_document_records_for_the_tarball() {
        // The whole read half, end to end over signed documents: the pointer
        // names the build, the digest document beside it names the SHA-512, and
        // the certificate that vouched for the second is reported so a caller
        // knows what the chain rests on.
        let (key, mut gentoo) = current();
        let stage3 = gentoo.resolve().expect("the archive resolves");
        assert_eq!(stage3.variant(), "amd64-openrc");
        assert_eq!(stage3.build_id(), BUILD);
        assert_eq!(
            stage3.path(),
            format!("{BUILD}/stage3-amd64-openrc-{BUILD}.tar.xz"),
        );
        // The size comes from the enumeration, so it is the exact length the
        // archive published rather than a ceiling.
        assert_eq!(stage3.size(), 495_865_168);
        // The sidecar's digest sits first in the document, so a reader keying
        // on the algorithm alone would have taken it.
        assert_eq!(stage3.sha512().algorithm(), Algorithm::Sha512);
        assert_eq!(stage3.sha512().hex(), tarball_sha512());
        assert_eq!(
            stage3.certificate(),
            format!("{:X}", key.to_public_key().fingerprint()),
            "the certificate that vouched for the digests",
        );
    }

    #[test]
    fn the_enumeration_is_what_the_architecture_publishes() {
        let (_key, mut gentoo) = current();
        let variants = gentoo.variants().expect("the pointer verifies");
        assert_eq!(
            variants.names().collect::<Vec<_>>(),
            ["amd64-openrc", "amd64-openrc-splitusr"],
        );
        assert!(variants.contains("amd64-openrc-splitusr"));
        assert!(!variants.contains("amd64"), "no prefix match");
        assert_eq!(variants.build_id("amd64-openrc"), Some(BUILD));
        assert_eq!(variants.size("amd64-openrc"), Some(495_865_168));
        assert!(variants.published().is_some());
    }

    #[test]
    fn a_variant_the_architecture_does_not_publish_is_refused_with_the_ones_it_does() {
        // Refused against the signed list before anything is fetched, rather
        // than as a 404 on a URL composed from a name Gentoo never published.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = crate::provision::now_epoch().expect("the clock is after the epoch");
        let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
        gentoo.variant = Some("amd64-hardened-openrc".to_string());
        let err = gentoo.resolve().expect_err("the variant is not published");
        let message = err.to_string();
        assert!(matches!(err, GentooError::Config { .. }), "{message}");
        assert!(message.contains("amd64-hardened-openrc"), "{message}");
        assert!(message.contains("amd64-openrc-splitusr"), "{message}");
    }

    #[test]
    fn a_pointer_older_than_the_bound_is_refused() {
        // The rollback the bound exists to close: the document is correctly
        // signed by a key the keyring holds, the digests match, and every other
        // check passes. Only its own regeneration timestamp says it stopped
        // being current.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = crate::provision::now_epoch().expect("the clock is after the epoch");
        let ancient = now - 400 * 24 * 60 * 60;
        let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(ancient))));
        let err = gentoo.resolve().expect_err("the pointer is stale");
        assert!(
            matches!(err, GentooError::Stale { published: Some(at), .. } if at == ancient),
            "{err}",
        );

        // Clearing the bound is what a deliberately archived mirror needs, and
        // it is the only thing that accepts the same document.
        let mut archived = provisioner(&key, Box::new(archive(&key, Some(ancient))));
        archived.max_pointer_age = None;
        archived.resolve().expect("an archived mirror is accepted");
    }

    #[test]
    fn a_pointer_stating_no_timestamp_is_refused_rather_than_waved_through() {
        // Absence is not permission: the timestamp is the only bound the layer
        // has, so reading a missing line as "no limit" would let whoever serves
        // the document disable the check by deleting it.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let mut gentoo = provisioner(&key, Box::new(archive(&key, None)));
        let err = gentoo.resolve().expect_err("an undated pointer is refused");
        assert!(
            matches!(
                err,
                GentooError::Stale {
                    published: None,
                    age: None,
                    ..
                },
            ),
            "{err}",
        );

        // A caller who has cleared the bound has said they do not care, and an
        // undated document is then no worse than an old one.
        let mut archived = provisioner(&key, Box::new(archive(&key, None)));
        archived.max_pointer_age = None;
        archived.resolve().expect("the bound is cleared");
    }

    #[test]
    fn a_document_signed_by_a_key_outside_the_keyring_is_refused() {
        // The keyring is the whole trust anchor, so a perfectly formed archive
        // signed by anyone else verifies nothing -- and the refusal is a
        // signature failure rather than a document one, since the bytes never
        // became a document at all.
        let trusted = fixture::signing_key("releng <releng@test.invalid>");
        let forger = fixture::signing_key("forger <forger@test.invalid>");
        let now = crate::provision::now_epoch().expect("the clock is after the epoch");
        let mut gentoo = provisioner(&trusted, Box::new(archive(&forger, Some(now))));
        let err = gentoo
            .resolve()
            .expect_err("a foreign signature verifies nothing");
        assert!(matches!(err, GentooError::Signature { .. }), "{err}");
    }

    #[test]
    fn an_unsigned_pointer_is_refused() {
        // Gentoo publishes no unsigned path and this layer offers none: a body
        // with no cleartext signature is not a document, however plausible its
        // contents.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = crate::provision::now_epoch().expect("the clock is after the epoch");
        let at = |suffix: &str| format!("{DEFAULT_MIRROR}/releases/{ARCH}/autobuilds/{suffix}");
        let bare = Canned::new(HashMap::from([(
            at("latest-stage3.txt"),
            pointer_body(Some(now)).into_bytes(),
        )]));
        let mut gentoo = provisioner(&key, Box::new(bare));
        let err = gentoo
            .resolve()
            .expect_err("an unsigned pointer is refused");
        assert!(matches!(err, GentooError::Signature { .. }), "{err}");
    }

    #[test]
    fn a_pinned_build_id_skips_the_enumeration_and_is_checked_on_its_way_to_a_url() {
        // A pin is the caller saying which build they want, so the pointer --
        // which only ever names the current one -- is not consulted. That makes
        // the build id a caller's string with nothing between it and a request
        // line, which is why it passes the coordinate check.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let mut pinned = provisioner(&key, Box::new(archive(&key, Some(0))));
        pinned.build_id = Some(BUILD.to_string());
        let stage3 = pinned
            .resolve()
            .expect("a pin resolves without reading the pointer");
        assert_eq!(stage3.build_id(), BUILD);
        assert_eq!(stage3.sha512().hex(), tarball_sha512());
        // Nothing declared a size, so the fetch falls back to the fixed ceiling.
        assert_eq!(stage3.size(), MAX_STAGE3_BYTES);

        for hostile in ["../../etc", "/etc", "a/b", "", "a b"] {
            let err = Gentoo::builder(ARCH)
                .build_id(hostile)
                .build()
                .expect_err("the build id is refused");
            assert!(matches!(err, GentooError::Config { .. }), "{hostile:?}");
        }
    }

    #[test]
    fn a_pinned_build_resolves_from_the_digest_document_a_provision_kept() {
        // The archive keeps a build for about five weeks. A provision keeps the
        // build's digest document beside its tarball, so a pin resolves from
        // the cache once the archive has dropped the build.
        let scratch = Scratch::for_test("gentoo", "kept-digests");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let cache = scratch.join("cache");
        let mut first = provisioner(&key, Box::new(archive(&key, Some(0))));
        first.build_id = Some(BUILD.to_string());
        first.cache_dir = Some(cache.clone());
        crate::provision::ensure(scratch.join("first"), &mut first).expect("the pin provisions");
        let kept = cache.join(format!("stage3-amd64-openrc-{BUILD}.tar.xz.DIGESTS"));
        assert!(
            kept.is_file(),
            "the digest document is kept beside the tarball"
        );

        // The archive no longer has the build, and the pin still provisions.
        let mut later = provisioner(&key, Box::new(Unreachable::default()));
        later.build_id = Some(BUILD.to_string());
        later.cache_dir = Some(cache.clone());
        assert_eq!(
            later
                .resolve()
                .expect("the pin resolves from the cache")
                .sha512()
                .hex(),
            tarball_sha512(),
        );
        crate::provision::ensure(scratch.join("later"), &mut later)
            .expect("the pin provisions from the cache");
        assert_eq!(
            std::fs::read_to_string(scratch.join("later/etc/marker")).expect("extracted"),
            "a provisioned root\n",
        );

        // The copy is verified at every use, as a fetched document is. One
        // that no longer verifies resolves nothing, and its refusal is what
        // the caller is told rather than the archive's 404.
        let mut forged = std::fs::read_to_string(&kept).expect("the copy reads");
        forged = forged.replace(&tarball_sha512(), &"d".repeat(128));
        std::fs::write(&kept, forged).expect("the copy is altered");
        let mut refused = provisioner(&key, Box::new(Unreachable::default()));
        refused.build_id = Some(BUILD.to_string());
        refused.cache_dir = Some(cache.clone());
        let err = refused
            .resolve()
            .expect_err("a copy that does not verify resolves nothing");
        assert!(matches!(err, GentooError::Signature { .. }), "{err:?}");
        assert!(err.to_string().contains(".DIGESTS"), "{err}");

        // Where the archive still serves the document, it replaces the copy.
        let mut current = provisioner(&key, Box::new(archive(&key, Some(0))));
        current.build_id = Some(BUILD.to_string());
        current.cache_dir = Some(cache.clone());
        crate::provision::ensure(scratch.join("current"), &mut current)
            .expect("the archive's document replaces the copy");
        assert!(
            std::fs::read_to_string(&kept)
                .expect("the copy reads")
                .contains(&tarball_sha512()),
        );
    }

    #[test]
    fn a_resolution_already_in_hand_is_not_performed_again() {
        // What lets a caller provision several roots from one answer. The
        // transport refuses everything, so a resolve that reached it would fail.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let (_, mut resolved) = current();
        let stage3 = resolved.resolve().expect("the archive resolves");
        let mut carried = provisioner(&key, Box::new(Unreachable::default()));
        carried.stage3 = Some(stage3.clone());
        assert_eq!(carried.resolve().expect("the answer is carried"), stage3);
    }

    #[test]
    fn a_stage3_carried_into_a_builder_for_other_coordinates_is_refused_at_build() {
        // A carried resolution names the build it acts on, and the tarball is
        // fetched from under the builder's architecture by its path. A builder
        // for another architecture would fetch from a tree that does not hold
        // it, or take another architecture's tarball from a shared cache.
        let (_, mut resolved) = current();
        let stage3 = resolved.resolve().expect("the archive resolves");
        Gentoo::builder(ARCH)
            .stage3(stage3.clone())
            .build()
            .expect("a builder naming nothing else agrees");
        Gentoo::builder(ARCH)
            .variant(stage3.variant())
            .build_id(stage3.build_id())
            .stage3(stage3.clone())
            .build()
            .expect("a builder naming what it was resolved for agrees");
        for (builder, what) in [
            (Gentoo::builder("arm64"), "the architecture \"amd64\""),
            (
                Gentoo::builder(ARCH).variant("amd64-systemd"),
                "the variant \"amd64-openrc\"",
            ),
            (
                Gentoo::builder(ARCH).build_id("20990101T000000Z"),
                "the build id",
            ),
        ] {
            let err = builder
                .stage3(stage3.clone())
                .build()
                .expect_err("the builder contradicts the stage3");
            assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
            assert!(
                err.to_string().contains(&format!("resolved for {what}")),
                "{err}"
            );
        }
    }

    #[test]
    fn a_mirror_that_cannot_serve_is_walked_past_and_one_that_serves_a_forgery_is_not() {
        // The distinction the shared failover predicate draws. An unreachable
        // mirror is a reason to ask the next; one that answered with something
        // that does not verify is not, since what it served was answered for by
        // the URL that was asked for.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = crate::provision::now_epoch().expect("the clock is after the epoch");
        let mut walked = provisioner(&key, Box::new(archive(&key, Some(now))));
        walked.mirrors = vec![
            "http://unreachable.invalid".to_string(),
            DEFAULT_MIRROR.to_string(),
        ];
        walked
            .resolve()
            .expect("the walk advances past a mirror that served nothing");

        // Every mirror unreachable reports the transport failure rather than a
        // signature one, so a caller can tell an outage from an attack.
        let mut lost = provisioner(&key, Box::new(Unreachable::default()));
        assert!(matches!(
            lost.resolve().expect_err("no mirror answered"),
            GentooError::Fetch(_),
        ));
    }

    #[test]
    fn the_primary_leads_the_walk_whichever_order_the_two_methods_are_called_in() {
        // The two are separate settings composed at build time, as they are on
        // the other two builders, so a caller who names a backstop before the
        // mirror it backs still has both.
        let walked = |gentoo: Gentoo| gentoo.mirrors;
        let built = |builder: GentooBuilder| walked(builder.build().expect("the builder is sound"));

        assert_eq!(
            built(
                Gentoo::builder(ARCH)
                    .mirror_fallback("http://b.invalid")
                    .mirror("http://a.invalid"),
            ),
            ["http://a.invalid", "http://b.invalid"],
        );
        assert_eq!(
            built(
                Gentoo::builder(ARCH)
                    .mirror("http://a.invalid")
                    .mirror_fallback("http://b.invalid"),
            ),
            ["http://a.invalid", "http://b.invalid"],
        );

        // A backstop alone backs the default mirror rather than replacing it,
        // and repeating the primary takes the last value.
        assert_eq!(
            built(Gentoo::builder(ARCH).mirror_fallback("http://b.invalid")),
            [DEFAULT_MIRROR, "http://b.invalid"],
        );
        assert_eq!(
            built(
                Gentoo::builder(ARCH)
                    .mirror("http://a.invalid")
                    .mirror("http://c.invalid"),
            ),
            ["http://c.invalid"],
        );
        assert_eq!(built(Gentoo::builder(ARCH)), [DEFAULT_MIRROR]);
    }

    #[test]
    fn a_resolution_without_a_variant_says_what_to_name() {
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = crate::provision::now_epoch().expect("the clock is after the epoch");
        let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
        gentoo.variant = None;
        let err = gentoo.resolve().expect_err("no variant was named");
        assert!(err.to_string().contains("Gentoo::variants"), "{err}");
    }

    /// The binhost sub-architecture every index test below reads.
    const BINHOST: &str = "x86-64";

    /// A two-record index document, enough to be a package set.
    fn index_body() -> String {
        format!(
            "TIMESTAMP: 1787145736\nCHOST: x86_64-pc-linux-gnu\nPACKAGES: 1\n\n\
             BUILD_ID: 1\nCPV: sys-libs/zlib-1.3.1-r1\n\
             MD5: 3a61f698748c7323c87081584f383b3c\n\
             PATH: sys-libs/zlib/zlib-1.3.1-r1-1.gpkg.tar\nSIZE: 204800\n\
             SLOT: 0/1\nUSE: amd64 minizip\nREPO: gentoo\n\n\
             BUILD_ID: 1\nCPV: dev-vcs/git-2.54.0\n\
             MD5: 6a539af72c5577fdce267834d3dfd2f1\n\
             PATH: dev-vcs/git/git-2.54.0-1.gpkg.tar\nSIZE: 8192000\n\
             RDEPEND: >={arch}/zlib-1.3\nUSE: amd64 curl\nREPO: gentoo\n",
            arch = "sys-libs",
        )
    }

    /// `body` as a gzip member, which is how the archive publishes the index.
    fn gzipped(body: &str) -> Vec<u8> {
        ferroday_cage_testkit::compress::gzip(body.as_bytes())
    }

    /// The mirror-relative URL of `name` in the binhost this test reads.
    fn binhost_url(name: &str) -> String {
        format!(
            "{DEFAULT_MIRROR}/{}/{name}",
            index::directory(ARCH, BINHOST),
        )
    }

    /// A provisioner reading a binhost served by `fetcher`.
    fn binhost_provisioner(fetcher: Box<dyn Fetch>) -> Gentoo {
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let mut gentoo = provisioner(&key, fetcher);
        gentoo.binhost = Some(BINHOST.to_string());
        gentoo
    }

    #[test]
    fn the_index_is_read_from_the_compressed_copy_where_one_is_served() {
        // A tenth of the bytes for identical content, and the decoder is
        // selected by magic rather than by the name -- so the plain copy being
        // present too changes nothing about which is read.
        let served = HashMap::from([
            (binhost_url("Packages.gz"), gzipped(&index_body())),
            (binhost_url("Packages"), index_body().into_bytes()),
        ]);
        let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
        let catalogue = gentoo.packages().expect("the index is served");
        assert_eq!(catalogue.len(), 2);
        assert_eq!(catalogue.builds(), 2);
        assert!(catalogue.contains("dev-vcs/git"));
        assert_eq!(
            catalogue.versions("sys-libs/zlib").collect::<Vec<_>>(),
            ["1.3.1-r1"],
        );
        assert_eq!(catalogue.generated(), Some(1_787_145_736));
        assert_eq!(catalogue.chost(), Some("x86_64-pc-linux-gnu"));
    }

    #[test]
    fn a_mirror_serving_only_the_plain_copy_is_read_from_it() {
        let served = HashMap::from([(binhost_url("Packages"), index_body().into_bytes())]);
        let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
        assert_eq!(gentoo.packages().expect("the plain copy answers").len(), 2);
    }

    #[test]
    fn an_index_cut_short_is_refused_against_its_own_count() {
        // A truncated plain-text index parses perfectly and resolves against a
        // silently smaller archive, and its own PACKAGES field is the only
        // thing that would notice. Not a security property -- a mirror
        // composing the stanzas composes the count too -- but the shape a
        // half-written mirror actually has.
        let body = index_body();
        let short = body
            .split_once("BUILD_ID: 1\nCPV: dev-vcs/git")
            .expect("the fixture holds two records")
            .0
            .replace("PACKAGES: 1", "PACKAGES: 2");
        let served = HashMap::from([(binhost_url("Packages.gz"), gzipped(&short))]);
        let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
        let err = gentoo.packages().expect_err("a short index is refused");
        assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
        assert!(err.to_string().contains("holds 2 packages"), "{err}");

        // An index that holds more than it declares is not short, so it is not
        // this check's business. The fixture is one: its preamble says one
        // package and it carries two, which is the shape the live archive has
        // whenever a record is added between the count being written and the
        // stanzas being emitted.
        let served = HashMap::from([(binhost_url("Packages.gz"), gzipped(&body))]);
        let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
        assert_eq!(gentoo.packages().expect("a long index reads").len(), 2);
    }

    #[test]
    fn an_index_past_the_ceiling_is_refused_rather_than_cut_at_it() {
        // Cut at the ceiling, an index parses perfectly as a smaller archive,
        // and this one states no count of its own to notice with: the count is
        // optional, and the mirror's to write. Both forms are held to it, the
        // compressed one after it inflates.
        let body = index_body().replace("PACKAGES: 1\n", "");
        let ceiling = body.len() as u64;
        for served in [body.as_bytes().to_vec(), gzipped(&body)] {
            let url = binhost_url("Packages");
            let read = read_index_body(&url, served.clone(), ceiling)
                .expect("an index of exactly the ceiling reads");
            assert_eq!(read.records().len(), 2);
            let err = read_index_body(&url, served, ceiling - 1)
                .expect_err("an index past the ceiling is refused");
            assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
            assert!(err.to_string().contains("holds more than"), "{err}");
        }
    }

    #[test]
    fn an_index_in_a_compression_the_archive_never_publishes_is_refused_unread() {
        // gzip and plain text are what the archive serves this document as. A
        // body in another format is refused on its magic, before its decoder
        // runs, so the decoders the index never needs are never handed one a
        // mirror composed.
        let xz = [&[0xFD, b'7', b'z', b'X', b'Z', 0x00][..], b"not a stream"].concat();
        let zstd = [&[0x28, 0xB5, 0x2F, 0xFD][..], b"not a frame"].concat();
        let skippable = [&[0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0][..], b"x"].concat();
        for (body, codec) in [(xz, "xz"), (zstd, "zstd"), (skippable, "zstd")] {
            let err = read_index_body(&binhost_url("Packages.gz"), body, MAX_INDEX_BYTES)
                .expect_err("the compression is refused");
            assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
            assert!(
                err.to_string()
                    .contains(&format!("is compressed with {codec}")),
                "{err}",
            );
        }
    }

    #[test]
    fn an_index_naming_nothing_this_layer_can_act_on_is_refused() {
        // A preamble and nothing else is a document that arrived and is not an
        // index. It is refused as one rather than reported as an empty archive,
        // which a caller would read as "this binhost publishes nothing".
        let served = HashMap::from([(
            binhost_url("Packages.gz"),
            gzipped("TIMESTAMP: 1787145736\n"),
        )]);
        let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
        let err = gentoo.packages().expect_err("an empty index is refused");
        assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
        // The refusal names the mirror that answered, which is the whole point
        // of carrying the URL through the walk.
        assert!(err.to_string().contains(DEFAULT_MIRROR), "{err}");
    }

    #[test]
    fn a_binhost_that_was_never_named_is_a_configuration_failure() {
        // Not a fetch failure: there is no URL to have failed. The refusal says
        // what to call and gives a sub-architecture to call it with, since
        // nothing signed enumerates them.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let mut gentoo = provisioner(&key, Box::new(Canned::new(HashMap::new())));
        let err = gentoo.packages().expect_err("no binhost was named");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("binhost"), "{err}");
    }

    #[test]
    fn a_plan_resolved_for_other_coordinates_is_refused_before_anything_is_fetched() {
        // The install wave composes the *builder's* architecture with the
        // *plan's* binhost, so a mismatch that reached the wave would fetch
        // `releases/<builder>/binpackages/23.0/<plan>/...` and 404 against a
        // mirror that was spelled correctly -- and where the two publish a tree
        // of the same name it would not fail at all. The refusal says which
        // pair disagrees, which is what a 404 cannot.
        let plan = Plan::parse_document(
            "Format: ferroday-cage-gentoo-plan 2\nArchitecture: arm64\nBinhost: arm64\n",
        )
        .expect("a fixture plan");

        let err = Gentoo::builder("amd64")
            .plan(plan.clone())
            .build()
            .expect_err("a plan for another architecture is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("arm64"), "{err}");

        // The same for a binhost the builder named and the plan does not agree
        // with; a builder that names none takes the plan's, which is what it
        // resolved against.
        let err = Gentoo::builder("arm64")
            .binhost("x86-64")
            .plan(plan.clone())
            .build()
            .expect_err("a plan for another binhost is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("binhost"), "{err}");

        Gentoo::builder("arm64")
            .plan(plan.clone())
            .build()
            .expect("a plan whose architecture is the builder's builds");
        Gentoo::builder("arm64")
            .binhost("arm64")
            .plan(plan)
            .build()
            .expect("a plan that agrees with the builder on both builds");
    }

    #[test]
    fn a_plan_beside_a_setting_that_shapes_a_resolution_is_refused() {
        // A plan is a resolution that already happened, so an install list or
        // a preference beside one describes a resolution that will not happen.
        // Letting the plan win in silence would drop what the caller asked for.
        let plan = Plan::parse_document(
            "Format: ferroday-cage-gentoo-plan 2\nArchitecture: amd64\nBinhost: x86-64\n",
        )
        .expect("a fixture plan");

        let err = Gentoo::builder(ARCH)
            .install(["dev-vcs/git"])
            .plan(plan.clone())
            .build()
            .expect_err("an install list beside a plan is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("install()"), "{err}");

        let err = Gentoo::builder(ARCH)
            .prefer_use(["keyring"])
            .plan(plan.clone())
            .build()
            .expect_err("a preference beside a plan is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("prefer_use()"), "{err}");

        // An empty list shapes nothing, so it contradicts nothing.
        Gentoo::builder(ARCH)
            .install(Vec::<String>::new())
            .prefer_use(Vec::<String>::new())
            .plan(plan)
            .build()
            .expect("empty settings beside a plan build");
    }

    #[test]
    fn a_mirror_that_serves_no_index_at_all_reports_the_fetch_failure() {
        let mut gentoo = binhost_provisioner(Box::new(Canned::new(HashMap::new())));
        let err = gentoo.packages().expect_err("nothing is served");
        assert!(matches!(err, GentooError::Fetch(_)), "{err:?}");
    }

    #[test]
    fn a_bootstrap_publishes_the_verified_tarball_into_a_root() {
        // The whole write half, driven exactly as every other provisioner is:
        // `ensure` supplies the staging directory and publishes it atomically,
        // and this layer fills it.
        let scratch = Scratch::for_test("gentoo", "bootstrap");
        let (_key, mut gentoo) = current();
        gentoo.cache_dir = Some(scratch.join("cache"));
        let root = scratch.join("root");
        assert_eq!(
            crate::provision::ensure(&root, &mut gentoo).expect("the root is provisioned"),
            crate::provision::Provisioned::Created,
        );
        assert_eq!(
            std::fs::read_to_string(root.join("etc/marker")).expect("the archive was extracted"),
            "a provisioned root\n",
        );
        // The download stays in the caller's cache, which is what it is for.
        assert!(
            scratch
                .join("cache")
                .join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"))
                .is_file(),
        );
    }

    #[test]
    fn a_bootstrap_resolves_first_when_the_caller_did_not() {
        // A caller who only wants a root never has to resolve, so `provision`
        // does it as its first step -- and reports what it chose, so a consumer
        // sees the exact build `ensure` installed without a second pass.
        let scratch = Scratch::for_test("gentoo", "bootstrap-resolves");
        let (_key, mut gentoo) = current();
        gentoo.cache_dir = Some(scratch.join("cache"));
        assert!(gentoo.stage3.is_none(), "nothing was resolved beforehand");

        let mut seen: Vec<String> = Vec::new();
        let mut sink = |event: GentooEvent<'_>| {
            seen.push(match event {
                GentooEvent::Fetching { .. } => "fetching".to_string(),
                GentooEvent::Resolved { stage3 } => format!("resolved {}", stage3.build_id()),
                GentooEvent::Verifying { .. } => "verifying".to_string(),
                GentooEvent::Extracting { .. } => "extracting".to_string(),
                // The install wave's own events, which a bootstrap with no
                // install list never reaches.
                other => format!("unexpected {other:?}"),
            });
        };
        crate::provision::Provision::new(scratch.join("root"))
            .run(&mut gentoo.observe(&mut sink))
            .expect("the root is provisioned");
        assert_eq!(
            seen.iter()
                .filter(|step| *step != "fetching")
                .collect::<Vec<_>>(),
            [
                &format!("resolved {BUILD}"),
                &"verifying".to_string(),
                &"extracting".to_string(),
            ],
        );
        // Three fetches: the pointer, the digest document, and the tarball.
        assert_eq!(seen.iter().filter(|step| *step == "fetching").count(), 3);
    }

    #[test]
    fn a_run_cancelled_at_a_step_boundary_never_reaches_the_download() {
        // The resolution is two small documents; the download is most of a
        // gigabyte. A caller who cancelled while watching what was resolved
        // must not be committed to fetching it by having asked.
        struct StopOnResolve {
            resolved: bool,
        }

        impl GentooObserver for StopOnResolve {
            fn progress(&mut self, event: GentooEvent<'_>) {
                if let GentooEvent::Resolved { .. } = event {
                    self.resolved = true;
                }
            }

            fn cancelled(&mut self) -> bool {
                self.resolved
            }
        }

        let scratch = Scratch::for_test("gentoo", "cancel-boundary");
        let (_key, mut gentoo) = current();
        let cache = scratch.join("cache");
        gentoo.cache_dir = Some(cache.clone());
        let root = scratch.join("root");

        let mut stop = StopOnResolve { resolved: false };
        let err = crate::provision::Provision::new(&root)
            .run(&mut gentoo.observe(&mut stop))
            .expect_err("the observer asked it to stop");
        assert!(
            matches!(err, crate::provision::ProvisionError::Cancelled),
            "{err}",
        );
        assert!(stop.resolved, "the Gentoo events reached the bound sink");
        assert!(!root.exists(), "no root is published");
        assert!(
            !cache
                .join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"))
                .exists(),
            "nothing was downloaded",
        );
    }

    #[test]
    fn a_run_cancelled_while_the_tarball_arrives_stops_part_way_through_it() {
        // The step this layer has and the others do not: one file with no
        // package boundary inside it, so the cancellation check has to reach
        // into the write. The observer counts how often it was asked once the
        // tarball started arriving, which is what tells a boundary-only check
        // from one the body itself consults.
        struct StopMidBody {
            fetches: usize,
            asked: usize,
        }

        impl GentooObserver for StopMidBody {
            fn progress(&mut self, event: GentooEvent<'_>) {
                if let GentooEvent::Fetching { .. } = event {
                    self.fetches += 1;
                }
            }

            fn cancelled(&mut self) -> bool {
                // The pointer and the digest document are fetched first, so the
                // third fetch is the tarball's.
                if self.fetches < 3 {
                    return false;
                }
                self.asked += 1;
                self.asked > 2
            }
        }

        let scratch = Scratch::for_test("gentoo", "cancel-download");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = crate::provision::now_epoch().expect("the clock is after the epoch");
        let mut served = archive(&key, Some(now));
        // Small enough that the fixture tarball takes several writes, as a real
        // body takes thousands.
        served.chunk = 512;
        let mut gentoo = provisioner(&key, Box::new(served));
        let cache = scratch.join("cache");
        gentoo.cache_dir = Some(cache.clone());
        let root = scratch.join("root");

        let mut stop = StopMidBody {
            fetches: 0,
            asked: 0,
        };
        let err = crate::provision::Provision::new(&root)
            .run(&mut gentoo.observe(&mut stop))
            .expect_err("the observer asked it to stop");
        assert!(
            matches!(err, crate::provision::ProvisionError::Cancelled),
            "{err}",
        );
        assert!(
            stop.asked > 2,
            "the body itself consulted the check, {} times",
            stop.asked,
        );
        assert!(!root.exists(), "no root is published");
        // Neither the staging file nor a published tarball survives: a partial
        // body is not the archive's file, and a later run downloading it again
        // is cheaper than one extracting a truncated one. The digest document
        // arrived whole and verified, so it is kept.
        let mut held: Vec<String> = std::fs::read_dir(&cache)
            .expect("the cache directory was created")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        held.sort();
        assert_eq!(
            held,
            [format!("stage3-amd64-openrc-{BUILD}.tar.xz.DIGESTS")],
            "no partial download is left behind",
        );
    }

    #[test]
    fn a_tarball_that_is_not_what_the_document_vouched_for_is_never_extracted() {
        // The bytes are verified before the extractor sees them, so an archive
        // that is not the one the signed document named leaves no half-written
        // root behind -- and the cached file goes, so the next run downloads
        // afresh rather than meeting the same refusal out of its own cache.
        let scratch = Scratch::for_test("gentoo", "wrong-bytes");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = crate::provision::now_epoch().expect("the clock is after the epoch");
        let mut served = archive(&key, Some(now));
        let tarball_url = format!(
            "{DEFAULT_MIRROR}/releases/{ARCH}/autobuilds/{BUILD}/stage3-amd64-openrc-{BUILD}.tar.xz",
        );
        served.served.insert(
            tarball_url,
            b"not the archive that was vouched for".to_vec(),
        );

        let mut gentoo = provisioner(&key, Box::new(served));
        let cache = scratch.join("cache");
        gentoo.cache_dir = Some(cache.clone());
        let root = scratch.join("root");
        let err =
            crate::provision::ensure(&root, &mut gentoo).expect_err("the digest does not match");
        let reported = ErrorChain::new(&err).to_string();
        assert!(
            reported.contains("does not have the SHA-512 digest"),
            "{reported}"
        );
        assert!(!root.exists(), "no root is published");
        assert!(
            !cache
                .join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"))
                .exists(),
            "the tarball that did not verify is not left in the cache",
        );
    }

    #[test]
    fn a_cached_tarball_that_does_not_verify_is_downloaded_again() {
        // A cache is bytes on a disk this crate does not own, so a file already
        // sitting at the cache path goes through the same check a fresh download
        // does. One that fails it is not the archive's file, so the run fetches
        // the archive's own rather than failing over a stale entry.
        let scratch = Scratch::for_test("gentoo", "cache-hit");
        let (_key, mut gentoo) = current();
        let cache = scratch.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        let planted = cache.join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"));
        cache::seed(&planted, b"planted in the cache by something else");
        gentoo.cache_dir = Some(cache);

        let mut seen: Vec<&str> = Vec::new();
        let mut sink = |event: GentooEvent<'_>| {
            seen.push(match event {
                GentooEvent::Fetching { .. } => "fetching",
                GentooEvent::Resolved { .. } => "resolved",
                GentooEvent::Verifying { .. } => "verifying",
                GentooEvent::Extracting { .. } => "extracting",
                _ => "other",
            });
        };
        crate::provision::Provision::new(scratch.join("root"))
            .run(&mut gentoo.observe(&mut sink))
            .expect("the planted file is replaced from the archive");
        assert_eq!(
            std::fs::read_to_string(scratch.join("root/etc/marker")).expect("the root holds it"),
            "a provisioned root\n",
        );
        assert_eq!(
            std::fs::read(&planted).expect("the cache holds the archive's file"),
            tarball_bytes(),
        );
        // The pointer and the digest document, the planted entry refused, the
        // tarball fetched, and the fetched one verified before it is extracted.
        assert_eq!(
            seen,
            [
                "fetching",
                "fetching",
                "resolved",
                "verifying",
                "fetching",
                "verifying",
                "extracting"
            ],
        );
    }

    #[test]
    fn a_cache_that_cannot_be_created_is_a_host_failure() {
        // A cache directory is no format's, so failing to create one is the
        // shared host failure whichever layer's cache it is.
        let scratch = Scratch::for_test("gentoo", "cache-uncreatable");
        let (_key, mut gentoo) = current();
        let occupied = scratch.join("occupied");
        std::fs::write(&occupied, b"a file, not a directory").unwrap();
        gentoo.cache_dir = Some(occupied.join("cache"));
        let err = crate::provision::ensure(scratch.join("root"), &mut gentoo)
            .expect_err("a cache under a file cannot be created");
        assert!(
            matches!(
                &err,
                ProvisionError::Io {
                    op: "creating the package cache",
                    ..
                }
            ),
            "{err:?}",
        );
    }

    #[test]
    fn the_tarball_extracted_is_the_one_whose_digest_was_taken() {
        // Two runs may share a cache, and a run publishes its download by
        // renaming it over the name. Here that rename lands between the digest
        // pass and the extraction, carrying bytes nothing verified; the
        // extraction reads the descriptor the digest pass read, so the root
        // holds the archive the signed document named.
        let scratch = Scratch::for_test("gentoo", "verified-descriptor");
        let (_key, mut gentoo) = current();
        let cache = scratch.join("cache");
        gentoo.cache_dir = Some(cache.clone());
        let tarball = cache.join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"));
        let substitute = scratch.join("substitute.tar");
        std::fs::write(&substitute, tarball_marking(b"bytes nothing verified\n")).unwrap();

        let mut sink = |event: GentooEvent<'_>| {
            if let GentooEvent::Extracting { .. } = event {
                std::fs::rename(&substitute, &tarball).expect("the other run publishes");
            }
        };
        crate::provision::Provision::new(scratch.join("root"))
            .run(&mut gentoo.observe(&mut sink))
            .expect("the root is provisioned");
        assert!(!substitute.exists(), "the substitution happened");
        assert_eq!(
            std::fs::read_to_string(scratch.join("root/etc/marker")).expect("the root holds it"),
            "a provisioned root\n",
        );
    }

    /// The architecture's binhost directory a fixture plan for `binhost` reads.
    fn package_url(binhost: &str) -> String {
        format!(
            "{DEFAULT_MIRROR}/{}/sys-libs/zlib/zlib-1.3.2-1.gpkg.tar",
            index::directory(ARCH, binhost),
        )
    }

    /// A plan installing the fixture container `container` from `binhost`.
    fn plan_from(binhost: &str, container: &[u8]) -> Plan {
        let mut plan = Plan::parse_document(&format!(
            "Format: ferroday-cage-gentoo-plan 2\nArchitecture: {ARCH}\nBinhost: {binhost}\n",
        ))
        .expect("a fixture plan");
        let mut package = gpkg::fixture::planned(gpkg::fixture::CPV, 1);
        package.path = "sys-libs/zlib/zlib-1.3.2-1.gpkg.tar".to_string();
        package.size = 1_048_576;
        package.md5 = digest::md5::hex_of(container);
        plan.packages.push(package);
        plan
    }

    /// The bytes of the fixture container `built`, signed by `key`.
    fn container(key: &SignedSecretKey, built: gpkg::fixture::Built) -> Vec<u8> {
        let scratch = Scratch::for_test("gentoo", "container");
        let path = scratch.join("package.gpkg.tar");
        built.write(&path, key);
        std::fs::read(&path).expect("the container is written")
    }

    /// A provisioner trusting `key` that installs the fixture plan for
    /// `binhost` into a root, from an archive serving `served` there.
    fn installing(key: &SignedSecretKey, binhost: &str, served: Vec<u8>, cache: &Path) -> Gentoo {
        let plan = plan_from(binhost, &served);
        let archive = Canned::new(HashMap::from([(package_url(binhost), served)]));
        let mut gentoo = provisioner(key, Box::new(archive));
        gentoo.plan = Some(plan);
        gentoo.cache_dir = Some(cache.to_path_buf());
        gentoo
    }

    /// A root holding what the fixture package requires of one, as a stage3
    /// holds it, and nothing else.
    fn supplied_root(scratch: &Scratch, name: &str) -> PathBuf {
        let root = scratch.join(name);
        std::fs::create_dir_all(&root).expect("the root is created");
        supply(&root);
        root
    }

    /// Registers in `root` what the fixture package's `RDEPEND` asks for:
    /// glibc, and xz-utils for its any-of group. Neither states a target, so
    /// a root holding only these states none.
    fn supply(root: &Path) {
        registered(root, "sys-libs", "glibc-2.43", "2.2", &[]);
        registered(root, "app-arch", "xz-utils-5.8.1", "0", &[]);
    }

    #[test]
    fn two_binhosts_sharing_a_cache_never_serve_each_others_builds() {
        // Both binhosts publish `sys-libs/zlib-1.3.2` build 1 under one
        // relative path, and both containers pass every check under either
        // name: one key signs every Manifest, and the identity inside says
        // nothing about the binhost. The second build here ships a named pipe
        // the first does not, which is what tells the two apart in a root.
        let scratch = Scratch::for_test("gentoo", "binhost-cache");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let cache = scratch.join("cache");
        let ordinary = container(&key, gpkg::fixture::Built::ordinary());
        let other = container(
            &key,
            gpkg::fixture::Built {
                fifo: true,
                ..gpkg::fixture::Built::ordinary()
            },
        );

        let first = supplied_root(&scratch, "x86-64");
        installing(&key, "x86-64", ordinary, &cache)
            .install_wave(&first, None, &mut Silent)
            .expect("the first binhost's build installs");
        let second = supplied_root(&scratch, "x86-64-v3");
        installing(&key, "x86-64-v3", other, &cache)
            .install_wave(&second, None, &mut Silent)
            .expect("the second binhost's build installs");

        assert!(!first.join("usr/lib/zlib.pipe").exists());
        assert!(
            second.join("usr/lib/zlib.pipe").exists(),
            "the second root holds its own binhost's build",
        );
        for binhost in ["x86-64", "x86-64-v3"] {
            assert!(
                cache
                    .join(index::directory(ARCH, binhost))
                    .join("sys-libs/zlib/zlib-1.3.2-1.gpkg.tar")
                    .is_file(),
                "the cache holds {binhost}'s build under its own directory",
            );
        }
    }

    /// A root under `scratch` whose database holds one package, built for
    /// `chost`.
    fn root_built_for(scratch: &Scratch, name: &str, chost: &str) -> PathBuf {
        let root = supplied_root(scratch, name);
        let entry = root.join(DB_DIR).join("sys-apps/baselayout-2.17");
        std::fs::create_dir_all(&entry).expect("the entry is created");
        std::fs::write(entry.join("SLOT"), "0\n").expect("written");
        std::fs::write(entry.join("CHOST"), format!("{chost}\n")).expect("written");
        root
    }

    #[test]
    fn a_package_built_for_another_target_than_the_root_is_never_merged() {
        // One key signs every architecture's containers, so a mirror answering
        // with another architecture's genuine build passes every signature
        // check. The root's own database says what it runs.
        let scratch = Scratch::for_test("gentoo", "foreign-target");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let built = container(&key, gpkg::fixture::Built::ordinary());
        let cache = scratch.join("cache");

        let arm = root_built_for(&scratch, "arm", "aarch64-unknown-linux-gnu");
        let mut gentoo = installing(&key, BINHOST, built.clone(), &cache);
        let err = gentoo
            .install_wave(&arm, None, &mut Silent)
            .expect_err("a build for another target is refused");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("not one this root can run"),
            "{err}",
        );
        assert!(
            !arm.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
        // Refused as it arrived, so the cache never held it either.
        let plan = gentoo
            .plan
            .clone()
            .expect("the provisioner installs a plan");
        assert!(!cache_entry(&cache, &index::directory(ARCH, BINHOST), &plan.packages[0]).exists());

        let amd = root_built_for(&scratch, "amd", gpkg::fixture::CHOST);
        installing(&key, BINHOST, built, &cache)
            .install_wave(&amd, None, &mut Silent)
            .expect("a build for the root's own target merges");
        assert_eq!(
            std::fs::read_to_string(amd.join(DB_DIR).join("sys-libs/zlib-1.3.2/CHOST"))
                .expect("the entry records the target"),
            format!("{}\n", gpkg::fixture::CHOST),
        );
    }

    #[test]
    fn a_root_that_states_no_target_takes_the_first_packages() {
        // The first package's target is the root's once it is read, and every
        // package after it is held to that. A replayed plan reads them all
        // before merging any, so a plan naming two targets merges nothing.
        let scratch = Scratch::for_test("gentoo", "first-target");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let first = container(&key, gpkg::fixture::Built::ordinary());
        let second = container(
            &key,
            gpkg::fixture::Built {
                metadata: gpkg::fixture::metadata_with(&[(
                    "CHOST",
                    Some("aarch64-unknown-linux-gnu"),
                )]),
                ..gpkg::fixture::Built::ordinary()
            },
        );
        let mut plan = plan_from(BINHOST, &first);
        let mut other = plan.packages[0].clone();
        other.path = "sys-libs/zlib/zlib-1.3.2-1.arm.gpkg.tar".to_string();
        other.md5 = digest::md5::hex_of(&second);
        plan.packages.push(other);
        let served = HashMap::from([
            (binhost_url(&plan.packages[0].path), first),
            (binhost_url(&plan.packages[1].path), second),
        ]);
        let mut gentoo = provisioner(&key, Box::new(Canned::new(served)));
        gentoo.plan = Some(plan);
        gentoo.cache_dir = Some(scratch.join("cache"));

        let root = supplied_root(&scratch, "root");
        let err = gentoo
            .install_wave(&root, None, &mut Silent)
            .expect_err("a second target in one root is refused");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("not one this root can run"),
            "{err}",
        );
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
    }

    #[test]
    fn a_cached_package_that_does_not_verify_is_downloaded_again() {
        // The walk asks whether a cache entry verifies, not whether it exists:
        // an entry that does not is a download waiting to happen, and the run
        // that meets it fetches the archive's own and installs that.
        let scratch = Scratch::for_test("gentoo", "package-cache-hit");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let cache = scratch.join("cache");
        let mut gentoo = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &cache,
        );
        let plan = gentoo
            .plan
            .clone()
            .expect("the provisioner installs a plan");
        let entry = cache_entry(&cache, &index::directory(ARCH, BINHOST), &plan.packages[0]);
        std::fs::create_dir_all(entry.parent().expect("a parent")).unwrap();
        cache::seed(&entry, b"a container cut short");

        let root = supplied_root(&scratch, "root");
        gentoo
            .install_wave(&root, None, &mut Silent)
            .expect("the planted entry is replaced from the archive");
        assert!(root.join("usr/lib/libz.so.1.3.2").is_file());
        assert!(
            root.join("var/db/pkg/sys-libs/zlib-1.3.2/CONTENTS")
                .is_file()
        );
    }

    #[test]
    fn a_cached_build_the_record_does_not_describe_is_left_in_the_cache() {
        // The entry is a valid build, and the plan's record describes another
        // at its path. The download that follows is refused for the same
        // reason, and the entry is left as it was: what one record refuses may
        // be the build another names.
        let scratch = Scratch::for_test("gentoo", "package-cache-kept");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let cache = scratch.join("cache");
        let served = container(&key, gpkg::fixture::Built::ordinary());
        let mut gentoo = installing(&key, BINHOST, served.clone(), &cache);
        let plan = gentoo
            .plan
            .as_mut()
            .expect("the provisioner installs a plan");
        let entry = cache_entry(&cache, &index::directory(ARCH, BINHOST), &plan.packages[0]);
        std::fs::create_dir_all(entry.parent().expect("a parent")).unwrap();
        cache::seed(&entry, &served);
        plan.packages[0].slot = "9".to_string();

        let root = supplied_root(&scratch, "root");
        let err = gentoo
            .install_wave(&root, None, &mut Silent)
            .expect_err("the record describes another build");
        assert!(
            ErrorChain::new(&err).to_string().contains("the slot"),
            "{err}"
        );
        assert_eq!(
            std::fs::read(&entry).unwrap(),
            served,
            "the cached build is kept"
        );
    }

    #[test]
    fn a_merge_counter_with_no_ordinals_left_is_refused_before_anything_merges() {
        // The counter is read out of a root this crate does not own. At its
        // largest value there is no next ordinal to stamp, and the wave refuses
        // whole rather than merging some packages and wrapping on the next.
        let scratch = Scratch::for_test("gentoo", "counter-exhausted");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let built = container(&key, gpkg::fixture::Built::ordinary());
        let counter_at = |root: &Path, value: u64| {
            std::fs::create_dir_all(root.join("var/cache/edb")).unwrap();
            std::fs::write(root.join("var/cache/edb/counter"), value.to_string()).unwrap();
        };

        let full = supplied_root(&scratch, "full");
        counter_at(&full, u64::MAX);
        let err = installing(&key, BINHOST, built.clone(), &scratch.join("cache"))
            .install_wave(&full, None, &mut Silent)
            .expect_err("no ordinal is left");
        assert!(
            ErrorChain::new(&err).to_string().contains("merge counter"),
            "{err}"
        );
        assert!(
            !full.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );

        // One ordinal left is one merge, stamped with the last value there is.
        let last = supplied_root(&scratch, "last");
        counter_at(&last, u64::MAX - 1);
        installing(&key, BINHOST, built, &scratch.join("cache"))
            .install_wave(&last, None, &mut Silent)
            .expect("one ordinal is left");
        assert_eq!(
            std::fs::read_to_string(last.join("var/db/pkg/sys-libs/zlib-1.3.2/COUNTER")).unwrap(),
            u64::MAX.to_string(),
        );
    }

    /// Registers `pf` under `category` in `root`'s database, as a stage3
    /// would, with `files` inside the entry beside its `SLOT`.
    fn registered(root: &Path, category: &str, pf: &str, slot: &str, files: &[(&str, &str)]) {
        let entry = root.join(DB_DIR).join(category).join(pf);
        std::fs::create_dir_all(&entry).expect("the entry is created");
        std::fs::write(entry.join("SLOT"), format!("{slot}\n")).expect("SLOT is written");
        for (name, text) in files {
            std::fs::write(entry.join(name), text).expect("an entry file is written");
        }
    }

    #[test]
    fn a_plan_replayed_over_a_newer_version_in_its_slot_is_refused_before_anything_merges() {
        // The plan was resolved against a stage3 holding no zlib and is
        // replayed over one that ships 1.3.3 in slot 0. Merged, 1.3.2 would
        // overwrite 1.3.3's files and register beside it: two instances of one
        // slot, which a resolution refuses.
        let scratch = Scratch::for_test("gentoo", "replay-occupied");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        registered(&root, "sys-libs", "zlib-1.3.3", "0/1", &[]);

        let mut occupied = Vec::new();
        let err = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut |event: GentooEvent<'_>| {
            if let GentooEvent::Occupied {
                held,
                second,
                installed,
                atom,
                wanted_by,
                ..
            } = event
            {
                occupied.push(format!("{held} {second} {installed} {atom} {wanted_by}"));
            }
        })
        .expect_err("the slot is the root's");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("would occupy slot \"0\""),
            "{err}",
        );
        assert_eq!(
            occupied,
            ["sys-libs/zlib-1.3.3 sys-libs/zlib-1.3.2 build 1 true =sys-libs/zlib-1.3.2 the plan"],
        );
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
        assert!(!root.join("var/db/pkg/sys-libs/zlib-1.3.2").exists());

        // A blocker the root states against what the plan names refuses it
        // the same way.
        let root = supplied_root(&scratch, "blocking");
        registered(
            &root,
            "sys-apps",
            "openrc-0.62",
            "0",
            &[("RDEPEND", "!<sys-libs/zlib-2\n")],
        );
        let err = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut Silent)
        .expect_err("the root blocks it");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("which the root has, blocks"),
            "{err}",
        );
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
    }

    #[test]
    fn a_plan_replayed_over_a_root_without_what_it_requires_is_refused_before_anything_merges() {
        // The plan was resolved against a stage3 that had glibc, and is
        // replayed over a root that has only xz-utils. A resolution would not
        // have chosen zlib without its runtime dependency, and the replay
        // refuses it the same way, naming what is missing.
        let scratch = Scratch::for_test("gentoo", "replay-unmet");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = scratch.join("root");
        registered(&root, "app-arch", "xz-utils-5.8.1", "0", &[]);

        let mut unmet = Vec::new();
        let err = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut |event: GentooEvent<'_>| {
            if let GentooEvent::Unsatisfiable {
                atom, wanted_by, ..
            } = event
            {
                unmet.push(format!("{wanted_by} {atom}"));
            }
        })
        .expect_err("glibc is missing");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("no build in the root or in the plan answers it"),
            "{err}",
        );
        assert_eq!(unmet, ["sys-libs/zlib-1.3.2 >=sys-libs/glibc-2.40"]);
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
        assert!(!root.join("var/db/pkg/sys-libs/zlib-1.3.2").exists());
    }

    #[test]
    fn a_plan_replayed_over_a_root_that_has_its_package_installs_nothing() {
        // What the root holds as the very build the plan names is done, as an
        // atom the root answers is done: nothing is fetched or merged.
        let scratch = Scratch::for_test("gentoo", "replay-installed");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        registered(
            &root,
            "sys-libs",
            "zlib-1.3.2",
            "0/1",
            &[("USE", "minizip amd64\n")],
        );
        let mut gentoo = provisioner(&key, Box::new(Unreachable::default()));
        // No container is read, so the digest the plan records is never asked.
        gentoo.plan = Some(plan_from(BINHOST, &[]));
        gentoo.cache_dir = Some(scratch.join("cache"));

        gentoo
            .install_wave(&root, None, &mut Silent)
            .expect("there is nothing to install");
        assert!(!root.join("usr/lib/libz.so.1.3.2").exists());
        let preview = gentoo
            .resolve_packages(&root)
            .expect("the preview reads the root");
        assert!(preview.packages.is_empty(), "{:?}", preview.packages);
    }

    #[test]
    fn a_plan_replayed_over_another_build_of_its_version_is_refused() {
        // The root holds zlib 1.3.2 in the plan's slot, built without the
        // `minizip` the plan's build has: the version alone is not the build,
        // so the replay refuses it as occupied rather than report the plan
        // installed over a build it does not record.
        let scratch = Scratch::for_test("gentoo", "replay-other-build");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        registered(
            &root,
            "sys-libs",
            "zlib-1.3.2",
            "0/1",
            &[("USE", "amd64\n")],
        );
        let err = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut Silent)
        .expect_err("the slot holds another build");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("would occupy slot \"0\""),
            "{err}",
        );
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
    }

    #[test]
    fn the_phases_a_merge_leaves_unrun_are_read_from_the_package() {
        assert_eq!(
            merge_phases_defined(b"compile configure install postinst preinst setup\n"),
            ["setup", "preinst", "postinst"],
        );
        assert_eq!(merge_phases_defined(b"postinst"), ["postinst"]);
        // Phases a binary install does not run, and words that only contain
        // one, name nothing.
        assert!(merge_phases_defined(b"compile install prepare postinstall").is_empty());
        assert!(merge_phases_defined(b"").is_empty());
    }

    #[test]
    fn a_merged_package_reports_the_phases_it_defines_and_did_not_run() {
        struct Phases(Vec<(String, Vec<String>)>);
        impl GentooObserver for Phases {
            fn progress(&mut self, event: GentooEvent<'_>) {
                if let GentooEvent::PhasesNotRun {
                    package, phases, ..
                } = event
                {
                    let phases = phases.iter().map(ToString::to_string).collect();
                    self.0.push((package.to_string(), phases));
                }
            }
        }
        let scratch = Scratch::for_test("gentoo", "phases-not-run");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        let built = gpkg::fixture::Built {
            metadata: gpkg::fixture::metadata_with(&[(
                "DEFINED_PHASES",
                Some("compile install postinst setup\n"),
            )]),
            ..gpkg::fixture::Built::ordinary()
        };
        let mut phases = Phases(Vec::new());
        installing(
            &key,
            BINHOST,
            container(&key, built),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut phases)
        .expect("the package installs");
        assert_eq!(
            phases.0,
            [(
                "sys-libs/zlib".to_string(),
                vec!["setup".to_string(), "postinst".to_string()]
            )]
        );
    }

    #[test]
    fn a_merge_continues_from_the_greatest_ordinal_the_database_records() {
        // A counter file that was removed or rolled back would otherwise hand
        // out an ordinal an entry already carries. Portage takes the greater
        // of the file and every entry's own.
        let scratch = Scratch::for_test("gentoo", "counter-entries");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        std::fs::create_dir_all(root.join("var/cache/edb")).unwrap();
        std::fs::write(root.join("var/cache/edb/counter"), "5").unwrap();
        registered(&root, "app-misc", "other-1.0", "0", &[("COUNTER", "391")]);

        installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut Silent)
        .expect("the package installs");
        assert_eq!(
            std::fs::read_to_string(root.join("var/db/pkg/sys-libs/zlib-1.3.2/COUNTER")).unwrap(),
            "392",
        );
        assert_eq!(
            std::fs::read_to_string(root.join("var/cache/edb/counter")).unwrap(),
            "392",
        );
    }

    #[test]
    fn a_layered_provisioner_is_refused_as_a_whole_root_one() {
        // A provisioner with a base layer stages an increment over it.
        // Bootstrapping it would lay a stage3 down and install into that,
        // ignoring the base, and resolving it would name a stage3 a layered
        // build never downloads. Each is refused before anything is fetched.
        let scratch = Scratch::for_test("gentoo", "layered-whole-root");
        let (_key, mut gentoo) = current();
        gentoo.cache_dir = Some(scratch.join("cache"));
        gentoo.base_layer = Some(supplied_root(&scratch, "base"));
        let err = gentoo
            .resolve()
            .expect_err("a layered provisioner is not resolved as a whole root");
        assert!(
            matches!(&err, GentooError::Config { reason } if reason.contains("resolve_packages")),
            "{err}",
        );
        let whole = scratch.join("whole");
        let Err(err) = crate::provision::ensure(&whole, &mut gentoo) else {
            panic!("a base layer was set");
        };
        assert!(
            ErrorChain::new(&err).to_string().contains("stage_layer"),
            "{err}"
        );
        assert!(!whole.exists(), "nothing is published");
        assert!(
            !scratch.join("cache").exists(),
            "nothing was fetched into the cache"
        );
    }

    #[test]
    fn a_failed_increment_removes_an_upper_it_created_and_leaves_one_it_found() {
        // The base already holds zlib 1.3.3, so the plan's 1.3.2 is refused
        // after the upper exists. A failure hands back no layer to drop, so the
        // upper is the call's to dispose of -- where the call created it. An
        // upper the caller already had may hold an earlier increment.
        let scratch = Scratch::for_test("gentoo", "failed-increment");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let base = supplied_root(&scratch, "base");
        registered(&base, "sys-libs", "zlib-1.3.3", "0/1", &[]);
        let staging = |upper: &Path| {
            let mut gentoo = installing(
                &key,
                BINHOST,
                container(&key, gpkg::fixture::Built::ordinary()),
                &scratch.join("cache"),
            );
            gentoo.base_layer = Some(base.clone());
            gentoo.stage_layer(upper)
        };

        let fresh = scratch.join("fresh");
        staging(&fresh).expect_err("the base holds the slot");
        assert!(!fresh.exists(), "the upper the call created went with it");

        let kept = scratch.join("kept");
        std::fs::create_dir_all(kept.join("usr/bin")).unwrap();
        std::fs::write(kept.join("usr/bin/earlier"), b"earlier work").unwrap();
        staging(&kept).expect_err("the base holds the slot");
        assert_eq!(
            std::fs::read(kept.join("usr/bin/earlier")).expect("the caller's upper survives"),
            b"earlier work",
        );
    }

    #[test]
    fn an_increment_staged_over_a_merged_usr_base_keeps_the_bases_links() {
        // The layered path end to end, from a plan: a base whose `lib64` and
        // `sbin` are links into `usr`, as a stage3's are, and a package that
        // ships under both, as the binhost's lvm2 does. Merged into a bare
        // upper those paths become directories, which the overlay shows over
        // the base's links, and the merged `/lib64` loses the loader.
        let scratch = Scratch::new("gentoo-stage-layer");
        let base = scratch.join("base");
        for dir in ["usr/lib64", "usr/bin", "var/cache/edb"] {
            std::fs::create_dir_all(base.join(dir)).expect("the base is laid out");
        }
        std::os::unix::fs::symlink("usr/lib64", base.join("lib64")).expect("a link");
        std::os::unix::fs::symlink("usr/bin", base.join("sbin")).expect("a link");
        std::fs::write(base.join("usr/lib64/ld-linux-x86-64.so.2"), b"loader").expect("written");
        std::fs::write(base.join("var/cache/edb/counter"), b"391").expect("written");
        supply(&base);

        let key = fixture::signing_key("releng <releng@test.invalid>");
        let container = scratch.join("zlib.gpkg.tar");
        gpkg::fixture::Built {
            aliased: true,
            ..gpkg::fixture::Built::ordinary()
        }
        .write(&container, &key);
        let bytes = std::fs::read(&container).expect("the container reads");
        let mut plan = plan_from(BINHOST, &bytes);
        plan.packages[0].size = bytes.len() as u64;
        let served = HashMap::from([(binhost_url(&plan.packages[0].path), bytes)]);
        let mut gentoo = provisioner(&key, Box::new(Canned::new(served)));
        gentoo.plan = Some(plan);
        gentoo.base_layer = Some(base.clone());
        let upper = scratch.join("upper");

        let layer = gentoo.stage_layer(&upper).expect("the increment stages");

        // The files landed where the base's links point, in the upper, and the
        // links the merge passed through are the upper's too.
        assert_eq!(
            std::fs::read(upper.join("usr/lib64/libz.so.1")).expect("the library is merged"),
            b"ELF\n",
        );
        assert_eq!(
            std::fs::read(upper.join("usr/bin/zpipe")).expect("the tool is merged"),
            b"ELF\n",
        );
        for (link, target) in [("lib64", "usr/lib64"), ("sbin", "usr/bin")] {
            assert_eq!(
                std::fs::read_link(upper.join(link)).expect("the base's link is kept"),
                Path::new(target),
            );
        }
        // The database records each path as the image spells it, with the
        // digest of what is on disk, read through the same link.
        let entry = upper.join("var/db/pkg/sys-libs/zlib-1.3.2");
        let contents = std::fs::read_to_string(entry.join("CONTENTS")).expect("CONTENTS");
        for line in [
            "dir /lib64",
            "obj /lib64/libz.so.1 c80b8c1c189e1d042d2eb8fce52af5f0 1700000000",
            "dir /sbin",
            "obj /sbin/zpipe c80b8c1c189e1d042d2eb8fce52af5f0 1700000000",
        ] {
            assert!(
                contents.lines().any(|found| found == line),
                "{line} in {contents}",
            );
        }
        // The ordinal continues the base's, and the merged view holds the
        // increment's package.
        assert_eq!(
            std::fs::read_to_string(entry.join("COUNTER")).expect("COUNTER"),
            "392"
        );
        let merged = installed::merged(&base, &upper).expect("the merged view reads");
        assert!(
            merged
                .packages()
                .any(|package| package.name() == "sys-libs/zlib"),
            "the increment's package is in the merged view",
        );
        // The base was only read.
        assert!(!base.join("var/db/pkg/sys-libs/zlib-1.3.2").exists());
        assert!(!base.join("usr/lib64/libz.so.1").exists());
        drop(layer);
    }
}
