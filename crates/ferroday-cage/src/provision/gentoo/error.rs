//! The error resolving, bootstrapping or installing into a Gentoo root reports
//! ([`GentooError`]).

use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fmt, io};

use super::super::FetchError;
use super::super::digest::Digest;
use super::super::layer_error::layer_error;
use super::super::openpgp::OpenPgpError;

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
    /// [`max_pointer_age`](crate::provision::gentoo::GentooBuilder::max_pointer_age)
    /// to provision from a deliberately archived mirror.
    #[non_exhaustive]
    Stale {
        /// The epoch the pointer states it was regenerated at, or `None` where
        /// it states none — which is refused rather than read as permission,
        /// since deleting a line would otherwise disable the check.
        published: Option<i64>,
        /// How long ago that was, or `None` where the pointer does not say or
        /// the system clock, before the Unix epoch, cannot.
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
    ///
    /// [`Installed::skipped`]: crate::provision::gentoo::installed::Installed::skipped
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
    /// Surfaces to a caller as
    /// [`ProvisionError::Cancelled`](crate::provision::ProvisionError::Cancelled).
    ///
    /// [`Gentoo::observe`]: crate::provision::gentoo::Gentoo::observe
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
                write!(f, "the Gentoo bootstrap is misconfigured: {reason}")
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
                write!(f, "the Gentoo plan document is unusable: {reason}")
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
                (Some(published), None) => write!(
                    f,
                    "the pointer was regenerated at {published}, and the system clock is before \
                     the Unix epoch, so its age cannot be judged",
                ),
                (None, _) => write!(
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

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::causes::{assert_layered, os_error};

    use super::*;
    use crate::ErrorChain;

    #[test]
    fn no_message_repeats_its_cause() {
        let fetch = || FetchError::io("connecting", "http://mirror.invalid/x", os_error());
        let errors: [Box<dyn std::error::Error>; 3] = [
            Box::new(GentooError::Fetch(fetch())),
            Box::new(GentooError::io("reading", "/srv/staging", os_error())),
            Box::new(GentooError::Index {
                subject: "http://mirror.invalid/Packages.gz".to_string(),
                reason: "does not decompress".to_string(),
                source: Some(os_error()),
            }),
        ];
        for error in &errors {
            assert_layered(error.as_ref(), &ErrorChain::new(error.as_ref()).to_string());
        }
    }
}
