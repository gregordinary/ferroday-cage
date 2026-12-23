//! What provisioning an Alpine rootfs fails with ([`AlpineError`]): each
//! failure in the layer's own terms, how it reads, and the cause beneath it.

use std::path::PathBuf;
use std::{fmt, io};

use super::super::FetchError;
use super::super::error::ProvisionError;
use super::super::layer_error::layer_error;
use super::pin::UnheldPin;

/// A failure provisioning an Alpine rootfs.
#[derive(Debug)]
#[non_exhaustive]
pub enum AlpineError {
    /// The configuration cannot be provisioned from as it stands.
    #[non_exhaustive]
    Config {
        /// What is wrong with it, and what to do instead.
        reason: String,
    },
    /// An apk container is malformed, truncated, or carries something the
    /// reader refuses.
    #[non_exhaustive]
    Container {
        /// What was being read: a package's file name, or the URL of an index.
        subject: String,
        /// What was wrong with it.
        reason: String,
        /// The read that failed, where the container could not be read rather
        /// than read as something this reader refuses: a gzip stream that does
        /// not decode, a segment past its ceiling, or the file itself.
        source: Option<io::Error>,
    },
    /// A signature was not accepted: it did not verify against the key set, or
    /// the signature member was refused on its own terms.
    #[non_exhaustive]
    Signature {
        /// What was being verified: a package's file name, or the URL of an
        /// index.
        subject: String,
        /// Why the signature was not accepted.
        reason: String,
    },
    /// Bytes did not have the digest the archive recorded for them.
    ///
    /// The container held together; what it carries is not what something that
    /// vouched for it said it would be. Either a mirror served a package that
    /// is not the one the index named, or the package's own file tree is not
    /// the one its metadata names.
    ///
    /// The digests are text rather than a [`Digest`], for the first case: what
    /// an index names a package by is its control identity, `Q1` and the
    /// base64 of a SHA-1, which is not one. The second is the SHA-256 the
    /// package's `.PKGINFO` states, as it spells it.
    ///
    /// [`Digest`]: crate::provision::digest::Digest
    #[non_exhaustive]
    Digest {
        /// The file name of the package that was checked, in either case.
        subject: String,
        /// The digest that was expected, as the archive spells it.
        expected: String,
        /// The digest the bytes actually have.
        actual: String,
    },
    /// An index is not one a resolution can read: its records are not the ones
    /// the format defines, or it is not an index of the release it was fetched
    /// as.
    ///
    /// The container held together and its signature verified; what it carries
    /// is not a readable set of records, or its signed `DESCRIPTION` names
    /// another release. Alpine signs every release of an architecture with one
    /// key, so the description is what tells a requested release from another
    /// one a mirror served in its place.
    #[non_exhaustive]
    Index {
        /// The URL of the index.
        subject: String,
        /// What was wrong with it.
        reason: String,
    },
    /// A pin could not be held: the repositories no longer supply a package at
    /// the version and with the bytes a plan recorded, or the resolution
    /// requires a pinned package at a version other than the pinned one.
    #[non_exhaustive]
    Pin {
        /// Every package that could not be held, in name order.
        unheld: Vec<UnheldPin>,
    },
    /// A plan document could not be read, or a plan could not be written as
    /// one.
    #[non_exhaustive]
    PlanDocument {
        /// What was wrong with it.
        reason: String,
    },
    /// The request is not one the repositories can answer: `apk add` would
    /// refuse it, or, over a base layer, answer it by changing a package the
    /// base holds.
    #[non_exhaustive]
    Resolve {
        /// What could not be resolved, and how it came about.
        reason: String,
    },
    /// Two packages ship the same path and neither says it may take it from
    /// the other, or one ships it as a directory and the other as an entry that
    /// is not one.
    ///
    /// For two files, `apk` warns, skips the file, and records the package as
    /// broken. A root is something a caller goes on to build on, so this layer
    /// refuses instead rather than publish a tree whose contents depend on
    /// which package was unpacked first. A directory and an entry that is not
    /// one are refused whichever comes first and whatever either package's
    /// `replaces` says, as `apk` fails to lay the second of them down: no
    /// package can take a directory another one's files lie in. A link that
    /// resolves to a directory satisfies a later directory entry, which is not
    /// a collision.
    ///
    /// Either package may be one a layered build's base holds, which laid the
    /// path down first.
    #[non_exhaustive]
    Collision {
        /// The package that laid the path down.
        owner: String,
        /// The package that would have overwritten it.
        claimant: String,
        /// The path both ship.
        path: String,
        /// Where the two ship the path as different kinds of entry, whichever
        /// of them ships it as a directory; `None` where neither does. The two
        /// may be one package, shipping the path both ways.
        directory: Option<String>,
    },
    /// An install script did not succeed.
    #[non_exhaustive]
    Script {
        /// The package whose script it was.
        package: String,
        /// Which script it was: `pre-install`, `post-install` or `trigger`.
        script: &'static str,
        /// How it ended.
        status: crate::ExitStatus,
    },
    /// A cage could not be built or run.
    Launch(crate::Error),
    /// An entry could not be given the owner its package states.
    ///
    /// Carries what the child entered into the root's identity map reported,
    /// such as an id the map has no room for.
    Ownership(ProvisionError),
    /// The bootstrap's observer asked it to stop.
    ///
    /// Surfaces to a caller as [`ProvisionError::Cancelled`].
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

impl AlpineError {
    /// A malformed container, naming what was being read and what was wrong.
    pub(crate) fn container(subject: impl Into<String>, reason: impl Into<String>) -> AlpineError {
        AlpineError::Container {
            subject: subject.into(),
            reason: reason.into(),
            source: None,
        }
    }

    /// A container that could not be read, naming what was being read, the
    /// part of it the read was in, and the read's own failure.
    ///
    /// The failure is the cause rather than part of the reason, so a rendered
    /// chain states it once.
    pub(crate) fn unreadable(
        subject: impl Into<String>,
        reason: impl Into<String>,
        source: io::Error,
    ) -> AlpineError {
        AlpineError::Container {
            subject: subject.into(),
            reason: reason.into(),
            source: Some(source),
        }
    }

    /// A signature that was not accepted, naming what it covered and why.
    pub(crate) fn signature(subject: impl Into<String>, reason: impl Into<String>) -> AlpineError {
        AlpineError::Signature {
            subject: subject.into(),
            reason: reason.into(),
        }
    }

    /// An index whose records could not be read, naming which and why.
    pub(crate) fn index(subject: impl Into<String>, reason: impl Into<String>) -> AlpineError {
        AlpineError::Index {
            subject: subject.into(),
            reason: reason.into(),
        }
    }
}

layer_error!(AlpineError, accounts);

impl fmt::Display for AlpineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AlpineError::Config { reason } => {
                write!(f, "the Alpine bootstrap is misconfigured: {reason}")
            }
            AlpineError::Container {
                subject, reason, ..
            } => {
                write!(f, "the apk container {subject} is unusable: {reason}")
            }
            AlpineError::Signature { subject, reason } => {
                write!(f, "the signature over {subject} was not accepted: {reason}")
            }
            AlpineError::Digest {
                subject,
                expected,
                actual,
            } => write!(
                f,
                "{subject} does not have the digest the archive recorded for it: \
                 expected {expected}, got {actual}",
            ),
            AlpineError::Index { subject, reason } => {
                write!(f, "the index {subject} is unusable: {reason}")
            }
            AlpineError::Pin { unheld } => {
                write!(f, "the resolution could not be held to its pin: ")?;
                for (at, one) in unheld.iter().enumerate() {
                    if at > 0 {
                        write!(f, "; ")?;
                    }
                    write!(f, "{one}")?;
                }
                Ok(())
            }
            AlpineError::PlanDocument { reason } => {
                write!(f, "the Alpine plan document is unusable: {reason}")
            }
            AlpineError::Resolve { reason } => {
                write!(f, "dependency resolution failed: {reason}")
            }
            AlpineError::Collision {
                owner,
                claimant,
                path,
                directory: None,
            } => write!(
                f,
                "{claimant} and {owner} both ship {path:?}, and neither declares that it \
                 replaces the other",
            ),
            AlpineError::Collision {
                owner,
                claimant,
                path,
                directory: Some(_),
            } if owner == claimant => write!(
                f,
                "{claimant} ships {path:?} both as a directory and as an entry that is not one",
            ),
            AlpineError::Collision {
                owner,
                claimant,
                path,
                directory: Some(directory),
            } => {
                let other = if directory == owner { claimant } else { owner };
                write!(
                    f,
                    "{directory} ships {path:?} as a directory and {other} as an entry that is \
                     not one, which no replaces settles",
                )
            }
            AlpineError::Script {
                package,
                script,
                status,
            } => write!(f, "the {package} {script} script {status}"),
            AlpineError::Launch(_) => f.write_str("an install script could not launch"),
            AlpineError::Ownership(_) => {
                f.write_str("an entry could not be given the owner its package states")
            }
            AlpineError::Cancelled => f.write_str("the bootstrap was cancelled"),
            AlpineError::Fetch(_) => f.write_str("the Alpine bootstrap could not fetch a resource"),
            AlpineError::Io { op, path, .. } => write!(
                f,
                "an Alpine bootstrap step failed while {op} {}",
                path.display(),
            ),
        }
    }
}

impl std::error::Error for AlpineError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AlpineError::Fetch(err) => Some(err),
            AlpineError::Launch(err) => Some(err),
            AlpineError::Ownership(err) => Some(err),
            AlpineError::Io { source, .. } => Some(source),
            AlpineError::Container {
                source: Some(source),
                ..
            } => Some(source),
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
    fn a_collision_reads_as_what_it_is() {
        let file = AlpineError::Collision {
            owner: "one".to_string(),
            claimant: "two".to_string(),
            path: "usr/bin/tool".to_string(),
            directory: None,
        };
        assert!(file.to_string().contains("neither declares"), "{file}");
        let kinds = AlpineError::Collision {
            owner: "one".to_string(),
            claimant: "two".to_string(),
            path: "usr/lib/thing".to_string(),
            directory: Some("two".to_string()),
        };
        assert_eq!(
            kinds.to_string(),
            "two ships \"usr/lib/thing\" as a directory and one as an entry that is not one, \
             which no replaces settles",
        );
        let itself = AlpineError::Collision {
            owner: "one".to_string(),
            claimant: "one".to_string(),
            path: "usr/lib/thing".to_string(),
            directory: Some("one".to_string()),
        };
        assert_eq!(
            itself.to_string(),
            "one ships \"usr/lib/thing\" both as a directory and as an entry that is not one",
        );
    }

    #[test]
    fn a_collision_quotes_the_path_its_archives_named() {
        // The path is an archive entry's name, which nothing vouches for, so a
        // control character in it reaches the rendering escaped.
        let path = format!("usr/lib/{}", ferroday_cage_testkit::hostile::TEXT);
        // Two files, two kinds of entry, and one package shipping both kinds:
        // each of the three renderings.
        for (claimant, directory) in [("two", None), ("two", Some("two")), ("one", Some("one"))] {
            let collision = AlpineError::Collision {
                owner: "one".to_string(),
                claimant: claimant.to_string(),
                path: path.clone(),
                directory: directory.map(str::to_string),
            };
            ferroday_cage_testkit::hostile::assert_escaped(&collision.to_string());
        }
    }

    #[test]
    fn no_message_repeats_its_cause() {
        let fetch = || FetchError::io("connecting", "http://mirror.invalid/x", os_error());
        let errors: [Box<dyn std::error::Error>; 4] = [
            Box::new(AlpineError::Fetch(fetch())),
            Box::new(AlpineError::Launch(crate::Error::IdentityMap(
                crate::IdMapError::map_write("uid_map", os_error()),
            ))),
            Box::new(AlpineError::io("reading", "/srv/staging", os_error())),
            Box::new(AlpineError::unreadable(
                "http://mirror.invalid/x",
                "its signature segment is unreadable",
                os_error(),
            )),
        ];
        for error in &errors {
            assert_layered(error.as_ref(), &ErrorChain::new(error.as_ref()).to_string());
        }
    }
}
