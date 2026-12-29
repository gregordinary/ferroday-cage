//! What provisioning a Debian rootfs fails with ([`DebianError`]): each
//! failure in the layer's own terms, how it reads, and the cause beneath it.

use std::path::PathBuf;
use std::{fmt, io};

use super::super::FetchError;
use super::super::error::ProvisionError;
use super::super::layer_error::layer_error;
use super::pin::UnheldPin;
use crate::provision::digest::Digest;
use crate::status::ExitStatus;

/// An error from bootstrapping a Debian userland.
///
/// Surfaces through [`ProvisionError::Other`]; downcast to inspect it.
#[derive(Debug)]
#[non_exhaustive]
pub enum DebianError {
    /// The provisioner was misconfigured, or a host precondition (a foreign
    /// architecture's binfmt handler) is unmet.
    #[non_exhaustive]
    Config {
        /// What is wrong with the configuration.
        reason: String,
    },
    /// Fetching a resource failed.
    Fetch(FetchError),
    /// The archive signature was not accepted: it did not verify against the
    /// keyring, or the key or signature was refused on its own terms.
    #[non_exhaustive]
    Signature {
        /// The URL of the release whose signature was checked.
        subject: String,
        /// Why the signature was not accepted.
        reason: String,
    },
    /// The release is malformed, expired, or does not offer what was asked: an
    /// architecture, a component, or an index for one of them.
    #[non_exhaustive]
    Release {
        /// The URL the release was fetched from.
        subject: String,
        /// What is wrong with the release.
        reason: String,
    },
    /// A package index could not be read: it does not decompress, or it expands
    /// past the length the release states for it.
    #[non_exhaustive]
    Index {
        /// The URL the index was fetched from.
        subject: String,
        /// What is wrong with the index.
        reason: String,
        /// The decoder's own failure, where the index is a stream it refused.
        /// `None` where nothing beneath the reason failed: an index that
        /// decodes past its stated length.
        source: Option<io::Error>,
    },
    /// A package shipped an entry whose path cannot be represented safely in
    /// the dpkg metadata derived from it.
    ///
    /// The message quotes the path with `{:?}`: it is the package's own
    /// spelling, and one holding a newline is what this refuses.
    #[non_exhaustive]
    MalformedEntry {
        /// The package that shipped it, by the name its index states.
        package: String,
        /// The offending path, lossily decoded.
        path: String,
    },
    /// The dependency closure could not be resolved.
    #[non_exhaustive]
    Resolve {
        /// Why the closure could not be resolved.
        reason: String,
    },
    /// Bytes did not have the digest the archive recorded for them.
    ///
    /// Either a mirror served something other than the resource the release or
    /// the index named, or a cached package no longer holds the bytes it was
    /// acquired under.
    ///
    /// The bytes are held to every digest the archive recorded, SHA-256 and
    /// SHA-512 alike, and the first that differs, SHA-256 first, is the one
    /// named.
    #[non_exhaustive]
    Digest {
        /// What was checked: the URL a resource was fetched from, or the path
        /// of a cached package read back to be installed.
        subject: String,
        /// The digest the archive recorded.
        expected: Digest,
        /// The digest the bytes actually have, under the same algorithm.
        actual: Digest,
    },
    /// The bootstrap's observer asked it to stop.
    ///
    /// A provisioning run surfaces it as [`ProvisionError::Cancelled`];
    /// [`Debian::resolve`] and [`Debian::available`] return it as it is.
    ///
    /// [`Debian::available`]: crate::provision::debian::Debian::available
    /// [`Debian::resolve`]: crate::provision::debian::Debian::resolve
    Cancelled,
    /// A dpkg wave exited unsuccessfully.
    #[non_exhaustive]
    Configure {
        /// Which wave failed.
        wave: &'static str,
        /// dpkg's exit status.
        status: ExitStatus,
        /// The packages dpkg named under `Errors were encountered while
        /// processing`, in the order it listed them.
        ///
        /// Empty when dpkg failed without naming any: it exits non-zero for
        /// reasons no package owns, and an empty list says only that the wave's
        /// output held no such list. Why each package failed is not here — dpkg
        /// writes that alongside the list, and it reaches a
        /// [`DebianObserver`] as
        /// [`DebianEvent::CommandOutput`].
        ///
        /// The names are on the error, rather than in the observer's stream
        /// alone, because the observer is optional: a caller that takes no
        /// progress events, or renders them only under a verbosity flag, still
        /// has to be told which package failed.
        ///
        /// Each is as the list spelled it. A maintainer script writes to the
        /// same stream, so a name here is the sandbox's text rather than one
        /// the index vouched for, and the error's message quotes each one.
        ///
        /// [`DebianEvent::CommandOutput`]: crate::provision::debian::DebianEvent::CommandOutput
        /// [`DebianObserver`]: crate::provision::debian::DebianObserver
        packages: Vec<String>,
    },
    /// Packages were not left in the installed state after configuration.
    #[non_exhaustive]
    NotConfigured {
        /// The packages the status database does not record as installed and
        /// configured: in a state short of `installed`, or flagged in error.
        packages: Vec<String>,
    },
    /// Launching a cage for a configuration wave failed.
    Launch(crate::Error),
    /// The pre-configure overlay could not be laid into the staging tree.
    Overlay(ProvisionError),
    /// A `.deb` presented to [`Pool::publish`] could not be read, or does not
    /// belong in the pool being written.
    ///
    /// [`Pool::publish`]: crate::provision::debian::pool::Pool::publish
    #[non_exhaustive]
    Deb {
        /// The `.deb` file concerned.
        path: PathBuf,
        /// What was wrong with it.
        reason: String,
    },
    /// The resolution could not be held to a
    /// [`pin`](crate::provision::debian::DebianBuilder::pin): the archives
    /// cannot supply a pinned package at its version and bytes, or the
    /// resolution asks for one from a release, or at a version, the pinned
    /// entry cannot answer. Each package's [`UnheldReason`] says which.
    ///
    /// [`UnheldReason`]: crate::provision::debian::pin::UnheldReason
    #[non_exhaustive]
    Pin {
        /// Every package the pin could not be held to, in name order, each
        /// carrying what the archives offer instead.
        unheld: Vec<UnheldPin>,
    },
    /// A [`Plan`] document could not be read, or a [`Plan`] could not be
    /// written as one.
    ///
    /// [`Plan`]: crate::provision::debian::plan::Plan
    #[non_exhaustive]
    PlanDocument {
        /// What is wrong with the document, or with the plan that could not be
        /// rendered as one.
        reason: String,
    },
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
    /// An entry could not be given the owner its package states.
    ///
    /// Carries what the child entered into the root's identity map reported,
    /// such as an id the map has no room for.
    Ownership(ProvisionError),
}

layer_error! {
    DebianError,
    accounts,
    /// This is the form the bootstrap's host-side steps use, where the path is
    /// composed from a contained tree and the operation is known before the
    /// call that might fail.
}

impl DebianError {
    /// A release document this layer cannot act on, naming which and why.
    pub(crate) fn release(subject: impl Into<String>, reason: impl Into<String>) -> DebianError {
        DebianError::Release {
            subject: subject.into(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for DebianError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DebianError::Config { reason } => {
                write!(f, "the Debian bootstrap is misconfigured: {reason}")
            }
            DebianError::Fetch(_) => f.write_str("the Debian bootstrap could not fetch a resource"),
            DebianError::Signature { subject, reason } => {
                write!(f, "the signature over {subject} was not accepted: {reason}")
            }
            DebianError::Release { subject, reason } => {
                write!(f, "the release {subject} is unusable: {reason}")
            }
            DebianError::Index {
                subject, reason, ..
            } => {
                write!(f, "the index {subject} is unusable: {reason}")
            }
            DebianError::MalformedEntry { package, path } => {
                write!(
                    f,
                    "the package {package} ships an unrepresentable path: {path:?}"
                )
            }
            DebianError::Resolve { reason } => write!(f, "dependency resolution failed: {reason}"),
            DebianError::Digest {
                subject,
                expected,
                actual,
            } => write!(
                f,
                "{subject} does not have the {} digest the archive recorded for it: \
                 expected {}, got {}",
                expected.algorithm().name(),
                expected.hex(),
                actual.hex(),
            ),
            DebianError::Cancelled => f.write_str("the bootstrap was cancelled"),
            DebianError::Configure {
                wave,
                status,
                packages,
            } => {
                write!(f, "the dpkg {wave} step exited with {status}")?;
                // Each name is quoted with `{:?}`: the list is read from what
                // the wave wrote to its stderr, which a maintainer script
                // writes too, so a control character in it is escaped rather
                // than handed to the terminal the error is printed on.
                for (at, package) in packages.iter().enumerate() {
                    let lead = if at == 0 { ", processing " } else { ", " };
                    write!(f, "{lead}{package:?}")?;
                }
                Ok(())
            }
            DebianError::NotConfigured { packages } => write!(
                f,
                "these packages were not configured: {}",
                packages.join(", "),
            ),
            DebianError::Launch(_) => f.write_str("a configuration step could not launch"),
            DebianError::Overlay(_) => {
                f.write_str("the pre-configure overlay could not be applied")
            }
            DebianError::Deb { path, reason } => {
                write!(
                    f,
                    "the .deb {} cannot be published: {reason}",
                    path.display()
                )
            }
            DebianError::Pin { unheld } => {
                let held = unheld
                    .iter()
                    .map(UnheldPin::to_string)
                    .collect::<Vec<_>>()
                    .join("; ");
                write!(f, "the resolution cannot be held to the pin: {held}")
            }
            DebianError::PlanDocument { reason } => {
                write!(f, "the Debian plan document is unusable: {reason}")
            }
            DebianError::Io { op, path, .. } => write!(
                f,
                "a Debian bootstrap step failed while {op} {}",
                path.display()
            ),
            DebianError::Ownership(_) => {
                f.write_str("an entry could not be given the owner its package states")
            }
        }
    }
}

impl std::error::Error for DebianError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DebianError::Fetch(err) => Some(err),
            DebianError::Index {
                source: Some(source),
                ..
            } => Some(source),
            DebianError::Launch(err) => Some(err),
            DebianError::Overlay(err) => Some(err),
            DebianError::Io { source, .. } => Some(source),
            DebianError::Ownership(err) => Some(err),
            _ => None,
        }
    }
}

impl From<crate::Error> for DebianError {
    fn from(err: crate::Error) -> Self {
        DebianError::Launch(err)
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::causes::{assert_layered, os_error};

    use super::*;
    use crate::ErrorChain;

    #[test]
    fn a_failed_wave_reads_as_the_step_and_the_packages() {
        // The names are the whole point of carrying them, so the rendering is
        // asserted rather than left to the Display arm's own care.
        let named = DebianError::Configure {
            wave: "configure",
            status: ExitStatus::exited(1),
            packages: vec!["systemd".to_string(), "udev".to_string()],
        };
        assert_eq!(
            named.to_string(),
            "the dpkg configure step exited with exit code 1, processing \"systemd\", \"udev\"",
        );
        let unnamed = DebianError::Configure {
            wave: "unpack",
            status: ExitStatus::exited(2),
            packages: Vec::new(),
        };
        assert_eq!(
            unnamed.to_string(),
            "the dpkg unpack step exited with exit code 2",
        );
    }

    #[test]
    fn no_message_repeats_its_cause() {
        let fetch = || FetchError::io("connecting", "http://mirror.invalid/x", os_error());
        let errors: [Box<dyn std::error::Error>; 6] = [
            Box::new(DebianError::Fetch(fetch())),
            Box::new(DebianError::Launch(crate::Error::IdentityMap(
                crate::IdMapError::map_write("uid_map", os_error()),
            ))),
            Box::new(DebianError::Overlay(ProvisionError::io(
                "copying",
                "/srv/overlay",
                os_error(),
            ))),
            Box::new(DebianError::io("reading", "/srv/staging", os_error())),
            Box::new(DebianError::Index {
                subject: "http://mirror.invalid/Packages.xz".to_string(),
                reason: "it does not decompress".to_string(),
                source: Some(os_error()),
            }),
            Box::new(ProvisionError::other(DebianError::Fetch(fetch()))),
        ];
        for error in &errors {
            assert_layered(error.as_ref(), &ErrorChain::new(error.as_ref()).to_string());
        }
    }
}
