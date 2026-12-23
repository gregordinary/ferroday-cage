//! The error a provisioner and every operation on a provisioned tree reports
//! ([`ProvisionError`]).

use std::path::PathBuf;
use std::{fmt, io};

use super::changes::ApplyRefusal;
use crate::failure::path_io_error;

/// An error from provisioning a rootfs.
///
/// Provisioning is a separate act from launching a sandbox, and carries its
/// own error type; it never appears inside [`Error`](crate::Error).
///
/// As with every error type in this crate, the message says what failed and on
/// what, and the cause underneath is returned from
/// [`source`](std::error::Error::source) rather than repeated in it: an OS
/// error, or a provisioner's own error under [`Other`](Self::Other). Print one
/// through [`ErrorChain`](crate::ErrorChain) to show the whole chain.
#[derive(Debug)]
#[non_exhaustive]
pub enum ProvisionError {
    /// The destination path cannot host a rootfs directory.
    ///
    /// The path has no final component, or something that is not a
    /// directory already exists there, or its name leaves no room for the
    /// names a publication keeps beside it: a staging tree's is the name with
    /// 23 bytes more, and no name is longer than 255 bytes.
    #[non_exhaustive]
    DestUnusable {
        /// The destination as it was given.
        path: PathBuf,
    },
    /// A host I/O operation failed.
    ///
    /// That includes reading an archive: a source that fails to deliver what
    /// it holds, a file's read error or a stream's reset connection, is this,
    /// naming the archive, rather than [`Archive`](Self::Archive). It is the
    /// host's failure, and a retry may succeed where one of the archive's
    /// would not.
    #[non_exhaustive]
    Io {
        /// What the operation was doing.
        op: &'static str,
        /// The path the operation concerned.
        path: PathBuf,
        /// The underlying I/O error.
        source: io::Error,
    },
    /// The archive is malformed or truncated.
    ///
    /// What it declares is refused, or the compression it is wrapped in does
    /// not decode. The second carries the decoder's own failure as its
    /// [`source`](std::error::Error::source).
    #[non_exhaustive]
    Archive {
        /// The archive, as the caller named it: its file, or a stand-in for a
        /// stream that has none. Empty for an archive held in memory, which a
        /// caller names in an error of its own.
        path: PathBuf,
        /// The archive offset of the offending block, in bytes of the
        /// uncompressed stream.
        offset: u64,
        /// What was wrong.
        reason: String,
        /// The decoder's refusal of the compressed stream, where that is what
        /// was wrong.
        source: Option<io::Error>,
    },
    /// An archive entry attempted to reach outside the extraction root.
    ///
    /// The entry's path or hardlink target is absolute, contains `..`, or
    /// carries a NUL byte that would truncate it, or its resolution was carried
    /// out of the tree by a rename made while it ran. A symbolic link in the tree resolves
    /// inside the rootfs being extracted, as it does for the root itself, so it
    /// carries no entry outside: one naming a host path names the rootfs's own
    /// path of that name. Containment is enforced by the kernel during path
    /// resolution, not by inspecting the path text.
    ///
    /// This variant asserts a containment failure and nothing else. An entry
    /// refused for any other reason is [`EntryRefused`](Self::EntryRefused).
    #[non_exhaustive]
    EntryUnsafe {
        /// The entry's path as recorded in the archive.
        path: PathBuf,
        /// What was unsafe about it.
        reason: String,
    },
    /// An entry cannot be handled as it stands, for a reason that is not a
    /// containment failure.
    ///
    /// A malformed archive — a path component that is not a directory, a path
    /// through a loop of symbolic links, an empty symlink target — a source
    /// tree past a limit the copy protocol can carry
    /// (its depth, an entry name, a link target), or a source id the
    /// destination's identity map has no place for.
    ///
    /// Distinct from [`EntryUnsafe`](Self::EntryUnsafe), which means an entry
    /// tried to reach outside the tree it was being written into. Nothing here
    /// did.
    #[non_exhaustive]
    EntryRefused {
        /// The entry's path: as recorded in the archive, or as it sits in the
        /// source tree.
        path: PathBuf,
        /// Why it was refused.
        reason: String,
    },
    /// The file is not a tar archive, either as it stands or decompressed from
    /// a recognized compression format: it holds fewer bytes than one header,
    /// or its first block is no tar header.
    #[non_exhaustive]
    FormatUnrecognized {
        /// The file as it was given.
        path: PathBuf,
    },
    /// The run was cancelled through the observer.
    ///
    /// Reported by a provisioner whose [`ProvisionRequest::cancelled`] check
    /// answered `true`, and by a publication cancelled while it waited for the
    /// destination's lock. [`ensure`] removes the staging tree, so the
    /// destination is left absent, as it is for any other failed run.
    ///
    /// [`ProvisionRequest::cancelled`]: crate::provision::ProvisionRequest::cancelled
    /// [`ensure`]: crate::provision::ensure
    Cancelled,
    /// A failure from a provisioner outside this crate.
    ///
    /// The stable channel through which a provisioner implemented elsewhere
    /// reports its own error type; build one with [`ProvisionError::other`].
    #[non_exhaustive]
    Other {
        /// The provisioner's own error.
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// A removal's destination names no tree: the path is empty, or has no
    /// final component, such as `.`, `..` or `/`.
    ///
    /// A removal unlinks its destination from the directory above it, so the
    /// path has to end in a name to unlink. An empty path is refused rather
    /// than read as one with nothing at it, since it is almost always a
    /// variable that was never set, and a removal of it would succeed having
    /// removed nothing.
    #[non_exhaustive]
    RemoveDestInvalid {
        /// The destination as it was given.
        path: PathBuf,
    },
    /// A tree could not be removed: it holds files owned through an
    /// identity map, and no delegate can establish that map to act on them.
    ///
    /// A range-mapped sandbox writes real ownership, so its rootfs can hold
    /// files the plain calling user cannot delete. [`remove`] escalates by
    /// re-entering the same map; this error is the escalation finding no
    /// delegate, with the reason naming what the host is missing.
    ///
    /// [`remove`]: crate::provision::remove
    #[non_exhaustive]
    RemoveUnprivileged {
        /// The tree that could not be removed.
        path: PathBuf,
        /// The removal failure that triggered the escalation.
        source: io::Error,
        /// Why no delegate could establish the identity map.
        reason: String,
    },
    /// A tree could not be exported: it holds files owned through a range
    /// identity map, and no delegate can establish that map to read them at
    /// their intended ownership.
    ///
    /// [`export_tar`] re-enters the map the tree was built under so a file the
    /// rootfs means as a system id is read as that id, not the host
    /// subordinate id it is stored as. This error is that re-entry finding no
    /// delegate for a range map, with the reason naming what the host is
    /// missing.
    ///
    /// [`export_tar`]: crate::provision::export::export_tar
    #[cfg(feature = "tarball")]
    #[non_exhaustive]
    ExportUnprivileged {
        /// The tree that could not be exported.
        path: PathBuf,
        /// Why no delegate could establish the identity map.
        reason: String,
    },
    /// An export's destination file lies inside the tree being exported.
    ///
    /// The archive would be a member of its own source: the walk reaches the
    /// file it is being written to, and what lands in the archive depends on
    /// how far the encoder had got when the walk arrived there. Reported by
    /// [`Export::write_to_path`], which names the destination and so can see
    /// it; [`Export::write_to`] takes a sink it cannot locate, and a caller
    /// that opens a file inside the tree itself gets the archive it asked for.
    ///
    /// [`Export::write_to`]: crate::provision::export::Export::write_to
    /// [`Export::write_to_path`]: crate::provision::export::Export::write_to_path
    #[cfg(feature = "tarball")]
    #[non_exhaustive]
    ExportDestInside {
        /// The destination as it was given.
        path: PathBuf,
        /// The tree it lies inside.
        rootfs: PathBuf,
    },
    /// A copy into a rootfs owned through a range map could not establish that
    /// map.
    ///
    /// Creating an entry owned by a mapped id needs a process inside the map,
    /// and no delegate could establish one.
    // The sentence links a feature-gated variant, so its doc text is gated on
    // the feature: present in the canonical all-features build, absent — link
    // and all — from a no-feature `cargo doc`.
    #[cfg_attr(
        feature = "tarball",
        doc = "
It is the mirror of [`ExportUnprivileged`](Self::ExportUnprivileged),
which arises for the same reason.
"
    )]
    #[non_exhaustive]
    CopyUnprivileged {
        /// The rootfs that could not be copied into.
        path: PathBuf,
        /// Why no delegate could establish the identity map.
        reason: String,
    },
    /// A file changed while it was being read, so the result could not
    /// reproduce it.
    ///
    /// A [`CopyIn`] reports it for a file in its source, and an export for a
    /// file in the tree it archives. Both commit a file's length before they
    /// read its contents, and the far side of the walk counts exactly that many
    /// bytes. A file that grew or shrank in between is therefore written
    /// truncated or zero-padded, and the run reports this rather than
    /// presenting the result as a copy. A copy also reports a name that stopped
    /// naming the file it had inspected before it opened it. A tree changing
    /// underneath a walk is something the caller would rather hear about than
    /// discover later.
    ///
    /// [`CopyIn`]: crate::provision::copyin::CopyIn
    #[non_exhaustive]
    SourceChanged {
        /// The file that changed.
        path: PathBuf,
        /// The length the walk recorded for it.
        recorded: u64,
    },
    /// An overlay names no layer of a kind a [`ChangeSet`] needs: no upper,
    /// or no lower.
    ///
    /// [`ChangeSet`]: crate::provision::changes::ChangeSet
    #[non_exhaustive]
    OverlayLayerMissing {
        /// The kind of layer it names none of.
        layer: crate::OverlayLayer,
    },
    /// An [`Apply`] refused changes it was given, and wrote nothing.
    ///
    /// [`Apply`]: crate::provision::changes::Apply
    #[non_exhaustive]
    ApplyRefused {
        /// The target, as the caller named it.
        target: PathBuf,
        /// Each refused change, with why.
        refusals: Vec<ApplyRefusal>,
    },
    /// An [`Apply`] stopped while giving the entries it staged their names, or
    /// could not give a directory its mode and attributes: the target holds the
    /// changes in `applied` whole, and the one at `path` not at all or in part.
    ///
    /// [`Apply`]: crate::provision::changes::Apply
    #[non_exhaustive]
    ApplyIncomplete {
        /// The target, as the caller named it.
        target: PathBuf,
        /// The paths of the changes written, in the order they were.
        applied: Vec<PathBuf>,
        /// The path of the change the apply stopped at.
        path: PathBuf,
        /// What stopped it.
        source: io::Error,
    },
    /// A tree could not be worked on under the single-identity map: the
    /// calling process is not dumpable, so the child that enters the map
    /// cannot write it.
    ///
    /// An export, a copy in, and a removal that escalates work in a forked
    /// child under the tree's identity map, and under the single-identity map
    /// the child writes its own. The kernel gives a process it does not dump,
    /// and a child forked from it, `/proc/<pid>` files owned by root of its
    /// user namespace, which the child is not inside the namespace it created,
    /// so the run is refused before it forks; see
    /// [`Error::NotDumpable`](crate::Error::NotDumpable). A range map is
    /// written by a delegate, which this does not judge.
    #[non_exhaustive]
    NotDumpable {
        /// The tree the run was to work on.
        path: PathBuf,
    },
    /// A copy of a host tree into a root names a destination that is the tree
    /// being copied, or lies inside it.
    ///
    /// The walk would reach what it writes: a [`CopyIn`] would descend into its
    /// own copy until the depth it walks to stopped it, and a provisioner's
    /// pre-configure overlay, or a [`ChangeSet::fork`] of an upper, would copy
    /// until the disk filled. Refused before
    /// anything is written. The two are compared by device and inode, so a
    /// destination a link or a bind mount presents at another path is
    /// recognised.
    ///
    /// [`ChangeSet::fork`]: crate::provision::ChangeSet::fork
    /// [`CopyIn`]: crate::provision::CopyIn
    #[non_exhaustive]
    CopyDestInside {
        /// The destination as it was given.
        path: PathBuf,
        /// The tree being copied, as it was given.
        tree: PathBuf,
    },
}

impl ProvisionError {
    /// An [`Archive`](Self::Archive) refusal of the archive at `path`, for what
    /// it declares `offset` bytes into it.
    pub(crate) fn archive(
        path: impl Into<PathBuf>,
        offset: u64,
        reason: impl Into<String>,
    ) -> ProvisionError {
        ProvisionError::Archive {
            path: path.into(),
            offset,
            reason: reason.into(),
            source: None,
        }
    }

    /// An [`EntryRefused`](Self::EntryRefused) refusal of the entry at `path`.
    pub(crate) fn entry_refused(
        path: impl Into<PathBuf>,
        reason: impl Into<String>,
    ) -> ProvisionError {
        ProvisionError::EntryRefused {
            path: path.into(),
            reason: reason.into(),
        }
    }

    /// This failure, reported inside an error of the caller's own that names
    /// `file` already: an [`Archive`](Self::Archive) refusal of that very file
    /// loses its path, and renders as one of an archive held in memory does,
    /// which its caller names. Any other failure is returned as it is.
    ///
    /// For a layer that reads a package file and reports a refusal of it in its
    /// own terms, so the rendered chain names the file once.
    pub(crate) fn named_by_caller(self, file: &std::path::Path) -> ProvisionError {
        match self {
            ProvisionError::Archive {
                path,
                offset,
                reason,
                source,
            } if path == file => ProvisionError::Archive {
                path: PathBuf::new(),
                offset,
                reason,
                source,
            },
            other => other,
        }
    }

    /// Wraps a provisioner's own error.
    ///
    /// The channel for a [`Provisioner`] implemented outside this crate: its
    /// error type travels intact and is reachable through
    /// [`source`](std::error::Error::source), so a consumer can downcast to it.
    /// The wrapper's own message says only that provisioning failed, and the
    /// provisioner's error is the next layer of the chain.
    ///
    /// # Example
    ///
    /// ```
    /// use std::error::Error as _;
    ///
    /// use ferroday_cage::ErrorChain;
    /// use ferroday_cage::provision::ProvisionError;
    ///
    /// let err = ProvisionError::other("the mirror rejected the request");
    /// let cause = err.source().expect("the provisioner's error");
    /// assert_eq!(cause.to_string(), "the mirror rejected the request");
    /// assert_eq!(
    ///     ErrorChain::new(&err).to_string(),
    ///     "provisioning failed: the mirror rejected the request",
    /// );
    /// ```
    ///
    /// [`Provisioner`]: crate::provision::Provisioner
    pub fn other(source: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> ProvisionError {
        ProvisionError::Other {
            source: source.into(),
        }
    }
}

path_io_error! {
    ProvisionError,
    /// ```
    /// use std::fs;
    ///
    /// use ferroday_cage::provision::ProvisionError;
    ///
    /// # fn read(path: &std::path::Path) -> Result<Vec<u8>, ProvisionError> {
    /// fs::read(path).map_err(ProvisionError::at("reading", path))
    /// # }
    /// ```
}

impl fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProvisionError::DestUnusable { path } if path.as_os_str().is_empty() => {
                f.write_str("cannot publish a rootfs at an empty path")
            }
            ProvisionError::DestUnusable { path } => write!(
                f,
                "cannot publish a rootfs at {}: the path has no final component, is not a \
                 directory, or has a name too long for the names kept beside it",
                path.display(),
            ),
            // A path in this variant, and in the entry variants below, may be
            // an archive's own spelling of an entry, or a name a sandbox wrote
            // into a tree, so it is quoted: `{:?}` escapes a control character
            // rather than handing it to the terminal the error is printed on.
            // A path the caller configured reads the same way, which keeps one
            // rule per variant rather than one per site that builds it.
            ProvisionError::Io { op, path, .. } => {
                write!(f, "provisioning failed while {op} {path:?}")
            }
            ProvisionError::Archive {
                path,
                offset,
                reason,
                ..
            } if path.as_os_str().is_empty() => {
                write!(f, "malformed archive at offset {offset}: {reason}")
            }
            ProvisionError::Archive {
                path,
                offset,
                reason,
                ..
            } => write!(f, "malformed archive {path:?} at offset {offset}: {reason}"),
            ProvisionError::EntryUnsafe { path, reason } => write!(
                f,
                "the archive entry {path:?} reaches outside the extraction root: {reason}",
            ),
            ProvisionError::EntryRefused { path, reason } => {
                write!(f, "the entry {path:?} was refused: {reason}")
            }
            ProvisionError::FormatUnrecognized { path } => write!(
                f,
                "{} is not a tar archive, either as it stands or in a recognized compression \
                 format",
                path.display(),
            ),
            ProvisionError::Cancelled => f.write_str("provisioning was cancelled"),
            // The provisioner's own error says what failed; this layer says
            // only that it was provisioning, and leaves the rest to `source`.
            ProvisionError::Other { .. } => f.write_str("provisioning failed"),
            ProvisionError::RemoveDestInvalid { path } if path.as_os_str().is_empty() => {
                f.write_str("cannot remove a tree at an empty path")
            }
            ProvisionError::RemoveDestInvalid { path } => write!(
                f,
                "cannot remove {}: the path has no final component",
                path.display(),
            ),
            ProvisionError::RemoveUnprivileged { path, reason, .. } => write!(
                f,
                "cannot remove {}: the tree holds ids the caller cannot act on, and no delegate \
                 can establish the identity map to remove them ({reason})",
                path.display(),
            ),
            ProvisionError::CopyUnprivileged { path, reason } => write!(
                f,
                "cannot copy into {}: the rootfs is owned through a range identity map, \
                 and no delegate can establish the map to write it ({reason})",
                path.display(),
            ),
            ProvisionError::SourceChanged { path, recorded } => write!(
                f,
                "{path:?} changed while it was being read: {recorded} bytes were recorded for it, \
                 which is no longer what it holds",
            ),
            ProvisionError::OverlayLayerMissing { layer } => {
                write!(f, "the overlay names no {layer} layer")
            }
            ProvisionError::ApplyRefused { target, refusals } => {
                write!(
                    f,
                    "cannot apply the changes to {}: {} of them are refused",
                    target.display(),
                    refusals.len(),
                )?;
                for (at, refusal) in refusals.iter().take(REFUSALS_NAMED).enumerate() {
                    f.write_str(if at == 0 { " (" } else { "; " })?;
                    write!(f, "{refusal}")?;
                }
                match refusals.len().checked_sub(REFUSALS_NAMED) {
                    Some(0) | None if refusals.is_empty() => Ok(()),
                    Some(0) | None => f.write_str(")"),
                    Some(more) => write!(f, "; and {more} more)"),
                }
            }
            ProvisionError::ApplyIncomplete {
                target,
                applied,
                path,
                ..
            } => write!(
                f,
                "applying the changes to {} stopped at {path:?}, after {} were applied",
                target.display(),
                applied.len(),
            ),
            #[cfg(feature = "tarball")]
            ProvisionError::ExportUnprivileged { path, reason } => write!(
                f,
                "cannot export {}: the tree holds ids owned through a range identity map, \
                 and no delegate can establish the map to read them ({reason})",
                path.display(),
            ),
            #[cfg(feature = "tarball")]
            ProvisionError::ExportDestInside { path, rootfs } => write!(
                f,
                "cannot write the archive to {}: it lies inside {}, the tree being exported, \
                 so the archive would be a member of itself",
                path.display(),
                rootfs.display(),
            ),
            ProvisionError::NotDumpable { path } => write!(
                f,
                "cannot work on {} under the single-identity map: the calling process is not \
                 dumpable, so the child that enters the map cannot write it",
                path.display(),
            ),
            ProvisionError::CopyDestInside { path, tree } => write!(
                f,
                "cannot copy {} into {}: the destination is, or lies inside, the tree being \
                 copied, so the copy would reach what it writes",
                tree.display(),
                path.display(),
            ),
        }
    }
}

/// How many refused changes [`ProvisionError::ApplyRefused`]'s message names;
/// its field holds them all.
const REFUSALS_NAMED: usize = 5;

impl std::error::Error for ProvisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ProvisionError::Io { source, .. } => Some(source),
            ProvisionError::Archive {
                source: Some(source),
                ..
            } => Some(source),
            ProvisionError::Other { source } => Some(source.as_ref()),
            ProvisionError::RemoveUnprivileged { source, .. } => Some(source),
            ProvisionError::ApplyIncomplete { source, .. } => Some(source),
            _ => None,
        }
    }
}
