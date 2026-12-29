//! What an overlay records in its upper, and what its merged view shows.
//!
//! [`is_whiteout`] and [`is_opaque`] read the two markers an overlay writes to
//! hide what lies beneath, and [`merged_lookup`] what the layers show at a path
//! through them.
//!
//! # A tree staged over a lower layer
//!
//! A layered build writes into an overlay upper, and the overlay shows that
//! upper over a read-only base. The kernel merges a directory only with a
//! directory, so a directory the upper creates where the base holds a symbolic
//! link to one hides the link: a base whose `/lib64` is `usr/lib64` loses its
//! dynamic linker the moment an increment's `lib64/` becomes a real directory in
//! the upper. [`copy_up`] is the answer. Before a chain is created in the upper,
//! it walks the chain through the merged view and makes the upper hold what
//! that view holds along it, so the kernel's own resolution in the upper then
//! goes where it would go in the mounted overlay.
//!
//! An entry it carries up keeps what the overlay's own copy-up keeps: a
//! directory's extended attributes, which the walk gives it, and its mode and
//! time, which the caller states; a link's target and time; and the owner and
//! group of either. Ownership is the one part the calling user cannot give, so
//! the walk records what is owed and the caller hands it to the copy-in child,
//! which sets it from inside the tree's identity map.

#[cfg(feature = "tarball")]
mod layered;

use std::ffi::CStr;
use std::ffi::OsStr;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::path::PathBuf;

use rustix::fs::{FileType, Stat};
use rustix::io::Errno;

use super::containment;
use super::rooted::{Rooted, components};
use super::status::Status;
use super::xattr::Named;

#[cfg(feature = "tarball")]
pub(super) use layered::{Reached, child_is_opaque, copy_up, mark_opaque, modified};

/// Whether `stat` describes an overlay whiteout: a character device numbered
/// `0:0`, which the overlay shows as nothing at all, hiding whatever a lower
/// layer holds at the name.
///
/// The one definition.
/// [`Status::is_whiteout`](crate::provision::status::Status::is_whiteout) is its
/// predicate form for the host-side steps, the launch's placeholder checks among
/// them, which reach `provision` only through `Rooted`.
pub(super) fn is_whiteout(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::CharacterDevice && stat.st_rdev == 0
}

/// The extended attribute an overlay marks an opaque directory with.
///
/// Every overlay this library mounts carries `userxattr`, which keeps the
/// overlay's own attributes in the `user.overlay.` namespace rather than
/// `trusted.overlay.`, where an unprivileged process could neither read nor
/// write them.
pub(super) const OPAQUE: &CStr = c"user.overlay.opaque";

/// Whether the directory `dir` carries the overlay's opaque marker, so the
/// overlay shows nothing of a lower layer beneath it.
///
/// The marker is the value `y`. The overlay gives the attribute one other
/// value, `x`, which says a directory holds whiteouts of another form and is
/// not opaque. A directory without the attribute, or on a filesystem without
/// `user.` attributes, carries no marker; any other failure to read it is the
/// caller's to report. `dir` must be open for reading: an `O_PATH` descriptor
/// cannot be asked for an attribute.
///
/// The one answer to the question: the layered walk ([`copy_up`]), a package
/// database's reading of what an upper hides, and the launch's placeholder checks
/// through [`Rooted::is_opaque`](crate::provision::rooted::Rooted::is_opaque)
/// all ask it here. The layered walk asks it of a directory the caller cannot
/// open for reading too, as far as that can be answered (`child_is_opaque`).
pub(super) fn is_opaque(dir: BorrowedFd<'_>) -> Result<bool, Errno> {
    let mut value = [0u8; 1];
    match rustix::fs::fgetxattr(dir, OPAQUE, &mut value) {
        Ok(read) => Ok(value[..read] == *b"y"),
        Err(Errno::NODATA | Errno::NOTSUP | Errno::RANGE) => Ok(false),
        Err(errno) => Err(errno),
    }
}

/// What a symbolic link at an ancestor of a path does, in a layer above
/// another, to the layers beneath it.
///
/// Each layer is read on its own, with symbolic links resolved inside it,
/// where the merged view resolves a link across layers, so a link at an
/// ancestor is the one shape the per-layer reading cannot answer exactly. A
/// caller says which approximation its question wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum AncestorLink {
    /// The link passes the question down to the layers beneath, rather than
    /// deciding it. Right for the links a provisioned root carries, such as a
    /// merged-usr `bin`, since every layer that has one has the same one.
    PassesDown,
    /// The link hides the layers beneath, as any non-directory does, since
    /// only a directory merges with what lies beneath it. Right for a path
    /// that names an entry rather than resolving to one, such as a package
    /// database's entry directory, or one whose links are already followed.
    Hides,
}

/// What an overlay's merged view shows at a path, as [`merged_lookup`] reads
/// it, and which layer decides it.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum Merged {
    /// An entry, of whatever kind, which the layer at index `layer` holds.
    Entry {
        /// The index of the layer that holds it.
        layer: usize,
        /// What it is there, as the lookup found it.
        status: Status,
    },
    /// Nothing: the layer at index `layer` hides the path from every layer
    /// beneath it. Where `whiteout`, by a whiteout at the path itself;
    /// otherwise by what it holds at an ancestor.
    Hidden {
        /// The index of the layer that hides it.
        layer: usize,
        /// Whether a whiteout at the path itself is what hides it.
        whiteout: bool,
    },
    /// Nothing: no layer holds an entry at the path, and none hides it.
    Absent,
}

/// What the merged view of `layers` shows at `relative`.
///
/// `layers` is in the order overlayfs consults them: the upper, then the lowers
/// from the last stacked down to the base. The first layer holding an entry at
/// the path decides. A whiteout there, a character device numbered 0:0, hides
/// the name from every layer below; anything else is the entry the merged view
/// shows. A layer holding nothing at the path passes the question down, unless
/// it hides the directory the path lies in: a whiteout or another non-directory
/// at an ancestor, or an ancestor directory marked opaque, behind which the
/// layers below do not show. `link` says what a symbolic link at an ancestor
/// does there.
///
/// The ancestors of the last layer are not walked, since there is nothing
/// beneath it for them to hide.
///
/// # Errors
///
/// Returns the failure of any `stat` or opaque-marker read the walk needed. A
/// caller that cannot answer without one says so rather than guessing.
pub(crate) fn merged_lookup(
    layers: &[&Rooted],
    relative: &Path,
    link: AncestorLink,
) -> io::Result<Merged> {
    // An ancestor naming the tree's top, the empty path, `.` or a bare `/`, is
    // every layer's own directory rather than an entry one holds, and is what
    // `components` refuses.
    let ancestors: Vec<&Path> = relative
        .ancestors()
        .skip(1)
        .filter(|ancestor| components(ancestor).is_ok())
        .collect();
    for (at, layer) in layers.iter().enumerate() {
        match layer.stat(relative)? {
            Some(stat) if stat.is_whiteout() => {
                return Ok(Merged::Hidden {
                    layer: at,
                    whiteout: true,
                });
            }
            Some(status) => return Ok(Merged::Entry { layer: at, status }),
            None => {}
        }
        if at + 1 == layers.len() {
            break;
        }
        let hidden = Merged::Hidden {
            layer: at,
            whiteout: false,
        };
        // Outermost ancestor first, as the kernel walks the path.
        for ancestor in ancestors.iter().rev() {
            // Nothing here at or below this ancestor: the layers beneath
            // decide.
            let Some(stat) = layer.stat(ancestor)? else {
                break;
            };
            match FileType::from_raw_mode(stat.stat().st_mode) {
                FileType::Directory if layer.is_opaque(ancestor)? => return Ok(hidden),
                FileType::Directory => {}
                FileType::Symlink if link == AncestorLink::PassesDown => break,
                // A whiteout, a link that hides, or a file standing where a
                // directory would have to be: nothing below shows through here.
                _ => return Ok(hidden),
            }
        }
    }
    Ok(Merged::Absent)
}

/// The path `relative` leads to in the merged view of `layers`, with no symbolic
/// link on it, the last name's own included, or `None` where it leads nowhere.
///
/// For a file the root itself would open by the path, which one layer may hold
/// and a link in another lead to, so no one layer resolves it. Links resolve as
/// the root resolves them once it is in use: an absolute one from the top, where
/// `..` stays. A loop of links, or more of them than the kernel follows, leads
/// nowhere.
///
/// # Errors
///
/// Returns the failure of any lookup the walk needed, as [`merged_lookup`] does.
pub(super) fn merged_resolve(layers: &[&Rooted], relative: &Path) -> io::Result<Option<PathBuf>> {
    let mut found = PathBuf::new();
    let mut pending = std::collections::VecDeque::new();
    containment::splice(relative.as_os_str().as_bytes(), &mut pending);
    let mut follows = 0;
    while let Some(name) = pending.pop_front() {
        match name.as_slice() {
            b"" | b"." => continue,
            b".." => {
                found.pop();
                continue;
            }
            _ => found.push(OsStr::from_bytes(&name)),
        }
        // No link is on the path so far, so one at the name is all there is to
        // follow.
        let Merged::Entry { layer, status } = merged_lookup(layers, &found, AncestorLink::Hides)?
        else {
            return Ok(None);
        };
        if !status.is_symlink() {
            continue;
        }
        let Some(target) = layers[layer].link_target(&found)? else {
            continue;
        };
        follows += 1;
        if follows > containment::MAX_FOLLOWS {
            return Ok(None);
        }
        match target.first() {
            Some(b'/') => found.clear(),
            _ => {
                found.pop();
            }
        }
        containment::splice(&target, &mut pending);
    }
    Ok(Some(found))
}

/// The overlay record an attribute named `name` with `value` is, where the
/// reader would read it otherwise than the kernel: a redirect, a metadata-only
/// copy, a whiteout of the attribute form, or a directory marked as holding
/// such whiteouts.
///
/// Matched by exact name: an attribute a command sets named `user.overlay.`
/// is kept escaped, as `user.overlay.overlay.`, and is none of these.
pub(super) fn misread_record(name: &[u8], value: &[u8]) -> Option<&'static str> {
    match name {
        b"user.overlay.redirect" => Some("user.overlay.redirect"),
        b"user.overlay.metacopy" => Some("user.overlay.metacopy"),
        b"user.overlay.whiteout" => Some("user.overlay.whiteout"),
        b"user.overlay.opaque" if value != b"y" => Some("user.overlay.opaque other than \"y\""),
        _ => None,
    }
}

/// Whether the attribute `name` is one [`misread_record`] judges by its value,
/// the opaque marker among them, so a reader of the records reads that value.
/// No record holds an empty value the reader reads as the kernel does.
pub(super) fn is_record(name: &[u8]) -> bool {
    misread_record(name, b"").is_some()
}

/// Whether `named`, the attributes read off a directory, its records among
/// them ([`is_record`]), hold the opaque marker: [`is_opaque`] of attributes
/// already read.
pub(super) fn holds_opaque(named: &Named) -> bool {
    named
        .iter()
        .any(|(name, value)| name.as_slice() == OPAQUE.to_bytes() && value == b"y")
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;

    #[test]
    fn a_link_at_an_ancestor_passes_down_or_hides_as_the_caller_says() {
        // A merged-usr root's `lib` is a link in every layer that has one, so a
        // question about what lies beneath it is the base's to answer; a
        // package database's entry is named rather than resolved, so a link at
        // a directory of its path hides the base's entry as a file would.
        let base_dir = Scratch::new("merged-base");
        let upper_dir = Scratch::new("merged-upper");
        let base = Rooted::open(&base_dir).unwrap();
        let upper = Rooted::open(&upper_dir).unwrap();
        base.write("lib/x", b"x").unwrap();
        upper.symlink("usr/lib", "lib").unwrap();
        let layers = [&upper, &base];
        let x = Path::new("lib/x");

        assert!(matches!(
            merged_lookup(&layers, x, AncestorLink::PassesDown).unwrap(),
            Merged::Entry { layer: 1, .. }
        ));
        assert!(matches!(
            merged_lookup(&layers, x, AncestorLink::Hides).unwrap(),
            Merged::Hidden {
                layer: 0,
                whiteout: false
            }
        ));
        assert_eq!(
            Rooted::read_merged(&layers, x, 16, AncestorLink::PassesDown).unwrap(),
            Some(b"x".to_vec()),
        );
        assert_eq!(
            Rooted::read_merged(&layers, x, 16, AncestorLink::Hides).unwrap(),
            None
        );

        // What the upper holds itself is its own, whatever the rule; what no
        // layer holds is absent.
        upper.write("usr/lib/x", b"upper").unwrap();
        assert!(matches!(
            merged_lookup(&layers, x, AncestorLink::Hides).unwrap(),
            Merged::Entry { layer: 0, .. }
        ));
        assert!(matches!(
            merged_lookup(&layers, Path::new("lib/y"), AncestorLink::PassesDown).unwrap(),
            Merged::Absent
        ));
    }

    #[test]
    fn a_path_from_the_trees_top_is_looked_up_through_the_layers_beneath() {
        // A path spelled from the tree's top, as a root's files name
        // themselves, walks the same ancestors as its relative spelling: the
        // top itself is every layer's directory, and no entry to look at.
        let base_dir = Scratch::new("merged-top-base");
        let upper_dir = Scratch::new("merged-top-upper");
        let base = Rooted::open(&base_dir).unwrap();
        let upper = Rooted::open(&upper_dir).unwrap();
        base.write("etc/passwd", b"root:x:0:0::/root:/bin/sh\n")
            .unwrap();
        let layers = [&upper, &base];

        for spelled in ["/etc/passwd", "./etc/passwd", "etc/passwd"] {
            assert!(
                matches!(
                    merged_lookup(&layers, Path::new(spelled), AncestorLink::PassesDown),
                    Ok(Merged::Entry { layer: 1, .. })
                ),
                "{spelled}"
            );
        }
        assert!(matches!(
            merged_lookup(&layers, Path::new("/etc/shadow"), AncestorLink::Hides),
            Ok(Merged::Absent)
        ));
    }
}
