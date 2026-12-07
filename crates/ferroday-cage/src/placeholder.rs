//! The mount targets a launch creates as placeholders.
//!
//! A file bind needs its target to exist, so where the root ships none the
//! launch creates an empty file for it: the managed `/etc/resolv.conf` bind of
//! host networking, or a file bind a caller configures. The file is the
//! sandbox's contribution, not the root's, and goes once the sandbox is gone.
//! [`created_file_targets`] decides, as a cage is built, which targets those
//! are and where each lands on the host: in a plain root, in an overlay root's
//! upper, or in the upper of an overlay mount. A name the upper had whited out
//! is recorded as such, so that the whiteout can be put back.

use std::ffi::{CStr, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::mechanism::{ManagedPlaceholders, ManagedTarget, MountAction, MountOp};
use crate::provision::rooted::{AncestorLink, Merged, Rooted, merged_lookup};
use crate::spec::covers;

/// The host directories a sandbox's root is made of, as far as the mount
/// targets the launch creates are concerned.
pub(crate) enum RootLayers<'a> {
    /// A root of the sandbox's own, empty, or the host's, read-only: what the
    /// launch creates in it outside an overlay mount has no host path of the
    /// caller's.
    Own,
    /// A plain root filesystem: the launch's writes land in it, and an entry is
    /// present when the root filesystem holds one.
    Plain(&'a Path),
    /// An overlay root: the launch's writes land in the upper, and an entry is
    /// present when the merged view of the layers shows one.
    Overlay {
        /// The upper layer.
        upper: &'a Path,
        /// The lower layers, base first.
        lower: &'a [PathBuf],
    },
}

/// One tree a mount target the launch creates can land in: a plain root, or an
/// overlay's layers, the root's or a mount's.
struct TargetLayers {
    /// The layer the launch's writes land in: the rootfs, or the upper.
    writable: PathBuf,
    /// One descriptor per layer, in the order the merged view consults them:
    /// the upper, then the lowers from the last stacked down to the base. A
    /// layer that cannot be opened at all is a lookup that reaches no verdict.
    opened: Vec<Option<Rooted>>,
    /// Whether the tree is an overlay's merged view, rather than one directory.
    merged: bool,
}

impl TargetLayers {
    /// A plain root filesystem.
    fn plain(rootfs: &Path) -> TargetLayers {
        TargetLayers {
            writable: rootfs.to_path_buf(),
            opened: vec![Rooted::open(rootfs).ok()],
            merged: false,
        }
    }

    /// An overlay of `lower`, base first, writing into `upper`.
    fn overlay(upper: &Path, lower: &[PathBuf]) -> TargetLayers {
        TargetLayers {
            writable: upper.to_path_buf(),
            opened: std::iter::once(upper)
                .chain(lower.iter().rev().map(PathBuf::as_path))
                .map(|layer| Rooted::open(layer).ok())
                .collect(),
            merged: true,
        }
    }

    /// What the tree shows at `relative`.
    fn presence(&self, relative: &Path) -> Presence {
        if self.merged {
            merged_presence(&self.opened, relative)
        } else {
            layer_presence(self.opened[0].as_ref(), relative)
        }
    }
}

/// The host paths of the mount targets `ops` has to create as empty files.
///
/// A file bind needs its target to exist, so the launch creates one where the
/// root ships none — the managed `/etc/resolv.conf` bind of host networking,
/// and any file bind a caller configures. That file is the sandbox's own
/// contribution, not part of the root, so it is reported here for the caller
/// side to remove once the sandbox is gone.
///
/// The latest mount before a target that covers it decides where it lands. An
/// overlay mounted at a path places it in that overlay's upper, at its path
/// beneath the overlay's target, and the overlay's merged view decides whether
/// it is present. Where no mount covers it, the root decides as below.
///
/// Two targets are deliberately left out, because neither is a file in a layer
/// of the caller's at a path this can name:
///
/// - one already present in the root, which the root ships and the launch
///   therefore does not create. Presence is any entry at the path, a symbolic
///   link included: the launch creates the target with `O_EXCL`, so an entry of
///   any kind is one it leaves alone. For an overlay, presence is what the
///   merged view shows; see [`merged_presence`];
/// - one under the target of an earlier op other than an overlay, which is
///   created inside that mount — a tmpfs that vanishes with the namespace, or a
///   caller's own bind source — rather than in a layer on the host. A hide
///   mounts nothing over a path with nothing at it, so a hidden path counts only
///   where the tree it is in holds an entry there when this asks. A root that
///   changes between the build and the launch can make that answer wrong either
///   way, and neither way removes what the launch did not create: a target
///   counted as covered is not removed, and one counted as a layer's is removed
///   only where the name still holds the file the launch reported creating.
///
/// Directories the launch creates are not placeholders: a mount point directory
/// is part of what a launch contributes to a tree, created at the mode of the
/// directory it stands for, and is left in place.
pub(crate) fn created_file_targets(ops: &[MountOp], root: &RootLayers<'_>) -> ManagedPlaceholders {
    let root = match root {
        RootLayers::Own => None,
        RootLayers::Plain(rootfs) => Some(TargetLayers::plain(rootfs)),
        RootLayers::Overlay { upper, lower } => Some(TargetLayers::overlay(upper, lower)),
    };

    // Each mount that brings something to rest, in op order, with the index of
    // its layers among `overlays` where it is an overlay.
    let mut mounted: Vec<(&CStr, Option<usize>)> = Vec::new();
    let mut overlays: Vec<TargetLayers> = Vec::new();
    let mut targets = Vec::new();
    for op in ops {
        if let Some(file) = &op.create_file
            && let Some((layers, relative)) = land(root.as_ref(), &overlays, &mounted, file)
        {
            let whiteout = match layers.presence(&relative) {
                Presence::Absent => Some(false),
                Presence::WhitedOut => Some(true),
                Presence::Present | Presence::Unknown => None,
            };
            if let Some(whiteout) = whiteout {
                targets.push(ManagedTarget {
                    file: PathBuf::from(OsStr::from_bytes(file.to_bytes())),
                    layer: layers.writable.clone(),
                    path: relative,
                    whiteout,
                });
            }
        }
        if let Some((target, _)) = op.action.arrival() {
            // A hide of a path the tree it is in holds nothing at brings
            // nothing to rest. One beneath a mount of the sandbox's own is
            // covered by that mount whatever it brings.
            let hides_nothing = matches!(op.action, MountAction::Hide { .. })
                && land(root.as_ref(), &overlays, &mounted, target).is_some_and(
                    |(layers, relative)| {
                        matches!(
                            layers.presence(&relative),
                            Presence::Absent | Presence::WhitedOut
                        )
                    },
                );
            if hides_nothing {
                continue;
            }
            let overlay = match &op.action {
                MountAction::Overlay { overlay, .. } => {
                    overlays.push(TargetLayers::overlay(
                        overlay.upper_path(),
                        &overlay.lower_paths(),
                    ));
                    Some(overlays.len() - 1)
                }
                _ => None,
            };
            mounted.push((target, overlay));
        }
    }
    ManagedPlaceholders { targets }
}

/// The tree the root-relative `path` lands in, as [`created_file_targets`]
/// places a target, and its path within that tree: beneath the latest of
/// `mounted` that covers it, or in `root` where none does. `None` inside a
/// mount of the sandbox's own, or in a root of its own.
///
/// `mounted` holds each mount that brings something to rest, in op order,
/// with the index of its layers among `overlays` where it is an overlay.
fn land<'t>(
    root: Option<&'t TargetLayers>,
    overlays: &'t [TargetLayers],
    mounted: &[(&CStr, Option<usize>)],
    path: &CStr,
) -> Option<(&'t TargetLayers, PathBuf)> {
    let (layers, relative) = match mounted.iter().rev().find(|(over, _)| covers(over, path)) {
        None => (root?, path.to_bytes()),
        Some((over, Some(at))) => {
            let rest = &path.to_bytes()[over.to_bytes().len()..];
            (&overlays[*at], rest.strip_prefix(b"/").unwrap_or(rest))
        }
        Some((_, None)) => return None,
    };
    Some((layers, PathBuf::from(OsStr::from_bytes(relative))))
}

/// What a lookup in the root found at a mount target's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Presence {
    /// Nothing is at the path.
    Absent,
    /// Nothing is at the path in the merged view, because the overlay's upper
    /// holds a whiteout there: creating the target replaces the whiteout.
    WhitedOut,
    /// An entry of some kind is at the path.
    Present,
    /// The lookup could not reach a verdict — a permission refusal, an
    /// unreadable layer. Treated as [`Present`](Self::Present): what the answer
    /// decides is whether the launch created an entry that this side may later
    /// unlink, and "not sure" must not become "mine to remove".
    Unknown,
}

/// Whether `relative` names an entry inside the tree `layer` holds.
///
/// Resolved through [`Rooted`], the containment every host-side operation on a
/// tree takes: `openat2` with `RESOLVE_IN_ROOT`, as the sandbox stage resolves
/// every mount target against the new-root descriptor. An absolute symbolic link
/// inside the tree — `./etc -> /etc` in an untrusted unpacked tarball, or the
/// `/etc/resolv.conf -> /run/systemd/resolve/…` any image taken from a resolved
/// host ships — therefore resolves *within the tree* rather than against the
/// host's own root. Joining the two paths and asking the host instead would
/// answer a question about the host's filesystem, and would let a later removal
/// keyed to the same path land outside the tree entirely.
///
/// The leaf is not followed, so an entry is an entry whatever its kind: the
/// launch creates its target with `O_EXCL` and leaves anything already there
/// alone, dangling symbolic link included.
fn layer_presence(layer: Option<&Rooted>, relative: &Path) -> Presence {
    match layer.map(|layer| layer.stat(relative)) {
        Some(Ok(Some(_))) => Presence::Present,
        Some(Ok(None)) => Presence::Absent,
        Some(Err(_)) | None => Presence::Unknown,
    }
}

/// Whether the merged view of an overlay shows an entry at `relative`.
///
/// `layers` is in the order overlayfs consults them, the upper first, and the
/// view is [`merged_lookup`]'s, with a symbolic link at an ancestor passing the
/// question down to the layers beneath: right for the links a provisioned root
/// carries, such as a merged-usr `bin`, since every layer that has one has the
/// same one. A whiteout in the upper itself is [`Presence::WhitedOut`], since
/// creating the target replaces it; anything else the view hides is absent.
///
/// A layer that could not be opened, reached before any layer above it decided,
/// and a lookup that failed, are both [`Presence::Unknown`].
fn merged_presence(layers: &[Option<Rooted>], relative: &Path) -> Presence {
    let opened: Vec<&Rooted> = layers.iter().map_while(Option::as_ref).collect();
    match merged_lookup(&opened, relative, AncestorLink::PassesDown) {
        Ok(Merged::Entry { .. }) => Presence::Present,
        Ok(Merged::Hidden {
            layer: 0,
            whiteout: true,
        }) => Presence::WhitedOut,
        Ok(Merged::Hidden { .. }) => Presence::Absent,
        // Every layer that opened passed the question down, so the first that
        // did not open is the one that would have answered it.
        Ok(Merged::Absent) if opened.len() < layers.len() => Presence::Unknown,
        Ok(Merged::Absent) => Presence::Absent,
        Err(_) => Presence::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use rustix::io::Errno;

    use super::*;
    use crate::idmap::IdentityMap;
    use crate::scratch::Scratch;

    /// Marks the directory at `path` opaque, as an unprivileged overlay does,
    /// or says why the filesystem cannot. The attribute is the overlay's own,
    /// which `Rooted::is_opaque` reads.
    fn mark_opaque(path: &Path, value: &[u8]) -> Result<(), Errno> {
        rustix::fs::setxattr(
            path,
            c"user.overlay.opaque",
            value,
            rustix::fs::XattrFlags::empty(),
        )
    }

    #[test]
    fn the_merged_view_decides_what_an_overlay_root_already_ships() {
        // Three layers as overlayfs stacks them: the upper over a middle lower
        // over the base. The base ships `etc/x` in every case below; what the
        // layers above do to it decides whether the merged view shows it.
        let scratch = Scratch::new("merged-presence");
        let (upper, middle, base) = (
            scratch.join("upper"),
            scratch.join("middle"),
            scratch.join("base"),
        );
        let reset = || {
            for layer in [&upper, &middle, &base] {
                let _ = crate::provision::remove_tree(layer, &IdentityMap::Single, None);
                std::fs::create_dir_all(layer.join("etc")).unwrap();
            }
            std::fs::write(base.join("etc/x"), b"shipped").unwrap();
        };
        let presence = || {
            let layers: Vec<Option<Rooted>> = [&upper, &middle, &base]
                .into_iter()
                .map(|layer| Rooted::open(layer).ok())
                .collect();
            merged_presence(&layers, Path::new("etc/x"))
        };

        reset();
        assert_eq!(presence(), Presence::Present, "the base shows through");

        // A whiteout in the upper hides the base's entry. Creating the target
        // replaces it, which the removal has to undo, so it is told apart.
        reset();
        if !ferroday_cage_testkit::overlay::whiteout(&upper.join("etc/x")) {
            return;
        }
        assert_eq!(presence(), Presence::WhitedOut);

        // One in a lower hides it too, and stays where it is.
        reset();
        assert!(ferroday_cage_testkit::overlay::whiteout(
            &middle.join("etc/x")
        ));
        assert_eq!(presence(), Presence::Absent);

        // A whiteout, or a file, where a directory above the target would have
        // to be hides everything beneath it.
        reset();
        std::fs::remove_dir(upper.join("etc")).unwrap();
        assert!(ferroday_cage_testkit::overlay::whiteout(&upper.join("etc")));
        assert_eq!(presence(), Presence::Absent);
        reset();
        std::fs::remove_dir(middle.join("etc")).unwrap();
        std::fs::write(middle.join("etc"), b"").unwrap();
        assert_eq!(presence(), Presence::Absent);

        // An entry in a higher layer is what the merged view shows, whatever
        // the layers below it hold.
        reset();
        std::fs::write(upper.join("etc/x"), b"").unwrap();
        assert!(ferroday_cage_testkit::overlay::whiteout(
            &middle.join("etc/x")
        ));
        assert_eq!(presence(), Presence::Present);

        // A directory above the target marked opaque hides what the layers
        // below hold in it. The marker's other value names a directory holding
        // whiteouts of another kind, and is not opaque.
        reset();
        if let Err(errno) = mark_opaque(&middle.join("etc"), b"y") {
            ferroday_cage_testkit::require::OVERLAY
                .skip(format!("this filesystem cannot hold a user xattr: {errno}"));
            return;
        }
        assert_eq!(presence(), Presence::Absent);
        reset();
        mark_opaque(&middle.join("etc"), b"x").unwrap();
        assert_eq!(presence(), Presence::Present);

        // A symbolic link above the target, as a merged-usr layer carries one,
        // is resolved by the merged view across layers: the question passes to
        // the layers below, which carry the same link.
        reset();
        for layer in [&upper, &base] {
            std::fs::create_dir_all(layer.join("usr/lib")).unwrap();
            std::os::unix::fs::symlink("usr/lib", layer.join("lib")).unwrap();
        }
        crate::provision::remove_tree(&upper.join("usr"), &IdentityMap::Single, None).unwrap();
        std::fs::write(base.join("usr/lib/y"), b"").unwrap();
        let layers: Vec<Option<Rooted>> = [&upper, &middle, &base]
            .into_iter()
            .map(|layer| Rooted::open(layer).ok())
            .collect();
        assert_eq!(
            merged_presence(&layers, Path::new("lib/y")),
            Presence::Present
        );
        assert_eq!(
            merged_presence(&layers, Path::new("lib/z")),
            Presence::Absent
        );
    }
}
