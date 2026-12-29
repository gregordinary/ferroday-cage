//! An overlay's layers as the build resolves them: each named canonically,
//! held apart from the others, and the upper and work directories created on
//! the host where they are missing, and removed again if the build is refused.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use super::mount::Overlay;
use crate::command::cstring;
use crate::error::{ConfigError, Error, OverlayLayer};
use crate::host::OverlaySupport;
use crate::mechanism::{OverlayPlan, overlay_work_name};

/// An overlay's layers, resolved and checked, with nothing created on the host
/// yet: [`create_overlay`] creates its upper and work directory once the whole
/// configuration has been accepted.
pub(super) struct ResolvedOverlay {
    /// The layers as the launch opens them.
    pub(super) plan: OverlayPlan,
    /// Where the upper goes.
    upper: LayerPath,
    /// Where the work directory goes.
    work: LayerPath,
}

impl ResolvedOverlay {
    /// Every layer as the launch opens it, each named by its kind.
    fn layers(&self) -> Vec<(OverlayLayer, PathBuf)> {
        self.plan
            .lower_paths()
            .into_iter()
            .map(|lower| (OverlayLayer::Lower, lower))
            .chain([
                (OverlayLayer::Upper, self.upper.path()),
                (OverlayLayer::Work, self.work.path()),
            ])
            .collect()
    }
}

/// Where an overlay is mounted.
#[derive(Clone, Copy)]
pub(super) enum Place<'a> {
    /// Over the root filesystem, its canonical path, as the sandbox's root.
    Root(&'a Path),
    /// At this path of the sandbox.
    At(&'a Path),
}

/// Resolves an overlay's layers and checks them, creating nothing.
///
/// `place` says where the overlay is mounted: over an overlay root's
/// already-canonicalized root filesystem, which is its first lower and keeps the
/// rootfs's own reporting, or at a path of the sandbox's, where its first lower
/// is resolved with the rest. Every lower is
/// resolved the same way, so a missing or non-directory layer is a typed
/// configuration error here, and the upper and work directories are resolved to
/// the absolute paths the sandbox stage opens. The work directory, which the
/// overlay requires empty and on the upper's filesystem, is a hidden sibling of
/// the upper unless the caller named one.
///
/// Everything that can be refused without creating a directory is refused here:
/// the number of lowers, the lowers themselves, the presence of an upper, and
/// whether every layer is disjoint from every other.
pub(super) fn resolve_overlay(
    place: Place<'_>,
    overlay: &Overlay,
) -> Result<ResolvedOverlay, Error> {
    let target = || match place {
        Place::Root(_) => None,
        Place::At(target) => Some(target.to_path_buf()),
    };
    let max = crate::mechanism::MAX_LOWERS;
    if overlay.lower.len() > max {
        return Err(ConfigError::OverlayTooManyLowers {
            count: overlay.lower.len(),
            max,
            target: target(),
        }
        .into());
    }

    let mut lowers = Vec::with_capacity(overlay.lower.len());
    let named = match place {
        Place::Root(base) => {
            lowers.push(base.to_path_buf());
            overlay.lower.get(1..).unwrap_or_default()
        }
        Place::At(_) if overlay.lower.is_empty() => {
            return Err(ConfigError::OverlayLowerMissing { target: target() }.into());
        }
        Place::At(_) => &overlay.lower[..],
    };
    for lower in named {
        let resolved = std::fs::canonicalize(lower)
            .map_err(|err| overlay_unusable(OverlayLayer::Lower, lower, err))?;
        rustix::fs::open(
            &resolved,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| overlay_unusable(OverlayLayer::Lower, lower, errno))?;
        lowers.push(resolved);
    }

    // An overlay with no upper would be a read-only merge; the sandbox needs
    // somewhere for its writes to land, so the upper is required.
    let Some(upper) = overlay.upper.as_deref() else {
        return Err(ConfigError::OverlayUpperMissing { target: target() }.into());
    };

    let upper = layer_path(OverlayLayer::Upper, upper)?;
    // The work directory sits beside the upper, on the same filesystem, so the
    // overlay can move files between them. A hidden sibling keyed to the upper's
    // name keeps it out of the way and distinct per upper; a caller may name its
    // own instead.
    let work = match overlay.work.as_deref() {
        Some(work) => layer_path(OverlayLayer::Work, work)?,
        None => LayerPath {
            parent: upper.parent.clone(),
            name: overlay_work_name(&upper.name),
        },
    };
    let (upper_path, work_path) = (upper.path(), work.path());

    check_layers_disjoint(&lowers, &upper_path, &work_path)?;
    let plan = OverlayPlan {
        lower: lowers
            .iter()
            .map(|lower| cstring(lower.as_os_str()))
            .collect::<Result<_, _>>()?,
        upper: cstring(upper_path.as_os_str())?,
        work: cstring(work_path.as_os_str())?,
    };
    Ok(ResolvedOverlay { plan, upper, work })
}

/// Refuses overlays that reach into each other: a writable layer of one, its
/// upper or its work directory, that is a layer of another or lies beneath one,
/// or holds one beneath it.
///
/// Two overlays writing one upper each see neither's writes as the kernel
/// defines them, and one writing into another's lower changes that lower
/// beneath a mounted overlay, which the kernel does not define either. Two
/// overlays may share a lower, which neither writes. Each overlay's own layers
/// are held apart by [`check_layers_disjoint`].
pub(super) fn check_overlays_apart(overlays: &[&ResolvedOverlay]) -> Result<(), ConfigError> {
    let layers: Vec<Vec<(OverlayLayer, PathBuf)>> =
        overlays.iter().map(|overlay| overlay.layers()).collect();
    for (at, own) in layers.iter().enumerate() {
        for (layer, path) in own {
            if *layer == OverlayLayer::Lower {
                continue;
            }
            for (other, path_other) in layers
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != at)
                .flat_map(|(_, other)| other)
            {
                if let Some(refusal) = layers_overlap((*layer, path), (*other, path_other)) {
                    return Err(refusal);
                }
            }
        }
    }
    Ok(())
}

/// Creates a resolved overlay's upper and work directory, recording each
/// directory it creates in `created`, and refuses a host that cannot mount an
/// unprivileged overlay there.
///
/// The missing directories above the upper and the work directory are created
/// first, and then the host's support for an unprivileged overlay is asked of
/// the upper's parent, through `probed`, which one build asks for each of its
/// overlays. The caller keeps
/// `created` only once every overlay it builds has been created, so a refusal
/// here or later removes what this created and a refused build leaves the host
/// as it found it.
pub(super) fn create_overlay(
    overlay: &ResolvedOverlay,
    created: &mut CreatedDirs,
    probed: &mut ProbedFilesystems,
) -> Result<(), Error> {
    let (upper, work) = (&overlay.upper, &overlay.work);
    for (layer, at) in [(OverlayLayer::Upper, upper), (OverlayLayer::Work, work)] {
        created
            .create_all(&at.parent)
            .map_err(|err| overlay_unusable(layer, &at.parent, err))?;
    }

    // Refuse a host that cannot establish an unprivileged overlay whose upper
    // lives on this filesystem, before any launch — the same fail-early posture
    // the identity-map validation takes. The probe runs in the upper's parent,
    // whose filesystem the upper is created on, so its scratch entries land
    // beside the upper rather than inside it.
    probed.ensure(&upper.parent)?;

    create_layer_dir(OverlayLayer::Upper, upper, created)?;
    create_layer_dir(OverlayLayer::Work, work, created)?;

    // The overlay moves files between the upper and the work directory, so the
    // kernel requires them on one filesystem. A caller that named its own work
    // directory can have put it elsewhere; comparing the two devices refuses
    // that here, with both named, rather than at the mount as a bare EXDEV
    // from a syscall the caller never issued.
    let (upper_path, work_path) = (upper.path(), work.path());
    let device = |layer, path: &Path| {
        rustix::fs::stat(path)
            .map(|stat| stat.st_dev)
            .map_err(|errno| overlay_unusable(layer, path, errno))
    };
    if device(OverlayLayer::Upper, &upper_path)? != device(OverlayLayer::Work, &work_path)? {
        return Err(ConfigError::OverlayWorkOnAnotherFilesystem {
            work: work_path,
            upper: upper_path,
        }
        .into());
    }
    Ok(())
}

/// The filesystems known to back an unprivileged overlay's upper, so that a
/// build with several overlays asks the host once for each filesystem they are
/// on.
///
/// The question is one of the kernel and the filesystem, and asking it forks a
/// child that mounts an overlay. An answer the probe could not give in one
/// directory is not kept, since it may in another of the same filesystem.
#[derive(Default)]
pub(super) struct ProbedFilesystems {
    /// Each filesystem's device number.
    supporting: BTreeSet<u64>,
}

impl ProbedFilesystems {
    /// Takes the filesystem `overlay`'s upper goes on as one that backs an
    /// overlay, for a caller that has asked; see
    /// [`CageBuilder::overlay_probed`](super::CageBuilder::overlay_probed).
    pub(super) fn assume(&mut self, overlay: &ResolvedOverlay) {
        self.supporting.extend(device_of(&overlay.upper.parent));
    }

    /// Refuses a host that cannot establish an unprivileged overlay whose upper
    /// goes in `dir`, asking through
    /// [`overlay_support`](crate::host::overlay_support) where the filesystem
    /// is not one already known.
    fn ensure(&mut self, dir: &Path) -> Result<(), ConfigError> {
        let device = device_of(dir);
        if device.is_some_and(|device| self.supporting.contains(&device)) {
            return Ok(());
        }
        match crate::host::overlay_support(dir) {
            OverlaySupport::Supported => {
                self.supporting.extend(device);
                Ok(())
            }
            OverlaySupport::Blocked(blocker) => Err(ConfigError::OverlayUnavailable { blocker }),
            OverlaySupport::Unknown => Ok(()),
        }
    }
}

/// The device number of the filesystem `dir` is on, or `None` where it cannot
/// be read.
fn device_of(dir: &Path) -> Option<u64> {
    rustix::fs::stat(dir).ok().map(|stat| stat.st_dev)
}

/// Where an overlay layer directory goes: its parent directory, resolved, and
/// the layer's own name inside it.
///
/// The absolute path the launch opens is composed from the parent's
/// canonical path and the leaf's own name, so the leaf is never resolved as a
/// link. [`create_layer_dir`] establishes that it is not one.
struct LayerPath {
    /// The parent directory, canonical.
    parent: PathBuf,
    /// The layer directory's name inside `parent`.
    name: OsString,
}

impl LayerPath {
    /// The layer directory's absolute path.
    fn path(&self) -> PathBuf {
        self.parent.join(&self.name)
    }
}

/// Resolves where the layer directory `path` goes, creating nothing.
///
/// The parent is resolved through symbolic links, as
/// [`std::fs::canonicalize`] resolves a path: the caller named it, so reaching
/// it through a link is the caller's business, the same position
/// `provision::containment::open_dir` takes. A parent that does not exist yet
/// resolves to the path it will have once its missing directories are created;
/// see [`canonical_once_created`]. The layer directory itself is never resolved:
/// [`create_layer_dir`] creates it, or adopts a directory the calling user owns,
/// never a link.
fn layer_path(layer: OverlayLayer, path: &Path) -> Result<LayerPath, Error> {
    // A path with no file name is `/` or one ending in `..`; neither names a
    // directory this can create inside a parent.
    let Some(name) = path.file_name() else {
        return Err(ConfigError::OverlayLayerIsRoot {
            layer,
            path: path.to_path_buf(),
        }
        .into());
    };
    let parent = crate::path::parent_of(path);
    Ok(LayerPath {
        parent: canonical_once_created(parent)
            .map_err(|err| overlay_unusable(layer, parent, err))?,
        name: name.to_os_string(),
    })
}

/// The canonical path `dir` will have once [`CreatedDirs::create_all`] has
/// created whatever of it is missing.
///
/// [`std::fs::canonicalize`] answers for the longest leading part of `dir` that
/// exists. Each missing component after that part is a plain directory once it
/// is created, so it is appended by name, and a `..` among them steps back over
/// the one before it, as it does once that one exists. A `..` can step back to
/// a directory that exists, so whatever is at the path each name brings it to
/// is resolved as the first part was, its links followed. A link to nothing
/// there is refused, since nothing is created through one. A failure other than
/// a missing entry, such as a permission refusal or a file where a directory
/// belongs, is returned.
fn canonical_once_created(dir: &Path) -> std::io::Result<PathBuf> {
    // Each missing component by name, outermost last, or `None` for a `..`.
    let mut missing: Vec<Option<&OsStr>> = Vec::new();
    let mut existing = dir;
    let mut resolved = loop {
        match std::fs::canonicalize(existing) {
            Ok(resolved) => break resolved,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                missing.push(match existing.components().next_back() {
                    Some(Component::Normal(name)) => Some(name),
                    Some(Component::ParentDir) => None,
                    // A `.` or a root that is missing has nothing above it to
                    // resolve instead.
                    _ => return Err(err),
                });
                existing = crate::path::parent_of(existing);
            }
            Err(err) => return Err(err),
        }
    };
    for name in missing.into_iter().rev() {
        match name {
            Some(name) => {
                resolved.push(name);
                match std::fs::symlink_metadata(&resolved) {
                    Ok(_) => resolved = std::fs::canonicalize(&resolved)?,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err),
                }
            }
            None => {
                resolved.pop();
            }
        }
    }
    Ok(resolved)
}

/// Refuses an overlay whose layers are not disjoint: a layer that is another
/// one, or that lies beneath it.
///
/// The kernel refuses some overlaps at mount and accepts others. An upper or a
/// work directory beneath a lower mounts, and every write the sandbox makes
/// then lands inside that lower, so it is refused here, before the build
/// creates anything. The overlaps the kernel refuses are refused here as well,
/// naming the two layers rather than leaving an `ELOOP` or an `EINVAL` from a
/// mount the caller never issued.
///
/// The paths compared are the ones the launch opens: every lower
/// canonicalized, and the upper and the work directory as their canonicalized
/// parent and their own name. A symbolic link anywhere above a layer is
/// therefore resolved before the comparison, and two spellings of one directory
/// compare equal. A directory a bind mount presents at a second path is not
/// recognised there.
///
/// This is a second answer to whether one directory lies within another,
/// beside [`lies_within`](crate::provision::containment::lies_within), which
/// compares directories it holds. The upper and the work directory are created
/// after this check, which refuses before the build creates anything, so there
/// is no directory yet to hold, only the path it will be created at.
fn check_layers_disjoint(lowers: &[PathBuf], upper: &Path, work: &Path) -> Result<(), ConfigError> {
    let layers: Vec<(OverlayLayer, &Path)> = lowers
        .iter()
        .map(|lower| (OverlayLayer::Lower, lower.as_path()))
        .chain([(OverlayLayer::Upper, upper), (OverlayLayer::Work, work)])
        .collect();
    for (index, &(layer, path)) in layers.iter().enumerate() {
        for &(earlier, earlier_path) in &layers[..index] {
            if let Some(refusal) = layers_overlap((layer, path), (earlier, earlier_path)) {
                return Err(refusal);
            }
        }
    }
    Ok(())
}

/// The refusal two layers earn when one is the other or lies beneath it,
/// naming the inner layer within the outer, or `None` where they are apart.
fn layers_overlap(
    (layer, path): (OverlayLayer, &Path),
    (other, other_path): (OverlayLayer, &Path),
) -> Option<ConfigError> {
    let (inner, outer) = if path.starts_with(other_path) {
        ((layer, path), (other, other_path))
    } else if other_path.starts_with(path) {
        ((other, other_path), (layer, path))
    } else {
        return None;
    };
    Some(ConfigError::OverlayLayersOverlap {
        layer: inner.0,
        path: inner.1.to_path_buf(),
        within: outer.0,
        within_path: outer.1.to_path_buf(),
    })
}

/// Creates an overlay layer directory if it is absent, refusing to adopt an
/// entry the calling user does not own.
///
/// The layer directories are the one part of an overlay root the library
/// creates on the host, and the caller may well name them under a directory it
/// shares — a scratch area, a build tree several jobs write to. A plain
/// `create_dir_all` would succeed against anything already at the path that
/// *resolves* to a directory, a symbolic link to one included, and the resolved
/// destination is what would then go into `upperdir=`: every write the sandbox
/// makes would land wherever the link pointed, and the caller would read that
/// back afterwards as the increment its build produced.
///
/// So the leaf is made as the top of a tree the library builds on the host,
/// [`create_tree_top`](crate::provision::create_tree_top), against a descriptor
/// for its parent: a name that exists is refused rather than followed, and is
/// adopted only where, judged without following a link, it is a directory
/// belonging to the calling user. A layer directory made here is given its
/// mode through a descriptor, stated rather than left to the process umask,
/// since the layer outlives the sandbox on the host, and holds no access
/// control list a default on its parent would have given it, which everything
/// the sandbox writes into it would inherit. One that was already there keeps
/// the mode and the lists its owner gave it. The same discipline
/// [`host::overlay_blocker`](crate::host::overlay_blocker) already applies to
/// its throwaway probe entries in the same directory. A directory this creates
/// is recorded in `created`; an adopted one is not, and is never removed.
fn create_layer_dir(
    layer: OverlayLayer,
    at: &LayerPath,
    created: &mut CreatedDirs,
) -> Result<(), Error> {
    use std::os::unix::ffi::OsStrExt as _;

    use crate::provision::{Occupant, TreeTop};

    let path = at.path();
    let dirfd = rustix::fs::open(
        &at.parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|errno| overlay_unusable(layer, &at.parent, errno))?;
    let name = std::ffi::CString::new(at.name.as_bytes())
        .map_err(|_| overlay_unusable(layer, &path, Errno::INVAL))?;

    match crate::provision::create_tree_top(std::os::fd::AsFd::as_fd(&dirfd), &name) {
        Ok(TreeTop::Created) => created.record(path),
        Ok(TreeTop::Found(Occupant::OwnDirectory)) => {}
        Ok(TreeTop::Found(Occupant::NotADirectory | Occupant::Unowned)) => {
            return Err(ConfigError::OverlayDirUnowned { layer, path }.into());
        }
        Err(errno) => return Err(overlay_unusable(layer, &path, errno)),
    }
    Ok(())
}

/// The host directories one overlay preparation created, removed again unless
/// the build that created them succeeds.
///
/// Removal is `rmdir`, deepest first, so a directory goes only while it is
/// still empty. One that something else wrote into meanwhile stays, and so does
/// every directory above it.
#[derive(Default)]
pub(super) struct CreatedDirs(Vec<PathBuf>);

impl CreatedDirs {
    /// Creates `dir` and every missing directory above it, as `create_dir_all`
    /// does, recording each one created.
    ///
    /// Each is created owner-only, at
    /// [`PRIVATE_DIR_MODE`](crate::provision::PRIVATE_DIR_MODE), as the
    /// directories above a provisioned root are: what the sandbox writes into
    /// the upper is live on the host. A level at a time rather than through
    /// `provision::staging::create_private_dirs`, since each one created is recorded.
    fn create_all(&mut self, dir: &Path) -> std::io::Result<()> {
        use std::os::unix::fs::DirBuilderExt as _;

        if dir.as_os_str().is_empty() || dir.is_dir() {
            return Ok(());
        }
        if let Some(parent) = dir.parent() {
            self.create_all(parent)?;
        }
        match std::fs::DirBuilder::new()
            .mode(crate::provision::PRIVATE_DIR_MODE)
            .create(dir)
        {
            Ok(()) => {
                self.record(dir.to_path_buf());
                Ok(())
            }
            // Created by someone else in the meantime, or a `..` naming a
            // directory that already exists.
            Err(_) if dir.is_dir() => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Records a directory this preparation created.
    fn record(&mut self, dir: PathBuf) {
        self.0.push(dir);
    }

    /// Keeps every directory recorded: the build succeeded, and they are its.
    pub(super) fn keep(mut self) {
        self.0.clear();
    }
}

impl Drop for CreatedDirs {
    fn drop(&mut self) {
        for dir in self.0.iter().rev() {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// The configuration error for a host failure preparing an overlay layer
/// directory, naming which layer it was. The cause is a standard library
/// failure or a raw syscall's [`Errno`], each as the [`std::io::Error`] the
/// error carries.
fn overlay_unusable(layer: OverlayLayer, path: &Path, source: impl Into<std::io::Error>) -> Error {
    ConfigError::OverlayDirUnusable {
        layer,
        path: path.to_path_buf(),
        source: source.into(),
    }
    .into()
}

/// Helpers the unit tests of an overlay's resolution, and of the build that
/// refuses one, share: a scratch tree with a base layer in it.
#[cfg(test)]
pub(super) mod fixture {
    use std::path::PathBuf;

    use ferroday_cage_testkit::scratch::Scratch;

    /// A scratch tree holding a base lower with one file in it, and the base's
    /// canonical path.
    pub(crate) fn overlap_scratch(name: &str) -> (Scratch, PathBuf) {
        let scratch = Scratch::new(name);
        let base = scratch.join("base");
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::write(base.join("etc/hostname"), b"base\n").unwrap();
        let canonical = std::fs::canonicalize(&base).unwrap();
        (scratch, canonical)
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::fixture::overlap_scratch;
    use super::*;

    /// Paths compare by whole components, so a sibling whose name begins with a
    /// lower's is disjoint from it.
    #[test]
    fn a_sibling_sharing_a_lowers_name_as_a_prefix_is_disjoint() {
        let (_scratch, base) = overlap_scratch("overlap-prefix");
        let mut sibling = base.clone().into_os_string();
        sibling.push("-upper");
        let sibling = PathBuf::from(sibling);
        check_layers_disjoint(
            std::slice::from_ref(&base),
            &sibling,
            &base.with_file_name(".base-upper.work"),
        )
        .expect("a sibling is disjoint");
    }

    /// A directory that does not exist yet resolves to the path it will have
    /// once its missing directories are created.
    #[test]
    fn a_missing_directory_resolves_to_where_it_will_be_created() {
        let scratch = Scratch::new("canonical-once-created");
        let root = std::fs::canonicalize(&*scratch).unwrap();
        std::fs::create_dir(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();
        for (dir, expected) in [
            (root.join("real"), root.join("real")),
            (root.join("link"), root.join("real")),
            (root.join("link/a/b"), root.join("real/a/b")),
            (root.join("a/b/../c"), root.join("a/c")),
            (root.join("a/../../x"), root.parent().unwrap().join("x")),
            (root.join("real/./a"), root.join("real/a")),
        ] {
            assert_eq!(canonical_once_created(&dir).unwrap(), expected, "{dir:?}");
        }
        // A relative path starts from the working directory, missing in whole.
        let missing = format!("fcage-missing-{}/a", crate::host::unique_hex());
        assert_eq!(
            canonical_once_created(Path::new(&missing)).unwrap(),
            std::fs::canonicalize(std::env::current_dir().unwrap())
                .unwrap()
                .join(&missing),
        );
        // A file where a directory belongs is reported, not walked past.
        std::fs::write(root.join("file"), b"").unwrap();
        assert!(canonical_once_created(&root.join("file/a")).is_err());
        assert!(!root.join("a").exists(), "nothing is created");
    }

    /// A `..` after a missing component leads back into what exists, where a
    /// link is followed as it is once the missing directories are created. So
    /// a layer spelled to run through one lands where the path names, and is
    /// held there to the other layers.
    #[test]
    fn a_link_reached_past_a_missing_component_is_followed() {
        let scratch = Scratch::new("canonical-once-created-link");
        let root = std::fs::canonicalize(&*scratch).unwrap();
        std::fs::create_dir_all(root.join("lower/inside")).unwrap();
        std::fs::create_dir_all(root.join("near/by")).unwrap();
        let link = |content: &str, name: &str| {
            std::os::unix::fs::symlink(content, root.join(name)).unwrap();
        };
        link(root.join("lower").to_str().unwrap(), "absolute");
        link("lower", "relative");
        link("../lower/inside", "near/up");
        for (dir, expected) in [
            ("near/missing/../../absolute", "lower"),
            ("near/missing/../../absolute/sub", "lower/sub"),
            ("near/missing/../../relative/sub", "lower/sub"),
            ("near/missing/../up/sub", "lower/inside/sub"),
            // Out of a link's target again, and through a second link.
            ("missing/../near/up/../more", "lower/more"),
            ("missing/../near/up/gone/../../../relative", "lower"),
            ("missing/deeper/../../near/by/sub", "near/by/sub"),
        ] {
            let dir = root.join(dir);
            let resolved = canonical_once_created(&dir).unwrap();
            assert_eq!(resolved, root.join(expected), "{dir:?}");
            // Creating the directories agrees on what the path names.
            crate::provision::create_private_dirs(&dir).unwrap();
            assert_eq!(std::fs::canonicalize(&dir).unwrap(), resolved, "{dir:?}");
            // Each spelling starts from the tree as it was.
            for made in [
                "near/missing",
                "near/by/sub",
                "missing/deeper",
                "missing",
                "lower/sub",
                "lower/more",
                "lower/inside/sub",
                "lower/inside/gone",
            ] {
                let _ = std::fs::remove_dir(root.join(made));
            }
        }

        // The layer is refused as lying inside the lower, which its spelling
        // does not say.
        let upper = layer_path(
            OverlayLayer::Upper,
            &root.join("near/missing/../../absolute/upper"),
        )
        .unwrap();
        let overlap = check_layers_disjoint(
            &[root.join("lower")],
            &upper.path(),
            &root.join("near/work"),
        );
        assert!(
            matches!(
                overlap,
                Err(ConfigError::OverlayLayersOverlap {
                    layer: OverlayLayer::Upper,
                    ..
                })
            ),
            "{overlap:?}"
        );

        // A link to nothing: nothing is created through one, so the path is
        // refused, wherever the link is reached.
        link("nowhere", "dangling");
        for dir in ["dangling", "dangling/sub", "missing/../dangling/sub"] {
            let dir = root.join(dir);
            let refused = canonical_once_created(&dir).expect_err("the link leads nowhere");
            assert_eq!(refused.kind(), std::io::ErrorKind::NotFound, "{dir:?}");
            assert!(
                crate::provision::create_private_dirs(&dir).is_err(),
                "{dir:?}"
            );
            let _ = std::fs::remove_dir(root.join("missing"));
        }
        // A file where a directory belongs, past a missing component.
        std::fs::write(root.join("file"), b"").unwrap();
        assert!(canonical_once_created(&root.join("missing/../file/a")).is_err());
    }

    /// Resolves and creates one layer directory as an overlay build does,
    /// keeping whatever it creates.
    fn prepare_layer(layer: OverlayLayer, path: &Path) -> Result<PathBuf, Error> {
        let mut created = CreatedDirs::default();
        let at = layer_path(layer, path)?;
        created
            .create_all(&at.parent)
            .map_err(|err| overlay_unusable(layer, &at.parent, err))?;
        create_layer_dir(layer, &at, &mut created)?;
        created.keep();
        Ok(at.path())
    }

    #[test]
    fn an_overlay_layer_directory_is_created_fresh_and_owned() {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new("overlay-layer-dir");

        // A layer directory the library creates: made here, at the stated mode.
        // (The umask is not set here to prove the chmod that follows the
        // `mkdir`: it is process-global, and this suite runs its tests in
        // parallel threads, so narrowing it would reach every directory another
        // test created meanwhile.)
        let fresh = scratch.join("nested/fresh");
        let prepared = prepare_layer(OverlayLayer::Upper, &fresh).unwrap();
        assert_eq!(prepared, std::fs::canonicalize(&fresh).unwrap());
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&fresh), crate::provision::TREE_TOP_MODE);
        assert_eq!(
            mode(&scratch.join("nested")),
            crate::provision::PRIVATE_DIR_MODE,
            "a missing directory above the layer is made owner-only",
        );

        // Preparing it a second time adopts it: it is a directory this user
        // owns, which is exactly what the first call left. An adopted directory
        // keeps the mode its owner gave it — only a directory this created is
        // chmod-ed, so a caller reusing a layer of its own does not find the
        // mode changed underneath it.
        std::fs::set_permissions(&fresh, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            prepare_layer(OverlayLayer::Upper, &fresh).unwrap(),
            prepared
        );
        assert_eq!(mode(&fresh), 0o700, "an adopted layer keeps its own mode");

        // A symbolic link at the path is refused rather than followed. Left
        // followed, `upperdir=` would name the destination and every write the
        // sandbox made would land there instead.
        let destination = scratch.join("elsewhere");
        std::fs::create_dir(&destination).unwrap();
        let planted = scratch.join("planted");
        std::os::unix::fs::symlink(&destination, &planted).unwrap();
        let err = prepare_layer(OverlayLayer::Upper, &planted).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Config(ConfigError::OverlayDirUnowned {
                    layer: OverlayLayer::Upper,
                    ..
                })
            ),
            "{err}"
        );

        // So is an entry that is not a directory at all.
        let file = scratch.join("file");
        std::fs::write(&file, b"").unwrap();
        let err = prepare_layer(OverlayLayer::Work, &file).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Config(ConfigError::OverlayDirUnowned {
                    layer: OverlayLayer::Work,
                    ..
                })
            ),
            "{err}"
        );
    }
}
