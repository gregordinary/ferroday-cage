//! The disposable overlay upper a layered build installs its increment into.
//!
//! A build pipeline provisions a base system once, then per component stages
//! only that component's build dependencies over it — resolving against the base
//! as already-installed, extracting the increment into an overlay upper, and
//! configuring it in a cage rooted on an overlay of the pristine base. The base
//! is never mutated; the increment lives in the upper, which the [`BuildLayer`]
//! below removes when dropped.
//!
//! The handle is here rather than in a userland layer because nothing about it
//! is one userland's: an upper directory, the work directory beside it, and the
//! identity map that decides how both are removed. What differs between layers
//! is how a base's already-installed set is read and how an increment is
//! configured, and those stay with the layer that knows the archive.
//!
//! [`Rooting`] is here for the same reason. Whether a wave's cage is rooted on
//! the tree being built or on an overlay of a base and that tree is a property
//! of whether the build is layered, not of the archive it installs from.

use std::fmt;
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Path, PathBuf};

use super::containment;
use super::document::{Refused, Stanza};
use super::error::ProvisionError;
use super::extract::Extraction;
use super::identity::Ownership;
use super::rooted::Rooted;

/// Where a wave of a provisioning run is rooted.
///
/// A full bootstrap roots its waves on the tree it is building. A layered build
/// roots them on an overlay of the pristine base and that tree, which is the
/// increment's writable upper: the command reads the base's own interpreter, its
/// accounts and its package database through the merged view, and everything it
/// writes lands in the upper, so the base comes out of the build untouched.
///
/// A provisioner that runs something in a cage during a bootstrap needs this: a
/// `dpkg` wave, or an apk's install script. One that only extracts and records
/// packages reaches [`BuildLayer`] and no further.
#[derive(Clone, Copy)]
pub(crate) enum Rooting<'a> {
    /// The tree being built is the whole root.
    Whole,
    /// The tree being built is an increment over the base at this path.
    Over(&'a Path),
}

impl<'a> Rooting<'a> {
    /// The rooting a build with `base` runs under: over it when a base was
    /// configured, on the tree alone when none was.
    pub(crate) fn over(base: Option<&'a Path>) -> Rooting<'a> {
        match base {
            Some(base) => Rooting::Over(base),
            None => Rooting::Whole,
        }
    }

    /// A cage builder for `command`, which a bootstrap runs in the tree at
    /// `staging`: rooted on the whole root or on the increment's upper
    /// according to which rooting this is, under the map `ownership` holds, with
    /// no standard input, and stopped with the caller.
    ///
    /// The command exists only to serve the bootstrap, a `dpkg` wave or a
    /// package's install script. Tied to the caller, a caller killed part way
    /// does not leave it writing into a staging tree the error path is
    /// removing. The caller adds the arguments, the environment and the binds
    /// that are its own.
    pub(crate) fn script_cage(
        self,
        staging: &Path,
        command: &str,
        ownership: &Ownership,
    ) -> crate::CageBuilder {
        let builder = match self {
            Rooting::Whole => crate::Cage::builder().rootfs(staging),
            // The base is the read-only lower and the tree being built is the
            // writable upper, so the command sees the merged root and writes
            // only into the upper. A run over a base has taken
            // `overlay_preflight` before its first cage, so no cage asks again
            // whether the upper's filesystem backs an overlay.
            Rooting::Over(base) => crate::Cage::builder()
                .overlay_rootfs(base, staging)
                .overlay_probed(),
        };
        ownership.entered_by(
            builder
                .command(command)
                .stdin(crate::Stdio::Null)
                .stop_with_caller(true),
        )
    }
}

/// A standard stream of a command a provisioner runs in a cage.
///
/// The events of a layer that runs one carry this in their `CommandOutput`
/// variant. It is here rather than in any of them: a provisioner that runs a
/// command in a cage has output to attribute to a stream whichever archive it
/// provisions from, and the attribution says nothing about the archive. The
/// events themselves stay with their layers, which speak each archive's own
/// vocabulary, and this does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// Forwards a sandboxed command's output to a layer's observer, handing each
/// chunk to the closure with the stream it came from.
///
/// The closure turns a chunk into the layer's own output event, and is where a
/// layer keeps what it needs of the output besides, such as the tail of a
/// package manager's stderr for the failure it reports.
pub(crate) struct Forward<F>(pub(crate) F);

impl<F: FnMut(Stream, &[u8])> crate::Observer for Forward<F> {
    fn stdout(&mut self, chunk: &[u8]) {
        (self.0)(Stream::Stdout, chunk);
    }

    fn stderr(&mut self, chunk: &[u8]) {
        (self.0)(Stream::Stderr, chunk);
    }
}

/// A staged build layer: the disposable overlay upper an increment was installed
/// into, removed when the handle is dropped. A provisioner that stages an
/// increment returns one from its `stage_layer`.
///
/// The upper it owns is the writable layer of a build root — the caller roots a
/// cage on
/// [`overlay_rootfs(base, layer.path())`](crate::CageBuilder::overlay_rootfs)
/// to build against the merged `base + increment` view. Dropping the handle
/// removes the upper and the overlay's work directory beside it, reverting the
/// increment and leaving the base pristine; the base is a separate directory
/// the handle never touches.
///
/// The increment's files are written into the upper on the host, as the calling
/// user, where the mounted overlay would place them. A directory of the base's
/// that one lands beneath is carried into the upper first, keeping what the
/// overlay's own copy-up keeps: the base's extended attributes, POSIX access
/// control lists among them, its mode and modification time, and its owner and
/// group. The ownership is given from inside the identity map the increment is
/// staged under. Under the single-identity map, a base directory held at an id
/// other than the caller's is carried owned by root, since that map has no other
/// id. A base directory the calling user cannot list carries no attributes up.
///
/// Keep the handle alive for as long as the build root is in use, and drop it to
/// dispose of the increment. The removal is best-effort at drop time — a drop
/// cannot report an error — so a caller that must observe a disposal failure
/// removes the layer explicitly before dropping the handle, which then finds
/// nothing to remove. That is
/// [`Remove::overlay_upper`](crate::provision::Remove::overlay_upper) on
/// [`path`](Self::path), with the identity map the layer was staged under:
/// the drop's own removal.
pub struct BuildLayer {
    /// The overlay upper the increment was installed into: the build root's
    /// writable layer.
    upper: PathBuf,
    /// The map the increment was configured under and the delegate it was
    /// established through, which decide how the upper and the work directory
    /// beside it are removed: the removal re-enters the same map.
    ownership: Ownership,
}

impl fmt::Debug for BuildLayer {
    /// Renders the upper and the map, and the delegate by its presence rather
    /// than its contents: it is a caller's trait object.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let BuildLayer { upper, ownership } = self;
        ownership
            .render(f.debug_struct("BuildLayer").field("upper", upper))
            .finish()
    }
}

impl BuildLayer {
    /// Builds a layer handle over a staged `upper`, which disposal removes with
    /// the work directory the overlay-rooted cage manages beside it, through the
    /// map and the delegate the increment was staged under.
    pub(crate) fn new(upper: &Path, ownership: Ownership) -> BuildLayer {
        BuildLayer {
            upper: upper.to_path_buf(),
            ownership,
        }
    }

    /// The overlay upper directory, the build root's writable layer.
    ///
    /// Pass it as the upper of
    /// [`CageBuilder::overlay_rootfs`](crate::CageBuilder::overlay_rootfs), with
    /// the base as the lower, to root a build cage on the merged view.
    pub fn path(&self) -> &Path {
        &self.upper
    }
}

impl Drop for BuildLayer {
    /// Removes the upper and the overlay work directory beside it, through the
    /// map the increment was staged under and the delegate that established it.
    fn drop(&mut self) {
        dispose(&self.upper, &self.ownership);
    }
}

/// Removes `upper` and the overlay work directory beside it, through the map
/// and the delegate `ownership` holds.
///
/// That map rather than the subordinate default: an explicit range map
/// allocates ids the bundled chain would not, and a removal the calling user is
/// refused has to re-enter the map the tree's ownership was written in, through
/// the delegate that wrote it. Under the single map the ids are the caller's
/// own, and the escalation is for the mode-`0` directory the overlay leaves in
/// its work area, should anything be left inside it.
///
/// The publication lock is not touched: an upper is a directory a caller named
/// as a build layer, not a published root filesystem, so `<upper>.lock` is a
/// path this never created and may not delete.
///
/// Best-effort, since both callers are drops and a drop cannot report an
/// error.
fn dispose(upper: &Path, ownership: &Ownership) {
    let _ = crate::provision::Remove::overlay_upper(upper)
        .owned_through(ownership.clone())
        .run();
}

/// Refuses a layered build whose `base` and `upper` are not apart: one
/// directory, or one inside the other.
///
/// The two are a call's adjacent arguments, and one given for the other is a
/// mistake nothing else stops. An increment staged into its own base is
/// written over it, and the layer the call returns owns the upper and removes
/// it when dropped. Asked before anything is created, so a refused call leaves
/// both as they were.
///
/// The two are compared as [`containment::lies_within`] compares directories:
/// the base as it stands, and the upper as itself where it exists, or as the
/// deepest directory of its path that does, beneath which the staging creates
/// the rest. Two names of one directory compare equal, whether a link, a `..`
/// or a bind mount gives the second.
///
/// # Errors
///
/// Returns [`ProvisionError::Io`] where a path cannot be resolved, and what
/// `refusal` makes of the reason where the two are not apart, for the layer
/// to state as its own configuration failure.
///
/// [`containment::lies_within`]: crate::provision::containment::lies_within
fn refuse_overlap(
    base: &Path,
    upper: &Path,
    refusal: impl FnOnce(String) -> ProvisionError,
) -> Result<(), ProvisionError> {
    let base_dir = containment::hold_top(base)
        .map_err(ProvisionError::at("resolving the layer's base", base))?;
    let (upper_dir, upper_exists) = deepest_directory(upper)
        .map_err(ProvisionError::at("resolving the overlay upper", upper))?;
    let within = |dir: &OwnedFd, tree: &OwnedFd| {
        containment::lies_within(dir.as_fd(), tree.as_fd()).map_err(ProvisionError::at(
            "telling whether the overlay upper and the layer's base are apart",
            upper,
        ))
    };
    let holds_base = |upper_dir: &OwnedFd| -> Result<bool, ProvisionError> {
        Ok(upper_exists && within(&base_dir, upper_dir)?)
    };
    let relation = if within(&upper_dir, &base_dir)? {
        if holds_base(&upper_dir)? {
            "is"
        } else {
            "lies inside"
        }
    } else if holds_base(&upper_dir)? {
        "holds"
    } else {
        return Ok(());
    };
    Err(refusal(format!(
        "the upper {} {relation} the base {}: an increment is staged into a directory apart \
         from its base, which is left as it is",
        upper.display(),
        base.display(),
    )))
}

/// Refuses an `upper` that an increment was staged into earlier, told by the
/// package `database` it holds: a tree-relative path, of the package manager
/// `manager`.
///
/// An increment is resolved against its base alone, so a second one staged into
/// the same upper answers for nothing the first one installed: it lays again
/// what the two share, and what conflicts with the first is met, if at all, by
/// the package manager, part way through. Asked before anything is created, so
/// the first increment is left as it was.
///
/// Asked of the upper alone, whose own links lead where the database was
/// written: a directory link of the base's was carried up as the link it is.
///
/// # Errors
///
/// Returns [`ProvisionError::Io`] where the upper cannot be inspected, and what
/// `refusal` makes of the reason where it holds the database, for the layer to
/// state as its own configuration failure.
fn refuse_staged(
    upper: &Path,
    database: &str,
    manager: &str,
    refusal: impl FnOnce(String) -> ProvisionError,
) -> Result<(), ProvisionError> {
    let held = match Rooted::open(upper) {
        Ok(tree) => tree.exists(database),
        // Nothing is there yet, or something staging refuses to open.
        Err(_) => Ok(false),
    };
    match held.map_err(ProvisionError::at("inspecting the overlay upper", upper))? {
        true => Err(refusal(format!(
            "the overlay upper {} already holds an increment's {manager} database; a layer is \
             staged into an upper of its own",
            upper.display(),
        ))),
        false => Ok(()),
    }
}

/// The deepest directory of `path` that exists, held, and whether it is `path`
/// itself: where the last directories of `path` are still to be created, the
/// one they will be created beneath.
fn deepest_directory(path: &Path) -> std::io::Result<(OwnedFd, bool)> {
    let absolute = std::path::absolute(path)?;
    let mut at = absolute.as_path();
    loop {
        match containment::hold_top(at) {
            Ok(dir) => return Ok((dir, at == absolute)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                at = at.parent().ok_or(err)?;
            }
            Err(err) => return Err(err),
        }
    }
}

/// An increment being staged into an overlay upper, and what a failure leaves
/// of the upper.
///
/// A staging that fails hands its caller no [`BuildLayer`] to drop, so this is
/// what disposes of the upper instead. It disposes only of an upper the staging
/// itself created. An upper that was already there is the caller's and may hold
/// earlier work, so a failure leaves it in place, holding whatever the staging
/// wrote into it before failing.
///
/// [`finish`](Self::finish) hands the upper to the [`BuildLayer`] a staging
/// returns, which owns it whichever way it arrived.
struct Staging {
    /// The upper the increment is installed into.
    upper: PathBuf,
    /// The identity map the increment is configured under, and the delegate it
    /// is established through.
    ownership: Ownership,
    /// Whether this staging created the upper, which is what makes removing
    /// it on failure its own to do.
    created: bool,
    /// Whether the staging finished, handing the upper to a [`BuildLayer`].
    finished: bool,
}

impl Staging {
    /// Begins staging into `upper`, creating it and its missing parents where
    /// nothing holds its name. A parent is created owner-only, at
    /// [`PRIVATE_DIR_MODE`](super::PRIVATE_DIR_MODE), since what the increment
    /// holds is live on the host, and the upper as a tree's top is
    /// ([`create_tree_top`](super::staging::create_tree_top)): at `0755`,
    /// whatever the umask, and holding no access control list, whatever
    /// default list its parent carries.
    ///
    /// An upper that is there already is adopted only where it is a directory
    /// the calling user owns, as a launch adopts an overlay layer: one another
    /// user owns, in a directory others can write, is that user's to change
    /// while the increment is staged into it and after.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError::Io`] where `upper` or a parent cannot be
    /// created, where `upper` has no final component, or where `upper` names
    /// something other than a directory of the caller's own. A symbolic link is
    /// something other, wherever it leads: a launch refuses to mount a layer
    /// through one, and the layer's disposal would remove the link and leave
    /// the increment.
    pub(crate) fn begin(upper: &Path, ownership: Ownership) -> Result<Staging, ProvisionError> {
        use super::staging::{Occupant, TreeTop};

        let creating = |err| ProvisionError::io("creating the overlay upper", upper, err);
        super::staging::create_private_dirs(crate::path::parent_of(upper)).map_err(creating)?;
        // Created here or found there, decided by the one call that would
        // create it: a name another process takes between a check and a
        // creation is then the other process's, and is left alone.
        let created = match super::staging::create_tree_top_at(upper).map_err(creating)? {
            TreeTop::Created => true,
            TreeTop::Found(Occupant::OwnDirectory) => false,
            TreeTop::Found(Occupant::NotADirectory) => {
                return Err(creating(rustix::io::Errno::NOTDIR.into()));
            }
            TreeTop::Found(Occupant::Unowned) => {
                return Err(creating(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "the directory there is another user's",
                )));
            }
        };
        Ok(Staging {
            upper: upper.to_path_buf(),
            ownership,
            created,
            finished: false,
        })
    }

    /// Ends a staging that succeeded, handing the upper to the layer that owns
    /// it from here on.
    pub(crate) fn finish(mut self) -> BuildLayer {
        self.finished = true;
        BuildLayer::new(&self.upper, self.ownership.clone())
    }
}

impl Drop for Staging {
    /// Disposes of an upper this staging created, where it did not finish.
    fn drop(&mut self) {
        if self.created && !self.finished {
            dispose(&self.upper, &self.ownership);
        }
    }
}

/// An increment a layer is asked to stage over a base, into an overlay upper.
///
/// [`stage`](Self::stage) is the order every layer stages one in, around the
/// layer's own reading of the base and its own install. The layer refuses a plan
/// of the other kind and reads the base first, so a base that is no root of its
/// kind is refused before anything is made.
pub(crate) struct Increment<'a> {
    /// The root the increment is staged over, which is never written to.
    pub(crate) base: &'a Path,
    /// The overlay upper it is staged into.
    pub(crate) upper: &'a Path,
    /// What the upper is owned through, and removed through.
    pub(crate) ownership: Ownership,
    /// The package database a staging leaves in the upper, as a tree-relative
    /// path, and the package manager's name, for a layer that refuses a second
    /// staging ([`refuse_staged`]). `None` for one whose resolution reads what an
    /// earlier increment left in the upper.
    pub(crate) database: Option<(&'a str, &'a str)>,
    /// Whether the install roots a cage on the overlay, which the host must then
    /// be able to establish.
    pub(crate) caged: bool,
}

impl Increment<'_> {
    /// Stages the increment `install` writes into the upper, and returns the
    /// layer that owns it. `refusal` states a reason as the layer's own
    /// configuration failure.
    ///
    /// Everything that can refuse the call is asked before `install`, which is
    /// what downloads. The [`Staging`] is begun as the upper is created rather
    /// than on the way out, so a failure after it disposes of a partly installed
    /// increment instead of orphaning it: there is no handle in an `Err` for the
    /// caller to drop. It disposes only of an upper this call created, since one
    /// that was already there is the caller's.
    ///
    /// # Errors
    ///
    /// Returns what `refusal` makes of a base and an upper that are not apart
    /// ([`refuse_overlap`]), of an upper that holds an increment already, and of
    /// a host that cannot establish the overlay; [`ProvisionError::Io`] where the
    /// upper cannot be made ([`Staging::begin`]); and `install`'s own failure.
    pub(crate) fn stage(
        self,
        refusal: impl Fn(String) -> ProvisionError,
        install: impl FnOnce() -> Result<(), ProvisionError>,
    ) -> Result<BuildLayer, ProvisionError> {
        refuse_overlap(self.base, self.upper, &refusal)?;
        if let Some((database, manager)) = self.database {
            refuse_staged(self.upper, database, manager, &refusal)?;
        }
        let staging = Staging::begin(self.upper, self.ownership)?;
        if self.caged {
            super::preflight::overlay_preflight(self.upper).map_err(&refusal)?;
        }
        install()?;
        Ok(staging.finish())
    }
}

/// A tree the packages of a run are laid down in: the extraction that places
/// their entries, and the tree and a layered build's base, held open.
///
/// A layer that stops part way, for a cancelled run or a failure, drops this. A
/// whole root's staging tree is then removed, and an increment's upper, which
/// its caller may keep, has its directories settled as the extraction is
/// dropped.
pub(crate) struct Laying {
    /// Places the packages' entries. The caller finishes it.
    pub(crate) extraction: Extraction,
    /// The tree being laid down.
    pub(crate) tree: Rooted,
    /// The base beneath it, for an increment.
    pub(crate) beneath: Option<Rooted>,
}

impl Laying {
    /// Begins laying packages down in `staging`: a whole root, or an upper
    /// `over` a base, with the identity map a directory carried up from the base
    /// is given the base's ownership through.
    ///
    /// The tree's own root takes [`ROOTFS_ROOT_MODE`].
    pub(crate) fn begin(
        staging: &Path,
        over: Option<(&Path, Ownership)>,
    ) -> Result<Laying, ProvisionError> {
        let (over, ownership) = over.unzip();
        let beneath = over
            .map(|base| Rooted::open(base).map_err(ProvisionError::at("opening the base", base)))
            .transpose()?;
        let extraction = Extraction::new(staging)?
            .root_mode(ROOTFS_ROOT_MODE)
            .over(over)?
            .owned_through(ownership.unwrap_or_default());
        let tree = Rooted::open(staging)
            .map(Rooted::building)
            .map_err(ProvisionError::at("opening the tree", staging))?;
        Ok(Laying {
            extraction,
            tree,
            beneath,
        })
    }
}

/// The mode a bootstrapped rootfs's own root directory takes.
///
/// Stated, rather than read off whichever package was extracted last or left to
/// the caller's umask: the packages of one format all ship an entry for the root
/// and those of another ship none, and the published directory depends on
/// neither. It is the mode Debian's `base-files` ships and Alpine's published
/// minirootfs unpacks to.
const ROOTFS_ROOT_MODE: u32 = 0o755;

/// What a plan installs: a whole root, or an increment over a base.
///
/// A plan records which it is, since one cannot stand in for the other. An
/// increment holds only what its base lacked, so installed as a whole root it
/// builds a root without the base, and a whole root staged over a base would
/// install again what the base holds. A layer's `resolve` makes a whole root's
/// plan and its `resolve_layer` an increment's. A bootstrap and `resolve`
/// refuse an increment given as the plan to install, and `stage_layer` and
/// `resolve_layer` refuse a whole root, before anything is read. A pin may be
/// either: it holds a resolution to versions and says nothing about what a root
/// holds.
///
/// A plan document states it in its `Kind` field, as `whole-root` or
/// `increment`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PlanKind {
    /// A whole root, as a bootstrap installs it.
    WholeRoot,
    /// An increment over a base, as `stage_layer` installs it.
    Increment,
}

impl PlanKind {
    /// The kind a resolution over `base`, where there is one, makes.
    pub(crate) fn over(base: bool) -> PlanKind {
        match base {
            false => PlanKind::WholeRoot,
            true => PlanKind::Increment,
        }
    }

    /// The kind's spelling in a plan document.
    pub(crate) fn spelling(self) -> &'static str {
        match self {
            PlanKind::WholeRoot => "whole-root",
            PlanKind::Increment => "increment",
        }
    }

    /// Reads the kind a plan document's `header` states.
    ///
    /// # Errors
    ///
    /// Refuses the document where the header states none, or a value that names
    /// neither.
    pub(super) fn read(header: &Stanza<'_>) -> Result<PlanKind, Refused> {
        let stated = header.required("Kind", "the header")?;
        [PlanKind::WholeRoot, PlanKind::Increment]
            .into_iter()
            .find(|kind| kind.spelling() == stated)
            .ok_or_else(|| {
                Refused(format!(
                    "the header has a Kind of {stated:?}, which is neither whole-root nor increment"
                ))
            })
    }

    /// Refuses a plan of this kind given to a `call` that installs the other.
    /// `layer` names the layer's type, as the calls are named in the refusal.
    ///
    /// # Errors
    ///
    /// Returns the reason, where the two kinds differ.
    pub(crate) fn refuse_for(self, call: PlanKind, layer: &str) -> Result<(), String> {
        match (self, call) {
            (PlanKind::Increment, PlanKind::WholeRoot) => Err(format!(
                "the plan is an increment, which {layer}::resolve_layer resolved over a base; \
                 it is staged over that base with {layer}::stage_layer, and a whole root is \
                 installed from a plan {layer}::resolve made"
            )),
            (PlanKind::WholeRoot, PlanKind::Increment) => Err(format!(
                "the plan is a whole root, which {layer}::resolve made; an increment is staged \
                 from a plan {layer}::resolve_layer resolved over the base"
            )),
            _ => Ok(()),
        }
    }
}

/// A scratch directory for a unit test of `subject` named `tag`, and the same
/// directory opened as a tree, as a layer's host side opens a root.
#[cfg(test)]
pub(crate) fn scratch_tree(
    subject: &str,
    tag: &str,
) -> (
    ferroday_cage_testkit::scratch::Scratch,
    super::rooted::Rooted,
) {
    let scratch = ferroday_cage_testkit::scratch::Scratch::for_test(subject, tag);
    let tree = super::rooted::Rooted::open(&scratch).expect("the scratch tree opens");
    (scratch, tree)
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::IdentityMap;
    use crate::idmap::testing::{Asked, Scripted};

    /// A run over a base asked before its first sandbox whether the upper's
    /// filesystem backs an overlay, so its sandboxes are told, and a sandbox on
    /// the whole root, which mounts none, is told nothing.
    #[test]
    fn a_script_s_sandbox_over_a_base_does_not_probe_for_an_overlay_again() {
        for (rooting, told) in [
            (Rooting::Whole, "overlay_probed: false"),
            (Rooting::Over(Path::new("/base")), "overlay_probed: true"),
        ] {
            let cage = rooting.script_cage(Path::new("/upper"), "/bin/sh", &Ownership::default());
            assert!(format!("{cage:?}").contains(told), "{cage:?}");
        }
    }

    #[test]
    fn a_single_map_layer_drop_removes_the_upper_and_work_tree() {
        // A single-identity layer disposes of its upper and the overlay work
        // directory, including a mode-`0` work/work directory a plain recursive
        // delete cannot descend — the artifact an overlay mount leaves behind.
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::for_test("layer", "dispose-single");
        let upper = dir.join("upper");
        std::fs::create_dir_all(upper.join("usr/bin")).unwrap();
        std::fs::write(upper.join("usr/bin/tool"), b"x").unwrap();

        let work = dir.join(".upper.work");
        std::fs::create_dir_all(work.join("work")).unwrap();
        std::fs::write(work.join("index"), b"i").unwrap();
        // The overlay artifact: a directory with no permissions at all.
        std::fs::set_permissions(work.join("work"), std::fs::Permissions::from_mode(0o000))
            .unwrap();

        let layer = BuildLayer::new(&upper, Ownership::default());
        assert_eq!(layer.path(), upper.as_path());
        drop(layer);

        assert!(!upper.exists(), "the upper is removed");
        assert!(
            !work.exists(),
            "the work directory is removed despite mode-0"
        );
    }

    #[test]
    fn a_layer_drop_leaves_a_lock_sibling_it_never_created() {
        // An upper is a directory a caller named as a build layer, not a
        // published rootfs -- `ensure` wrote no lock beside it, so `<upper>.lock`
        // is an unrelated path, and deleting it is a removal outside the tree
        // the layer owns. A build root and its layers routinely sit beside the
        // published trees a cache holds.
        let dir = Scratch::for_test("layer", "dispose-lock");
        let upper = dir.join("upper");
        std::fs::create_dir_all(&upper).unwrap();
        let sibling = dir.join("upper.lock");
        std::fs::write(&sibling, b"someone else's").unwrap();

        // Asserted for the single-identity map, whose removal never touched the
        // sibling, and for the escalating one, which did.
        for map in [IdentityMap::Single, IdentityMap::Subordinate] {
            std::fs::create_dir_all(&upper).unwrap();
            drop(BuildLayer::new(&upper, Ownership::new(&map, None)));
            assert!(!upper.exists(), "the upper is removed");
            assert!(
                sibling.exists(),
                "a lock the layer never created went with it",
            );
        }
        assert_eq!(std::fs::read(&sibling).unwrap(), b"someone else's");
    }

    #[test]
    fn a_failed_staging_removes_an_upper_it_created_and_nothing_else() {
        // A staging that fails hands back no layer, so its own guard is what
        // disposes of the upper -- and only of one it created. An upper the
        // caller already had may hold an earlier increment, and losing it to a
        // failure in a later one would be the failure destroying work it never
        // did.
        let dir = Scratch::for_test("layer", "staging-failed");

        let fresh = dir.join("nested/fresh");
        let staging = Staging::begin(&fresh, Ownership::default()).expect("the upper is created");
        assert!(fresh.is_dir(), "the upper and its parents are created");
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(dir.join("nested")).unwrap().permissions(),
        );
        assert_eq!(mode & 0o7777, 0o700, "a parent is made owner-only");
        std::fs::write(fresh.join("partial"), b"x").unwrap();
        drop(staging);
        assert!(!fresh.exists(), "an upper the staging created is removed");

        let kept = dir.join("kept");
        std::fs::create_dir_all(kept.join("usr/bin")).unwrap();
        std::fs::write(kept.join("usr/bin/earlier"), b"earlier work").unwrap();
        let staging = Staging::begin(&kept, Ownership::default()).expect("the upper is found");
        std::fs::write(kept.join("partial"), b"x").unwrap();
        drop(staging);
        assert_eq!(
            std::fs::read(kept.join("usr/bin/earlier")).expect("the earlier work survives"),
            b"earlier work",
        );
        assert!(
            kept.join("partial").exists(),
            "what the failed staging wrote stays in the caller's upper",
        );
    }

    #[test]
    fn a_finished_staging_hands_the_upper_to_the_layer_however_it_arrived() {
        let dir = Scratch::for_test("layer", "staging-finished");
        for (name, existing) in [("fresh", false), ("kept", true)] {
            let upper = dir.join(name);
            if existing {
                std::fs::create_dir_all(&upper).unwrap();
            }
            let staging = Staging::begin(&upper, Ownership::default()).expect("staged");
            let layer = staging.finish();
            assert!(upper.is_dir(), "{name}: finishing removes nothing");
            assert_eq!(layer.path(), upper.as_path());
            drop(layer);
            assert!(!upper.exists(), "{name}: the layer owns the upper");
        }
    }

    #[test]
    fn a_base_and_an_upper_that_are_not_apart_are_refused_before_anything_is_made() {
        let dir = Scratch::for_test("layer", "overlap");
        let base = dir.join("base");
        let apart = dir.join("apart");
        std::fs::create_dir_all(base.join("usr")).unwrap();
        std::fs::create_dir(&apart).unwrap();
        std::os::unix::fs::symlink("base", dir.join("alias")).unwrap();
        let refused = |base: &Path, upper: &Path| match refuse_overlap(base, upper, |reason| {
            ProvisionError::entry_refused(PathBuf::new(), reason)
        }) {
            Err(ProvisionError::EntryRefused { reason, .. }) => Some(reason),
            Ok(()) => None,
            Err(other) => panic!("{other}"),
        };
        let relation = |base: &Path, upper: &Path| {
            let reason = refused(base, upper).expect("the two are not apart");
            ["is", "lies inside", "holds"]
                .into_iter()
                .find(|relation| reason.contains(&format!(" {relation} the base ")))
                .unwrap_or_else(|| panic!("{reason}"))
        };
        // One directory, under either of its names.
        assert_eq!(relation(&base, &base), "is");
        assert_eq!(relation(&base, &dir.join("alias")), "is");
        // An upper inside the base, there already or not, at any depth.
        assert_eq!(relation(&base, &base.join("usr")), "lies inside");
        assert_eq!(relation(&base, &base.join("new/upper")), "lies inside");
        assert_eq!(relation(&base, &dir.join("alias/new")), "lies inside");
        assert!(!base.join("new").exists(), "nothing was made in the base");
        // A base inside the upper, which is what the two given the wrong way
        // round often are.
        assert_eq!(relation(&base.join("usr"), &base), "holds");
        // Two directories apart, and an upper that is not there yet.
        assert_eq!(refused(&base, &apart), None);
        assert_eq!(refused(&base, &dir.join("fresh/upper")), None);
        // A base that is not there is the host's failure to report.
        assert!(matches!(
            refuse_overlap(&dir.join("absent"), &apart, |_| unreachable!()),
            Err(ProvisionError::Io { .. })
        ));
    }

    #[test]
    fn a_staging_refuses_an_upper_that_is_not_a_directory() {
        let dir = Scratch::for_test("layer", "staging-file");
        let upper = dir.join("upper");
        std::fs::write(&upper, b"a file").unwrap();
        assert!(Staging::begin(&upper, Ownership::default()).is_err());
        assert_eq!(std::fs::read(&upper).unwrap(), b"a file", "left alone");
    }

    #[test]
    fn a_staging_refuses_an_upper_another_user_owns() {
        // Another user's directory, in a directory others can write, is that
        // user's to change while the increment is staged into it and after,
        // so it is refused as a launch refuses such a layer.
        if !ferroday_cage_testkit::require::not_root("root owns the directory it is shown") {
            return;
        }
        let err = Staging::begin(Path::new("/usr"), Ownership::default())
            .err()
            .expect("another user's directory is refused");
        assert!(
            matches!(&err, ProvisionError::Io { source, .. }
                if source.kind() == std::io::ErrorKind::PermissionDenied),
            "{err:?}",
        );
    }

    #[test]
    fn a_staging_refuses_an_upper_that_is_a_link_to_a_directory() {
        // The disposal removes what holds the name, so a layer staged through a
        // link would leave its increment in the directory the link names.
        let dir = Scratch::for_test("layer", "staging-link");
        let target = dir.join("target");
        std::fs::create_dir(&target).unwrap();
        let upper = dir.join("upper");
        std::os::unix::fs::symlink("target", &upper).unwrap();
        for spelled in [upper.clone(), dir.join("upper/"), dir.join("upper/.")] {
            let err = Staging::begin(&spelled, Ownership::default())
                .err()
                .expect("a link is refused");
            assert!(
                matches!(&err, ProvisionError::Io { source, .. }
                    if source.kind() == std::io::ErrorKind::NotADirectory),
                "{}: {err:?}",
                spelled.display(),
            );
        }
        assert!(target.is_dir() && upper.is_symlink(), "both left alone");
    }

    #[test]
    fn a_layer_drop_escalates_through_the_delegate_it_was_staged_with() {
        // A removal the caller is refused re-enters the map the layer was
        // staged under. Where the provisioner's caller supplied the delegate
        // that established that map, the bundled chain may not be able to
        // establish it at all, so the drop has to ask the same delegate.
        use std::os::unix::fs::PermissionsExt;

        if !ferroday_cage_testkit::require::not_root(
            "root removes a mode-0 directory without escalating",
        ) {
            return;
        }
        let dir = Scratch::for_test("layer", "dispose-delegate");
        let upper = dir.join("upper");
        let sealed = upper.join("sealed");
        std::fs::create_dir_all(sealed.join("inside")).unwrap();
        // A directory the caller cannot search, so the plain removal is
        // refused and the escalation is what is left.
        std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();

        let delegate = Scripted::refusing("the test's delegate refuses");
        let mut ownership = Ownership::new(&IdentityMap::Subordinate, None);
        ownership.set_mapper(delegate.clone());
        let layer = BuildLayer::new(&upper, ownership);
        drop(layer);

        assert_eq!(
            delegate.asked(),
            [Asked::Resolve(IdentityMap::Subordinate)],
            "the escalation did not ask the layer's delegate",
        );
        assert!(upper.exists(), "the refused escalation removed nothing");
        std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}
