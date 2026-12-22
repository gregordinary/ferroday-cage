//! Removing a tree, a rootfs or an overlay upper, that a sandbox may have
//! written under a range map ([`remove`], and [`Remove`] where more is
//! configured): as the caller first, and through the map where the caller is
//! refused.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{fmt, fs, io};

use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use super::error::ProvisionError;
use super::staging::{
    derived_caches, lock_exclusive, lock_path, publication_leftovers, removing_path,
};
use super::{Delegate, identity};

/// A rootfs removal, configured then run.
///
/// The extensible form of [`remove`], and the one that names a caller-supplied
/// identity-map delegate.
///
/// # Example
///
/// ```no_run
/// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
/// use ferroday_cage::IdentityMap;
/// use ferroday_cage::provision::Remove;
///
/// Remove::new("/var/lib/myapp/rootfs")
///     .identity_map(IdentityMap::Subordinate)
///     .run()?;
/// # Ok(())
/// # }
/// ```
pub struct Remove {
    dest: PathBuf,
    /// The overlay work directory removed after `dest`, for a removal of an
    /// overlay upper.
    work: Option<PathBuf>,
    identity_map: crate::IdentityMap,
    id_mapper: Option<Arc<dyn crate::idmap::IdMapper>>,
    remove_lock: bool,
}

impl fmt::Debug for Remove {
    /// Renders the tree, the overlay work directory removed with it, the map
    /// both were written under, whether a caller-supplied mapper was given, and
    /// whether the publication lock is removed with the tree. The mapper
    /// renders by its presence rather than its contents.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Remove {
            dest,
            work,
            identity_map,
            id_mapper,
            remove_lock,
        } = self;
        f.debug_struct("Remove")
            .field("dest", dest)
            .field("work", work)
            .field("identity_map", identity_map)
            .field(
                "id_mapper",
                &id_mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
            )
            .field("remove_lock", remove_lock)
            .finish()
    }
}

impl Remove {
    /// Returns a removal of the tree at `dest`.
    ///
    /// The identity map defaults to
    /// [`IdentityMap::Subordinate`](crate::IdentityMap::Subordinate), where a
    /// sandbox, an export and a [`CopyIn`] default to
    /// [`IdentityMap::Single`](crate::IdentityMap::Single). The difference is
    /// deliberate. A removal writes no ownership anywhere, so any map under
    /// which every owner in the tree is mapped removes it. The subordinate map
    /// maps every id the bundled delegates hand out, the caller as id 0 and its
    /// whole subordinate allocation, so it reaches a tree a single-mapped
    /// sandbox wrote as well as a range-mapped one. On a host where the bundled
    /// delegates cannot establish it, the removal goes on under the
    /// single-identity map, which removes a tree that holds no other owner.
    ///
    /// The publication lock beside `dest` is removed with the tree, matching
    /// [`remove`]; [`remove_lock(false)`](Self::remove_lock) is how a caller
    /// whose `dest` is not itself a published rootfs declines that.
    ///
    /// [`CopyIn`]: crate::provision::copyin::CopyIn
    pub fn new(dest: impl AsRef<Path>) -> Remove {
        Remove {
            dest: dest.as_ref().to_path_buf(),
            work: None,
            identity_map: crate::IdentityMap::Subordinate,
            id_mapper: None,
            remove_lock: true,
        }
    }

    /// Returns a removal of the upper layer of an overlay root, together with
    /// the work directory the library manages beside it.
    ///
    /// Discarding the upper is how a run on
    /// [`overlay_rootfs`](crate::CageBuilder::overlay_rootfs) is reverted. The
    /// overlay also needs a work directory on the upper's filesystem, which the
    /// library creates as a hidden sibling of the upper and the kernel fills
    /// with a directory of mode `0`. This removes both, so nothing the overlay
    /// root created outlives it. A layered build that was killed leaves the
    /// package cache it made beside the upper, and that goes with them.
    ///
    /// Name the identity map the sandbox ran under with
    /// [`identity_map`](Self::identity_map): a sandbox's own default is
    /// [`IdentityMap::Single`](crate::IdentityMap::Single), while this
    /// builder's is the subordinate map, for the reason [`Remove::new`] gives.
    /// The map decides how an entry the calling user cannot remove is removed,
    /// so a tree a range-mapped sandbox wrote needs its map, and a single-mapped
    /// one needs no subordinate ids.
    ///
    /// The publication lock is not removed: an upper is not a published rootfs,
    /// so a `<upper>.lock` beside it is a path this removal has no claim to. An
    /// overlay that names its own work directory through
    /// [`Overlay::work`](crate::Overlay::work) removes that directory with a
    /// [`Remove::new`] of its own, with the lock declined.
    pub fn overlay_upper(upper: impl AsRef<Path>) -> Remove {
        let upper = upper.as_ref();
        Remove {
            dest: upper.to_path_buf(),
            work: crate::mechanism::overlay_work_dir(upper),
            identity_map: crate::IdentityMap::Subordinate,
            id_mapper: None,
            remove_lock: false,
        }
    }

    /// Sets the identity map the tree was written under.
    pub fn identity_map(mut self, map: crate::IdentityMap) -> Remove {
        self.identity_map = map;
        self
    }

    /// Removes through a caller-supplied identity-map delegate.
    ///
    /// Without one, the escalation resolves the bundled delegate chain. A tree
    /// whose ownership a site-specific mapper established — one allocating ids
    /// the bundled delegates would not — must be removed through that same
    /// mapper, so it can re-enter the map the tree was written under. The
    /// mapper and the [`identity_map`](Self::identity_map) must be the pair the
    /// tree was built under.
    ///
    /// The delegate is taken by value and kept, as every builder that takes one
    /// keeps it; [`CageBuilder::id_mapper`] says why.
    ///
    /// [`CageBuilder::id_mapper`]: crate::CageBuilder::id_mapper
    pub fn id_mapper(mut self, mapper: impl crate::idmap::IdMapper + 'static) -> Remove {
        self.id_mapper = Some(Arc::new(mapper));
        self
    }

    /// Removes through a delegate another builder already holds, or through
    /// the bundled chain for `None`: a staged build layer's disposal, which
    /// re-enters the delegate the layer was staged with.
    #[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
    pub(crate) fn shared_id_mapper(
        mut self,
        mapper: Option<Arc<dyn crate::idmap::IdMapper>>,
    ) -> Remove {
        self.id_mapper = mapper;
        self
    }

    /// Sets whether the `<dest>.lock` sibling goes with the tree.
    ///
    /// Defaults to `true`, because [`ensure`] wrote that file and a published
    /// rootfs and its lock round-trip together. Pass `false` for a `dest` that
    /// merely *contains* published rootfs trees rather than being one — a
    /// scratch directory, a cache, a work area holding several. There
    /// `<dest>.lock` is an unrelated path that the caller never named as a
    /// target, and removing it is a deletion outside the tree the caller asked
    /// about.
    ///
    /// The distinction is the caller's to make, because only the caller knows
    /// which of the two its `dest` is: both are directories, and a containing
    /// directory that happens to have no `.lock` sibling today is
    /// indistinguishable from a published one whose lock was already cleared.
    ///
    /// The lock is also what a removal holds while it runs, so this decides how
    /// the tree is removed as well. A removal that takes the lock waits for a
    /// publication of the same destination to finish, and sets the tree aside
    /// before it deletes any of it, so a publication finds the whole tree at the
    /// destination or waits for the removal, and neither sees the other half
    /// done. It also deletes what a killed publication or an earlier removal
    /// left beside the destination, which only the lock's holder can tell from
    /// work in progress.
    ///
    /// A removal that declines the lock does none of that. It deletes the tree
    /// where it stands, so one that fails part-way leaves the rest at `dest`,
    /// and a later [`ensure`] there takes that for a published rootfs.
    ///
    /// [`ensure`]: crate::provision::publish::ensure
    pub fn remove_lock(mut self, remove: bool) -> Remove {
        self.remove_lock = remove;
        self
    }

    /// Removes the tree, and the overlay work directory beside it for an
    /// [`overlay_upper`](Self::overlay_upper) removal.
    ///
    /// # Errors
    ///
    /// As [`remove`].
    pub fn run(self) -> Result<(), ProvisionError> {
        remove_dest(
            &self.dest,
            &self.identity_map,
            self.id_mapper.as_ref(),
            self.remove_lock,
        )?;
        // Both are there for an overlay upper alone. An upper whose work
        // directory's name is too long to be has none.
        let Some(work) = self.work.as_ref().filter(|work| {
            work.file_name()
                .is_some_and(|name| name.len() <= crate::mechanism::bounds::NAME_MAX)
        }) else {
            return Ok(());
        };
        remove_dest(work, &self.identity_map, self.id_mapper.as_ref(), false)?;
        for cache in derived_caches(&self.dest) {
            remove_dest(&cache, &crate::IdentityMap::Single, None, false)?;
        }
        Ok(())
    }
}

/// Removes a rootfs directory, including one a range-mapped sandbox has
/// written.
///
/// The shorthand for [`Remove`], carrying only the inputs every removal needs.
///
/// A sandbox under a [range identity map](crate::IdentityMap) writes real
/// ownership: files it chowned to non-root ids are owned by subordinate ids
/// on the host, which the calling user cannot delete. This removal starts as
/// the calling user and, when ownership or a directory's own mode refuses it,
/// re-enters the same map. A forked process unshares a user namespace, the
/// bundled delegates establish the subordinate map for it, and the tree is
/// deleted from inside, where the ids are the caller's own. The rootless
/// container runtimes' `unshare rm` pattern, as a library call. On a host where
/// those delegates cannot establish it, the process maps the calling user
/// alone, which is enough for a tree that holds no other owner, such as one
/// with a directory its own mode denies its owner.
///
/// Both attempts walk the tree iteratively, holding a few descriptors and no
/// stack per level, and never follow a symbolic link. A tree a sandbox nested
/// arbitrarily deep therefore costs what a shallow one does, where a recursive
/// removal would exhaust the descriptor table or the stack. Neither needs free
/// space: the walk goes on where the filesystem is full or a quota is spent.
///
/// Removing a path that does not exist is not an error, so the call is
/// idempotent; a path that is not a directory is removed as the file it is. A
/// path that cannot name a tree, an empty one or one with no final component
/// such as `.`, is refused before anything is touched.
///
/// The `<name>.lock` file [`ensure`] leaves beside the destination goes with
/// it, so create and destroy round-trip and nothing is left behind. The removal
/// holds that lock while it runs, so it waits for a publication of the same
/// destination in progress. Before it deletes anything it renames the tree to
/// the hidden `.<name>.removing` beside it, so the destination holds the whole
/// tree until that rename and nothing after it: a publication that starts
/// meanwhile finds the tree whole, or waits for the removal and provisions
/// afresh, and never finds part of one. A removal that fails part-way leaves
/// what it did not delete under that name, and the next removal or publication
/// of the destination deletes it. What a killed publication left beside the
/// destination, its staging directory and the package cache beside that, goes
/// with the rootfs too, whether or not there is one.
///
/// A destination that was never published through `ensure` has no lock to
/// remove, and a removal of a destination whose provision failed clears the
/// lock that was left beside no rootfs. A caller whose destination *contains*
/// published trees rather than being one wants
/// [`Remove::remove_lock(false)`](Remove::remove_lock) instead, so the sibling
/// of a path it never published stays where it is. Such a removal takes no
/// lock and deletes the tree where it stands.
///
/// # Errors
///
/// [`ProvisionError::RemoveDestInvalid`] for a destination that names no tree,
/// [`ProvisionError::Io`] for an ordinary removal failure, and
/// [`ProvisionError::RemoveUnprivileged`] when the tree holds files of other
/// owners and no delegate can establish the identity map — the reason names
/// what the host is missing.
///
/// The escalation resolves the bundled delegate chain for the subordinate
/// map, which covers a tree written under
/// [`IdentityMap::Subordinate`](crate::IdentityMap::Subordinate) or a
/// bundled-delegate [`IdentityMap::Ranges`](crate::IdentityMap::Ranges). For a
/// tree built under a caller-supplied delegate, use [`Remove::id_mapper`].
///
/// [`ensure`]: crate::provision::publish::ensure
pub fn remove(dest: impl AsRef<Path>) -> Result<(), ProvisionError> {
    remove_dest(dest.as_ref(), &crate::IdentityMap::Subordinate, None, true)
}

/// The shared body of [`remove`] and [`Remove::run`]: take the publication lock
/// [`ensure`] keeps beside `dest`, remove whatever is at `dest` with the given
/// resolution, and delete the lock file while still holding it.
///
/// `lock` says whether the lock takes part at all. [`Remove::remove_lock`]
/// clears it, for a `dest` that holds published trees rather than being one.
///
/// The lock file is deleted after the tree, so a failure to delete the rootfs
/// leaves the lock guarding it. Deleting it while it is held is what keeps a
/// waiting publication honest: the publication is granted a lock on a file no
/// longer at the path, notices, and takes the lock again on the file a later
/// caller creates there, rather than proceeding beside it. A destination that
/// was never published through [`ensure`] has no lock until this creates one
/// to hold, which is not a way to tell a published destination from a
/// containing one: that is why [`Remove::remove_lock`] is a caller-supplied
/// flag rather than this probing for it.
///
/// [`ensure`]: crate::provision::publish::ensure
fn remove_dest(
    dest: &Path,
    map: &crate::IdentityMap,
    mapper: Option<&Arc<dyn crate::idmap::IdMapper>>,
    lock: bool,
) -> Result<(), ProvisionError> {
    // Ahead of the lock and the absence check, so a path that cannot name a
    // tree is refused whether or not something is there.
    removal_leaf(dest)?;
    let removing = removing_path(dest).filter(|_| lock);
    let left = if lock {
        publication_leftovers(dest)
    } else {
        Vec::new()
    };
    let held = match lock_path(dest).filter(|_| lock) {
        // Nothing at any of the paths is nothing to remove and no lock to
        // delete, so there is no publication to exclude, and no lock file to
        // create in a directory that may not take one.
        Some(path)
            if !any_occupied(
                [dest, &path]
                    .into_iter()
                    .chain(removing.as_deref())
                    .chain(left.iter().map(PathBuf::as_path)),
            )? =>
        {
            return Ok(());
        }
        Some(path) => match lock_exclusive(&path) {
            Ok(held) => Some((path, held)),
            // The destination's directory went away in between, and with it
            // anything to remove.
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(ProvisionError::io("locking", &path, err)),
        },
        None => None,
    };

    match (&held, removing) {
        // Under the lock the tree is set aside before it is walked, so `dest`
        // holds the whole tree until a single rename takes it away, and a
        // publication finds the tree or nothing there. What an earlier removal
        // left aside goes first, since it holds the name.
        (Some(_), Some(removing)) => {
            if occupied(&removing)? {
                remove_tree(&removing, map, mapper)?;
            }
            if set_aside(dest, &removing)? {
                remove_tree(&removing, map, mapper)?;
            }
            // Last, so that one which cannot be deleted keeps the lock but not
            // the rootfs.
            for left in &left {
                if occupied(left)? {
                    remove_tree(left, map, mapper)?;
                }
            }
        }
        _ => match fs::symlink_metadata(dest) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(ProvisionError::io("inspecting", dest, err)),
            Ok(_) => remove_tree(dest, map, mapper)?,
        },
    }

    if let Some((path, _held)) = held {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(ProvisionError::io("removing", &path, err)),
        }
    }
    Ok(())
}

/// Renames whatever is at `dest` to `removing`, beside it, and answers whether
/// anything was there.
///
/// A rename of a mount point is `EBUSY`, which refuses a mount at `dest` as the
/// walk would.
fn set_aside(dest: &Path, removing: &Path) -> Result<bool, ProvisionError> {
    let (parent, leaf) = parent_and_leaf(dest)?;
    let (_, aside) = parent_and_leaf(removing)?;
    let parent_dir = rustix::fs::open(
        parent,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(ProvisionError::at("opening", parent))?;
    let parent_dir = std::os::fd::AsFd::as_fd(&parent_dir);
    match super::containment::rename_noreplace(parent_dir, &leaf, parent_dir, &aside) {
        Ok(()) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(errno) => Err(ProvisionError::at("setting aside the tree to remove", dest)(errno)),
    }
}

/// Whether anything is at `path`, a symbolic link included, without following
/// one.
fn occupied(path: &Path) -> Result<bool, ProvisionError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(ProvisionError::io("inspecting", path, err)),
    }
}

/// Whether anything is at any of `paths`, as [`occupied`] answers for each.
fn any_occupied<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Result<bool, ProvisionError> {
    for path in paths {
        if occupied(path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Removes whatever is at `dest` — a directory tree, a file, a symbolic link —
/// as the calling user first, escalated through the identity map when
/// ownership or a directory's own mode refuses that.
///
/// Both attempts take [`delete_tree`](crate::mechanism::delete_tree)'s walk:
/// iterative, a few descriptors at any depth, never following a symbolic link.
/// It is the answer to removing a tree untrusted code may have written, where
/// `std::fs::remove_dir_all` recurses with a descriptor and a stack frame per
/// level and a sandbox can nest a tree deep enough to exhaust either.
///
/// The escalation re-enters `map`: a range map through `mapper` when one is
/// supplied and the bundled delegate chain otherwise, and a single-identity
/// map written by the removal child itself. The single map is worth
/// re-entering even though its ids are the caller's own already, because the
/// child holds `CAP_DAC_OVERRIDE` and `CAP_FOWNER` over them there: a
/// directory whose own mode denies the search or write the deletion needs
/// refuses the caller and yields to the mapped child.
///
/// So where the bundled chain cannot establish a range map, on a host without
/// the subordinate-id helpers or an allocation, the child enters the single map
/// instead. Everything such a host can produce is the caller's own, and a tree
/// that does hold another owner is refused with what the range map lacked. A
/// failure there that is no refusal, such as `EBUSY` from a mount in the tree,
/// is reported as the removal's own. A
/// `mapper` the caller supplied is the caller's word on how the tree is owned,
/// and its refusal stands.
///
/// Only those refusals, `EACCES` and `EPERM`, escalate. Every other failure is
/// one the mapped child would meet in the same place — a read-only filesystem,
/// a mount point in the tree — and is reported as the caller's own, rather than
/// as an escalation that a host without a delegate could not attempt.
///
/// Also used by [`ensure`]'s staging cleanup, so a crashed provisioning run
/// cannot wedge the destination.
///
/// [`ensure`]: crate::provision::publish::ensure
pub(crate) fn remove_tree(
    dest: &Path,
    map: &crate::IdentityMap,
    mapper: Option<&Arc<dyn crate::idmap::IdMapper>>,
) -> Result<(), ProvisionError> {
    let (parent, leaf) = parent_and_leaf(dest)?;
    let denied = match delete_in_process(parent, &leaf) {
        Ok(()) => return Ok(()),
        Err(errno @ (Errno::ACCESS | Errno::PERM)) => io::Error::from(errno),
        Err(errno) => return Err(ProvisionError::io("removing", dest, errno.into())),
    };

    let reason = match delete_mapped(dest, parent, &leaf, map, mapper) {
        Ok(()) => return Ok(()),
        Err(Escalation::Failed(err)) => return Err(err),
        Err(Escalation::Unmapped(reason)) => reason,
    };
    if mapper.is_none() && !matches!(map, crate::IdentityMap::Single) {
        let attempt = delete_mapped(dest, parent, &leaf, &crate::IdentityMap::Single, None);
        if let Some(answer) = single_map_answer(attempt) {
            return answer;
        }
    }
    Err(ProvisionError::RemoveUnprivileged {
        path: dest.to_path_buf(),
        source: denied,
        reason,
    })
}

/// What the attempt under the single map, made where the range map could not
/// be established, answers: `None` where the range map's absence is the answer.
///
/// The single map reaches the caller's own ids alone, so a tree that holds
/// another owner's entry refuses it as it refused the caller, with `EACCES` or
/// `EPERM`, and so does one that cannot be entered at all. Any other failure,
/// a mount in the tree's way among them, has nothing to do with the map, and is
/// the removal's own, as it is under the range map.
fn single_map_answer(attempt: Result<(), Escalation>) -> Option<Result<(), ProvisionError>> {
    match attempt {
        Ok(()) => Some(Ok(())),
        Err(Escalation::Failed(ProvisionError::Io { source, .. }))
            if source.kind() == io::ErrorKind::PermissionDenied =>
        {
            None
        }
        Err(Escalation::Failed(err)) => Some(Err(err)),
        Err(Escalation::Unmapped(_)) => None,
    }
}

/// How [`delete_mapped`] did not delete its tree.
enum Escalation {
    /// No delegate established the map, for this reason, and nothing was tried
    /// under it.
    Unmapped(String),
    /// The removal failed for a reason of its own.
    Failed(ProvisionError),
}

/// Deletes `leaf` under the directory at `parent`, which `dest` names, from a
/// forked child inside `map`: one attempt of [`remove_tree`]'s escalation.
fn delete_mapped(
    dest: &Path,
    parent: &Path,
    leaf: &std::ffi::CStr,
    map: &crate::IdentityMap,
    mapper: Option<&Arc<dyn crate::idmap::IdMapper>>,
) -> Result<(), Escalation> {
    use std::os::unix::ffi::OsStrExt;

    // The map to re-enter: the single map the child writes itself, or the
    // delegate and extents a range map is applied through.
    let map_source = identity::compose_child_map(map, mapper).map_err(Escalation::Unmapped)?;
    map_source
        .ensure_writable(dest)
        .map_err(Escalation::Failed)?;

    let parent_c = std::ffi::CString::new(parent.as_os_str().as_bytes())
        .map_err(|err| Escalation::Failed(ProvisionError::at("removing", dest)(err)))?;

    crate::mechanism::remove_tree_mapped(&parent_c, leaf, map_source.child_map()).map_err(
        |failure| match failure {
            crate::mechanism::RemoveFailure::Step { step, errno } => Escalation::Failed(
                ProvisionError::io(step.describe(), dest, io::Error::from_raw_os_error(errno)),
            ),
            crate::mechanism::RemoveFailure::Map(err) => {
                Escalation::Unmapped(crate::failure::ErrorChain::new(&err).to_string())
            }
            crate::mechanism::RemoveFailure::Malformed => Escalation::Failed(ProvisionError::io(
                "reading the removal process's outcome",
                dest,
                io::Error::from_raw_os_error(Errno::PROTO.raw_os_error()),
            )),
        },
    )
}

/// The final component a removal unlinks `dest` by, or
/// [`ProvisionError::RemoveDestInvalid`] for a path with none: an empty one, or
/// one such as `.`, `..` or `/`.
fn removal_leaf(dest: &Path) -> Result<&std::ffi::OsStr, ProvisionError> {
    dest.file_name()
        .ok_or_else(|| ProvisionError::RemoveDestInvalid {
            path: dest.to_path_buf(),
        })
}

/// `dest`'s directory and final component, in the shapes the removal walk takes
/// them: a path to open and a name to resolve against it.
fn parent_and_leaf(dest: &Path) -> Result<(&Path, std::ffi::CString), ProvisionError> {
    use std::os::unix::ffi::OsStrExt;

    let leaf = removal_leaf(dest)?;
    let parent = crate::path::parent_of(dest);
    let leaf =
        std::ffi::CString::new(leaf.as_bytes()).map_err(ProvisionError::at("removing", dest))?;
    Ok((parent, leaf))
}

/// Deletes `leaf` under the directory at `parent` as the calling user, through
/// the walk every removal takes.
fn delete_in_process(parent: &Path, leaf: &std::ffi::CStr) -> Result<(), Errno> {
    let parent = rustix::fs::open(
        parent,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    crate::mechanism::delete_tree(std::os::fd::AsFd::as_fd(&parent), leaf)
}

/// Trees the tests of a removal, and of what walks one as deep, lay out.
#[cfg(test)]
pub(super) mod fixture {
    use std::path::Path;

    use rustix::fs::{Mode, OFlags};

    /// Lays out a chain of `depth` directories under `root`, each named
    /// `level`, through relative descriptors: a chain this deep is longer than
    /// `PATH_MAX` and cannot be spelled as one path. Returns the deepest.
    pub(in crate::provision) fn deep_chain(root: &Path, depth: usize) -> std::os::fd::OwnedFd {
        let mut deep = rustix::fs::open(
            root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .expect("the root opens");
        for _ in 0..depth {
            rustix::fs::mkdirat(&deep, c"level", Mode::RWXU).expect("a level is creatable");
            deep = rustix::fs::openat(
                &deep,
                c"level",
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .expect("a level opens");
        }
        deep
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::fixture::deep_chain;
    use super::*;
    use crate::provision::Provisioned;
    use crate::provision::publish::ensure;
    use crate::provision::publish::fixture::{Fail, Touch};

    #[test]
    fn remove_is_idempotent_on_a_missing_path() {
        let dir = Scratch::for_test("provision", "remove-missing");
        remove(dir.join("never-created")).expect("removing nothing is not an error");
    }

    #[test]
    fn a_removal_refuses_a_path_that_names_no_tree() {
        // An empty path is an unset variable rather than a path with nothing at
        // it, and a path with no final component has no name to unlink from
        // its directory. Each is refused as a removal, through every entry
        // point, whether or not something is there.
        let dir = Scratch::for_test("provision", "remove-unnamed");
        let tree = dir.join("tree");
        fs::create_dir(&tree).unwrap();
        fs::write(tree.join("kept"), b"x").unwrap();
        let removals = |dest: &Path| {
            [
                remove(dest),
                Remove::new(dest).run(),
                Remove::new(dest).remove_lock(false).run(),
                Remove::overlay_upper(dest).run(),
            ]
        };
        for dest in [PathBuf::new(), tree.join(".."), dir.join("missing/..")] {
            for removed in removals(&dest) {
                let err = removed.expect_err("a path naming no tree is refused");
                assert!(
                    matches!(&err, ProvisionError::RemoveDestInvalid { path } if *path == dest),
                    "{}: {err:?}",
                    dest.display(),
                );
                let message = err.to_string();
                assert!(message.starts_with("cannot remove "), "{message}");
            }
        }
        assert_eq!(
            Remove::new("").run().unwrap_err().to_string(),
            "cannot remove a tree at an empty path",
        );
        assert!(
            tree.join("kept").is_file(),
            "a refused removal removed something"
        );
        // The shapes alone, without a removal that could reach the test's own
        // directory. A trailing `.` still names the directory before it.
        for unnamed in ["", ".", "..", "/", "./", "a/..", "/srv/.."] {
            assert!(
                matches!(
                    removal_leaf(Path::new(unnamed)),
                    Err(ProvisionError::RemoveDestInvalid { .. })
                ),
                "{unnamed:?}",
            );
        }
        assert_eq!(removal_leaf(Path::new("roots/a/.")).unwrap(), "a");
        // A publication keeps its own refusal and its own wording.
        let err = ensure(dir.join("missing/.."), &mut Touch).unwrap_err();
        assert!(matches!(err, ProvisionError::DestUnusable { .. }), "{err}");
        assert!(err.to_string().starts_with("cannot publish"), "{err}");
        assert_eq!(
            ensure("", &mut Touch).unwrap_err().to_string(),
            "cannot publish a rootfs at an empty path",
        );
    }

    #[test]
    fn removing_nothing_creates_no_lock_and_needs_no_write() {
        // The removal holds the publication lock only where there is something
        // to remove or a lock to delete; with neither, it touches nothing, so a
        // directory the caller cannot write is no obstacle to removing nothing.
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::for_test("provision", "remove-nothing");
        let sealed = dir.join("sealed");
        fs::create_dir(&sealed).unwrap();
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o555)).unwrap();
        remove(sealed.join("never-created")).expect("removing nothing is not an error");
        assert_eq!(
            fs::read_dir(&sealed).unwrap().count(),
            0,
            "the removal left a lock"
        );
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn remove_deletes_a_plain_tree() {
        let dir = Scratch::for_test("provision", "remove-plain");
        let tree = dir.join("tree");
        fs::create_dir_all(tree.join("a/b")).unwrap();
        fs::write(tree.join("a/b/file"), b"x").unwrap();
        fs::write(tree.join("top"), b"y").unwrap();
        std::os::unix::fs::symlink("a", tree.join("link")).unwrap();
        remove(&tree).expect("a caller-owned tree removes plainly");
        assert!(!tree.exists());
    }

    #[test]
    fn remove_deletes_a_non_directory() {
        let dir = Scratch::for_test("provision", "remove-file");
        let file = dir.join("file");
        fs::write(&file, b"x").unwrap();
        remove(&file).expect("a plain file is removed as itself");
        assert!(!file.exists());
    }

    #[test]
    fn remove_takes_the_publication_lock_with_the_rootfs() {
        let dir = Scratch::for_test("provision", "lock-round-trip");
        let dest = dir.join("rootfs");
        let lock = dir.join("rootfs.lock");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(lock.is_file(), "ensure takes a lock beside the destination");
        remove(&dest).expect("the published rootfs is removed");
        assert!(!dest.exists());
        assert!(!lock.exists(), "the lock goes with the rootfs");
    }

    #[test]
    fn declining_the_lock_removes_the_tree_and_leaves_the_sibling() {
        // A caller whose `dest` holds published trees rather than being one:
        // the `.lock` beside it belongs to whoever wrote it, and was never a
        // target of this removal.
        let dir = Scratch::for_test("provision", "keep-lock");
        let dest = dir.join("work");
        let sibling = dir.join("work.lock");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(sibling.is_file());
        Remove::new(&dest)
            .remove_lock(false)
            .run()
            .expect("the tree is removed");
        assert!(!dest.exists(), "the tree itself goes either way");
        assert!(
            sibling.is_file(),
            "the sibling is not this removal's to take"
        );
    }

    #[test]
    fn a_removal_takes_the_lock_unless_asked_not_to() {
        // The builder defaults to `remove`'s behaviour, so reaching for
        // `Remove` to name a map does not silently change what is deleted.
        let dir = Scratch::for_test("provision", "builder-lock");
        let dest = dir.join("rootfs");
        let lock = dir.join("rootfs.lock");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        Remove::new(&dest).run().expect("the rootfs is removed");
        assert!(!lock.exists(), "the default is the round-trip");
    }

    #[test]
    fn remove_clears_the_lock_a_failed_provision_left_behind() {
        let dir = Scratch::for_test("provision", "lock-orphan");
        let dest = dir.join("rootfs");
        let lock = dir.join("rootfs.lock");
        ensure(&dest, &mut Fail).unwrap_err();
        assert!(!dest.exists());
        assert!(lock.is_file(), "the failed run left its lock behind");
        // The destination is already absent, so this is the idempotent path;
        // it still clears the orphan.
        remove(&dest).expect("removing an absent rootfs is not an error");
        assert!(!lock.exists());
    }

    #[test]
    fn remove_clears_what_a_killed_publication_left() {
        // With a rootfs at the destination and without one.
        let dir = Scratch::for_test("provision", "remove-killed");
        let dest = dir.join("rootfs");
        for published in [true, false] {
            if published {
                ensure(&dest, &mut Touch).unwrap();
            }
            let left = publication_leftovers(&dest);
            assert_eq!(left[0], dir.join(".rootfs.staging"));
            for left in &left {
                fs::create_dir(left).unwrap();
                fs::write(left.join("part"), b"x").unwrap();
            }
            // A removal that declines the lock cannot tell them from work in
            // progress.
            if !published {
                Remove::new(&dest).remove_lock(false).run().unwrap();
                assert!(left.iter().all(|left| left.exists()));
            }
            remove(&dest).expect("the removal succeeds");
            assert_eq!(
                fs::read_dir(&dir).unwrap().count(),
                0,
                "the removal left something (published: {published})",
            );
        }
    }

    #[test]
    fn a_removal_waits_for_a_publication_in_progress() {
        // `Remove` holds the publication lock, so it cannot delete a rootfs
        // out from under a provisioner still writing it, nor delete the lock
        // file that provisioner's waiters are queued on.
        use std::time::Duration;

        let dir = Scratch::for_test("provision", "remove-waits");
        let dest = dir.join("rootfs");
        fs::create_dir(&dest).unwrap();
        fs::write(dest.join("marker"), b"x").unwrap();
        let held = lock_exclusive(&dir.join("rootfs.lock")).expect("the lock is taken");
        let remover = std::thread::spawn({
            let dest = dest.clone();
            move || remove(&dest)
        });
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            dest.join("marker").exists(),
            "the removal ran while a publication held the lock",
        );
        drop(held);
        remover
            .join()
            .expect("the removal finishes")
            .expect("the removal succeeds once the lock is free");
        assert!(!dest.exists());
        assert!(!dir.join("rootfs.lock").exists(), "the lock goes with it");
    }

    #[test]
    fn a_removal_that_fails_part_way_leaves_nothing_at_the_destination() {
        // A publication takes any directory at its destination for a published
        // root, so a removal takes the tree from that name before it walks it.
        // What a failure leaves stands aside until the next removal or
        // publication of the destination deletes it.
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::for_test("provision", "remove-aside");
        let dest = dir.join("rootfs");
        let aside = dir.join(".rootfs.removing");
        ensure(&dest, &mut Touch).expect("the root is published");
        // A directory whose own mode denies its owner the unlink, which only
        // the escalation could clear, and a delegate that refuses it.
        fs::create_dir(dest.join("sealed")).unwrap();
        fs::write(dest.join("sealed/inner"), b"kept").unwrap();
        fs::set_permissions(dest.join("sealed"), fs::Permissions::from_mode(0o500)).unwrap();
        let err = Remove::new(&dest)
            .id_mapper(crate::idmap::testing::Scripted::refusing(
                "no delegate here",
            ))
            .run()
            .expect_err("the sealed directory cannot be removed");
        assert!(
            matches!(err, ProvisionError::RemoveUnprivileged { .. }),
            "{err}"
        );
        assert!(
            !dest.exists(),
            "the removal left part of the tree at the destination"
        );
        assert!(
            aside.join("sealed/inner").exists(),
            "what failed stands aside"
        );

        // A publication clears it and provisions afresh.
        fs::set_permissions(aside.join("sealed"), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(!aside.exists(), "the publication cleared what stood aside");

        // So does a removal, the destination's tree and all.
        fs::create_dir(&aside).unwrap();
        fs::write(aside.join("left"), b"left").unwrap();
        remove(&dest).expect("the removal succeeds");
        assert!(!dest.exists() && !aside.exists());
        assert!(!dir.join("rootfs.lock").exists(), "the lock goes with them");
        // And with nothing at the destination but what stands aside.
        fs::create_dir(&aside).unwrap();
        remove(&dest).expect("the removal succeeds");
        assert!(!aside.exists());
    }

    /// The marker the deep-tree test's child process finds its tree by.
    const DEEP_TREE: &str = "FERRODAY_CAGE_TEST_DEEP_TREE";

    #[test]
    fn a_tree_deeper_than_the_descriptor_limit_is_removed() {
        // A recursive removal holds a descriptor per level, so a tree a sandbox
        // nested deeper than the caller's descriptor limit could not be removed
        // at all -- and with a limit high enough, the recursion overflows the
        // stack instead. The removal runs in a child process of its own, so the
        // limit it lowers is its own rather than every other test's.
        if let Some(tree) = std::env::var_os(DEEP_TREE) {
            let limit = rustix::process::Rlimit {
                current: Some(32),
                maximum: Some(32),
            };
            rustix::process::setrlimit(rustix::process::Resource::Nofile, limit)
                .expect("the descriptor limit lowers");
            remove(PathBuf::from(tree)).expect("the deep tree is removed");
            return;
        }

        let dir = Scratch::for_test("provision", "deep-tree");
        let tree = dir.join("tree");
        fs::create_dir(&tree).unwrap();
        let deepest = deep_chain(&tree, 3_000);
        rustix::fs::symlinkat(c"/nowhere", &deepest, c"dangling").unwrap();
        drop(deepest);

        let child = ferroday_cage_testkit::process::run_bounded(
            ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                a_tree_deeper_than_the_descriptor_limit_is_removed
            ))
            .env(DEEP_TREE, &tree),
            std::time::Duration::from_secs(120),
        );
        assert!(
            child.status.success(),
            "the removal failed in the child: {}\n{}{}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr),
        );
        assert!(!tree.exists(), "the tree survived removal");
    }

    #[test]
    fn a_mode_locked_directory_deep_in_a_tree_yields_to_the_single_map() {
        // The caller removes everything it can, down a chain longer than
        // `PATH_MAX`, and then meets a directory whose own mode denies it the
        // read the walk needs -- what an overlay leaves in its work area, with
        // something inside it. The single-map escalation finishes the job.
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let dir = Scratch::for_test("provision", "deep-sealed");
        let tree = dir.join("tree");
        fs::create_dir(&tree).unwrap();
        let deepest = deep_chain(&tree, 2_000);
        rustix::fs::symlinkat(c"/nowhere", &deepest, c"dangling").unwrap();
        rustix::fs::mkdirat(&deepest, c"work", Mode::RWXU).unwrap();
        let sealed = rustix::fs::openat(
            &deepest,
            c"work",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        drop(
            rustix::fs::openat(
                &sealed,
                c"inner",
                OFlags::CREATE | OFlags::WRONLY | OFlags::CLOEXEC,
                Mode::RUSR,
            )
            .unwrap(),
        );
        rustix::fs::fchmod(&sealed, Mode::empty()).unwrap();
        drop((sealed, deepest));

        remove_tree(&tree, &crate::IdentityMap::Single, None).expect("the tree is removed");
        assert!(!tree.exists(), "the tree survived removal");
    }

    #[test]
    fn an_overlay_upper_goes_with_its_work_directory_and_leaves_the_lock() {
        // The work directory is the library's own creation beside the upper,
        // and goes with it, mode-`0` inner directory and all. A `.lock` beside
        // the upper was never this removal's: an upper is not a published
        // rootfs.
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::for_test("provision", "overlay-upper");
        let upper = dir.join("upper");
        fs::create_dir_all(upper.join("etc")).unwrap();
        fs::write(upper.join("etc/hostname"), b"build\n").unwrap();
        let work = crate::mechanism::overlay_work_dir(&upper).expect("the upper has a parent");
        fs::create_dir_all(work.join("work")).unwrap();
        fs::set_permissions(work.join("work"), fs::Permissions::from_mode(0o000)).unwrap();
        let lock = dir.join("upper.lock");
        fs::write(&lock, b"someone else's").unwrap();
        let cache = dir.join("upper.fcage-debs");
        fs::create_dir(&cache).unwrap();
        fs::write(cache.join("left.deb"), b"a killed layered build's").unwrap();

        Remove::overlay_upper(&upper)
            .identity_map(crate::IdentityMap::Single)
            .run()
            .expect("the upper is removed");
        assert!(!upper.exists(), "the upper survived");
        assert!(!work.exists(), "the work directory survived");
        assert!(!cache.exists(), "the killed build's cache survived");
        assert_eq!(fs::read(&lock).unwrap(), b"someone else's");
    }

    #[test]
    fn a_destination_whose_siblings_names_are_too_long_is_removed_whole() {
        // A name of up to 255 bytes leaves some of the names kept beside it,
        // the lock, the tree a removal sets aside, a publication's staging tree
        // and its caches, too long to be. Nothing is at such a name, and the
        // removal takes it so, rather than failing at the first, after the
        // tree went and before its lock did.
        let dir = Scratch::for_test("provision", "remove-long-names");
        for name in [233, 245, 246, 250, 251, 255] {
            let dest = dir.join("n".repeat(name));
            fs::create_dir_all(dest.join("etc")).unwrap();
            fs::write(dest.join("etc/hostname"), b"x").unwrap();
            remove(&dest).unwrap_or_else(|err| panic!("{name}: {err}"));
            assert_eq!(
                ferroday_cage_testkit::scratch::entries(&dir),
                Vec::<String>::new(),
                "{name}: the removal left something",
            );
        }
        let upper = dir.join("u".repeat(252));
        fs::create_dir(&upper).unwrap();
        Remove::overlay_upper(&upper)
            .identity_map(crate::IdentityMap::Single)
            .run()
            .expect("an upper with no room for a work directory is removed");
        assert!(!upper.exists());
    }

    #[test]
    fn the_single_maps_own_failure_is_reported_as_itself() {
        // Where the range map cannot be established, a refusal under the single
        // map is a tree holding another owner, which the range map's absence
        // explains; anything else, such as a mount in the tree, is a failure of
        // the removal's own, and saying no delegate was found would hide it.
        let failed = |errno: Errno| {
            Err(Escalation::Failed(ProvisionError::io(
                "removing",
                Path::new("/tree"),
                errno.into(),
            )))
        };
        assert!(matches!(single_map_answer(Ok(())), Some(Ok(()))));
        for refused in [Errno::ACCESS, Errno::PERM] {
            assert!(single_map_answer(failed(refused)).is_none(), "{refused}");
        }
        assert!(single_map_answer(Err(Escalation::Unmapped("none".into()))).is_none());
        match single_map_answer(failed(Errno::BUSY)) {
            Some(Err(ProvisionError::Io { source, .. })) => {
                assert_eq!(source.raw_os_error(), Some(Errno::BUSY.raw_os_error()));
            }
            Some(other) => panic!("{other:?}"),
            None => panic!("a mount in the way is reported as the range map's absence"),
        }
    }

    #[test]
    fn a_destination_whose_name_holds_a_nul_is_refused_naming_the_nul() {
        // `Remove` inspects the destination by its path first, which the
        // standard library refuses in words of its own.
        let dest = Path::new("/parent/rootfs\0beside");
        let err =
            remove_tree(dest, &crate::IdentityMap::Single, None).expect_err("no name holds a NUL");
        assert!(
            matches!(
                &err,
                ProvisionError::Io { op: "removing", path, source }
                    if path == dest
                        && source.kind() == io::ErrorKind::InvalidInput
                        && source.to_string().contains("nul byte")
            ),
            "{err:?}",
        );
    }
}
