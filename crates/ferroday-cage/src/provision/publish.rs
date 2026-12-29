//! Publishing a rootfs ([`ensure`], and [`Provision`] where more is
//! configured): a provisioner fills a directory staged beside the destination,
//! and a rename gives it the destination's name once it is whole.

use std::ffi::CString;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::{fmt, fs, io};

use rustix::fs::CWD;

use super::containment;
use super::error::ProvisionError;
use super::removal::remove_tree;
use super::staging::{
    MAX_PUBLISHED_NAME, TreeTop, create_private_dirs, create_tree_top_at, lock_exclusive,
    lock_exclusive_unless, lock_path, publication_leftovers, removing_path, staging_path,
};
use super::{
    Delegate, ObserverCell, ProvisionObserver, ProvisionRequest, Provisioned, Provisioner,
};

/// A rootfs publication, configured then run.
///
/// The extensible form of [`ensure`]: it takes the destination, a progress and
/// cancellation observer, and future options — a lock-free mode, a staleness
/// predicate — as methods here rather than as parameters of a free function.
///
/// # Example
///
/// ```no_run
/// # #[cfg(feature = "tarball")]
/// # fn main() -> Result<(), ferroday_cage::provision::ProvisionError> {
/// use ferroday_cage::provision::{Provision, ProvisionEvent, Tarball};
///
/// Provision::new("/var/cache/myapp/alpine-rootfs")
///     .observe(&mut |event: ProvisionEvent<'_>| eprintln!("{event:?}"))
///     .run(&mut Tarball::new("alpine-minirootfs.tar.gz"))?;
/// # Ok(())
/// # }
/// # #[cfg(not(feature = "tarball"))]
/// # fn main() {}
/// ```
pub struct Provision<'obs> {
    dest: PathBuf,
    observer: Option<&'obs mut dyn ProvisionObserver>,
}

impl fmt::Debug for Provision<'_> {
    /// Renders the destination and whether an observer is attached. The
    /// observer itself is a caller's trait object, with nothing useful to show.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Provision { dest, observer } = self;
        f.debug_struct("Provision")
            .field("dest", dest)
            .field(
                "observer",
                &observer.as_ref().map(|_| Delegate("dyn ProvisionObserver")),
            )
            .finish()
    }
}

impl<'obs> Provision<'obs> {
    /// Returns a publication targeting `dest`.
    pub fn new(dest: impl AsRef<Path>) -> Provision<'obs> {
        Provision {
            dest: dest.as_ref().to_path_buf(),
            observer: None,
        }
    }

    /// Attaches a progress and cancellation observer to the run.
    ///
    /// The observer reaches the provisioner as
    /// [`ProvisionRequest::report`] and [`ProvisionRequest::cancelled`], so
    /// every provisioner speaks to it the same way. It hears the shared
    /// vocabulary, [`ProvisionEvent`], and stops any provisioner; a
    /// provisioner's own events reach only an observer bound to it, as an
    /// archive layer's `observe` binds one. A closure taking a
    /// [`ProvisionEvent`] is an observer that reports and never cancels.
    ///
    /// [`ProvisionEvent`]: crate::provision::ProvisionEvent
    pub fn observe(mut self, observer: &'obs mut dyn ProvisionObserver) -> Provision<'obs> {
        self.observer = Some(observer);
        self
    }

    /// Publishes the rootfs, running `provisioner` if it is absent.
    ///
    /// # Errors
    ///
    /// As [`ensure`], plus [`ProvisionError::Cancelled`] when the observer
    /// stops the run.
    pub fn run(self, provisioner: &mut dyn Provisioner) -> Result<Provisioned, ProvisionError> {
        let Provision { dest, observer } = self;
        // Reborrowed explicitly, so the trait object's lifetime shortens to
        // this frame rather than staying pinned to the builder's.
        let mut observer = observer;
        let reborrowed: Option<&mut (dyn ProvisionObserver + '_)> = match &mut observer {
            Some(observer) => Some(&mut **observer),
            None => None,
        };
        ensure_inner(&dest, provisioner, reborrowed)
    }
}

/// Publishes a rootfs at `dest` atomically, provisioning it if absent.
///
/// The shorthand for [`Provision`], carrying only the inputs every publication
/// needs.
///
/// If `dest` already exists as a directory, it is taken as the previously
/// published rootfs and returned as [`Provisioned::Existing`] without
/// running the provisioner. Otherwise the provisioner fills a staging
/// directory beside `dest`, which is then renamed into place: `dest` only
/// ever appears complete, and an interrupted run cannot leave a
/// half-populated tree that a later caller would trust.
///
/// Concurrent calls — including from other processes — serialize on a
/// `<name>.lock` file beside `dest`; exactly one provisions and the rest
/// observe the published result. The lock file persists after the call, so a
/// later publication of the same destination serializes on the same inode;
/// [`remove`] deletes it along with the rootfs, and so also clears the one a
/// failed provision leaves beside no rootfs at all. Locking uses `flock`, so
/// `dest` should live on a local filesystem.
///
/// A [`remove`] of `dest` holds the same lock and sets the tree aside before
/// it deletes any of it, so a publication finds the whole tree at `dest` or
/// nothing. Under the lock, a publication deletes what a crashed run left
/// beside `dest`: its staging directory, the package cache the run made beside
/// that, and a tree a removal set aside and did not finish deleting.
///
/// The staging directory is created at mode `0755`, whatever the caller's
/// umask, and the rootfs keeps that mode unless the provisioner sets another.
/// It holds no access control list, whatever default list the directory above
/// it carries, so nothing the provisioner lays down inherits one: an entry
/// holds the lists its source states and no others.
///
/// The lock, staging directory, and rename all operate on paths beside
/// `dest`, so `dest` must live under a directory the caller controls — not a
/// world-writable one such as a shared `/tmp`, where another user could
/// pre-plant those paths. The lock open refuses to follow a planted symlink,
/// and the cleanup of what a crashed run left removes a planted symlink rather
/// than following it into a removal of its target, but the parent's own path
/// components are trusted to be the caller's.
///
/// What a sandbox writes into the rootfs is live on the host: a file it makes
/// setuid is setuid to the calling user there, for any user who can reach it.
/// So the missing directories above `dest` are created owner-only, at mode
/// `0700`, and a parent that already exists, which keeps its mode, belongs
/// where no other user can reach the rootfs through it.
///
/// Before the rename, the staging tree's filesystem is synced, so a crash
/// after publication cannot leave truncated files behind the completed
/// rename.
///
/// The rename replaces nothing. A process that does not take the lock may
/// create `dest` after the check, and the publication then fails and leaves
/// what it made in place. On a filesystem that does not support
/// `RENAME_NOREPLACE`, such as NFS, `dest` is looked up just before a plain
/// rename, which replaces an empty directory made there between the two.
///
/// # Errors
///
/// Returns [`ProvisionError::DestUnusable`] when `dest` cannot host a
/// rootfs directory, its name too long for every name kept beside it among
/// those it cannot, any error of the provisioner itself, and
/// [`ProvisionError::Io`] for failures of the publication machinery. When
/// the provisioner fails, or the tree it built cannot be synced or published,
/// the staging directory is removed and `dest` is left as it was. One failure
/// comes after the rename: where the directory above `dest` cannot be synced,
/// the whole rootfs is at `dest`, and a crash may still undo the rename.
///
/// The two cleanups — the failed run's staging tree, and a previous run's stale
/// one — escalate as [`remove`] does, since nothing here names a map: with
/// [`IdentityMap::Subordinate`](crate::IdentityMap::Subordinate) and the
/// bundled delegate chain, and as the calling user alone where that chain
/// cannot establish the map. A tree provisioned under a caller-supplied mapper,
/// or under an explicit [`IdentityMap::Ranges`](crate::IdentityMap::Ranges) the
/// bundled chain cannot reproduce, may therefore not be cleaned; remove it with
/// [`Remove`] and the same map and delegate that wrote it. Where the failed
/// run's own tree cannot be removed, the run's error is the one returned, and
/// the tree stays beside `dest`. The next publication of `dest` removes it
/// under the lock before it provisions, and a removal it cannot complete is
/// that publication's error, such as
/// [`ProvisionError::RemoveUnprivileged`].
///
/// [`Remove`]: crate::provision::Remove
/// [`remove`]: crate::provision::remove
pub fn ensure(
    dest: impl AsRef<Path>,
    provisioner: &mut dyn Provisioner,
) -> Result<Provisioned, ProvisionError> {
    ensure_inner(dest.as_ref(), provisioner, None)
}

/// The body of [`ensure`] and [`Provision::run`].
fn ensure_inner(
    dest: &Path,
    provisioner: &mut dyn Provisioner,
    mut observer: Option<&mut dyn ProvisionObserver>,
) -> Result<Provisioned, ProvisionError> {
    // Fast path: a published rootfs needs no lock.
    match fs::symlink_metadata(dest) {
        Ok(meta) if meta.is_dir() => return Ok(Provisioned::Existing),
        Ok(_) => {
            return Err(ProvisionError::DestUnusable {
                path: dest.to_path_buf(),
            });
        }
        Err(_) => {}
    }

    // A path with no final component names no directory to publish, and has
    // no lock beside it. A name too long for every name a publication keeps
    // beside it would fail part-way, at the first of them it reached.
    let fits = dest
        .file_name()
        .is_some_and(|name| name.len() <= MAX_PUBLISHED_NAME);
    let (true, Some(lock_path), Some(staging), Some(removing)) = (
        fits,
        lock_path(dest),
        staging_path(dest),
        removing_path(dest),
    ) else {
        return Err(ProvisionError::DestUnusable {
            path: dest.to_path_buf(),
        });
    };
    let parent = crate::path::parent_of(dest);
    create_private_dirs(parent).map_err(ProvisionError::at("creating", parent))?;

    // Held until this function returns, on the failure paths as on success. An
    // observer can call off the wait for it, which lasts as long as another
    // caller's whole run.
    let locked = match &mut observer {
        Some(observer) => lock_exclusive_unless(&lock_path, || observer.cancelled()),
        None => lock_exclusive(&lock_path).map(Some),
    };
    let lock = locked
        .map_err(ProvisionError::at("locking", &lock_path))?
        .ok_or(ProvisionError::Cancelled)?;

    // Re-check under the lock: another caller may have finished the work
    // while this one waited.
    match fs::symlink_metadata(dest) {
        Ok(meta) if meta.is_dir() => return Ok(Provisioned::Existing),
        Ok(_) => {
            return Err(ProvisionError::DestUnusable {
                path: dest.to_path_buf(),
            });
        }
        Err(_) => {}
    }

    // A leftover staging tree is a crashed prior run, as is a package cache of
    // its own, and a tree set aside to be removed is what a removal that failed
    // part-way left; the lock guarantees none has a live owner.
    for left in publication_leftovers(dest).iter().chain([&removing]) {
        clear_leftover(left)?;
    }
    match create_tree_top_at(&staging).map_err(ProvisionError::at("creating", &staging))? {
        TreeTop::Created => {}
        // Taken since the leftovers were cleared, by a process that does not
        // take the lock.
        TreeTop::Found(_) => {
            return Err(ProvisionError::io(
                "creating",
                &staging,
                io::ErrorKind::AlreadyExists.into(),
            ));
        }
    }

    // The observer is wrapped in a cell local to this frame, so its lifetime
    // and the staging path's unify — which `RefCell`'s invariance needs.
    let outcome = match observer {
        Some(observer) => {
            let cell = ObserverCell::new(observer);
            provisioner.provision(&ProvisionRequest::new(&staging).observed(&cell))
        }
        None => provisioner.provision(&ProvisionRequest::new(&staging)),
    };
    // A tree that failed to provision, or that could not be published, is
    // removed rather than left beside the destination. It may be a whole root
    // owned by subordinate ids, which the caller could not remove by hand.
    // The run's own failure is the one returned: where the removal fails too,
    // the tree stays, and the next publication, which clears it under the
    // lock before anything else, reports that.
    if let Err(err) = outcome.and_then(|()| publish(&staging, dest, &lock)) {
        let _ = remove_tree(&staging, &crate::IdentityMap::Subordinate, None);
        return Err(err);
    }
    sync_rename(parent, &lock).map_err(ProvisionError::at("syncing", parent))?;

    Ok(Provisioned::Created)
}

/// Makes the rename that published a rootfs in `parent` durable.
///
/// A parent its owner may write and search but not list, at mode `0300`, opens
/// for no sync of its own. The filesystem it is on is synced instead, through
/// `lock`, a file in it.
fn sync_rename(parent: &Path, lock: &OwnedFd) -> io::Result<()> {
    match fs::File::open(parent) {
        Ok(parent) => parent.sync_all(),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Ok(rustix::fs::syncfs(lock)?),
        Err(err) => Err(err),
    }
}

/// Removes what a run that is no longer live left at `path` beside a
/// destination, a staging tree or a tree set aside to be removed, for a caller
/// that holds the destination's lock.
///
/// The removal escalates through the identity map, since the run may have been
/// range-mapped and left subordinate-owned files. It never follows a symbolic
/// link at `path`: one planted there, in a world-writable parent, is removed as
/// a link, never followed into a removal of whatever it points at.
fn clear_leftover(path: &Path) -> Result<(), ProvisionError> {
    match fs::symlink_metadata(path) {
        Ok(_) => remove_tree(path, &crate::IdentityMap::Subordinate, None),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ProvisionError::io("inspecting", path, err)),
    }
}

/// Publishes the complete tree at `staging` as `dest`, by a rename that
/// replaces nothing.
///
/// The staging tree's filesystem is synced first, so the rename cannot become
/// durable ahead of the data it publishes. It is synced through `lock`, a file
/// beside the tree, because the tree's own top may deny its owner the read an
/// open for a sync takes: it has the mode the rootfs is to have.
///
/// [`ensure`] found nothing at `dest` under the lock, but the lock binds only
/// callers that take it. A plain `rename(2)` would replace an empty directory
/// another process made there since, so the rename is
/// [`containment::rename_noreplace`], and whatever is at `dest` by then is left
/// as it is.
fn publish(staging: &Path, dest: &Path, lock: &OwnedFd) -> Result<(), ProvisionError> {
    rustix::fs::syncfs(lock).map_err(ProvisionError::at("syncing", staging))?;

    let staging_c = CString::new(staging.as_os_str().as_bytes())
        .map_err(ProvisionError::at("publishing", dest))?;
    let dest_c = CString::new(dest.as_os_str().as_bytes())
        .map_err(ProvisionError::at("publishing", dest))?;
    containment::rename_noreplace(CWD, &staging_c, CWD, &dest_c)
        .map_err(ProvisionError::at("publishing", dest))
}

/// Provisioners the tests of a publication, and of a removal, run.
#[cfg(test)]
pub(super) mod fixture {
    use std::fs;

    use crate::provision::error::ProvisionError;
    use crate::provision::{ProvisionRequest, Provisioner};

    pub(in crate::provision) struct Touch;

    impl Provisioner for Touch {
        fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
            let staging = request.staging();
            fs::write(staging.join("marker"), b"provisioned")
                .map_err(ProvisionError::at("writing", staging))
        }
    }

    pub(in crate::provision) struct Fail;

    impl Provisioner for Fail {
        fn provision(&mut self, _request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
            Err(ProvisionError::other("deliberate failure"))
        }
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::fixture::{Fail, Touch};
    use super::*;
    use crate::provision::staging::{PRIVATE_DIR_MODE, TREE_TOP_MODE};

    #[test]
    fn ensure_creates_then_reuses() {
        let dir = Scratch::for_test("provision", "create");
        let dest = dir.join("rootfs");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(dest.join("marker").is_file());
        assert_eq!(ensure(&dest, &mut Fail).unwrap(), Provisioned::Existing);
    }

    #[test]
    #[cfg(all(feature = "hardening", target_pointer_width = "64"))]
    fn ensure_creates_without_rename_noreplace() {
        // The tree is published by a rename that replaces nothing all the same.
        if !crate::provision::containment::without_noreplace::stood_in(
            &ferroday_cage_testkit::test_name!(ensure_creates_without_rename_noreplace),
        ) {
            return;
        }
        let dir = Scratch::for_test("provision", "create-without-noreplace");
        let dest = dir.join("rootfs");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(dest.join("marker").is_file());
        assert!(!dir.join(".rootfs.staging").exists());
    }

    #[test]
    fn ensure_creates_the_missing_directories_above_the_rootfs_owner_only() {
        // What a sandbox writes into the root is live on the host, so the
        // directories the library makes above it close it to other users. One
        // that was already there keeps its own mode.
        use std::os::unix::fs::PermissionsExt as _;

        let dir = Scratch::for_test("provision", "private-parents");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let dest = dir.join("roots/alpine/rootfs");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&dir.join("roots")), PRIVATE_DIR_MODE);
        assert_eq!(mode(&dir.join("roots/alpine")), PRIVATE_DIR_MODE);
        assert_eq!(mode(&dir), 0o755);
    }

    #[test]
    fn a_published_tree_holds_no_list_the_directory_above_it_would_give_it() {
        // Where the directory a tree is published in has a default list, the
        // staging tree would inherit it, and every entry the provisioner lays
        // down beneath would inherit it in turn.
        use ferroday_cage_testkit::xattr::{self, ACCESS_ACL, DEFAULT_ACL, NO_ID, acl};

        let dir = Scratch::for_test("provision", "inherited-lists");
        if !xattr::holds_acls(&dir) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("the scratch filesystem holds no access control lists");
            return;
        }
        let host_default = acl(&[
            (0x01, 7, NO_ID),
            (0x02, 7, 65534),
            (0x04, 5, NO_ID),
            (0x10, 7, NO_ID),
            (0x20, 5, NO_ID),
        ]);
        assert!(xattr::set(&dir, DEFAULT_ACL, &host_default));
        let dest = dir.join("rootfs");
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        for (path, list) in [
            (&dest, ACCESS_ACL),
            (&dest, DEFAULT_ACL),
            (&dest.join("marker"), ACCESS_ACL),
        ] {
            assert_eq!(xattr::get(path, list), None, "{} {list}", path.display());
        }
    }

    #[test]
    fn ensure_refuses_a_name_too_long_for_the_names_kept_beside_it() {
        // A staging tree's package cache is the destination's name and 23 bytes
        // more. A name too long for it is refused before anything is made,
        // where it would fail part-way at the first sibling it reached.
        let dir = Scratch::for_test("provision", "long-name");
        let longest = dir.join("n".repeat(232));
        assert_eq!(ensure(&longest, &mut Touch).unwrap(), Provisioned::Created);
        crate::provision::remove(&longest).expect("the tree is removed");
        for name in [233, 245, 250, 255] {
            let dest = dir.join("n".repeat(name));
            let err = ensure(&dest, &mut Touch).unwrap_err();
            assert!(
                matches!(err, ProvisionError::DestUnusable { .. }),
                "{name}: {err}"
            );
        }
        assert_eq!(
            ferroday_cage_testkit::scratch::entries(&dir),
            Vec::<String>::new(),
            "nothing is left beside the destinations",
        );
    }

    #[test]
    fn ensure_failure_leaves_no_dest_and_no_staging() {
        let dir = Scratch::for_test("provision", "fail");
        let dest = dir.join("rootfs");
        let err = ensure(&dest, &mut Fail).unwrap_err();
        assert!(matches!(err, ProvisionError::Other { .. }), "{err}");
        assert!(!dest.exists());
        assert!(!dir.join(".rootfs.staging").exists());
    }

    #[test]
    fn ensure_rejects_a_non_directory_dest() {
        let dir = Scratch::for_test("provision", "nondir");
        let dest = dir.join("rootfs");
        fs::write(&dest, b"file in the way").unwrap();
        let err = ensure(&dest, &mut Touch).unwrap_err();
        assert!(matches!(err, ProvisionError::DestUnusable { .. }), "{err}");
    }

    /// A provisioner that succeeds having made `dest` itself, as a process that
    /// takes no lock could while the tree is built, with `occupant` in it where
    /// one is named.
    struct Preempted {
        dest: PathBuf,
        occupant: Option<&'static str>,
    }

    impl Provisioner for Preempted {
        fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
            fs::write(request.staging().join("marker"), b"provisioned").unwrap();
            fs::create_dir(&self.dest).unwrap();
            if let Some(occupant) = self.occupant {
                fs::write(self.dest.join(occupant), b"theirs").unwrap();
            }
            Ok(())
        }
    }

    #[test]
    fn a_publication_replaces_nothing_and_leaves_no_staging_behind() {
        publish_preempted("preempted");
    }

    #[test]
    #[cfg(all(feature = "hardening", target_pointer_width = "64"))]
    fn a_publication_without_rename_noreplace_replaces_nothing() {
        // The destination is looked up first, and the rename made plainly.
        if !crate::provision::containment::without_noreplace::stood_in(
            &ferroday_cage_testkit::test_name!(
                a_publication_without_rename_noreplace_replaces_nothing
            ),
        ) {
            return;
        }
        publish_preempted("preempted-without-noreplace");
    }

    /// Publishes a tree where a directory was made at the destination after
    /// the check, empty and then not, in scratch directories tagged `tag`.
    fn publish_preempted(tag: &str) {
        // The lock binds only the callers that take it. A directory another
        // process made at the destination after the check stays as it is,
        // empty or not, and the tree that could not be published goes rather
        // than staying beside it.
        for occupant in [None, Some("theirs")] {
            let dir = Scratch::for_test("provision", tag);
            let dest = dir.join("rootfs");
            let mut provisioner = Preempted {
                dest: dest.clone(),
                occupant,
            };
            let err = ensure(&dest, &mut provisioner).expect_err("the destination was taken");
            assert!(matches!(err, ProvisionError::Io { .. }), "{err}");
            let held: Vec<_> = fs::read_dir(&dest)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(
                held,
                occupant
                    .into_iter()
                    .map(std::ffi::OsString::from)
                    .collect::<Vec<_>>(),
                "what was made at the destination is left as it was",
            );
            assert!(
                !dir.join(".rootfs.staging").exists(),
                "the staging tree is removed",
            );
        }
    }

    #[test]
    fn ensure_clears_stale_staging() {
        let dir = Scratch::for_test("provision", "stale");
        let dest = dir.join("rootfs");
        let staging = dir.join(".rootfs.staging");
        fs::create_dir_all(staging.join("leftover")).unwrap();
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        assert!(dest.join("marker").is_file());
        assert!(!dest.join("leftover").exists());
        assert!(!staging.exists());
    }

    #[test]
    fn ensure_clears_the_package_caches_a_killed_run_left() {
        // Whichever layer made them: the next provisioner of a destination
        // need not be the one that was killed.
        let dir = Scratch::for_test("provision", "stale-caches");
        let dest = dir.join("rootfs");
        let caches = crate::provision::staging::derived_caches(&dir.join(".rootfs.staging"));
        assert_eq!(caches.len(), 4);
        for cache in &caches {
            fs::create_dir(cache).unwrap();
            fs::write(cache.join("kept.deb"), b"a package").unwrap();
        }
        let others = dir.join(".rootfs.staging.mine");
        fs::create_dir(&others).unwrap();
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        for cache in &caches {
            assert!(!cache.exists(), "{} is left", cache.display());
        }
        assert!(others.exists(), "a name no layer gives is left alone");
    }

    /// Lays out `sealed/held` in `tree`, in a directory its mode denies its
    /// owner the write a removal needs, and so a tree the calling user cannot
    /// remove without entering a map.
    fn seal(tree: &Path) {
        use std::os::unix::fs::PermissionsExt as _;

        fs::create_dir(tree.join("sealed")).unwrap();
        fs::write(tree.join("sealed/held"), b"x").unwrap();
        fs::set_permissions(tree.join("sealed"), fs::Permissions::from_mode(0o555)).unwrap();
    }

    /// A provisioner that fails having left a tree [`seal`] laid out.
    struct SealThenFail;

    impl Provisioner for SealThenFail {
        fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
            seal(request.staging());
            Err(ProvisionError::other("deliberate failure"))
        }
    }

    #[test]
    fn a_failed_run_is_cleaned_up_without_a_subordinate_delegate() {
        // A host without the subordinate-id helpers cannot establish the map a
        // cleanup enters first, and everything such a host makes is the calling
        // user's own. The helpers are looked up on `PATH`, so a child process
        // with none stands in for that host.
        if !ferroday_cage_testkit::require::userns()
            || !ferroday_cage_testkit::require::not_root(
                "root is refused nothing, so no cleanup escalates",
            )
        {
            return;
        }
        const HELPERLESS: &str = "FERRODAY_CAGE_TEST_HELPERLESS";
        if std::env::var_os(HELPERLESS).is_none() {
            let child = ferroday_cage_testkit::process::run_bounded(
                ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                    a_failed_run_is_cleaned_up_without_a_subordinate_delegate
                ))
                .env(HELPERLESS, "1")
                .env("PATH", "/nonexistent"),
                std::time::Duration::from_secs(60),
            );
            assert!(
                child.status.success(),
                "{}\n{}{}",
                child.status,
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr),
            );
            return;
        }

        let dir = Scratch::for_test("provision", "helperless");
        let dest = dir.join("rootfs");
        let staging = dir.join(".rootfs.staging");
        let err = ensure(&dest, &mut SealThenFail).unwrap_err();
        assert!(matches!(err, ProvisionError::Other { .. }), "{err}");
        assert!(!staging.exists(), "the failed run's staging tree is left");

        // What a killed run left yields as well, and so does a published root.
        fs::create_dir(&staging).unwrap();
        seal(&staging);
        assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
        seal(&dest);
        crate::provision::remove(&dest).expect("the rootfs is removed");
        assert!(!dest.exists());
        assert!(!dir.join(".rootfs.removing").exists());
    }

    #[test]
    fn the_published_root_is_0755_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt as _;

        // The umask is the process's, so each runs in a child of its own.
        const UMASK: &str = "FERRODAY_CAGE_TEST_UMASK";
        if let Some(umask) = std::env::var_os(UMASK) {
            let umask = u32::from_str_radix(umask.to_str().unwrap(), 8).unwrap();
            let dir = Scratch::for_test("provision", "umask");
            rustix::process::umask(rustix::fs::Mode::from_raw_mode(umask));
            let dest = dir.join("rootfs");
            assert_eq!(ensure(&dest, &mut Touch).unwrap(), Provisioned::Created);
            let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode, TREE_TOP_MODE, "under umask {umask:o}");
            return;
        }
        for umask in ["077", "002"] {
            let child = ferroday_cage_testkit::process::run_bounded(
                ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                    the_published_root_is_0755_whatever_the_umask
                ))
                .env(UMASK, umask),
                std::time::Duration::from_secs(60),
            );
            assert!(
                child.status.success(),
                "{}\n{}{}",
                child.status,
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr),
            );
        }
    }

    /// A provisioner that leaves the root at a mode of its own.
    struct RootMode(u32);

    impl Provisioner for RootMode {
        fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
            use std::os::unix::fs::PermissionsExt as _;

            fs::set_permissions(request.staging(), fs::Permissions::from_mode(self.0)).unwrap();
            Ok(())
        }
    }

    #[test]
    fn neither_the_root_nor_its_directory_has_to_be_readable() {
        // An archive may give its root any mode, and the directory a rootfs is
        // published in may be one its owner writes and searches but does not
        // list. Neither is opened for the sync.
        use std::os::unix::fs::PermissionsExt as _;

        if !ferroday_cage_testkit::require::not_root("root is refused no open") {
            return;
        }
        let dir = Scratch::for_test("provision", "unreadable");
        for (name, mode) in [("sealed", 0o000), ("unlisted", 0o311)] {
            let dest = dir.join(name);
            assert_eq!(
                ensure(&dest, &mut RootMode(mode)).unwrap(),
                Provisioned::Created,
                "{name}"
            );
            let held = fs::metadata(&dest).unwrap().permissions().mode() & 0o7777;
            assert_eq!(held, mode, "{name}");
        }

        let drop_box = dir.join("drop-box");
        fs::create_dir(&drop_box).unwrap();
        fs::set_permissions(&drop_box, fs::Permissions::from_mode(0o300)).unwrap();
        let published = ensure(drop_box.join("rootfs"), &mut Touch);
        fs::set_permissions(&drop_box, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(published.unwrap(), Provisioned::Created);
    }

    /// An observer that stops the run the given time it is asked, so a wait is
    /// called off only once it has begun.
    struct StopAfter(u32);

    impl ProvisionObserver for StopAfter {
        fn cancelled(&mut self) -> bool {
            self.0 = self.0.saturating_sub(1);
            self.0 == 0
        }
    }

    #[test]
    fn a_wait_for_the_lock_is_called_off_by_the_observer() {
        let dir = Scratch::for_test("provision", "lock-cancelled");
        let dest = dir.join("rootfs");
        let held = lock_exclusive(&dir.join("rootfs.lock")).expect("the lock is taken");
        let err = Provision::new(&dest)
            .observe(&mut StopAfter(3))
            .run(&mut Touch)
            .expect_err("the run is cancelled while another holds the lock");
        assert!(matches!(err, ProvisionError::Cancelled), "{err}");
        assert!(!dest.exists());
        assert!(!dir.join(".rootfs.staging").exists());

        // An observer that never cancels waits its turn.
        let waiter = std::thread::spawn({
            let dest = dest.clone();
            move || {
                Provision::new(&dest)
                    .observe(&mut |_: crate::provision::ProvisionEvent<'_>| {})
                    .run(&mut Touch)
            }
        });
        std::thread::sleep(std::time::Duration::from_millis(150));
        assert!(!dest.exists(), "the run went ahead of the lock's holder");
        drop(held);
        assert_eq!(waiter.join().unwrap().unwrap(), Provisioned::Created);
    }

    #[test]
    fn ensure_serializes_concurrent_callers() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static RUNS: AtomicUsize = AtomicUsize::new(0);

        struct Counting;

        impl Provisioner for Counting {
            fn provision(&mut self, request: &ProvisionRequest<'_>) -> Result<(), ProvisionError> {
                let staging = request.staging();
                RUNS.fetch_add(1, Ordering::SeqCst);
                // Stay in the provisioner long enough that the other
                // threads pile up on the lock.
                std::thread::sleep(std::time::Duration::from_millis(50));
                fs::write(staging.join("marker"), b"x")
                    .map_err(ProvisionError::at("writing", staging))
            }
        }

        let dir = Scratch::for_test("provision", "concurrent");
        let dest = dir.join("rootfs");
        let outcomes: Vec<Provisioned> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| scope.spawn(|| ensure(&dest, &mut Counting).unwrap()))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(RUNS.load(Ordering::SeqCst), 1);
        assert_eq!(
            outcomes
                .iter()
                .filter(|o| **o == Provisioned::Created)
                .count(),
            1
        );
    }
}
