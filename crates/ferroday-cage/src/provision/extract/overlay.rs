//! A host tree laid over a root between configure waves ([`TreeOverlay`]), by
//! the rules an archive's entries are laid down by.

use std::cell::RefCell;
use std::ffi::{CString, OsStr};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::super::containment;
use super::super::data::copy_data;
use super::super::error::ProvisionError;
use super::super::identity::Ownership;
use super::super::reach::reaching;
use super::super::reown::Reown;
use super::super::walk::{self, Below, Lay, SourceLevel};
use super::super::xattr;
use super::Tree;
use super::deferred::{DeferredDirs, DirMeta, apply_dir_meta};
use super::lists::{Held, ListDisagreement, ListIds};
use super::place::{
    LastParent, Placed, bytes_to_path, create_replacing, join, open_parent, open_root, own_path,
    place_dir, prepare_dir, refuse_superseding_a_base_directory, split_leaf,
};
use crate::mechanism::bounds::LINK_BUF;

/// A copy of the directory tree at `source` into the directory at `root`, with
/// the same kernel-enforced containment as archive extraction.
///
/// Every parent is resolved inside `root` with `openat2` and [`CONTAINMENT`],
/// and every leaf is created `O_NOFOLLOW`, so nothing in `source` — nor a
/// symlink already in `root` — can cause a write outside `root`. The contents
/// of `source` are laid at the root: `source/etc/hosts` becomes
/// `<root>/etc/hosts`. A regular file or symlink replaces whatever occupies its
/// name, the way a later archive entry supersedes an earlier one, so the
/// overlay overrides a file a package already unpacked; directories merge.
/// File modes are preserved and symlink targets are stored verbatim; entries
/// are written by the calling user, whom the sandbox's identity map presents as
/// root inside. A link the root already holds is followed as the root follows
/// it, an absolute one included: an overlay's `var/run/` lands in `run/` where
/// the root links `var/run` to `/run`, and the link stays a link.
///
/// A `root` that is `source`, or lies inside it, is refused with
/// [`ProvisionError::CopyDestInside`] before anything is laid, since the walk
/// lists a directory as it goes and would descend into what it wrote.
///
/// A directory's mode is applied once the walk has written everything beneath
/// it, as an extraction applies one, so a source directory its owner cannot
/// write, `0555` or `0500`, is laid with its contents and then given its mode.
///
/// This is a bootstrap's pre-configure overlay, which lays a caller's
/// configuration into the root after the packages are unpacked and before their
/// scripts run. Entry kinds that have no place in a
/// configuration overlay — device nodes, FIFOs, sockets — are skipped.
///
/// It is the second answer to laying a host tree into a root, beside
/// [`CopyIn`](crate::provision::CopyIn), and the two share one policy for what
/// the root already holds. An existing directory is merged into, and neither
/// sets its owner, mode, or modification time. A symbolic link resolving inside
/// the root to a directory, an absolute one included, is merged through and
/// never replaced. Anything else at a directory's name is replaced, as a file
/// replaces what occupies its own name. They walk the source the same way too:
/// by descriptor, each name resolved against the directory that holds it and
/// never through a link, and each file opened with
/// [`containment::open_typed_file`], so the entry the walk inspected is the one
/// it reads.
///
/// Where they differ, the job differs. This runs in the provisioner's own
/// process between two dpkg or apk waves, writing as the calling user, whom the
/// bootstrap's identity map already presents as root, so what it lays in needs
/// no child re-entered into the map. It can lay into an upper over a base, which
/// a `CopyIn` never writes into, and only an entry it carries up from that
/// base is re-owned through the map. It stamps what it writes with the time of
/// writing, as the rest of a bootstrap does; an export's `clamp_mtime` is what
/// makes the root reproducible, where a `CopyIn` carries the source's times
/// because it mirrors an export. And it lays only what configuration for the
/// scripts that run next consists of, its extended attributes left behind, with
/// no report of the rest, where a `CopyIn` copies any tree and names what it
/// leaves out. An access control list left behind is not dropped as though it
/// were never there: the entry is given the list's narrowing as its mode, so
/// the owning group keeps what the list gave it rather than the mask the
/// mode's group bits show.
///
/// [`CONTAINMENT`]: crate::provision::extract::CONTAINMENT
/// [`Extraction::over`]: crate::provision::extract::Extraction::over
pub(crate) struct TreeOverlay<'a> {
    root: &'a Path,
    source: &'a Path,
    over: Option<(&'a Path, &'a Ownership)>,
}

impl<'a> TreeOverlay<'a> {
    /// A copy of the tree at `source` into the root at `root`.
    pub(crate) fn new(root: &'a Path, source: &'a Path) -> TreeOverlay<'a> {
        TreeOverlay {
            root,
            source,
            over: None,
        }
    }

    /// Names the base the root is an overlay upper over, in a layered build,
    /// with the identity map the root is owned through. The base is consulted
    /// as [`Extraction::over`] consults it: an overlay directory where the base
    /// links to a directory merges through the link rather than hiding it. A
    /// directory the walk carries up from the base keeps what an extraction's
    /// keeps, the ownership given through that map once the walk is done.
    ///
    /// [`Extraction::over`]: crate::provision::extract::Extraction::over
    pub(crate) fn over(mut self, base: Option<(&'a Path, &'a Ownership)>) -> TreeOverlay<'a> {
        self.over = base;
        self
    }

    /// Lays the tree in.
    pub(crate) fn run(self) -> Result<(), ProvisionError> {
        let TreeOverlay { root, source, over } = self;
        let root_fd = open_root(root)?;
        let lower_fd = over.map(|(lower, _)| open_root(lower)).transpose()?;
        let source_fd = open_root(source)?;
        super::super::copyin::refuse_dest_inside(source_fd.as_fd(), source, root)?;
        let owed = RefCell::new(Vec::new());
        let ownership = over.map_or_else(Ownership::default, |(_, ownership)| ownership.clone());
        let lists = ListIds::new(
            &ownership,
            Held {
                dir: root_fd.as_fd(),
                path: root,
            },
            over.zip(lower_fd.as_ref()).map(|((path, _), dir)| Held {
                dir: dir.as_fd(),
                path,
            }),
            // A tree's mode and lists are read from one inode, which the kernel
            // keeps in step, so they never disagree.
            ListDisagreement::Refuse,
        );
        let tree = Tree {
            root: root_fd.as_fd(),
            lower: lower_fd.as_ref().map(AsFd::as_fd),
            owed: &owed,
            lists: &lists,
            last_parent: &LastParent::default(),
        };
        let mut dir_meta = DeferredDirs::default();
        let laid = walk::descend(
            source_fd,
            source,
            &mut Laying {
                tree,
                components: Vec::new(),
                dir_meta: &mut dir_meta,
            },
        );
        // Whether or not the walk finished, as an extraction's are: an upper its
        // caller keeps would otherwise hold the directories the walk carried up
        // from the base at the mode they were made with.
        let settled = apply_dir_meta(root_fd.as_fd(), dir_meta, &lists);
        let owned = match over {
            Some((_, ownership)) => Reown::new(root, ownership).run(&owed.into_inner()),
            None => Ok(()),
        };
        laid.and(settled).and(owned)
    }
}

/// What an overlay's walk of its source lays each entry with.
///
/// The walk is [`CopyIn`](crate::provision::CopyIn)'s ([`walk::descend`]), which
/// refuses a source of more levels than it goes: each source directory is held
/// open, each name is typed with `fstatat` against it without following a
/// link, and what was typed is then read through the same descriptor, a
/// directory opened `O_NOFOLLOW`, a file through
/// [`containment::open_typed_file`], which neither waits on a named pipe that
/// took the name nor reads anything but the file typed. A source entry swapped
/// for a link mid-walk is refused rather than followed.
///
/// A directory is created before it is descended into, so a parent is always
/// in place when a child beneath it is written. Its mode is recorded rather than
/// applied, for the caller's pass once the walk is done: a mode denying its
/// owner write or search would refuse the children.
struct Laying<'a> {
    /// The tree the source is laid into.
    tree: Tree<'a>,
    /// The names from the root to the directory the walk is inside, and to the
    /// entry it is at while it is there.
    components: Vec<Vec<u8>>,
    /// The metadata each directory is given once the walk is done.
    dir_meta: &'a mut DeferredDirs,
}

impl Lay for Laying<'_> {
    type Owed = ();

    fn entry(
        &mut self,
        level: &SourceLevel,
        leaf: CString,
    ) -> Result<Option<Below<()>>, ProvisionError> {
        let Laying {
            tree,
            components,
            dir_meta,
        } = self;
        let tree = *tree;
        let entry = level.path.join(OsStr::from_bytes(leaf.to_bytes()));
        let stat = rustix::fs::statat(&level.dir, &leaf, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(ProvisionError::at("inspecting the overlay entry", &entry))?;
        // The source's access control list is left behind, so the mode the
        // entry is given is the list's narrowing: where the list has a mask,
        // the mode alone would give the owning group what the mask allows.
        let narrowed = |fd: BorrowedFd<'_>| {
            xattr::narrowed_mode(fd, stat.st_mode & 0o7777).map_err(ProvisionError::at(
                "reading the overlay entry's access control list",
                &entry,
            ))
        };

        // A name a directory listing returns is a single component other than
        // `.` or `..`, so the pushed component is always a safe leaf.
        components.push(leaf.to_bytes().to_vec());
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink => {
                let mut link = [0u8; LINK_BUF];
                let Some(target) = containment::read_link(level.dir.as_fd(), &leaf, &mut link)
                    .map_err(ProvisionError::at("reading the overlay symlink", &entry))?
                else {
                    return Err(ProvisionError::entry_refused(
                        entry,
                        "the symlink target is longer than a link in the root can hold",
                    ));
                };
                overlay_symlink(tree, target, components, dir_meta)?;
            }
            FileType::Directory => {
                let dir = crate::provision::containment::open_child_dir(
                    &level.dir,
                    &leaf,
                    OFlags::RDONLY,
                )
                .map_err(ProvisionError::at("reading the overlay directory", &entry))?;
                overlay_mkdir(tree, narrowed(dir.as_fd())?, components, dir_meta)?;
                return Ok(Some(Below {
                    dir,
                    path: entry,
                    owed: (),
                }));
            }
            FileType::RegularFile => {
                let size = stat.st_size as u64;
                let file =
                    containment::open_typed_file(level.dir.as_fd(), &leaf, &stat, OFlags::RDONLY)
                        .map_err(|errno| match errno {
                        Errno::STALE => source_changed(&entry, size),
                        errno => {
                            ProvisionError::io("reading the overlay file", &entry, errno.into())
                        }
                    })?;
                let mode = narrowed(file.as_fd())?;
                overlay_file(
                    tree,
                    (file.as_fd(), size),
                    &entry,
                    mode,
                    components,
                    dir_meta,
                )?;
            }
            _ => {}
        }
        components.pop();
        Ok(None)
    }

    fn leave(&mut self, _: &SourceLevel, (): ()) -> Result<(), ProvisionError> {
        self.components.pop();
        Ok(())
    }
}

/// The refusal of the source's file at `entry`, whose size was read as `size`
/// and which is no longer the file it was read of, or no longer as long.
fn source_changed(entry: &Path, size: u64) -> ProvisionError {
    ProvisionError::SourceChanged {
        path: entry.to_path_buf(),
        recorded: size,
    }
}

/// Creates the overlay directory named by `components`, or merges into one
/// already present, replacing a non-directory in the way.
///
/// A directory this creates has `mode` recorded in `dir_meta` for the pass
/// after the walk.
fn overlay_mkdir(
    tree: Tree<'_>,
    mode: u32,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let path = join(components);
    let (leaf, chain) = split_leaf(components, &path)?;
    // The name may hold a link, and what that leads to be behind a directory
    // that has to be opened.
    let (parent, placed) = reaching(tree.root, &[chain, components], dir_meta, |dir_meta| {
        let parent = open_parent(tree, components, &path, dir_meta)?;
        prepare_dir(tree, components, &path, dir_meta)?;
        let placed = place_dir(tree, &parent.dir, &leaf, components, &path)?;
        Ok::<_, ProvisionError>((parent, placed))
    })?;

    // A directory made is given its mode in the pass after the walk; an
    // existing directory is merged into and keeps its own mode, since the
    // overlay describes the files it carries, not the modes of directories a
    // package already created. A merged-usr alias (`/lib -> usr/lib`) is
    // treated as an existing directory too — merged through, never replaced —
    // so an overlay directory cannot orphan the linker any more than a package
    // entry can.
    if let Placed::Made = placed {
        let made = rustix::fs::statat(&parent.dir, &leaf, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(ProvisionError::at("inspecting", bytes_to_path(&path)))?;
        let own = own_path(tree, components, &path)?;
        dir_meta.record(&made, own, DirMeta::of(mode, None))?;
    }
    Ok(())
}

/// Copies the `size` bytes of the overlay file `source`, its holes kept, to the
/// name `components` gives, replacing whatever occupies the name; the leaf is
/// created `O_NOFOLLOW`, so a symlink in the way is replaced rather than written
/// through. `entry` is the source's host path, for a failure.
fn overlay_file(
    tree: Tree<'_>,
    (source, size): (BorrowedFd<'_>, u64),
    entry: &Path,
    mode: u32,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let path = join(components);
    let (leaf, chain) = split_leaf(components, &path)?;
    let fd = reaching(tree.root, &[chain], dir_meta, |dir_meta| {
        let parent = open_parent(tree, components, &path, dir_meta)?;
        refuse_superseding_a_base_directory(&parent, &leaf, &path)?;
        create_replacing(
            tree,
            &path,
            || containment::create_file(parent.dir.as_fd(), &leaf),
            &parent.dir,
            &leaf,
        )
    })?;

    copy_data(source, fd.as_fd(), size).map_err(|errno| match errno {
        Errno::STALE => source_changed(entry, size),
        errno => ProvisionError::io(
            "copying the overlay file to",
            bytes_to_path(&path),
            errno.into(),
        ),
    })?;
    rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode)).map_err(ProvisionError::at(
        "setting the mode of",
        bytes_to_path(&path),
    ))?;
    Ok(())
}

/// Recreates the overlay symlink named by `components`, its `target` stored
/// verbatim and never resolved, replacing whatever occupies the name.
fn overlay_symlink(
    tree: Tree<'_>,
    target: &[u8],
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let path = join(components);
    let (leaf, chain) = split_leaf(components, &path)?;
    reaching(tree.root, &[chain], dir_meta, |dir_meta| {
        let parent = open_parent(tree, components, &path, dir_meta)?;
        refuse_superseding_a_base_directory(&parent, &leaf, &path)?;
        create_replacing(
            tree,
            &path,
            || rustix::fs::symlinkat(target, &parent.dir, &leaf),
            &parent.dir,
            &leaf,
        )
    })?;
    tree.last_parent.forget();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::mechanism::bounds::MAX_DEPTH;
    use ferroday_cage_testkit::scratch::Scratch;
    use ferroday_cage_testkit::scratch::mode_of;

    #[test]
    fn an_overlay_lands_beneath_a_directory_its_package_left_closed_to_its_owner() {
        let scratch = Scratch::for_test("overlay", "closed-root");
        let (root, source) = (scratch.join("root"), scratch.join("source"));
        for dir in [root.join("etc/tool"), source.join("etc/tool/conf.d")] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(source.join("etc/tool/config"), b"injected").unwrap();
        fs::write(source.join("etc/tool/conf.d/more"), b"more").unwrap();
        std::os::unix::fs::symlink("config", source.join("etc/tool/link")).unwrap();
        for (dir, mode) in [("etc/tool", 0o000), ("etc", 0o555)] {
            fs::set_permissions(root.join(dir), fs::Permissions::from_mode(mode)).unwrap();
        }

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay lands");

        assert_eq!(mode_of(root.join("etc")), 0o555);
        let tool = root.join("etc/tool");
        assert_eq!(mode_of(&tool), 0o000);
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(fs::read(tool.join("config")).unwrap(), b"injected");
        assert_eq!(fs::read(tool.join("conf.d/more")).unwrap(), b"more");
        assert_eq!(
            fs::read_link(tool.join("link")).unwrap(),
            Path::new("config")
        );
    }

    #[test]
    fn an_overlay_onto_a_root_inside_its_source_is_refused_before_anything_is_laid() {
        // The walk lists a directory as it goes, so a root inside the source is
        // one it would descend into and copy again, a level deeper each time.
        let base = Scratch::for_test("overlay", "root-inside");
        let source = base.join("source");
        let root = source.join("staging/root");
        fs::create_dir_all(&root).unwrap();
        fs::write(source.join("hosts"), b"127.0.0.1 localhost\n").unwrap();
        for into in [root.clone(), source.clone()] {
            match TreeOverlay::new(&into, &source).run() {
                Err(ProvisionError::CopyDestInside { path, tree }) => {
                    assert_eq!(path, into);
                    assert_eq!(tree, source);
                }
                other => panic!("expected {} refused, got {other:?}", into.display()),
            }
        }
        assert!(!root.join("hosts").exists(), "nothing was laid");
    }

    #[test]
    fn overlay_lays_files_and_dirs_and_preserves_modes() {
        // A nested directory and file are created, an existing directory is
        // merged into, and file modes are preserved.
        let base = Scratch::for_test("overlay", "basic");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(source.join("etc/depthcharge-tools")).unwrap();
        fs::write(source.join("etc/locale.gen"), b"en_US.UTF-8 UTF-8\n").unwrap();
        let guard = source.join("etc/depthcharge-tools/config");
        fs::write(&guard, b"board=x\n").unwrap();
        fs::set_permissions(&guard, fs::Permissions::from_mode(0o640)).unwrap();

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        assert_eq!(
            fs::read(root.join("etc/locale.gen")).unwrap(),
            b"en_US.UTF-8 UTF-8\n"
        );
        assert!(root.join("etc/depthcharge-tools").is_dir());
        assert_eq!(
            fs::read(root.join("etc/depthcharge-tools/config")).unwrap(),
            b"board=x\n"
        );
        let mode = mode_of(root.join("etc/depthcharge-tools/config"));
        assert_eq!(mode, 0o640, "the file mode is preserved");
    }

    /// Gives every directory under `dir` its owner's write permission back, so
    /// the scratch tree can be removed.
    fn writable(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if fs::symlink_metadata(&path).unwrap().is_dir() {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
                writable(&path);
            }
        }
    }

    #[test]
    fn a_source_directory_its_owner_cannot_write_is_laid_with_its_contents() {
        // A tree copied from a read-only store, a Nix store path among them,
        // holds directories at 0555 and 0500. Given that mode as it is created,
        // such a directory refuses its owner the children still to be written;
        // given it once they are, it is laid whole.
        if !ferroday_cage_testkit::require::not_root(
            "the test needs a caller other than root, whom a directory's mode does not bind",
        ) {
            return;
        }
        let base = Scratch::for_test("overlay", "read-only-source");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(source.join("store/locked")).unwrap();
        fs::write(source.join("store/locked/secret"), b"kept\n").unwrap();
        fs::write(source.join("store/readme"), b"read only\n").unwrap();
        fs::set_permissions(
            source.join("store/locked"),
            fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        fs::set_permissions(source.join("store"), fs::Permissions::from_mode(0o555)).unwrap();

        let laid = TreeOverlay::new(&root, &source).run();
        writable(&source);
        laid.expect("the overlay applies");
        assert_eq!(mode_of(root.join("store")), 0o555);
        assert_eq!(mode_of(root.join("store/locked")), 0o500);
        fs::set_permissions(root.join("store/locked"), fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            fs::read(root.join("store/locked/secret")).unwrap(),
            b"kept\n"
        );
        assert_eq!(fs::read(root.join("store/readme")).unwrap(), b"read only\n");
        writable(&root);
    }

    #[test]
    fn a_base_directory_its_owner_cannot_write_is_carried_up_and_written_beneath() {
        // A layered overlay carries a base directory up before it writes beneath
        // it, and the base's mode, 0555 here, is what the carried directory
        // keeps. Applied as the directory is carried, it refuses the write the
        // carry was for.
        if !ferroday_cage_testkit::require::not_root(
            "the test needs a caller other than root, whom a directory's mode does not bind",
        ) {
            return;
        }
        let scratch = Scratch::for_test("overlay", "read-only-base");
        let lower = scratch.join("base");
        let upper = scratch.join("upper");
        let source = scratch.join("source");
        fs::create_dir_all(lower.join("srv")).unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::create_dir_all(source.join("srv")).unwrap();
        fs::write(source.join("srv/conf"), b"setting\n").unwrap();
        fs::set_permissions(lower.join("srv"), fs::Permissions::from_mode(0o555)).unwrap();

        let laid = TreeOverlay::new(&upper, &source)
            .over(Some((&lower, &Ownership::default())))
            .run();
        writable(&lower);
        laid.expect("the overlay applies");
        assert_eq!(mode_of(upper.join("srv")), 0o555);
        assert_eq!(fs::read(upper.join("srv/conf")).unwrap(), b"setting\n");
        writable(&upper);
    }

    #[test]
    fn an_overlay_entry_whose_list_is_left_behind_is_given_its_narrowing() {
        // `group::---,mask::rw-` shows as group `rw-` in the mode. The overlay
        // lays no list, so the mode alone would give the owning group the mask.
        let base = Scratch::for_test("overlay", "access-list");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&source).unwrap();
        let secret = source.join("secret");
        fs::write(&secret, b"for one user\n").unwrap();
        let none = ferroday_cage_testkit::xattr::NO_ID;
        let list = ferroday_cage_testkit::xattr::acl(&[
            (0x01, 6, none),
            (
                0x02,
                6,
                rustix::process::geteuid().as_raw().wrapping_add(4242),
            ),
            (0x04, 0, none),
            (0x10, 6, none),
            (0x20, 0, none),
        ]);
        if !ferroday_cage_testkit::xattr::set(
            &secret,
            ferroday_cage_testkit::xattr::ACCESS_ACL,
            &list,
        ) {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem holds no POSIX access control lists");
            return;
        }
        assert_eq!(mode_of(&secret), 0o660, "the source's mode shows the mask");

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");
        assert_eq!(mode_of(root.join("secret")), 0o600);
    }

    #[test]
    fn an_overlay_directory_merges_through_an_absolute_link_the_root_holds() {
        // The root links `var/run` to `/run`, as Debian's base-files does. An
        // overlay that carries `var/run/` merges into the root's `run`, and the
        // link stays a link rather than being replaced by a directory.
        let base = Scratch::for_test("overlay", "absolute-link");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(root.join("run")).unwrap();
        fs::create_dir_all(root.join("var")).unwrap();
        std::os::unix::fs::symlink("/run", root.join("var/run")).unwrap();
        fs::create_dir_all(source.join("var/run/app")).unwrap();
        fs::write(source.join("var/run/app/state"), b"ready\n").unwrap();

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        assert_eq!(
            fs::read_link(root.join("var/run")).unwrap(),
            Path::new("/run")
        );
        assert_eq!(fs::read(root.join("run/app/state")).unwrap(), b"ready\n");
    }

    #[test]
    fn an_overlay_directory_keeps_the_mode_of_one_the_root_holds() {
        // The overlay describes the files it carries, so a directory a package
        // already made is merged into and keeps its own mode, while one the
        // overlay makes is given the source's.
        let base = Scratch::for_test("overlay", "existing-mode");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::set_permissions(root.join("etc"), fs::Permissions::from_mode(0o751)).unwrap();
        fs::create_dir_all(source.join("etc")).unwrap();
        fs::create_dir_all(source.join("opt")).unwrap();
        fs::write(source.join("etc/motd"), b"hello\n").unwrap();
        fs::set_permissions(source.join("etc"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(source.join("opt"), fs::Permissions::from_mode(0o711)).unwrap();

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        assert_eq!(mode_of(root.join("etc")), 0o751);
        assert_eq!(fs::read(root.join("etc/motd")).unwrap(), b"hello\n");
        assert_eq!(mode_of(root.join("opt")), 0o711);
    }

    #[test]
    fn an_overlay_directory_replaces_a_file_the_root_holds_at_its_name() {
        // Anything at the name that is not a directory, or a link the root
        // resolves to one, is replaced, and the directory that takes its place
        // is the overlay's, with the source's mode.
        let base = Scratch::for_test("overlay", "replaces-file");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("srv"), b"a file in the way\n").unwrap();
        fs::create_dir_all(source.join("srv")).unwrap();
        fs::write(source.join("srv/index"), b"served\n").unwrap();
        fs::set_permissions(source.join("srv"), fs::Permissions::from_mode(0o751)).unwrap();

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        assert!(fs::symlink_metadata(root.join("srv")).unwrap().is_dir());
        assert_eq!(mode_of(root.join("srv")), 0o751);
        assert_eq!(fs::read(root.join("srv/index")).unwrap(), b"served\n");
    }

    #[test]
    fn overlay_replaces_a_package_conffile() {
        // A file a package already unpacked is overwritten by the overlay's,
        // which is how a shipped conffile is overridden.
        let base = Scratch::for_test("overlay", "conffile");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(root.join("etc/default")).unwrap();
        fs::write(root.join("etc/default/keyboard"), b"XKBLAYOUT=us\n").unwrap();
        fs::create_dir_all(source.join("etc/default")).unwrap();
        fs::write(source.join("etc/default/keyboard"), b"XKBLAYOUT=de\n").unwrap();

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        assert_eq!(
            fs::read(root.join("etc/default/keyboard")).unwrap(),
            b"XKBLAYOUT=de\n",
        );
    }

    #[test]
    fn an_overlays_file_holds_its_own_bytes_and_none_of_those_read_before_it() {
        // Laid in the order of their names, an empty one and one of more than a
        // buffer among them.
        let base = Scratch::for_test("overlay", "own-bytes");
        let (root, source) = (base.join("root"), base.join("source"));
        fs::create_dir(&root).unwrap();
        fs::create_dir(&source).unwrap();
        let large = vec![b'l'; (2 << 20) + 7];
        let files = [("1", &large[..]), ("2", b"a"), ("3", b""), ("4", b"bc")];
        for (name, holds) in files {
            fs::write(source.join(name), holds).unwrap();
        }

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        for (name, holds) in files {
            let found = fs::read(root.join(name)).expect("the file is laid");
            assert!(found == holds, "{name}: {} bytes", found.len());
        }
    }

    #[test]
    fn an_overlay_deeper_than_the_walk_goes_is_refused_naming_the_directory() {
        let base = Scratch::for_test("overlay", "deep");
        let (root, source) = (base.join("root"), base.join("source"));
        fs::create_dir(&root).unwrap();
        let below: std::path::PathBuf = vec!["d"; MAX_DEPTH - 1].iter().collect();
        fs::create_dir_all(source.join(&below)).unwrap();
        fs::write(source.join(&below).join("file"), b"contents").unwrap();
        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay is as deep as the walk goes");
        assert_eq!(
            fs::read(root.join(&below).join("file")).unwrap(),
            b"contents"
        );

        let deepest = source.join(&below).join("d");
        fs::create_dir(&deepest).unwrap();
        match TreeOverlay::new(&root, &source).run() {
            Err(ProvisionError::EntryRefused { path, reason }) => {
                assert_eq!(path, deepest);
                assert!(reason.contains("deeper"), "{reason}");
            }
            other => panic!("expected the overlay refused, got {other:?}"),
        }
    }

    #[test]
    fn an_overlays_sparse_file_keeps_its_holes() {
        use std::os::unix::fs::{FileExt, MetadataExt};

        const SIZE: u64 = 1 << 30;
        let base = Scratch::for_test("overlay", "sparse");
        let (root, source) = (base.join("root"), base.join("source"));
        fs::create_dir(&root).unwrap();
        fs::create_dir(&source).unwrap();
        let file = fs::File::create(source.join("disk")).unwrap();
        file.set_len(SIZE).unwrap();
        file.write_all_at(b"data", 1 << 20).unwrap();
        let held = file.metadata().unwrap();
        if held.blocks() * 512 >= 1 << 20 {
            ferroday_cage_testkit::require::FILESYSTEM
                .skip("this filesystem keeps no holes in a sparse file");
            return;
        }

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        let laid = fs::File::open(root.join("disk")).unwrap();
        let meta = laid.metadata().unwrap();
        assert_eq!(meta.len(), SIZE);
        assert!(
            meta.blocks() <= held.blocks() * 2,
            "the laid file holds {} blocks where the source holds {}",
            meta.blocks(),
            held.blocks(),
        );
        let mut data = [0; 6];
        laid.read_exact_at(&mut data, (1 << 20) - 1).unwrap();
        assert_eq!(&data, b"\0data\0");
    }

    #[test]
    fn overlay_stores_symlinks_verbatim_without_following_them() {
        // A relative in-tree link is stored as itself; an absolute link out of
        // the tree is stored as a link, never followed to write at its target.
        let base = Scratch::for_test("overlay", "symlink");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(source.join("etc")).unwrap();
        std::os::unix::fs::symlink("../usr/share/zoneinfo/UTC", source.join("etc/localtime"))
            .unwrap();
        let escape = base.join("escape-target");
        std::os::unix::fs::symlink(&escape, source.join("etc/escape")).unwrap();

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        assert!(
            fs::symlink_metadata(root.join("etc/localtime"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_link(root.join("etc/localtime")).unwrap(),
            Path::new("../usr/share/zoneinfo/UTC"),
        );
        assert!(
            fs::symlink_metadata(root.join("etc/escape"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            !escape.exists(),
            "the escaping symlink was not followed to write outside the root",
        );
    }

    #[test]
    fn overlay_stores_the_longest_symlink_target_whole() {
        // The longest target Linux stores, `PATH_MAX` less its terminator.
        let base = Scratch::for_test("overlay", "longest-symlink");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&source).unwrap();
        let longest = "l".repeat(4095);
        std::os::unix::fs::symlink(&longest, source.join("longest")).unwrap();

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        assert_eq!(
            fs::read_link(root.join("longest")).unwrap(),
            Path::new(&longest),
        );
    }

    #[test]
    fn overlay_contains_a_write_through_a_planted_root_symlink() {
        // A symlink already in the root pointing outside must not become a path
        // a file is written through: the leaf is created O_NOFOLLOW, so the
        // symlink is replaced by the file rather than followed.
        let base = Scratch::for_test("overlay", "contain");
        let root = base.join("root");
        let source = base.join("source");
        fs::create_dir_all(&root).unwrap();
        let outside = base.join("outside");
        fs::write(&outside, b"original\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("passwd")).unwrap();
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("passwd"), b"overlaid\n").unwrap();

        TreeOverlay::new(&root, &source)
            .run()
            .expect("the overlay applies");

        assert_eq!(fs::read(root.join("passwd")).unwrap(), b"overlaid\n");
        assert!(
            !fs::symlink_metadata(root.join("passwd"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "the planted symlink was replaced, not followed",
        );
        assert_eq!(
            fs::read(&outside).unwrap(),
            b"original\n",
            "the outside target was not written through",
        );
    }
}
