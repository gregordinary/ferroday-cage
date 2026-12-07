//! The writing of each kind of entry an archive holds, in the place
//! [`place`](super::place) finds for it.

use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;

use ferrotape::{Entry, Sparse};
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::super::containment;
use super::super::error::ProvisionError;
use super::super::tar::TarReader;
use super::deferred::{DeferredDirs, DirMeta, timestamps};
use super::lists::{ListRecords, apply_lists};
use super::place::{
    DirClash, bytes_to_path, classify_existing_dir, component_cstr, create_replacing,
    creating_error, entry_refused, make_replacement_dir, open_dir_at, open_parent, own_path,
    prepare_dir, refuse_superseding_a_base_directory, remove_at, resolve_error, validate_path,
    walk_merged,
};
use super::{Cancelled, Tree, paced};

/// The mode a named pipe is created with, before the one its entry states.
///
/// Owner-only, so the pipe never sits at a permissive mode in the window before
/// its own, and readable by its owner, since its mode is applied through a
/// descriptor that opening it for reading gives.
const FIFO_CREATION_MODE: u32 = 0o600;

/// Writes a sparse member's file into `file`, a file just created and empty,
/// with its holes as holes: each region's bytes where the region begins, and
/// the length set to the real size at the end, which is what makes a hole at
/// the end of the file. Only the regions take blocks on disk, so the file's
/// length, which the archive states and can be up to 2^60 bytes, costs what
/// the archive holds.
///
/// The data is copied through `buf`, and `cancelled` is asked every
/// [`CANCEL_EVERY`] bytes written.
///
/// `mechanism::frame::receive_runs` writes runs into a file the same way. Its
/// runs arrive framed on a descriptor; these come from the archive's map and
/// its stored data, which the reader frames.
///
/// [`CANCEL_EVERY`]: crate::provision::extract::CANCEL_EVERY
fn write_sparse<R: Read>(
    file: &mut File,
    archive: &mut TarReader<R>,
    entry: &Entry,
    sparse: &Sparse,
    buf: &mut [u8],
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    let writing = |err| ProvisionError::io("writing", bytes_to_path(entry.path()), err);
    let mut unasked = 0;
    for region in sparse.regions() {
        if region.length() == 0 {
            continue;
        }
        file.seek(SeekFrom::Start(region.offset()))
            .map_err(writing)?;
        let mut left = region.length();
        while left > 0 {
            let want = usize::try_from(left).map_or(buf.len(), |left| left.min(buf.len()));
            let got = archive.read_stored(&mut buf[..want])?;
            if got == 0 {
                // The reader refuses an archive that ends inside a member, so
                // its stored data ending before the map's regions do is a map
                // it did not hold the member to.
                return Err(entry_refused(
                    entry.path(),
                    "its stored data ends before its map's regions do",
                ));
            }
            file.write_all(&buf[..got]).map_err(writing)?;
            left -= got as u64;
            paced(&mut unasked, got, cancelled)?;
        }
    }
    file.set_len(sparse.real_size()).map_err(writing)
}

/// Extracts a regular file, streaming its data from the archive and asking
/// `cancelled` every [`CANCEL_EVERY`] bytes of it.
///
/// [`CANCEL_EVERY`]: crate::provision::extract::CANCEL_EVERY
pub(super) fn extract_file<R: Read>(
    tree: Tree<'_>,
    archive: &mut TarReader<R>,
    entry: &Entry,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
    buf: &mut [u8],
    cancelled: &mut Cancelled<'_>,
) -> Result<(), ProvisionError> {
    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    refuse_superseding_a_base_directory(&parent, &leaf, entry.path())?;

    let fd = create_replacing(
        entry.path(),
        || {
            rustix::fs::openat(
                &parent.dir,
                &leaf,
                OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
        },
        &parent.dir,
        &leaf,
    )?;

    let mut file = File::from(fd);
    match entry.sparse() {
        Some(sparse) => write_sparse(&mut file, archive, entry, sparse, buf, cancelled)?,
        None => {
            let mut unasked = 0;
            loop {
                let got = archive.read_data(buf)?;
                if got == 0 {
                    break;
                }
                file.write_all(&buf[..got]).map_err(|err| {
                    ProvisionError::io("writing", bytes_to_path(entry.path()), err)
                })?;
                paced(&mut unasked, got, cancelled)?;
            }
        }
    }

    rustix::fs::fchmod(&file, Mode::from_raw_mode(entry.mode())).map_err(|errno| {
        ProvisionError::io(
            "setting the mode of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    apply_lists(
        file.as_fd(),
        entry.mode(),
        &ListRecords::of(entry.pax_records().access_acl()),
        None,
        tree.lists,
        &bytes_to_path(entry.path()),
    )?;
    rustix::fs::futimens(&file, &timestamps(entry.mtime().secs())).map_err(|errno| {
        ProvisionError::io(
            "setting the times of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    Ok(())
}

/// Extracts a directory entry; its mode, mtime, and access control lists are
/// recorded for the deferred pass.
pub(super) fn extract_dir(
    tree: Tree<'_>,
    entry: &Entry,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    prepare_dir(tree, components, entry.path(), dir_meta)?;

    match rustix::fs::mkdirat(&parent.dir, &leaf, Mode::from_raw_mode(0o700)) {
        Ok(()) => {}
        Err(Errno::EXIST) => {
            // A directory already in place (created implied, or a duplicate
            // entry) is kept; a merged-usr alias is left untouched, its
            // directory already present through the symlink; anything else is
            // replaced.
            match classify_existing_dir(tree.root, &parent.dir, &leaf, components, entry.path())? {
                DirClash::Directory => {}
                // No metadata is recorded for an alias: the deferred pass opens
                // no-follow and would drop it, and the target owns its own.
                DirClash::AliasedDirectory => return Ok(()),
                DirClash::Replace => {
                    remove_at(&parent.dir, &leaf, entry.path())?;
                    make_replacement_dir(tree, &parent.dir, &leaf, entry.path())?;
                }
            }
        }
        Err(errno) => {
            return Err(ProvisionError::io(
                "creating",
                bytes_to_path(entry.path()),
                errno.into(),
            ));
        }
    }

    let made =
        rustix::fs::statat(&parent.dir, &leaf, AtFlags::SYMLINK_NOFOLLOW).map_err(|errno| {
            ProvisionError::io("inspecting", bytes_to_path(entry.path()), errno.into())
        })?;
    let own = own_path(tree, components, entry.path())?;
    dir_meta.state(&made, own, DirMeta::of_entry(entry));
    Ok(())
}

/// Extracts a symlink; the target is stored verbatim and never resolved.
pub(super) fn extract_symlink(
    tree: Tree<'_>,
    entry: &Entry,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    if entry.link_target().is_empty() {
        return Err(entry_refused(entry.path(), "the symlink target is empty"));
    }
    // A link's target is stored and never resolved here, so a NUL in it is a
    // malformed entry rather than a reach for anything outside the root.
    let target = CString::new(entry.link_target().to_vec())
        .map_err(|_| entry_refused(entry.path(), "the symlink target contains a NUL byte"))?;
    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    refuse_superseding_a_base_directory(&parent, &leaf, entry.path())?;

    create_replacing(
        entry.path(),
        || rustix::fs::symlinkat(&target, &parent.dir, &leaf),
        &parent.dir,
        &leaf,
    )?;

    rustix::fs::utimensat(
        &parent.dir,
        &leaf,
        &timestamps(entry.mtime().secs()),
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .map_err(|errno| {
        ProvisionError::io(
            "setting the times of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    Ok(())
}

/// Extracts a hardlink to an already-extracted entry, `target`, the entry's
/// link target less any wrapper directory the extraction strips. The target is
/// validated and resolved under the same containment as entry paths.
///
/// The target is an entry this extraction wrote, so it is in the root. In a
/// layered one the name the link gives it may not be: an entry written at
/// `usr/lib64/x` is `lib64/x` too, where the base links `lib64` there, and the
/// root holds that link once something has been placed through it. So the
/// target's chain is walked through the merged view as the entry's own is.
///
/// A name that already holds the target is already done, through
/// [`containment::link_replacing`]: a link naming itself as its target, as GNU
/// tar writes one for a path it lists twice, and a link reaching its target's
/// own name through an alias, `usr/bin/x` onto `bin/x` where `bin` is a link
/// to `usr/bin`.
pub(super) fn extract_hardlink(
    tree: Tree<'_>,
    entry: &Entry,
    target: &[u8],
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    // The context is the entry's own path — the archive member at fault — while
    // the noun names which of its two paths was rejected.
    let target_components = validate_path(target, entry.path(), "hardlink target")?;
    if target_components.is_empty() {
        return Err(entry_refused(entry.path(), "the hardlink target is empty"));
    }
    let target_chain = &target_components[..target_components.len() - 1];
    walk_merged(tree, target_chain, dir_meta)
        .map_err(|errno| resolve_error(errno, entry.path()))?;
    let target_parent =
        open_dir_at(tree.root, target_chain).map_err(|errno| resolve_error(errno, entry.path()))?;
    let target_leaf = component_cstr(target_components.last().expect("non-empty"), entry.path())?;

    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    refuse_superseding_a_base_directory(&parent, &leaf, entry.path())?;

    containment::link_replacing(
        target_parent.as_fd(),
        &target_leaf,
        parent.dir.as_fd(),
        &leaf,
    )
    .map_err(|errno| creating_error(errno, entry.path()))
}

/// Extracts a FIFO.
///
/// Created at [`FIFO_CREATION_MODE`], since `mknodat` narrows a mode by the
/// umask, and then given its entry's mode and time through a descriptor for
/// the pipe itself. Opening a pipe for reading with `O_NONBLOCK` returns at
/// once, with no writer needed; `O_NOFOLLOW` refuses a leaf a racer replaced
/// with a link since the `mknodat`, and the kind is checked again on what
/// opened, so the mode an archive states lands on the pipe this created and on
/// nothing else.
pub(super) fn extract_fifo(
    tree: Tree<'_>,
    entry: &Entry,
    components: &[Vec<u8>],
    dir_meta: &mut DeferredDirs,
) -> Result<(), ProvisionError> {
    let parent = open_parent(tree, components, entry.path(), dir_meta)?;
    let leaf = component_cstr(components.last().expect("non-empty"), entry.path())?;
    refuse_superseding_a_base_directory(&parent, &leaf, entry.path())?;

    create_replacing(
        entry.path(),
        || {
            rustix::fs::mknodat(
                &parent.dir,
                &leaf,
                FileType::Fifo,
                Mode::from_raw_mode(FIFO_CREATION_MODE),
                0,
            )
        },
        &parent.dir,
        &leaf,
    )?;

    let pipe = containment::open_created_fifo(parent.dir.as_fd(), &leaf).map_err(|errno| {
        ProvisionError::io("opening", bytes_to_path(entry.path()), errno.into())
    })?;
    rustix::fs::fchmod(&pipe, Mode::from_raw_mode(entry.mode())).map_err(|errno| {
        ProvisionError::io(
            "setting the mode of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    apply_lists(
        pipe.as_fd(),
        entry.mode(),
        &ListRecords::of(entry.pax_records().access_acl()),
        None,
        tree.lists,
        &bytes_to_path(entry.path()),
    )?;
    rustix::fs::futimens(&pipe, &timestamps(entry.mtime().secs())).map_err(|errno| {
        ProvisionError::io(
            "setting the times of",
            bytes_to_path(entry.path()),
            errno.into(),
        )
    })?;
    Ok(())
}
