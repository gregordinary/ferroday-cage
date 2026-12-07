//! Mount targets as the launch freezes them: root-relative, with no leading
//! slash, read from an absolute sandbox path and named back as one, and
//! [`covers`], whether a path is at or under a target.

use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::command::embedded_nul;
use crate::error::{ConfigError, Error};
use crate::path;

/// Whether a mount at `mount` hides an entry at `covered`: the same path, or a
/// directory the covered path sits beneath.
///
/// Both are rootfs-relative and carry no leading slash, as the launch freezes
/// every target, so the comparison is a plain component-aligned prefix test.
/// It is the one answer to whether a path is at or under a mount target, which
/// the procfs requirement, the managed `resolv.conf` bind, the placeholder
/// bookkeeping, and the launch's resolution of a target beneath an earlier
/// mount all ask. The launch asks it after the fork, which it allows: it
/// compares bytes, and neither allocates nor panics.
pub(crate) fn covers(mount: &CStr, covered: &CStr) -> bool {
    beneath(mount, covered).is_some()
}

/// The part of `path` beneath a mount at `mount`: empty where the two are the
/// same path, and `None` where `path` is not at or under `mount`, as
/// [`covers`] answers.
///
/// The separator after `mount` is not part of it, so the part is a path
/// relative to the tree mounted there: a bind's source, an overlay's layers,
/// or a descriptor the launch holds for the mount. The launch asks it after
/// the fork, which it allows: it slices the path it is given, and neither
/// allocates nor panics.
pub(crate) fn beneath<'p>(mount: &CStr, path: &'p CStr) -> Option<&'p CStr> {
    let rest = path.to_bytes_with_nul().strip_prefix(mount.to_bytes())?;
    // What follows the mount's target is the terminator alone, or a slash and
    // the rest of the path.
    let rest = match rest {
        [0] => rest,
        [b'/', rest @ ..] => rest,
        _ => return None,
    };
    CStr::from_bytes_with_nul(rest).ok()
}

/// The root-relative path an entry `leaf` in the root-relative directory
/// `parent` has, the empty `parent` being the root itself.
pub(super) fn join_target(parent: &CStr, leaf: &CStr) -> CString {
    let mut path = parent.to_bytes().to_vec();
    if !path.is_empty() {
        path.push(b'/');
    }
    path.extend_from_slice(leaf.to_bytes());
    CString::new(path).expect("two C strings joined hold no NUL")
}

/// Splits an absolute sandbox path into its ordinary components.
///
/// The bare root is refused on top of what [`path::absolute_components`]
/// refuses: a mount target names something *inside* the rootfs, and the rootfs
/// itself is what the target would be established over.
pub(super) fn sandbox_path_components(path: &Path) -> Result<Vec<&OsStr>, Error> {
    let invalid = || {
        Error::from(ConfigError::MountTargetInvalid {
            path: path.to_path_buf(),
        })
    };
    let components = path::absolute_components(path).map_err(|_| invalid())?;
    if components.is_empty() {
        return Err(invalid());
    }
    Ok(components)
}

/// A sandbox path as the launch freezes a mount target: root-relative, with no
/// leading slash, its components read through [`sandbox_path_components`].
pub(super) fn sandbox_target(path: &Path) -> Result<CString, Error> {
    rel_cstring(&sandbox_path_components(path)?)
}

/// The absolute path inside the sandbox that a frozen root-relative target
/// names, the way [`sandbox_target`] reads it back: how an error or a record
/// names a target to a reader.
pub(crate) fn sandbox_path(target: &CStr) -> PathBuf {
    Path::new("/").join(OsStr::from_bytes(target.to_bytes()))
}

/// Joins rootfs-relative components with `/` into a `CString`.
pub(super) fn rel_cstring<S: AsRef<OsStr>>(components: &[S]) -> Result<CString, Error> {
    let mut path: Vec<u8> = Vec::new();
    for component in components {
        if !path.is_empty() {
            path.push(b'/');
        }
        path.extend_from_slice(component.as_ref().as_bytes());
    }
    Ok(CString::new(path).map_err(|err| embedded_nul(err.into_vec()))?)
}
