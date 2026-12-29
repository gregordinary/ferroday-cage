//! Mount targets as the launch freezes them: root-relative, with no leading
//! slash, read from an absolute sandbox path and named back as one, and
//! [`covers`], whether a path is at or under a target.

use crate::mechanism::frozen_path;
pub(crate) use crate::mechanism::postfork::cover::{beneath, covers};

use std::ffi::{CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::command::embedded_nul;
use crate::error::{ConfigError, Error};
use crate::path;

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
    Path::new("/").join(frozen_path(target))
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
