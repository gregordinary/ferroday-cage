//! The pinned Alpine minirootfs every sandbox test launches against.
//!
//! The tarball is fetched and verified here, and provisioned into a root
//! filesystem by the caller. Provisioning takes the library's tarball
//! provisioner, which is behind its `tarball` feature, and this crate enables no
//! library feature (see the crate documentation). So each suite's `common`
//! module, and a unit test that needs the root, hands in the provisioning as a
//! closure: `|tarball, root| provision::ensure(root, &mut Tarball::new(tarball))`.
//! Every test that launches against the fixture therefore also exercises the
//! extraction path.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::scratch::{cache_dir, scratch_dir};

/// Returns the Alpine minirootfs fixture, provisioned from its tarball by
/// `provision`, or `None` when the host cannot create unprivileged user
/// namespaces and the sandbox tests should skip.
///
/// The skip goes through [`require::userns`](crate::require::userns), so
/// `FERRODAY_CAGE_REQUIRE_USERNS` turns it into a failure.
///
/// `provision` runs at most once per process, the first time any test asks; it
/// is handed the verified tarball and the directory to publish the root at.
#[track_caller]
pub fn fixture_rootfs<T, E: Error + 'static>(
    provision: impl FnOnce(&Path, &Path) -> Result<T, E>,
) -> Option<&'static Path> {
    if !crate::require::userns() {
        return None;
    }
    Some(fixture(provision))
}

/// Fetches the fixture once per process and returns the provisioned root.
///
/// The fixture script downloads and verifies the pinned minirootfs tarball.
/// The fixture is shared by every test in the workspace and must be treated as
/// read-only.
///
/// A launch creates a mount point its root lacks and leaves it there, so this
/// root gains one for each place a test mounts at that the tarball does not
/// ship, `/work` say, and a later run finds it in place. A test whose subject is
/// creating one takes a root of its own from [`scratch_rootfs`].
fn fixture<T, E: Error + 'static>(
    provision: impl FnOnce(&Path, &Path) -> Result<T, E>,
) -> &'static Path {
    static ROOTFS: OnceLock<PathBuf> = OnceLock::new();
    ROOTFS.get_or_init(|| {
        let output = Command::new("sh")
            .arg(fixture_script())
            .arg(cache_dir())
            .output()
            .expect("failed to run the fixture script");
        assert!(
            output.status.success(),
            "the fixture script failed:\n{}",
            String::from_utf8_lossy(&output.stderr),
        );
        let path = String::from_utf8(output.stdout).expect("the fixture path is UTF-8");
        let tarball = PathBuf::from(path.trim());
        let name = tarball
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_suffix(".tar.gz"))
            .expect("the fixture tarball is named *.tar.gz");
        let rootfs = tarball.with_file_name(name);
        if let Err(err) = provision(&tarball, &rootfs) {
            panic!(
                "the fixture rootfs is provisionable: {}",
                ferroday_cage::ErrorChain::new(&err)
            );
        }
        // Provisioning takes a directory already at the path as the root it
        // published, whole. A tool that deletes the files beneath a directory
        // and keeps its directories and links, as a build cache cleaning
        // `target` does, leaves one that passes for it, and every launch into
        // it fails to find its command. `/bin/sh` and the fixture's other tools
        // are links to its one program, so its absence names the cause here.
        let program = rootfs.join("bin/busybox");
        assert!(
            std::fs::symlink_metadata(&program).is_ok_and(|meta| meta.is_file()),
            "the fixture rootfs at {} has lost its files, {} among them; remove the \
             directory, and the next run provisions it again",
            rootfs.display(),
            program.display(),
        );
        rootfs
    })
}

/// The fixture script, which lives with the library crate that pins the
/// tarball's URL and digest.
///
/// Reached from this crate's own manifest directory, which sits beside the
/// library's under `crates/`.
fn fixture_script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the crate sits under crates/")
        .join("ferroday-cage/tests/fixtures/alpine-minirootfs.sh")
}

/// Copies the fixture rootfs into a scratch directory, for tests whose
/// sandboxes write into the rootfs (the shared fixture is read-only). Returns
/// `None` when the sandbox tests should skip.
///
/// `provision` is [`fixture_rootfs`]'s.
#[track_caller]
pub fn scratch_rootfs<T, E: Error + 'static>(
    name: &str,
    provision: impl FnOnce(&Path, &Path) -> Result<T, E>,
) -> Option<PathBuf> {
    let fixture = fixture_rootfs(provision)?;
    let rootfs = scratch_dir(name).join("rootfs");
    copy(fixture, &rootfs);
    Some(rootfs)
}

/// Copies the fixture rootfs `fixture` to `dest`, which must not exist, for a
/// test that keeps the copy in a scratch directory of its own kind.
/// [`scratch_rootfs`] makes one in a plain scratch directory.
pub fn copy(fixture: &Path, dest: &Path) {
    let status = Command::new("cp")
        .arg("-a")
        .arg(fixture)
        .arg(dest)
        .status()
        .expect("failed to run cp");
    assert!(status.success(), "copying the fixture rootfs failed");
}
