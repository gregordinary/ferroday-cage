use std::collections::HashMap;
use std::path::{Path, PathBuf};

use ferroday_cage_testkit::scratch::Scratch;

use super::Alpine;
use super::builder::AlpineBuilder;
use super::keyring::KeySet;
use super::repository::Repository;
use crate::provision::fetch::fixture::Canned;

/// 1320 bytes, and its data segment is an empty tar: the degenerate case a
/// reader that treats an empty third segment as a missing one fails on.
pub(super) const ALPINE_BASE: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/alpine-base-3.23.5-r0.apk");

/// A data segment of directories and regular files, and `arch = x86_64`
/// rather than `noarch`.
pub(super) const ALPINE_KEYS: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/alpine-keys-2.6-r0.apk");

/// Carries a symbolic link, and is large enough that its data segment spans
/// many decoder buffers — the case that catches a reader which hashes the
/// wrong bytes or loses a boundary.
pub(super) const MUSL: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/musl-1.2.5-r23.apk");

/// Four install scripts, a `replaces` with a priority, and a file tree deep
/// enough to exercise every line an installed record can carry.
pub(super) const ALPINE_BASELAYOUT: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/alpine-baselayout-3.7.2-r0.apk");

/// The `installed` records `apk` itself wrote for `alpine-baselayout` and
/// `musl`, lifted from Alpine's own published minirootfs.
///
/// The database writer is measured against these rather than against its
/// own output: they are what the tool this layer has to agree with produced,
/// for two of the packages committed here.
pub(super) const MINIROOTFS_INSTALLED: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/minirootfs-installed");

/// Alpine's `v3.23/main/x86_64` index.
pub(super) const INDEX: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/APKINDEX.tar.gz");

/// postmarketOS's `v26.06/x86_64` index: the same container, a different
/// key, a path one level shallower.
pub(super) const POSTMARKETOS_INDEX: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/pmos-APKINDEX.tar.gz");

/// A published postmarketOS package, signed by a key no trust anchor holds.
///
/// Its index is signed by `build.postmarketos.org` and the package by
/// `pmos@local-6a50011b`, which varies from one postmarketOS package to the
/// next. So it is the case that decides how a package is authenticated.
pub(super) const POSTMARKETOS_BASELAYOUT: &[u8] =
    include_bytes!("../../../tests/fixtures/alpine-archive/pmos-baselayout-62-r0.apk");

/// The name of the key that signs every Alpine x86_64 fixture here.
pub(super) const ALPINE_KEY_NAME: &str = "alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub";

/// A transport serving the two published index fixtures at the paths their
/// repositories publish them under.
pub(super) fn canned() -> Canned {
    Canned::new(HashMap::from([
        (
            "http://mirror.invalid/alpine/v3.23/main/x86_64/APKINDEX.tar.gz".to_string(),
            INDEX.to_vec(),
        ),
        (
            "http://mirror.invalid/pmos/v26.06/x86_64/APKINDEX.tar.gz".to_string(),
            POSTMARKETOS_INDEX.to_vec(),
        ),
    ]))
}

/// The postmarketOS repository, as a caller configures one.
pub(super) fn postmarketos() -> Repository {
    Repository::builder("v26.06")
        .mirror("http://mirror.invalid/pmos")
        .keys(KeySet::postmarketos())
        .build()
        .expect("the repository validates")
}

/// A provisioner over the published Alpine fixture, installing `world`.
pub(super) fn provisioner(world: &[&str]) -> AlpineBuilder {
    Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .include(world.iter().copied())
        .fetcher(canned())
}

/// Lays `index` out at `path` under `root`, as an archive publishes it.
pub(super) fn publish_index(root: &std::path::Path, path: &str, index: &[u8]) {
    let directory = root.join(path);
    std::fs::create_dir_all(&directory).expect("the repository tree is creatable");
    std::fs::write(directory.join("APKINDEX.tar.gz"), index).expect("the index is writable");
}

/// A repository laid out at the paths Alpine publishes, serving the index
/// and each named fixture, and the `file://` URL of its root.
pub(super) fn published(scratch: &Scratch, packages: &[(&str, &[u8])]) -> String {
    let component = scratch.join("v3.23/main/x86_64");
    std::fs::create_dir_all(&component).expect("the repository tree is creatable");
    std::fs::write(component.join("APKINDEX.tar.gz"), INDEX).expect("the index is writable");
    for (name, body) in packages {
        std::fs::write(component.join(name), body).expect("the package is writable");
    }
    crate::provision::file_url(scratch.path()).expect("the path is nameable")
}

/// A base root holding `world`, provisioned offline from `mirror`.
///
/// Extract-only because the committed fixtures are chosen for their
/// container shapes rather than for making a runnable root: there is no
/// `busybox` here to interpret a script. Everything a layered build reads
/// off a base is written either way, which is the point of registration
/// being a file format.
pub(super) fn provisioned_base(mirror: &str, at: &Path, world: &[&str]) -> PathBuf {
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(mirror)
        .include(world.iter().copied())
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    crate::provision::ensure(at, &mut alpine).expect("the base is provisioned");
    at.to_path_buf()
}
