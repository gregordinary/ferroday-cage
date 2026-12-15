//! The provisioners' readers of input nothing has verified yet, for the fuzz
//! targets alone, and for the crate's test that runs every target over the
//! committed fixtures.

/// Reads `text` as a Gentoo runtime dependency class.
#[cfg(feature = "gentoo")]
pub fn gentoo_dependencies(text: &[u8]) {
    super::gentoo::exercise_dependencies(text);
}

/// Reads `bytes` as a Gentoo binary package container.
#[cfg(feature = "gentoo")]
pub fn gpkg(bytes: &[u8]) {
    super::gentoo::exercise_container(bytes);
}

/// Reads `text` as a field-and-stanza document.
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub fn stanza_document(text: &[u8]) {
    super::document::exercise(text);
}

/// Reads `bytes` as the responses of an HTTP mirror.
#[cfg(any(feature = "debian", feature = "alpine", feature = "gentoo"))]
pub fn http_response(bytes: &[u8]) {
    super::http::exercise(bytes);
}

/// Decodes `bytes` as a compressed stream.
#[cfg(feature = "tarball")]
pub fn decompress(bytes: &[u8]) {
    super::compress::exercise(bytes);
}

/// Extracts `bytes` as a tar archive, compressed or not, into a directory of
/// its own, and holds it to writing nothing beside that directory. An archive
/// that decodes to more than a few megabytes is not extracted.
///
/// The archive is read at the level a caller's own tarball is, and a member
/// whose mode and access list disagree is laid down rather than refused, which
/// are the readings that let the most through.
#[cfg(feature = "tarball")]
pub fn tar_extraction(bytes: &[u8]) {
    use super::{ListDisagreement, ProvisionRequest, Provisioner as _, Tarball};

    const BOUND: u64 = 4 << 20;
    const BESIDE: &[u8] = b"not the archive's";
    let Ok(archive) = super::compress::inflate(bytes, BOUND) else {
        return;
    };
    let name = format!("ferroday-cage-fuzz-{}", crate::host::unique_hex());
    let dir = std::env::temp_dir().join(name);
    let (root, beside) = (dir.join("root"), dir.join("beside"));
    std::fs::create_dir(&dir).expect("a directory for the extraction");
    std::fs::create_dir(&root).expect("a root for the extraction");
    std::fs::write(&beside, BESIDE).expect("a file beside the root");

    let _ = Tarball::from_reader(std::io::Cursor::new(archive))
        .list_disagreement(ListDisagreement::ListWins)
        .provision(&ProvisionRequest::new(&root));

    let held = std::fs::read_dir(&dir).expect("the directory is readable");
    assert_eq!(held.count(), 2, "the extraction wrote beside its root");
    assert_eq!(
        std::fs::read(&beside).expect("the file beside the root is readable"),
        BESIDE,
        "the extraction wrote outside its root"
    );
    let _ = super::remove_tree(&dir, &crate::IdentityMap::Single, None);
}

/// Reads `text` as a base root's dpkg status database.
#[cfg(feature = "debian")]
pub fn dpkg_status(text: &[u8]) {
    super::debian::exercise_status(text);
}

/// Reads `bytes` as a root's installed-package database, as apk keeps one.
#[cfg(feature = "alpine")]
pub fn apk_installed(bytes: &[u8]) {
    super::alpine::exercise_installed(bytes);
}

/// Reads `text` as a Gentoo binhost's `Packages` index.
#[cfg(feature = "gentoo")]
pub fn gentoo_index(text: &[u8]) {
    super::gentoo::exercise_index(text);
}

/// Reads `text` as a Debian `Release`, signed in the clear or not, its dates
/// included, and as a `Packages` index.
#[cfg(feature = "debian")]
pub fn debian_indexes(text: &[u8]) {
    super::debian::exercise_indexes(text);
}

/// Reads `bytes` as a `.deb`.
#[cfg(feature = "debian")]
pub fn deb(bytes: &[u8]) {
    super::debian::exercise_deb(bytes);
}

/// Reads `bytes` as an `APKINDEX` and a `.PKGINFO`.
#[cfg(feature = "alpine")]
pub fn apk_metadata(bytes: &[u8]) {
    super::alpine::exercise_metadata(bytes);
}

/// Reads `bytes` as an `.apk`.
#[cfg(feature = "alpine")]
pub fn apk_package(bytes: &[u8]) {
    super::alpine::exercise_package(bytes);
}
