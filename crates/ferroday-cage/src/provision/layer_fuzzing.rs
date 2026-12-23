//! The archive layers' readers of input nothing has verified yet, for the fuzz
//! targets alone, and for the crate's test that runs every target over the
//! committed fixtures: each layer's own formats, and the document syntax and
//! HTTP framing the three share. The readers of any archive are
//! [`fuzzing`](super::fuzzing)'s.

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
pub fn stanza_document(text: &[u8]) {
    super::document::exercise(text);
}

/// Reads `bytes` as the responses of an HTTP mirror.
pub fn http_response(bytes: &[u8]) {
    super::http::exercise(bytes);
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

/// A target the fuzz harness runs: its name there, and its reader.
#[cfg(test)]
type Target = (&'static str, fn(&[u8]));

/// Every target here, as this build's features provide them, for the crate's
/// test that runs them all.
#[cfg(test)]
pub(crate) const TARGETS: &[Target] = &[
    ("stanza_document", stanza_document),
    ("http_response", http_response),
    #[cfg(feature = "alpine")]
    ("apk_metadata", apk_metadata),
    #[cfg(feature = "alpine")]
    ("apk_package", apk_package),
    #[cfg(feature = "alpine")]
    ("apk_installed", apk_installed),
    #[cfg(feature = "debian")]
    ("deb", deb),
    #[cfg(feature = "debian")]
    ("debian_indexes", debian_indexes),
    #[cfg(feature = "debian")]
    ("dpkg_status", dpkg_status),
    #[cfg(feature = "gentoo")]
    ("gentoo_dependencies", gentoo_dependencies),
    #[cfg(feature = "gentoo")]
    ("gpkg", gpkg),
    #[cfg(feature = "gentoo")]
    ("gentoo_index", gentoo_index),
];
