//! The trust anchor: Gentoo's service-key bundle as the crate vendors it
//! ([`EMBEDDED_KEYRING`]), the release certificates of it whose signatures the
//! layer accepts ([`RELEASE_CERTIFICATES`]), and what one of them can still be
//! trusted to do ([`CertificateHorizon`](super::CertificateHorizon)).

/// The Gentoo service keyring shipped with the crate, mirroring what Gentoo
/// publishes at `qa-reports.gentoo.org/output/service-keys.gpg`.
///
/// Vendored rather than fetched, and that is a security property rather than a
/// saved round trip: a trust anchor fetched over the same channel as the
/// artifact it authenticates authenticates nothing, because whoever can serve a
/// forged stage3 can serve the key that signs it.
///
/// Mirrored mechanically, certificates this layer never meets included, so a
/// drift check can compare it byte for byte with what Gentoo publishes. What
/// the layer trusts of it is [`RELEASE_CERTIFICATES`], and that is Gentoo's
/// own rule rather than a selection made here.
pub(super) const EMBEDDED_KEYRING: &[u8] = include_bytes!("keyring/service-keys.gpg");

/// The certificates of [`EMBEDDED_KEYRING`] whose signatures vouch for what
/// this layer reads, by primary fingerprint: Gentoo's release certificates.
///
/// Gentoo's own tooling trusts these for the documents this layer reads, and
/// no others: they are what `sec-keys/openpgp-keys-gentoo-release` installs as
/// `gentoo-release.asc`. `getuto` sets portage up to verify a binary package
/// against them, and the handbook verifies a stage3 against them. Gentoo's
/// release media signatures page lists the same four as what its releases are
/// signed with. The service-key bundle holds others besides, which sign
/// security advisories and infrastructure, and a signature by one of those on
/// a stage3 or a package is one Gentoo's own tools refuse, so this layer
/// refuses it too.
///
/// The pointer, a digest document and a binary package's `Manifest` are all
/// signed today by a subkey of the first. The second and third sign the ebuild
/// repository's snapshots and its mirrors, and the fourth is the 2004 DSA
/// release key, which can sign nothing this crate accepts.
pub(super) const RELEASE_CERTIFICATES: [&str; 4] = [
    // Gentoo Linux Release Engineering (Automated Weekly Release Key)
    "13EBBDBEDE7A12775DFDB1BABB572E0E2D182910",
    // Gentoo ebuild repository signing key (Automated Signing Key)
    "DCD05B71EAB94199527F44ACDB6B8C1F96D8BF6D",
    // Gentoo repository mirrors (automated git signing key)
    "EF9538C9E8E64311A52CDEDFA13D0EF1914E7A72",
    // Gentoo Linux Release Engineering (Gentoo Linux Release Signing Key)
    "D99EAC7379A850BCE47DA5F29E6438C817072058",
];
