//! The trust anchor: Gentoo's service-key bundle as the crate vendors it
//! ([`EMBEDDED_KEYRING`]), the release certificates of it whose signatures the
//! layer accepts ([`RELEASE_CERTIFICATES`]), and what one of them can still be
//! trusted to do ([`CertificateHorizon`]).

use super::super::openpgp::Expiry;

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

/// What one certificate this layer trusts can still be trusted to do, and
/// until when.
///
/// The vendored keyring is a trust anchor with a shelf life, and nothing makes
/// its certificates lapse together. Reporting per certificate rather than as a
/// single earliest expiry is what keeps a keyring whose signing key is good for
/// years from reading as nearly expired because a certificate it never meets
/// is.
///
/// There is no sound reduction of the list to one date. Every certificate
/// reported is an equally trusted anchor and this layer accepts a signature
/// from any of them, so which one the archive signs with is not recorded here,
/// and an earliest-expiry number is pulled down by whichever short-dated
/// certificate the set happens to hold. A caller wanting the date its own
/// provisioning rests on reads it from the certificate that verified a document
/// it fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CertificateHorizon {
    /// The primary key's fingerprint, uppercase hex and undelimited, as the
    /// OpenPGP tools present one.
    pub fingerprint: String,
    /// The certificate's primary user id, as it spells itself, or `None` where
    /// it carries none that is UTF-8, or none this crate can verify the
    /// certificate's own key certified. `None` too where the certificate
    /// grants nothing, as a revoked one does: its [`expires`](Self::expires)
    /// is then [`Expiry::Unknown`].
    pub user_id: Option<String>,
    /// When the certificate's authority lapses: at an epoch, or
    /// [`Expiry::Never`] where nothing bounds it.
    ///
    /// Where the certificate can sign, this is the last moment at which a
    /// signature from it would still be accepted — which is not simply the
    /// primary's own expiry, since a subkey's binding may lapse first and a
    /// certificate whose primary may not sign is worth only what its subkeys
    /// are. Where it cannot sign, this is when the certificate itself lapses,
    /// whether or not that ever mattered: the primary's expiry, or a
    /// self-signature's own where that comes first.
    ///
    /// A certificate that cannot sign reports [`Expiry::Unknown`] where no date
    /// of it can be established, because this crate cannot verify the
    /// self-signatures that state one. Gentoo's 2004 DSA-1024 release key is
    /// such a certificate, and reports no user id either.
    pub expires: Expiry,
    /// Whether any key under the certificate could make a signature this crate
    /// would accept.
    ///
    /// `false` for a certificate that is trusted but can vouch for nothing: its
    /// primary rests on an algorithm this crate refuses and it delegates to no
    /// signing subkey that does. Gentoo's release certificates include one
    /// such, a DSA-1024 release key from 2004. It is harmless — nothing
    /// rests on a key until it produces a signature that passes the gates — but
    /// its expiry says nothing about how long the keyring remains usable.
    ///
    /// This is a property of the key material and not a statement about what
    /// the archive signs with. Every certificate here is an equally trusted
    /// anchor, and this layer accepts a signature from any of them, so a `true`
    /// says the certificate *could* produce an accepted signature rather than
    /// that anything currently rests on it. A caller wanting the date its own
    /// provisioning depends on takes it from the certificate that verified a
    /// document it actually read, not by reducing this list.
    pub signs: bool,
}
