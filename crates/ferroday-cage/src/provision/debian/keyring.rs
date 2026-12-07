//! The trust anchor: the Debian archive keyring as the crate vendors it
//! ([`EMBEDDED_KEYRING`]).

/// The Debian archive keyring shipped with the crate, the binary
/// `debian-archive-keyring`. A caller can substitute their own with
/// [`DebianBuilder::keyring`].
///
/// Visible to the crate because the verification apparatus is tested against it:
/// a real archive keyring exercises the subkey walk and the expiry arithmetic in
/// ways a synthesized certificate cannot.
///
/// [`DebianBuilder::keyring`]: crate::provision::debian::DebianBuilder::keyring
pub(crate) const EMBEDDED_KEYRING: &[u8] = include_bytes!("keyring/debian-archive-keyring.gpg");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::openpgp::Keyring;

    #[test]
    fn the_embedded_keyring_parses() {
        // The vendored keyring must be a valid binary OpenPGP keyring that
        // irongall reads; parsing succeeds only with at least one key whose
        // signatures can be verified.
        Keyring::parse(EMBEDDED_KEYRING).expect("the embedded keyring parses");
    }

    #[test]
    fn unsigned_input_does_not_verify() {
        // A release body with no cleartext signature is refused, not accepted
        // as if unsigned content were trusted.
        let keyring = Keyring::parse(EMBEDDED_KEYRING).unwrap();
        assert!(
            keyring
                .verify(b"Suite: trixie\nComponents: main\n", true)
                .is_err()
        );
    }
}
