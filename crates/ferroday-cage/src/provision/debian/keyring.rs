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
    use irongall::cert;
    use irongall::policy::Window;
    use pgp::composed::{CleartextSignedMessage, Deserializable, SignedPublicKey};

    use super::*;
    use crate::provision::now_epoch;
    use crate::provision::openpgp::Keyring;
    use crate::provision::openpgp::fixture::each_authority;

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

    #[test]
    fn embedded_keys_are_valid_and_unrevoked() {
        // The vendored keyring parses to a non-empty set of certificates, none
        // of them revoked or otherwise granting nothing, and the key-expiry
        // computation reads an expiration for every key that may sign — a bug
        // that misread the self-signatures would surface as a missing expiry
        // here. At least one key is still valid, so the keyring
        // can verify a current release; when that stops holding, the vendored
        // debian-archive-keyring has gone fully stale and must be refreshed.
        // (A single aged-out key is not a failure: expired keys are kept and
        // judged per signature at verify time.) This pins the key-validity
        // computation against the real keyring.
        let keyring = Keyring::parse(EMBEDDED_KEYRING).unwrap();
        // `parse` passes over a certificate irongall cannot read, so this is
        // what says the vendored keyring lost none of them.
        assert!(
            cert::certificates(EMBEDDED_KEYRING).all(|certificate| certificate.is_ok()),
            "irongall reads every vendored certificate",
        );
        let now = now_epoch().and_then(|now| u64::try_from(now).ok());
        let now = now.expect("the clock is after the epoch");
        let (mut held, mut valid_now) = (0, 0);
        each_authority(&keyring, |authority| {
            held += 1;
            assert!(
                authority.lapse().is_ok(),
                "{}: {:?}",
                authority.certificate().primary().fingerprint(),
                authority.lapse(),
            );
            let windows: Vec<Window> = authority
                .signers()
                .filter_map(|(_, standing)| standing.ok())
                .collect();
            for window in &windows {
                window
                    .expires()
                    .expect("each archive key records a key-expiration time");
            }
            if windows.iter().any(|window| window.is_open(now)) {
                valid_now += 1;
            }
        });
        assert!(held > 0, "the keyring holds a certificate");
        assert!(
            valid_now > 0,
            "no embedded archive key is currently valid; refresh the vendored keyring",
        );
    }

    #[test]
    fn a_real_subkey_signed_debian_release_verifies() {
        // A frozen, real Debian `forky` InRelease verifies against the embedded
        // archive keyring. Debian signs it with the archive automatic signing
        // subkeys, not a primary. Freezing it pins the subkey path against
        // genuine archive bytes in a way the synthetic tests cannot.
        //
        // `require_fresh` is cleared because the snapshot's `Valid-Until` has
        // passed: this exercises the signature path, not the freshness gate.
        //
        // The signature is judged at the clock's time, so the fixture stays
        // valid while a subkey that signed it does. Two did, and the later
        // expires on 2035-03-28. From then on, or from when the vendored keyring
        // drops that subkey, this test and the others that verify the fixture
        // fail, and it is refreshed alongside the keyring.
        let inrelease = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/debian-archive/forky-InRelease"),
        )
        .expect("read the vendored forky InRelease fixture");
        let keyring = Keyring::parse(EMBEDDED_KEYRING).unwrap();

        // The fixture is signed only by a subkey: no primary key in the
        // keyring verifies it, so this exercises the subkey candidate set
        // rather than passing through a co-signing primary.
        let (message, _) = CleartextSignedMessage::from_armor(&inrelease[..]).unwrap();
        let certificates = SignedPublicKey::from_bytes_many(EMBEDDED_KEYRING)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            !certificates.iter().any(|cert| message.verify(cert).is_ok()),
            "the fixture must be subkey-signed, or it does not exercise the subkey path",
        );

        let verified = keyring
            .verify(&inrelease, false)
            .expect("a real subkey-signed Debian release must verify");
        assert!(
            verified.body.contains("Codename: forky"),
            "the verified body is the forky release",
        );
        // Both identities are reported, and for a subkey-signed release they
        // differ: the subkey made the signature, and the certificate it belongs
        // to is the archive key a caller would pin.
        for fingerprint in [&verified.certificate, &verified.signing_key] {
            assert_eq!(
                fingerprint.len(),
                40,
                "an uppercase v4 fingerprint: {fingerprint}",
            );
            assert!(
                fingerprint
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase()),
                "uppercase hex, as the OpenPGP tools present one: {fingerprint}",
            );
        }
        assert_ne!(
            verified.certificate, verified.signing_key,
            "the fixture is subkey-signed, so the signing key is not the certificate",
        );
        // The certificate is one the keyring actually holds, which is what
        // makes it the identity worth pinning.
        assert!(
            keyring
                .horizon()
                .iter()
                .any(|held| held.fingerprint == verified.certificate),
            "the reported certificate names a keyring entry: {}",
            verified.certificate,
        );
    }

    #[test]
    fn the_embedded_keyring_exposes_verifiable_signing_subkeys() {
        // Debian's archive automatic signing keys sign with a dedicated signing
        // subkey, so the embedded keyring must expose at least one signing
        // subkey whose binding verifies against its primary. This pins the
        // subkey path against the real archive keys: were binding verification
        // too strict for a genuine Debian key, no candidate would surface here
        // and every real InRelease would fail to verify.
        let keyring = Keyring::parse(EMBEDDED_KEYRING).unwrap();
        let mut signing = 0;
        each_authority(&keyring, |authority| {
            signing += authority
                .signers()
                .skip(1)
                .filter(|(_, standing)| standing.is_ok())
                .count();
        });
        assert!(
            signing > 0,
            "the embedded keyring exposes no verifiable signing subkeys; the subkey \
             verification path would reject every real Debian release",
        );
    }
}
