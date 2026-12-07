use std::collections::HashMap;

use pgp::composed::SignedSecretKey;
use pgp::types::KeyDetails as _;

use super::*;
use crate::ErrorChain;
use crate::provision::digest::Algorithm;
use crate::provision::fetch::fixture::{Canned, Unreachable};
use crate::provision::openpgp::fixture;
use crate::scratch::Scratch;

/// A planned package weighing `size`, otherwise minimal.
fn weighing(size: u64) -> PlannedPackage {
    let stanza = format!(
        "BUILD_ID: 1\nCPV: sys-libs/zlib-1.3.1\n\
             MD5: d41d8cd98f00b204e9800998ecf8427e\n\
             PATH: sys-libs/zlib/zlib-1.3.1-1.gpkg.tar\nSIZE: {size}\n"
    );
    let index = index::Index::parse(&format!("TIMESTAMP: 1\n\n{stanza}"));
    Plan::project("amd64", "amd64", None, index.records())
        .packages
        .pop()
        .expect("the fixture publishes one build")
}

#[test]
fn a_planned_total_saturates_rather_than_overflowing() {
    // `SIZE` is a mirror's own number, read as a u64 and bounded by nothing
    // else. Two packages at the largest one overflow the sum, which panics
    // a debug build over a figure that only ever reaches a progress event.
    assert_eq!(planned_bytes(&[weighing(2), weighing(3)]), 5);
    assert_eq!(
        planned_bytes(&[weighing(u64::MAX), weighing(u64::MAX)]),
        u64::MAX,
    );
    assert_eq!(planned_bytes(&[]), 0);
}

/// The architecture every test below reads.
const ARCH: &str = "amd64";

/// The build the fixture pointer names.
const BUILD: &str = "20260810T204554Z";

/// A one-file tar archive, as the layer will extract it.
fn tarball_bytes() -> Vec<u8> {
    tarball_marking(b"a provisioned root\n")
}

/// A one-file tar archive whose `etc/marker` holds `body`.
fn tarball_marking(body: &[u8]) -> Vec<u8> {
    ferroday_cage_testkit::tar::Tar::new()
        .dir("etc/", 0o755)
        .file("etc/marker", 0o644, body)
        .finish()
}

/// The digest the fixture digest document records for the tarball.
fn tarball_sha512() -> String {
    Algorithm::Sha512.hex_of(&tarball_bytes())
}

/// A pointer body naming two variants of one build, stamped `published`.
fn pointer_body(published: Option<i64>) -> String {
    let stamp = match published {
        Some(epoch) => format!("# ts={epoch}\n"),
        None => String::new(),
    };
    format!(
        "# Latest as of some time\n{stamp}\
             {BUILD}/stage3-amd64-openrc-{BUILD}.tar.xz 495865168\n\
             {BUILD}/stage3-amd64-openrc-splitusr-{BUILD}.tar.xz 494479304\n",
    )
}

/// A digest document for a variant's tarball, recording the sidecar's
/// SHA-512 first so a reader keying on the algorithm alone takes the wrong
/// one.
fn digests_body(variant: &str) -> String {
    format!(
        "# SHA512 HASH\n{sidecar}  stage3-{variant}-{BUILD}.tar.xz.CONTENTS.gz\n\
             # SHA512 HASH\n{tarball}  stage3-{variant}-{BUILD}.tar.xz\n\
             # BLAKE2B HASH\n{blake}  stage3-{variant}-{BUILD}.tar.xz\n",
        sidecar = "b".repeat(128),
        tarball = tarball_sha512(),
        blake = "c".repeat(128),
    )
}

/// The archive as the fixtures publish it, signed by `key`.
fn archive(key: &SignedSecretKey, published: Option<i64>) -> Canned {
    let at = |suffix: &str| format!("{DEFAULT_MIRROR}/releases/{ARCH}/autobuilds/{suffix}");
    let mut served = HashMap::from([(
        at("latest-stage3.txt"),
        fixture::clearsign(key, &pointer_body(published)).into_bytes(),
    )]);
    for variant in ["amd64-openrc", "amd64-openrc-splitusr"] {
        served.insert(
            at(&format!("{BUILD}/stage3-{variant}-{BUILD}.tar.xz.DIGESTS")),
            fixture::clearsign(key, &digests_body(variant)).into_bytes(),
        );
        served.insert(
            at(&format!("{BUILD}/stage3-{variant}-{BUILD}.tar.xz")),
            tarball_bytes(),
        );
    }
    Canned::new(served)
}

/// A provisioner trusting `key` alone and reading `fetcher`.
///
/// Built as the value rather than through the builder, because what the
/// tests need is a keyring holding a key generated in the test, and the
/// public surface deliberately offers no way to replace the vendored one.
fn provisioner(key: &SignedSecretKey, fetcher: Box<dyn Fetch>) -> Gentoo {
    Gentoo {
        architecture: ARCH.to_string(),
        variant: Some("amd64-openrc".to_string()),
        binhost: None,
        install: Vec::new(),
        prefer_use: Vec::new(),
        plan: None,
        base_layer: None,
        build_id: None,
        stage3: None,
        max_pointer_age: Some(DEFAULT_MAX_POINTER_AGE),
        mirrors: vec![DEFAULT_MIRROR.to_string()],
        cache_dir: None,
        keyring: fixture::keyring(key),
        fetcher,
    }
}

/// A provisioner over a freshly stamped archive signed by a fresh key.
fn current() -> (SignedSecretKey, Gentoo) {
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
    (key, gentoo)
}

/// The provisioner every test below reads the keyring through.
fn gentoo() -> Gentoo {
    Gentoo::builder("amd64")
        .build()
        .expect("amd64 is an ordinary architecture and the keyring is vendored")
}

#[test]
fn the_vendored_keyring_parses_whole() {
    // `Keyring::parse` passes over a certificate irongall cannot read, so
    // the count is what asserts every certificate Gentoo publishes is one
    // irongall reads. It is also the shape of the published set: a refresh
    // that changes it is a change worth seeing in a diff.
    assert_eq!(bundle().horizon().len(), 11);
}

/// The vendored keyring whole, before the layer keeps its release
/// certificates.
fn bundle() -> Keyring {
    Keyring::parse(EMBEDDED_KEYRING).expect("the vendored keyring parses")
}

#[test]
fn only_the_release_certificates_vouch_for_what_the_layer_reads() {
    // Every release certificate is in the bundle, and they are what a
    // provisioner trusts: no other is reported, and none other verifies.
    let mut trusted: Vec<String> = gentoo()
        .keyring_horizon()
        .into_iter()
        .map(|held| held.fingerprint)
        .collect();
    trusted.sort();
    let mut release = RELEASE_CERTIFICATES.map(str::to_string).to_vec();
    release.sort();
    assert_eq!(trusted, release);

    // The one certificate besides them that could sign is GLSAMaker's,
    // whose subkey signs security advisories. A refresh of the bundle that
    // adds another fails here, which is the moment to ask whether Gentoo's
    // release package installs it.
    let others: Vec<String> = bundle()
        .horizon()
        .into_iter()
        .filter(|held| held.signs && !RELEASE_CERTIFICATES.contains(&held.fingerprint.as_str()))
        .map(|held| held.fingerprint)
        .collect();
    assert_eq!(others, ["BA9A03F6BE9C0CA405C17BFE079BA8929AF1275A"]);

    // A certificate left out vouches for nothing, as one never held does.
    let release = fixture::signing_key("releng <releng@test.invalid>");
    let advisories = fixture::signing_key("advisories <glsa@test.invalid>");
    let keyring = fixture::keyring_of([release.to_public_key(), advisories.to_public_key()]);
    let kept = keyring
        .verify(fixture::clearsign(&release, "kept\n").as_bytes(), true)
        .expect("the kept certificate verifies")
        .certificate;
    let keyring = keyring.retaining(|fingerprint| fingerprint == kept);
    keyring
        .verify(fixture::clearsign(&release, "kept\n").as_bytes(), true)
        .expect("the kept certificate still verifies");
    assert!(
        keyring
            .verify(
                fixture::clearsign(&advisories, "left out\n").as_bytes(),
                true
            )
            .is_err(),
        "a certificate left out verified",
    );
}

#[test]
fn the_horizon_names_each_certificate_and_its_expiry() {
    // The releng certificate is the one this layer actually meets: it signs
    // the pointer and the digest documents, through a signing subkey. Both
    // it and that subkey run to 2028-07-01.
    let horizon = gentoo().keyring_horizon();
    let releng = horizon
        .iter()
        .find(|held| held.fingerprint == "13EBBDBEDE7A12775DFDB1BABB572E0E2D182910")
        .expect("the Automated Weekly Release Key is in the vendored keyring");
    assert_eq!(releng.expires, Expiry::At(1_846_022_400), "2028-07-01");
    assert!(releng.signs);
    assert_eq!(
        releng.user_id.as_deref(),
        Some("Gentoo Linux Release Engineering (Automated Weekly Release Key) <releng@gentoo.org>"),
    );

    // Every certificate a date can be read from is bounded: Gentoo
    // publishes no perpetual key, and one appearing would be worth noticing
    // rather than passing over. The one a date cannot be read from is the
    // 2004 DSA release key, whose self-signatures this crate cannot verify,
    // so neither its expiry nor its user id is established.
    assert!(
        horizon.iter().all(|held| held.expires != Expiry::Never),
        "Gentoo publishes no perpetual key",
    );
    let unread: Vec<&CertificateHorizon> = horizon
        .iter()
        .filter(|held| held.expires == Expiry::Unknown)
        .collect();
    assert_eq!(
        unread.len(),
        1,
        "every other Gentoo certificate carries an expiry"
    );
    assert_eq!(
        unread[0].fingerprint,
        "D99EAC7379A850BCE47DA5F29E6438C817072058"
    );
    assert_eq!(
        (unread[0].user_id.as_deref(), unread[0].signs),
        (None, false)
    );
}

#[test]
fn a_certificate_that_can_vouch_for_nothing_says_so() {
    // Seven of the bundle's eleven certificates can sign nothing. The 2004
    // release signing key is DSA-1024, which the public-key floor refuses.
    // The other six are certify-only primaries with no signing subkey: the
    // authority keys, and the two infrastructure keys whose only subkeys
    // encrypt. Each of the six reports an expiry like every other
    // certificate's, so without this flag it is indistinguishable from a
    // working anchor. Of the release certificates the layer trusts, the
    // DSA key is the one.
    let trusted: Vec<String> = gentoo()
        .keyring_horizon()
        .into_iter()
        .filter(|held| !held.signs)
        .map(|held| held.fingerprint)
        .collect();
    assert_eq!(trusted, ["D99EAC7379A850BCE47DA5F29E6438C817072058"]);
    let horizon = bundle().horizon();
    let unusable: Vec<&str> = horizon
        .iter()
        .filter(|held| !held.signs)
        .map(|held| held.fingerprint.as_str())
        .collect();
    assert_eq!(
        unusable,
        [
            "D99EAC7379A850BCE47DA5F29E6438C817072058", // Release Signing Key, DSA
            "ABD00913019D6354BA1D9A132839FE0D796198B1", // Authority Key L1
            "2C13823B8237310FA213034930D132FF0FF50EEB", // Authority Key L2, Developers
            "18F703D702B1B9591373148C55D3238EC050396E", // Authority Key L2, Services
            "ABA5E4E7F4E407ABE9CA7EC7422C9066E21F705A", // Authority Key L2, Infrastructure
            "A4C2DA3DB804FE238938F9A3F8F17B35278B92DD", // Infra petrel
            "404024B21B2B39E9868A6E77AD990531CBE7DB75", // Infra finch
        ],
    );
}

#[test]
fn the_certificates_do_not_share_one_expiry() {
    // The finding the per-certificate report exists for, read over the
    // whole bundle. Two certificates lapse about twenty months before the
    // rest, and the archive signs with neither, so a single earliest-expiry
    // number over a set holding them would report it as nearly stale while
    // the key that matters is good for years. The release certificates
    // share one date today, and nothing makes them keep doing so.
    let horizon = bundle().horizon();
    let mut dates: Vec<i64> = horizon
        .iter()
        .filter_map(|held| held.expires.epoch())
        .collect();
    dates.sort_unstable();
    dates.dedup();
    assert_eq!(
        dates,
        [
            1_795_718_963, // 2026-11-26, Gentoo Infra (finch)
            1_795_719_147, // 2026-11-26, Gentoo Infra (petrel)
            1_814_427_500, // 2027-07-01, GLSAMaker
            1_846_022_400, // 2028-07-01, the remaining seven
        ],
    );
}

#[test]
fn a_user_id_comes_from_a_certification_the_key_actually_made() {
    // A certificate reports one user id, always the same one, and it is one
    // the certificate itself certified -- an unverified packet must not be
    // able to relabel a key in a report a caller reads. Gentoo's ebuild
    // repository key carries two user ids, flags neither primary, and last
    // certified both in the same second, so it is the case where a rule that
    // did not decide the tie would report differently between runs.
    let ebuild = |horizon: Vec<CertificateHorizon>| {
        horizon
            .into_iter()
            .find(|held| held.fingerprint == "DCD05B71EAB94199527F44ACDB6B8C1F96D8BF6D")
            .expect("the ebuild repository signing key is in the vendored keyring")
            .user_id
    };
    let reported = ebuild(gentoo().keyring_horizon());
    assert!(
        [
            "Gentoo ebuild repository signing key (Automated Signing Key) \
                 <infrastructure@gentoo.org>",
            "Gentoo Portage Snapshot Signing Key (Automated Signing Key)",
        ]
        .contains(&reported.as_deref().expect("a UTF-8 user id")),
        "an unexpected user id: {reported:?}",
    );
    assert_eq!(reported, ebuild(gentoo().keyring_horizon()));
}

#[test]
fn an_architecture_a_url_cannot_carry_is_refused_before_anything_is_fetched() {
    // The architecture becomes a directory in every URL the layer fetches,
    // so a traversal in it is refused at the boundary rather than resolved
    // against the archive root.
    for architecture in ["../etc", "/etc", "amd64/x32", "", "amd 64"] {
        let err = Gentoo::builder(architecture)
            .build()
            .expect_err("the architecture is refused");
        assert!(
            matches!(err, GentooError::Config { .. }),
            "{architecture:?}: {err}",
        );
    }
    Gentoo::builder("arm64")
        .build()
        .expect("an ordinary architecture is accepted");
}

#[test]
fn a_resolution_reads_the_digest_the_document_records_for_the_tarball() {
    // The whole read half, end to end over signed documents: the pointer
    // names the build, the digest document beside it names the SHA-512, and
    // the certificate that vouched for the second is reported so a caller
    // knows what the chain rests on.
    let (key, mut gentoo) = current();
    let stage3 = gentoo.resolve().expect("the archive resolves");
    assert_eq!(stage3.variant(), "amd64-openrc");
    assert_eq!(stage3.build_id(), BUILD);
    assert_eq!(
        stage3.path(),
        format!("{BUILD}/stage3-amd64-openrc-{BUILD}.tar.xz"),
    );
    // The size comes from the enumeration, so it is the exact length the
    // archive published rather than a ceiling.
    assert_eq!(stage3.size(), 495_865_168);
    // The sidecar's digest sits first in the document, so a reader keying
    // on the algorithm alone would have taken it.
    assert_eq!(stage3.sha512().algorithm(), Algorithm::Sha512);
    assert_eq!(stage3.sha512().hex(), tarball_sha512());
    assert_eq!(
        stage3.certificate(),
        format!("{:X}", key.to_public_key().fingerprint()),
        "the certificate that vouched for the digests",
    );
}

#[test]
fn the_enumeration_is_what_the_architecture_publishes() {
    let (_key, mut gentoo) = current();
    let variants = gentoo.variants().expect("the pointer verifies");
    assert_eq!(
        variants.names().collect::<Vec<_>>(),
        ["amd64-openrc", "amd64-openrc-splitusr"],
    );
    assert!(variants.contains("amd64-openrc-splitusr"));
    assert!(!variants.contains("amd64"), "no prefix match");
    assert_eq!(variants.build_id("amd64-openrc"), Some(BUILD));
    assert_eq!(variants.size("amd64-openrc"), Some(495_865_168));
    assert!(variants.published().is_some());
}

#[test]
fn a_variant_the_architecture_does_not_publish_is_refused_with_the_ones_it_does() {
    // Refused against the signed list before anything is fetched, rather
    // than as a 404 on a URL composed from a name Gentoo never published.
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
    gentoo.variant = Some("amd64-hardened-openrc".to_string());
    let err = gentoo.resolve().expect_err("the variant is not published");
    let message = err.to_string();
    assert!(matches!(err, GentooError::Config { .. }), "{message}");
    assert!(message.contains("amd64-hardened-openrc"), "{message}");
    assert!(message.contains("amd64-openrc-splitusr"), "{message}");
}

#[test]
fn a_pointer_older_than_the_bound_is_refused() {
    // The rollback the bound exists to close: the document is correctly
    // signed by a key the keyring holds, the digests match, and every other
    // check passes. Only its own regeneration timestamp says it stopped
    // being current.
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let ancient = now - 400 * 24 * 60 * 60;
    let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(ancient))));
    let err = gentoo.resolve().expect_err("the pointer is stale");
    assert!(
        matches!(err, GentooError::Stale { published: Some(at), .. } if at == ancient),
        "{err}",
    );

    // Clearing the bound is what a deliberately archived mirror needs, and
    // it is the only thing that accepts the same document.
    let mut archived = provisioner(&key, Box::new(archive(&key, Some(ancient))));
    archived.max_pointer_age = None;
    archived.resolve().expect("an archived mirror is accepted");
}

#[test]
fn a_pointer_stating_no_timestamp_is_refused_rather_than_waved_through() {
    // Absence is not permission: the timestamp is the only bound the layer
    // has, so reading a missing line as "no limit" would let whoever serves
    // the document disable the check by deleting it.
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let mut gentoo = provisioner(&key, Box::new(archive(&key, None)));
    let err = gentoo.resolve().expect_err("an undated pointer is refused");
    assert!(
        matches!(
            err,
            GentooError::Stale {
                published: None,
                age: None,
                ..
            },
        ),
        "{err}",
    );

    // A caller who has cleared the bound has said they do not care, and an
    // undated document is then no worse than an old one.
    let mut archived = provisioner(&key, Box::new(archive(&key, None)));
    archived.max_pointer_age = None;
    archived.resolve().expect("the bound is cleared");
}

#[test]
fn a_pointer_whose_age_the_clock_cannot_judge_is_refused() {
    // A clock before the epoch answers no time at all, and a bound on an age
    // that cannot be measured would admit a pointer of any age.
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
    let pointer = gentoo
        .read_pointer(&mut Silent)
        .expect("the pointer verifies");
    gentoo
        .check_fresh(&pointer, Some(now))
        .expect("the pointer is current");
    let err = gentoo
        .check_fresh(&pointer, None)
        .expect_err("an age that cannot be judged is refused");
    assert!(
        matches!(err, GentooError::Stale { published: Some(at), age: None, .. } if at == now),
        "{err}",
    );
    assert!(err.to_string().contains("clock"), "{err}");

    gentoo.max_pointer_age = None;
    gentoo
        .check_fresh(&pointer, None)
        .expect("the bound is cleared");
}

#[test]
fn a_document_signed_by_a_key_outside_the_keyring_is_refused() {
    // The keyring is the whole trust anchor, so a perfectly formed archive
    // signed by anyone else verifies nothing -- and the refusal is a
    // signature failure rather than a document one, since the bytes never
    // became a document at all.
    let trusted = fixture::signing_key("releng <releng@test.invalid>");
    let forger = fixture::signing_key("forger <forger@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let mut gentoo = provisioner(&trusted, Box::new(archive(&forger, Some(now))));
    let err = gentoo
        .resolve()
        .expect_err("a foreign signature verifies nothing");
    assert!(matches!(err, GentooError::Signature { .. }), "{err}");
}

#[test]
fn an_unsigned_pointer_is_refused() {
    // Gentoo publishes no unsigned path and this layer offers none: a body
    // with no cleartext signature is not a document, however plausible its
    // contents.
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let at = |suffix: &str| format!("{DEFAULT_MIRROR}/releases/{ARCH}/autobuilds/{suffix}");
    let bare = Canned::new(HashMap::from([(
        at("latest-stage3.txt"),
        pointer_body(Some(now)).into_bytes(),
    )]));
    let mut gentoo = provisioner(&key, Box::new(bare));
    let err = gentoo
        .resolve()
        .expect_err("an unsigned pointer is refused");
    assert!(matches!(err, GentooError::Signature { .. }), "{err}");
}

#[test]
fn a_pinned_build_id_skips_the_enumeration_and_is_checked_on_its_way_to_a_url() {
    // A pin is the caller saying which build they want, so the pointer --
    // which only ever names the current one -- is not consulted. That makes
    // the build id a caller's string with nothing between it and a request
    // line, which is why it passes the coordinate check.
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let mut pinned = provisioner(&key, Box::new(archive(&key, Some(0))));
    pinned.build_id = Some(BUILD.to_string());
    let stage3 = pinned
        .resolve()
        .expect("a pin resolves without reading the pointer");
    assert_eq!(stage3.build_id(), BUILD);
    assert_eq!(stage3.sha512().hex(), tarball_sha512());
    // Nothing declared a size, so the fetch falls back to the fixed ceiling.
    assert_eq!(stage3.size(), MAX_STAGE3_BYTES);

    for hostile in ["../../etc", "/etc", "a/b", "", "a b"] {
        let err = Gentoo::builder(ARCH)
            .build_id(hostile)
            .build()
            .expect_err("the build id is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{hostile:?}");
    }
}

#[test]
fn a_pinned_build_resolves_from_the_digest_document_a_provision_kept() {
    // The archive keeps a build for about five weeks. A provision keeps the
    // build's digest document beside its tarball, so a pin resolves from
    // the cache once the archive has dropped the build.
    let scratch = Scratch::for_test("gentoo", "kept-digests");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let cache = scratch.join("cache");
    let mut first = provisioner(&key, Box::new(archive(&key, Some(0))));
    first.build_id = Some(BUILD.to_string());
    first.cache_dir = Some(cache.clone());
    crate::provision::ensure(scratch.join("first"), &mut first).expect("the pin provisions");
    let kept = cache.join(format!("stage3-amd64-openrc-{BUILD}.tar.xz.DIGESTS"));
    assert!(
        kept.is_file(),
        "the digest document is kept beside the tarball"
    );

    // The archive no longer has the build, and the pin still provisions.
    let mut later = provisioner(&key, Box::new(Unreachable::default()));
    later.build_id = Some(BUILD.to_string());
    later.cache_dir = Some(cache.clone());
    assert_eq!(
        later
            .resolve()
            .expect("the pin resolves from the cache")
            .sha512()
            .hex(),
        tarball_sha512(),
    );
    crate::provision::ensure(scratch.join("later"), &mut later)
        .expect("the pin provisions from the cache");
    assert_eq!(
        std::fs::read_to_string(scratch.join("later/etc/marker")).expect("extracted"),
        "a provisioned root\n",
    );

    // The copy is verified at every use, as a fetched document is. One
    // that no longer verifies resolves nothing, and its refusal is what
    // the caller is told rather than the archive's 404.
    let mut forged = std::fs::read_to_string(&kept).expect("the copy reads");
    forged = forged.replace(&tarball_sha512(), &"d".repeat(128));
    std::fs::write(&kept, forged).expect("the copy is altered");
    let mut refused = provisioner(&key, Box::new(Unreachable::default()));
    refused.build_id = Some(BUILD.to_string());
    refused.cache_dir = Some(cache.clone());
    let err = refused
        .resolve()
        .expect_err("a copy that does not verify resolves nothing");
    assert!(matches!(err, GentooError::Signature { .. }), "{err:?}");
    assert!(err.to_string().contains(".DIGESTS"), "{err}");

    // Where the archive still serves the document, it replaces the copy.
    let mut current = provisioner(&key, Box::new(archive(&key, Some(0))));
    current.build_id = Some(BUILD.to_string());
    current.cache_dir = Some(cache.clone());
    crate::provision::ensure(scratch.join("current"), &mut current)
        .expect("the archive's document replaces the copy");
    assert!(
        std::fs::read_to_string(&kept)
            .expect("the copy reads")
            .contains(&tarball_sha512()),
    );
}

#[test]
fn a_resolution_already_in_hand_is_not_performed_again() {
    // What lets a caller provision several roots from one answer. The
    // transport refuses everything, so a resolve that reached it would fail.
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let (_, mut resolved) = current();
    let stage3 = resolved.resolve().expect("the archive resolves");
    let mut carried = provisioner(&key, Box::new(Unreachable::default()));
    carried.stage3 = Some(stage3.clone());
    assert_eq!(carried.resolve().expect("the answer is carried"), stage3);
}

#[test]
fn a_stage3_carried_into_a_builder_for_other_coordinates_is_refused_at_build() {
    // A carried resolution names the build it acts on, and the tarball is
    // fetched from under the builder's architecture by its path. A builder
    // for another architecture would fetch from a tree that does not hold
    // it, or take another architecture's tarball from a shared cache.
    let (_, mut resolved) = current();
    let stage3 = resolved.resolve().expect("the archive resolves");
    Gentoo::builder(ARCH)
        .stage3(stage3.clone())
        .build()
        .expect("a builder naming nothing else agrees");
    Gentoo::builder(ARCH)
        .variant(stage3.variant())
        .build_id(stage3.build_id())
        .stage3(stage3.clone())
        .build()
        .expect("a builder naming what it was resolved for agrees");
    for (builder, what) in [
        (Gentoo::builder("arm64"), "the architecture \"amd64\""),
        (
            Gentoo::builder(ARCH).variant("amd64-systemd"),
            "the variant \"amd64-openrc\"",
        ),
        (
            Gentoo::builder(ARCH).build_id("20990101T000000Z"),
            "the build id",
        ),
    ] {
        let err = builder
            .stage3(stage3.clone())
            .build()
            .expect_err("the builder contradicts the stage3");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(
            err.to_string().contains(&format!("resolved for {what}")),
            "{err}"
        );
    }
}

#[test]
fn a_mirror_that_cannot_serve_is_walked_past_and_one_that_serves_a_forgery_is_not() {
    // The distinction the shared failover predicate draws. An unreachable
    // mirror is a reason to ask the next; one that answered with something
    // that does not verify is not, since what it served was answered for by
    // the URL that was asked for.
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let mut walked = provisioner(&key, Box::new(archive(&key, Some(now))));
    walked.mirrors = vec![
        "http://unreachable.invalid".to_string(),
        DEFAULT_MIRROR.to_string(),
    ];
    walked
        .resolve()
        .expect("the walk advances past a mirror that served nothing");

    // Every mirror unreachable reports the transport failure rather than a
    // signature one, so a caller can tell an outage from an attack.
    let mut lost = provisioner(&key, Box::new(Unreachable::default()));
    assert!(matches!(
        lost.resolve().expect_err("no mirror answered"),
        GentooError::Fetch(_),
    ));
}

#[test]
fn the_primary_leads_the_walk_whichever_order_the_two_methods_are_called_in() {
    // The two are separate settings composed at build time, as they are on
    // the other two builders, so a caller who names a backstop before the
    // mirror it backs still has both.
    let walked = |gentoo: Gentoo| gentoo.mirrors;
    let built = |builder: GentooBuilder| walked(builder.build().expect("the builder is sound"));

    assert_eq!(
        built(
            Gentoo::builder(ARCH)
                .mirror_fallback("http://b.invalid")
                .mirror("http://a.invalid"),
        ),
        ["http://a.invalid", "http://b.invalid"],
    );
    assert_eq!(
        built(
            Gentoo::builder(ARCH)
                .mirror("http://a.invalid")
                .mirror_fallback("http://b.invalid"),
        ),
        ["http://a.invalid", "http://b.invalid"],
    );

    // A backstop alone backs the default mirror rather than replacing it,
    // and repeating the primary takes the last value.
    assert_eq!(
        built(Gentoo::builder(ARCH).mirror_fallback("http://b.invalid")),
        [DEFAULT_MIRROR, "http://b.invalid"],
    );
    assert_eq!(
        built(
            Gentoo::builder(ARCH)
                .mirror("http://a.invalid")
                .mirror("http://c.invalid"),
        ),
        ["http://c.invalid"],
    );
    assert_eq!(built(Gentoo::builder(ARCH)), [DEFAULT_MIRROR]);
}

#[test]
fn a_resolution_without_a_variant_says_what_to_name() {
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
    gentoo.variant = None;
    let err = gentoo.resolve().expect_err("no variant was named");
    assert!(err.to_string().contains("Gentoo::variants"), "{err}");
}

/// The binhost sub-architecture every index test below reads.
const BINHOST: &str = "x86-64";

/// A two-record index document, enough to be a package set.
fn index_body() -> String {
    format!(
        "TIMESTAMP: 1787145736\nCHOST: x86_64-pc-linux-gnu\nPACKAGES: 1\n\n\
             BUILD_ID: 1\nCPV: sys-libs/zlib-1.3.1-r1\n\
             MD5: 3a61f698748c7323c87081584f383b3c\n\
             PATH: sys-libs/zlib/zlib-1.3.1-r1-1.gpkg.tar\nSIZE: 204800\n\
             SLOT: 0/1\nUSE: amd64 minizip\nREPO: gentoo\n\n\
             BUILD_ID: 1\nCPV: dev-vcs/git-2.54.0\n\
             MD5: 6a539af72c5577fdce267834d3dfd2f1\n\
             PATH: dev-vcs/git/git-2.54.0-1.gpkg.tar\nSIZE: 8192000\n\
             RDEPEND: >={arch}/zlib-1.3\nUSE: amd64 curl\nREPO: gentoo\n",
        arch = "sys-libs",
    )
}

/// `body` as a gzip member, which is how the archive publishes the index.
fn gzipped(body: &str) -> Vec<u8> {
    ferroday_cage_testkit::compress::gzip(body.as_bytes())
}

/// The mirror-relative URL of `name` in the binhost this test reads.
fn binhost_url(name: &str) -> String {
    format!(
        "{DEFAULT_MIRROR}/{}/{name}",
        index::directory(ARCH, BINHOST),
    )
}

/// A provisioner reading a binhost served by `fetcher`.
fn binhost_provisioner(fetcher: Box<dyn Fetch>) -> Gentoo {
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let mut gentoo = provisioner(&key, fetcher);
    gentoo.binhost = Some(BINHOST.to_string());
    gentoo
}

#[test]
fn the_index_is_read_from_the_compressed_copy_where_one_is_served() {
    // A tenth of the bytes for identical content, and the decoder is
    // selected by magic rather than by the name -- so the plain copy being
    // present too changes nothing about which is read.
    let served = HashMap::from([
        (binhost_url("Packages.gz"), gzipped(&index_body())),
        (binhost_url("Packages"), index_body().into_bytes()),
    ]);
    let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
    let catalogue = gentoo.packages().expect("the index is served");
    assert_eq!(catalogue.len(), 2);
    assert_eq!(catalogue.builds(), 2);
    assert!(catalogue.contains("dev-vcs/git"));
    assert_eq!(
        catalogue.versions("sys-libs/zlib").collect::<Vec<_>>(),
        ["1.3.1-r1"],
    );
    assert_eq!(catalogue.generated(), Some(1_787_145_736));
    assert_eq!(catalogue.chost(), Some("x86_64-pc-linux-gnu"));
}

#[test]
fn a_mirror_serving_only_the_plain_copy_is_read_from_it() {
    let served = HashMap::from([(binhost_url("Packages"), index_body().into_bytes())]);
    let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
    assert_eq!(gentoo.packages().expect("the plain copy answers").len(), 2);
}

#[test]
fn an_index_cut_short_is_refused_against_its_own_count() {
    // A truncated plain-text index parses perfectly and resolves against a
    // silently smaller archive, and its own PACKAGES field is the only
    // thing that would notice. Not a security property -- a mirror
    // composing the stanzas composes the count too -- but the shape a
    // half-written mirror actually has.
    let body = index_body();
    let short = body
        .split_once("BUILD_ID: 1\nCPV: dev-vcs/git")
        .expect("the fixture holds two records")
        .0
        .replace("PACKAGES: 1", "PACKAGES: 2");
    let served = HashMap::from([(binhost_url("Packages.gz"), gzipped(&short))]);
    let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
    let err = gentoo.packages().expect_err("a short index is refused");
    assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
    assert!(err.to_string().contains("holds 2 packages"), "{err}");

    // An index that holds more than it declares is not short, so it is not
    // this check's business. The fixture is one: its preamble says one
    // package and it carries two, which is the shape the live archive has
    // whenever a record is added between the count being written and the
    // stanzas being emitted.
    let served = HashMap::from([(binhost_url("Packages.gz"), gzipped(&body))]);
    let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
    assert_eq!(gentoo.packages().expect("a long index reads").len(), 2);
}

#[test]
fn an_index_past_the_ceiling_is_refused_rather_than_cut_at_it() {
    // Cut at the ceiling, an index parses perfectly as a smaller archive,
    // and this one states no count of its own to notice with: the count is
    // optional, and the mirror's to write. Both forms are held to it, the
    // compressed one after it inflates.
    let body = index_body().replace("PACKAGES: 1\n", "");
    let ceiling = body.len() as u64;
    for served in [body.as_bytes().to_vec(), gzipped(&body)] {
        let url = binhost_url("Packages");
        let read = read_index_body(&url, served.clone(), ceiling)
            .expect("an index of exactly the ceiling reads");
        assert_eq!(read.records().len(), 2);
        let err = read_index_body(&url, served, ceiling - 1)
            .expect_err("an index past the ceiling is refused");
        assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
        assert!(err.to_string().contains("holds more than"), "{err}");
    }
}

#[test]
fn an_index_in_a_compression_the_archive_never_publishes_is_refused_unread() {
    // gzip and plain text are what the archive serves this document as. A
    // body in another format is refused on its magic, before its decoder
    // runs, so the decoders the index never needs are never handed one a
    // mirror composed.
    let xz = [&[0xFD, b'7', b'z', b'X', b'Z', 0x00][..], b"not a stream"].concat();
    let zstd = [&[0x28, 0xB5, 0x2F, 0xFD][..], b"not a frame"].concat();
    let skippable = [&[0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0][..], b"x"].concat();
    for (body, codec) in [(xz, "xz"), (zstd, "zstd"), (skippable, "zstd")] {
        let err = read_index_body(&binhost_url("Packages.gz"), body, MAX_INDEX_BYTES)
            .expect_err("the compression is refused");
        assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
        assert!(
            err.to_string()
                .contains(&format!("is compressed with {codec}")),
            "{err}",
        );
    }
}

#[test]
fn an_index_naming_nothing_this_layer_can_act_on_is_refused() {
    // A preamble and nothing else is a document that arrived and is not an
    // index. It is refused as one rather than reported as an empty archive,
    // which a caller would read as "this binhost publishes nothing".
    let served = HashMap::from([(
        binhost_url("Packages.gz"),
        gzipped("TIMESTAMP: 1787145736\n"),
    )]);
    let mut gentoo = binhost_provisioner(Box::new(Canned::new(served)));
    let err = gentoo.packages().expect_err("an empty index is refused");
    assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
    // The refusal names the mirror that answered, which is the whole point
    // of carrying the URL through the walk.
    assert!(err.to_string().contains(DEFAULT_MIRROR), "{err}");
}

#[test]
fn a_binhost_that_was_never_named_is_a_configuration_failure() {
    // Not a fetch failure: there is no URL to have failed. The refusal says
    // what to call and gives a sub-architecture to call it with, since
    // nothing signed enumerates them.
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let mut gentoo = provisioner(&key, Box::new(Canned::new(HashMap::new())));
    let err = gentoo.packages().expect_err("no binhost was named");
    assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
    assert!(err.to_string().contains("binhost"), "{err}");
}

#[test]
fn a_plan_resolved_for_other_coordinates_is_refused_before_anything_is_fetched() {
    // The install wave composes the *builder's* architecture with the
    // *plan's* binhost, so a mismatch that reached the wave would fetch
    // `releases/<builder>/binpackages/23.0/<plan>/...` and 404 against a
    // mirror that was spelled correctly -- and where the two publish a tree
    // of the same name it would not fail at all. The refusal says which
    // pair disagrees, which is what a 404 cannot.
    let plan = Plan::parse_document(
        "Format: ferroday-cage-gentoo-plan 2\nArchitecture: arm64\nBinhost: arm64\n",
    )
    .expect("a fixture plan");

    let err = Gentoo::builder("amd64")
        .plan(plan.clone())
        .build()
        .expect_err("a plan for another architecture is refused");
    assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
    assert!(err.to_string().contains("arm64"), "{err}");

    // The same for a binhost the builder named and the plan does not agree
    // with; a builder that names none takes the plan's, which is what it
    // resolved against.
    let err = Gentoo::builder("arm64")
        .binhost("x86-64")
        .plan(plan.clone())
        .build()
        .expect_err("a plan for another binhost is refused");
    assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
    assert!(err.to_string().contains("binhost"), "{err}");

    Gentoo::builder("arm64")
        .plan(plan.clone())
        .build()
        .expect("a plan whose architecture is the builder's builds");
    Gentoo::builder("arm64")
        .binhost("arm64")
        .plan(plan)
        .build()
        .expect("a plan that agrees with the builder on both builds");
}

#[test]
fn a_plan_beside_a_setting_that_shapes_a_resolution_is_refused() {
    // A plan is a resolution that already happened, so an install list or
    // a preference beside one describes a resolution that will not happen.
    // Letting the plan win in silence would drop what the caller asked for.
    let plan = Plan::parse_document(
        "Format: ferroday-cage-gentoo-plan 2\nArchitecture: amd64\nBinhost: x86-64\n",
    )
    .expect("a fixture plan");

    let err = Gentoo::builder(ARCH)
        .install(["dev-vcs/git"])
        .plan(plan.clone())
        .build()
        .expect_err("an install list beside a plan is refused");
    assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
    assert!(err.to_string().contains("install()"), "{err}");

    let err = Gentoo::builder(ARCH)
        .prefer_use(["keyring"])
        .plan(plan.clone())
        .build()
        .expect_err("a preference beside a plan is refused");
    assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
    assert!(err.to_string().contains("prefer_use()"), "{err}");

    // An empty list shapes nothing, so it contradicts nothing.
    Gentoo::builder(ARCH)
        .install(Vec::<String>::new())
        .prefer_use(Vec::<String>::new())
        .plan(plan)
        .build()
        .expect("empty settings beside a plan build");
}

#[test]
fn a_mirror_that_serves_no_index_at_all_reports_the_fetch_failure() {
    let mut gentoo = binhost_provisioner(Box::new(Canned::new(HashMap::new())));
    let err = gentoo.packages().expect_err("nothing is served");
    assert!(matches!(err, GentooError::Fetch(_)), "{err:?}");
}

#[test]
fn a_bootstrap_publishes_the_verified_tarball_into_a_root() {
    // The whole write half, driven exactly as every other provisioner is:
    // `ensure` supplies the staging directory and publishes it atomically,
    // and this layer fills it.
    let scratch = Scratch::for_test("gentoo", "bootstrap");
    let (_key, mut gentoo) = current();
    gentoo.cache_dir = Some(scratch.join("cache"));
    let root = scratch.join("root");
    assert_eq!(
        crate::provision::ensure(&root, &mut gentoo).expect("the root is provisioned"),
        crate::provision::Provisioned::Created,
    );
    assert_eq!(
        std::fs::read_to_string(root.join("etc/marker")).expect("the archive was extracted"),
        "a provisioned root\n",
    );
    // The download stays in the caller's cache, which is what it is for.
    assert!(
        scratch
            .join("cache")
            .join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"))
            .is_file(),
    );
}

#[test]
fn a_bootstrap_resolves_first_when_the_caller_did_not() {
    // A caller who only wants a root never has to resolve, so `provision`
    // does it as its first step -- and reports what it chose, so a consumer
    // sees the exact build `ensure` installed without a second pass.
    let scratch = Scratch::for_test("gentoo", "bootstrap-resolves");
    let (_key, mut gentoo) = current();
    gentoo.cache_dir = Some(scratch.join("cache"));
    assert!(gentoo.stage3.is_none(), "nothing was resolved beforehand");

    let mut seen: Vec<String> = Vec::new();
    let mut sink = |event: GentooEvent<'_>| {
        seen.push(match event {
            GentooEvent::Fetching { .. } => "fetching".to_string(),
            GentooEvent::Resolved { stage3 } => format!("resolved {}", stage3.build_id()),
            GentooEvent::Verifying { .. } => "verifying".to_string(),
            GentooEvent::Extracting { .. } => "extracting".to_string(),
            // The install wave's own events, which a bootstrap with no
            // install list never reaches.
            other => format!("unexpected {other:?}"),
        });
    };
    crate::provision::Provision::new(scratch.join("root"))
        .run(&mut gentoo.observe(&mut sink))
        .expect("the root is provisioned");
    assert_eq!(
        seen.iter()
            .filter(|step| *step != "fetching")
            .collect::<Vec<_>>(),
        [
            &format!("resolved {BUILD}"),
            &"verifying".to_string(),
            &"extracting".to_string(),
        ],
    );
    // Three fetches: the pointer, the digest document, and the tarball.
    assert_eq!(seen.iter().filter(|step| *step == "fetching").count(), 3);
}

#[test]
fn a_run_cancelled_at_a_step_boundary_never_reaches_the_download() {
    // The resolution is two small documents; the download is most of a
    // gigabyte. A caller who cancelled while watching what was resolved
    // must not be committed to fetching it by having asked.
    struct StopOnResolve {
        resolved: bool,
    }

    impl GentooObserver for StopOnResolve {
        fn progress(&mut self, event: GentooEvent<'_>) {
            if let GentooEvent::Resolved { .. } = event {
                self.resolved = true;
            }
        }

        fn cancelled(&mut self) -> bool {
            self.resolved
        }
    }

    let scratch = Scratch::for_test("gentoo", "cancel-boundary");
    let (_key, mut gentoo) = current();
    let cache = scratch.join("cache");
    gentoo.cache_dir = Some(cache.clone());
    let root = scratch.join("root");

    let mut stop = StopOnResolve { resolved: false };
    let err = crate::provision::Provision::new(&root)
        .run(&mut gentoo.observe(&mut stop))
        .expect_err("the observer asked it to stop");
    assert!(
        matches!(err, crate::provision::ProvisionError::Cancelled),
        "{err}",
    );
    assert!(stop.resolved, "the Gentoo events reached the bound sink");
    assert!(!root.exists(), "no root is published");
    assert!(
        !cache
            .join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"))
            .exists(),
        "nothing was downloaded",
    );
}

#[test]
fn a_run_cancelled_while_the_tarball_arrives_stops_part_way_through_it() {
    // The step this layer has and the others do not: one file with no
    // package boundary inside it, so the cancellation check has to reach
    // into the write. The observer counts how often it was asked once the
    // tarball started arriving, which is what tells a boundary-only check
    // from one the body itself consults.
    struct StopMidBody {
        fetches: usize,
        asked: usize,
    }

    impl GentooObserver for StopMidBody {
        fn progress(&mut self, event: GentooEvent<'_>) {
            if let GentooEvent::Fetching { .. } = event {
                self.fetches += 1;
            }
        }

        fn cancelled(&mut self) -> bool {
            // The pointer and the digest document are fetched first, so the
            // third fetch is the tarball's.
            if self.fetches < 3 {
                return false;
            }
            self.asked += 1;
            self.asked > 2
        }
    }

    let scratch = Scratch::for_test("gentoo", "cancel-download");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let mut served = archive(&key, Some(now));
    // Small enough that the fixture tarball takes several writes, as a real
    // body takes thousands.
    served.chunk = 512;
    let mut gentoo = provisioner(&key, Box::new(served));
    let cache = scratch.join("cache");
    gentoo.cache_dir = Some(cache.clone());
    let root = scratch.join("root");

    let mut stop = StopMidBody {
        fetches: 0,
        asked: 0,
    };
    let err = crate::provision::Provision::new(&root)
        .run(&mut gentoo.observe(&mut stop))
        .expect_err("the observer asked it to stop");
    assert!(
        matches!(err, crate::provision::ProvisionError::Cancelled),
        "{err}",
    );
    assert!(
        stop.asked > 2,
        "the body itself consulted the check, {} times",
        stop.asked,
    );
    assert!(!root.exists(), "no root is published");
    // Neither the staging file nor a published tarball survives: a partial
    // body is not the archive's file, and a later run downloading it again
    // is cheaper than one extracting a truncated one. The digest document
    // arrived whole and verified, so it is kept.
    let mut held: Vec<String> = std::fs::read_dir(&cache)
        .expect("the cache directory was created")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    held.sort();
    assert_eq!(
        held,
        [format!("stage3-amd64-openrc-{BUILD}.tar.xz.DIGESTS")],
        "no partial download is left behind",
    );
}

#[test]
fn a_tarball_that_is_not_what_the_document_vouched_for_is_never_extracted() {
    // The bytes are verified before the extractor sees them, so an archive
    // that is not the one the signed document named leaves no half-written
    // root behind -- and the cached file goes, so the next run downloads
    // afresh rather than meeting the same refusal out of its own cache.
    let scratch = Scratch::for_test("gentoo", "wrong-bytes");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let mut served = archive(&key, Some(now));
    let tarball_url = format!(
        "{DEFAULT_MIRROR}/releases/{ARCH}/autobuilds/{BUILD}/stage3-amd64-openrc-{BUILD}.tar.xz",
    );
    served.served.insert(
        tarball_url,
        b"not the archive that was vouched for".to_vec(),
    );

    let mut gentoo = provisioner(&key, Box::new(served));
    let cache = scratch.join("cache");
    gentoo.cache_dir = Some(cache.clone());
    let root = scratch.join("root");
    let err = crate::provision::ensure(&root, &mut gentoo).expect_err("the digest does not match");
    let reported = ErrorChain::new(&err).to_string();
    assert!(
        reported.contains("does not have the SHA-512 digest"),
        "{reported}"
    );
    assert!(!root.exists(), "no root is published");
    assert!(
        !cache
            .join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"))
            .exists(),
        "the tarball that did not verify is not left in the cache",
    );
}

#[test]
fn a_cached_tarball_that_does_not_verify_is_downloaded_again() {
    // A cache is bytes on a disk this crate does not own, so a file already
    // sitting at the cache path goes through the same check a fresh download
    // does. One that fails it is not the archive's file, so the run fetches
    // the archive's own rather than failing over a stale entry.
    let scratch = Scratch::for_test("gentoo", "cache-hit");
    let (_key, mut gentoo) = current();
    let cache = scratch.join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    let planted = cache.join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"));
    cache::seed(&planted, b"planted in the cache by something else");
    gentoo.cache_dir = Some(cache);

    let mut seen: Vec<&str> = Vec::new();
    let mut sink = |event: GentooEvent<'_>| {
        seen.push(match event {
            GentooEvent::Fetching { .. } => "fetching",
            GentooEvent::Resolved { .. } => "resolved",
            GentooEvent::Verifying { .. } => "verifying",
            GentooEvent::Extracting { .. } => "extracting",
            _ => "other",
        });
    };
    crate::provision::Provision::new(scratch.join("root"))
        .run(&mut gentoo.observe(&mut sink))
        .expect("the planted file is replaced from the archive");
    assert_eq!(
        std::fs::read_to_string(scratch.join("root/etc/marker")).expect("the root holds it"),
        "a provisioned root\n",
    );
    assert_eq!(
        std::fs::read(&planted).expect("the cache holds the archive's file"),
        tarball_bytes(),
    );
    // The pointer and the digest document, the planted entry refused, the
    // tarball fetched, and the fetched one verified before it is extracted.
    assert_eq!(
        seen,
        [
            "fetching",
            "fetching",
            "resolved",
            "verifying",
            "fetching",
            "verifying",
            "extracting"
        ],
    );
}

#[test]
fn a_cache_that_cannot_be_created_is_a_host_failure() {
    // A cache directory is no format's, so failing to create one is the
    // shared host failure whichever layer's cache it is.
    let scratch = Scratch::for_test("gentoo", "cache-uncreatable");
    let (_key, mut gentoo) = current();
    let occupied = scratch.join("occupied");
    std::fs::write(&occupied, b"a file, not a directory").unwrap();
    gentoo.cache_dir = Some(occupied.join("cache"));
    let err = crate::provision::ensure(scratch.join("root"), &mut gentoo)
        .expect_err("a cache under a file cannot be created");
    assert!(
        matches!(
            &err,
            ProvisionError::Io {
                op: "creating the package cache",
                ..
            }
        ),
        "{err:?}",
    );
}

#[test]
fn the_tarball_extracted_is_the_one_whose_digest_was_taken() {
    // Two runs may share a cache, and a run publishes its download by
    // renaming it over the name. Here that rename lands between the digest
    // pass and the extraction, carrying bytes nothing verified; the
    // extraction reads the descriptor the digest pass read, so the root
    // holds the archive the signed document named.
    let scratch = Scratch::for_test("gentoo", "verified-descriptor");
    let (_key, mut gentoo) = current();
    let cache = scratch.join("cache");
    gentoo.cache_dir = Some(cache.clone());
    let tarball = cache.join(format!("stage3-amd64-openrc-{BUILD}.tar.xz"));
    let substitute = scratch.join("substitute.tar");
    std::fs::write(&substitute, tarball_marking(b"bytes nothing verified\n")).unwrap();

    let mut sink = |event: GentooEvent<'_>| {
        if let GentooEvent::Extracting { .. } = event {
            std::fs::rename(&substitute, &tarball).expect("the other run publishes");
        }
    };
    crate::provision::Provision::new(scratch.join("root"))
        .run(&mut gentoo.observe(&mut sink))
        .expect("the root is provisioned");
    assert!(!substitute.exists(), "the substitution happened");
    assert_eq!(
        std::fs::read_to_string(scratch.join("root/etc/marker")).expect("the root holds it"),
        "a provisioned root\n",
    );
}

/// The architecture's binhost directory a fixture plan for `binhost` reads.
fn package_url(binhost: &str) -> String {
    format!(
        "{DEFAULT_MIRROR}/{}/sys-libs/zlib/zlib-1.3.2-1.gpkg.tar",
        index::directory(ARCH, binhost),
    )
}

/// A plan installing the fixture container `container` from `binhost`.
fn plan_from(binhost: &str, container: &[u8]) -> Plan {
    let mut plan = Plan::parse_document(&format!(
        "Format: ferroday-cage-gentoo-plan 2\nArchitecture: {ARCH}\nBinhost: {binhost}\n",
    ))
    .expect("a fixture plan");
    let mut package = gpkg::fixture::planned(gpkg::fixture::CPV, 1);
    package.path = "sys-libs/zlib/zlib-1.3.2-1.gpkg.tar".to_string();
    package.size = 1_048_576;
    package.md5 = digest::md5::hex_of(container);
    plan.packages.push(package);
    plan
}

/// The bytes of the fixture container `built`, signed by `key`.
fn container(key: &SignedSecretKey, built: gpkg::fixture::Built) -> Vec<u8> {
    let scratch = Scratch::for_test("gentoo", "container");
    let path = scratch.join("package.gpkg.tar");
    built.write(&path, key);
    std::fs::read(&path).expect("the container is written")
}

/// A provisioner trusting `key` that installs the fixture plan for
/// `binhost` into a root, from an archive serving `served` there.
fn installing(key: &SignedSecretKey, binhost: &str, served: Vec<u8>, cache: &Path) -> Gentoo {
    let plan = plan_from(binhost, &served);
    let archive = Canned::new(HashMap::from([(package_url(binhost), served)]));
    let mut gentoo = provisioner(key, Box::new(archive));
    gentoo.plan = Some(plan);
    gentoo.cache_dir = Some(cache.to_path_buf());
    gentoo
}

/// A root holding what the fixture package requires of one, as a stage3
/// holds it, and nothing else.
fn supplied_root(scratch: &Scratch, name: &str) -> PathBuf {
    let root = scratch.join(name);
    std::fs::create_dir_all(&root).expect("the root is created");
    supply(&root);
    root
}

/// Registers in `root` what the fixture package's `RDEPEND` asks for:
/// glibc, and xz-utils for its any-of group. Neither states a target, so
/// a root holding only these states none.
fn supply(root: &Path) {
    registered(root, "sys-libs", "glibc-2.43", "2.2", &[]);
    registered(root, "app-arch", "xz-utils-5.8.1", "0", &[]);
}

/// Names the role this test binary plays when it runs itself as the child
/// process of [`a_wave_larger_than_the_open_file_limit_installs`], and the
/// directory the child works in.
const NOFILE_LIMITED: &str = "FERRODAY_CAGE_TEST_GENTOO_NOFILE";

/// The soft open-file limit the child process runs under: past what one batch
/// of downloads holds, and below the closure.
const NOFILE_LIMIT: u64 = 128;

/// How many packages the child's closure holds, each cached in a directory of
/// its own: well past [`NOFILE_LIMIT`], so a descriptor held per package fails
/// it.
const NOFILE_CLOSURE: usize = 160;

/// A wave of more packages than the process may hold files open installs, from
/// a cold cache and from a warm one.
///
/// The limit is process-wide, so the test runs this test binary as a child
/// process under it, which plays [`wave_past_the_limit_installs`].
#[test]
fn a_wave_larger_than_the_open_file_limit_installs() {
    if let Some(dir) = std::env::var_os(NOFILE_LIMITED) {
        let limit = rustix::process::Rlimit {
            current: Some(NOFILE_LIMIT),
            maximum: rustix::process::getrlimit(rustix::process::Resource::Nofile).maximum,
        };
        rustix::process::setrlimit(rustix::process::Resource::Nofile, limit)
            .expect("the open-file limit lowers");
        wave_past_the_limit_installs(Path::new(&dir));
        std::fs::write(Path::new(&dir).join("done"), b"").expect("the marker is written");
        return;
    }

    let dir = Scratch::for_test("gentoo", "nofile");
    let child = ferroday_cage_testkit::process::run_bounded(
        ferroday_cage_testkit::process::rerun(
            "provision::gentoo::tests::a_wave_larger_than_the_open_file_limit_installs",
        )
        .env(NOFILE_LIMITED, dir.path()),
        std::time::Duration::from_secs(120),
    );
    assert!(
        child.status.success(),
        "the child process failed: {}\n{}{}",
        child.status,
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr),
    );
    // A child that matched no test would succeed having asserted nothing.
    assert!(dir.join("done").is_file(), "the child ran the test");
}

/// The child's half of the open-file test, in a cache and two roots under
/// `dir`.
fn wave_past_the_limit_installs(dir: &Path) {
    let scratch = Scratch::for_test("gentoo", "nofile-containers");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let mut plan = Plan::parse_document(&format!(
        "Format: ferroday-cage-gentoo-plan 2\nArchitecture: {ARCH}\nBinhost: {BINHOST}\n",
    ))
    .expect("a fixture plan");
    let mut served = HashMap::new();
    for at in 0..NOFILE_CLOSURE {
        let name = format!("closure{at:04}");
        let written = scratch.join("package.gpkg.tar");
        gpkg::fixture::Built {
            prefix: format!("{name}-1-1"),
            metadata: gpkg::fixture::metadata_named("app-misc", &format!("{name}-1"), "1"),
            ..gpkg::fixture::Built::ordinary()
        }
        .write(&written, &key);
        let mut planned = gpkg::fixture::planned_for(&format!("app-misc/{name}-1"), 1, &written);
        planned.path = format!("app-misc/{name}/{name}-1-1.gpkg.tar");
        planned.size = 1_048_576;
        served.insert(
            format!(
                "{DEFAULT_MIRROR}/{}/{}",
                index::directory(ARCH, BINHOST),
                planned.path,
            ),
            std::fs::read(&written).expect("the container is written"),
        );
        plan.packages.push(planned);
    }

    let cache = dir.join("cache");
    for (root, served) in [("cold", served), ("warm", HashMap::new())] {
        let mut gentoo = provisioner(&key, Box::new(Canned::new(served)));
        gentoo.plan = Some(plan.clone());
        gentoo.cache_dir = Some(cache.clone());
        let root = dir.join(root);
        std::fs::create_dir_all(&root).expect("the root is created");
        supply(&root);
        gentoo
            .install_wave(&root, None, &mut Silent)
            .unwrap_or_else(|err| panic!("the wave installs: {}", ErrorChain::new(&err)));
        for at in [0, NOFILE_CLOSURE - 1] {
            let entry = root.join(format!("{DB_DIR}/app-misc/closure{at:04}-1"));
            assert!(entry.is_dir(), "{}", entry.display());
        }
    }
}

#[test]
fn two_binhosts_sharing_a_cache_never_serve_each_others_builds() {
    // Both binhosts publish `sys-libs/zlib-1.3.2` build 1 under one
    // relative path, and both containers pass every check under either
    // name: one key signs every Manifest, and the identity inside says
    // nothing about the binhost. The second build here ships a named pipe
    // the first does not, which is what tells the two apart in a root.
    let scratch = Scratch::for_test("gentoo", "binhost-cache");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let cache = scratch.join("cache");
    let ordinary = container(&key, gpkg::fixture::Built::ordinary());
    let other = container(
        &key,
        gpkg::fixture::Built {
            fifo: true,
            ..gpkg::fixture::Built::ordinary()
        },
    );

    let first = supplied_root(&scratch, "x86-64");
    installing(&key, "x86-64", ordinary, &cache)
        .install_wave(&first, None, &mut Silent)
        .expect("the first binhost's build installs");
    let second = supplied_root(&scratch, "x86-64-v3");
    installing(&key, "x86-64-v3", other, &cache)
        .install_wave(&second, None, &mut Silent)
        .expect("the second binhost's build installs");

    assert!(!first.join("usr/lib/zlib.pipe").exists());
    assert!(
        second.join("usr/lib/zlib.pipe").exists(),
        "the second root holds its own binhost's build",
    );
    for binhost in ["x86-64", "x86-64-v3"] {
        assert!(
            cache
                .join(index::directory(ARCH, binhost))
                .join("sys-libs/zlib/zlib-1.3.2-1.gpkg.tar")
                .is_file(),
            "the cache holds {binhost}'s build under its own directory",
        );
    }
}

/// A root under `scratch` whose database holds one package, built for
/// `chost`.
fn root_built_for(scratch: &Scratch, name: &str, chost: &str) -> PathBuf {
    let root = supplied_root(scratch, name);
    let entry = root.join(DB_DIR).join("sys-apps/baselayout-2.17");
    std::fs::create_dir_all(&entry).expect("the entry is created");
    std::fs::write(entry.join("SLOT"), "0\n").expect("written");
    std::fs::write(entry.join("CHOST"), format!("{chost}\n")).expect("written");
    root
}

#[test]
fn a_package_built_for_another_target_than_the_root_is_never_merged() {
    // One key signs every architecture's containers, so a mirror answering
    // with another architecture's genuine build passes every signature
    // check. The root's own database says what it runs.
    let scratch = Scratch::for_test("gentoo", "foreign-target");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let built = container(&key, gpkg::fixture::Built::ordinary());
    let cache = scratch.join("cache");

    let arm = root_built_for(&scratch, "arm", "aarch64-unknown-linux-gnu");
    let mut gentoo = installing(&key, BINHOST, built.clone(), &cache);
    let err = gentoo
        .install_wave(&arm, None, &mut Silent)
        .expect_err("a build for another target is refused");
    assert!(
        ErrorChain::new(&err)
            .to_string()
            .contains("not one this root can run"),
        "{err}",
    );
    assert!(
        !arm.join("usr/lib/libz.so.1.3.2").exists(),
        "nothing merged"
    );
    // Refused as it arrived, so the cache never held it either.
    let plan = gentoo
        .plan
        .clone()
        .expect("the provisioner installs a plan");
    assert!(!cache_entry(&cache, &index::directory(ARCH, BINHOST), &plan.packages[0]).exists());

    let amd = root_built_for(&scratch, "amd", gpkg::fixture::CHOST);
    installing(&key, BINHOST, built, &cache)
        .install_wave(&amd, None, &mut Silent)
        .expect("a build for the root's own target merges");
    assert_eq!(
        std::fs::read_to_string(amd.join(DB_DIR).join("sys-libs/zlib-1.3.2/CHOST"))
            .expect("the entry records the target"),
        format!("{}\n", gpkg::fixture::CHOST),
    );
}

#[test]
fn a_root_that_states_no_target_takes_the_first_packages() {
    // The first package's target is the root's once it is read, and every
    // package after it is held to that. A replayed plan reads them all
    // before merging any, so a plan naming two targets merges nothing.
    let scratch = Scratch::for_test("gentoo", "first-target");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let first = container(&key, gpkg::fixture::Built::ordinary());
    let second = container(
        &key,
        gpkg::fixture::Built {
            metadata: gpkg::fixture::metadata_with(&[("CHOST", Some("aarch64-unknown-linux-gnu"))]),
            ..gpkg::fixture::Built::ordinary()
        },
    );
    let mut plan = plan_from(BINHOST, &first);
    let mut other = plan.packages[0].clone();
    other.path = "sys-libs/zlib/zlib-1.3.2-1.arm.gpkg.tar".to_string();
    other.md5 = digest::md5::hex_of(&second);
    plan.packages.push(other);
    let served = HashMap::from([
        (binhost_url(&plan.packages[0].path), first),
        (binhost_url(&plan.packages[1].path), second),
    ]);
    let mut gentoo = provisioner(&key, Box::new(Canned::new(served)));
    gentoo.plan = Some(plan);
    gentoo.cache_dir = Some(scratch.join("cache"));

    let root = supplied_root(&scratch, "root");
    let err = gentoo
        .install_wave(&root, None, &mut Silent)
        .expect_err("a second target in one root is refused");
    assert!(
        ErrorChain::new(&err)
            .to_string()
            .contains("not one this root can run"),
        "{err}",
    );
    assert!(
        !root.join("usr/lib/libz.so.1.3.2").exists(),
        "nothing merged"
    );
}

#[test]
fn a_cached_package_that_does_not_verify_is_downloaded_again() {
    // The walk asks whether a cache entry verifies, not whether it exists:
    // an entry that does not is a download waiting to happen, and the run
    // that meets it fetches the archive's own and installs that.
    let scratch = Scratch::for_test("gentoo", "package-cache-hit");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let cache = scratch.join("cache");
    let mut gentoo = installing(
        &key,
        BINHOST,
        container(&key, gpkg::fixture::Built::ordinary()),
        &cache,
    );
    let plan = gentoo
        .plan
        .clone()
        .expect("the provisioner installs a plan");
    let entry = cache_entry(&cache, &index::directory(ARCH, BINHOST), &plan.packages[0]);
    std::fs::create_dir_all(entry.parent().expect("a parent")).unwrap();
    cache::seed(&entry, b"a container cut short");

    let root = supplied_root(&scratch, "root");
    gentoo
        .install_wave(&root, None, &mut Silent)
        .expect("the planted entry is replaced from the archive");
    assert!(root.join("usr/lib/libz.so.1.3.2").is_file());
    assert!(
        root.join("var/db/pkg/sys-libs/zlib-1.3.2/CONTENTS")
            .is_file()
    );
}

#[test]
fn a_cached_build_the_record_does_not_describe_is_left_in_the_cache() {
    // The entry is a valid build, and the plan's record describes another
    // at its path. The download that follows is refused for the same
    // reason, and the entry is left as it was: what one record refuses may
    // be the build another names.
    let scratch = Scratch::for_test("gentoo", "package-cache-kept");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let cache = scratch.join("cache");
    let served = container(&key, gpkg::fixture::Built::ordinary());
    let mut gentoo = installing(&key, BINHOST, served.clone(), &cache);
    let plan = gentoo
        .plan
        .as_mut()
        .expect("the provisioner installs a plan");
    let entry = cache_entry(&cache, &index::directory(ARCH, BINHOST), &plan.packages[0]);
    std::fs::create_dir_all(entry.parent().expect("a parent")).unwrap();
    cache::seed(&entry, &served);
    plan.packages[0].slot = "9".to_string();

    let root = supplied_root(&scratch, "root");
    let err = gentoo
        .install_wave(&root, None, &mut Silent)
        .expect_err("the record describes another build");
    assert!(
        ErrorChain::new(&err).to_string().contains("the slot"),
        "{err}"
    );
    assert_eq!(
        std::fs::read(&entry).unwrap(),
        served,
        "the cached build is kept"
    );
}

#[test]
fn a_merge_counter_with_no_ordinals_left_is_refused_before_anything_merges() {
    // The counter is read out of a root this crate does not own. At its
    // largest value there is no next ordinal to stamp, and the wave refuses
    // whole rather than merging some packages and wrapping on the next.
    let scratch = Scratch::for_test("gentoo", "counter-exhausted");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let built = container(&key, gpkg::fixture::Built::ordinary());
    let counter_at = |root: &Path, value: u64| {
        std::fs::create_dir_all(root.join("var/cache/edb")).unwrap();
        std::fs::write(root.join("var/cache/edb/counter"), value.to_string()).unwrap();
    };

    let full = supplied_root(&scratch, "full");
    counter_at(&full, u64::MAX);
    let err = installing(&key, BINHOST, built.clone(), &scratch.join("cache"))
        .install_wave(&full, None, &mut Silent)
        .expect_err("no ordinal is left");
    assert!(
        ErrorChain::new(&err).to_string().contains("merge counter"),
        "{err}"
    );
    assert!(
        !full.join("usr/lib/libz.so.1.3.2").exists(),
        "nothing merged"
    );

    // One ordinal left is one merge, stamped with the last value there is.
    let last = supplied_root(&scratch, "last");
    counter_at(&last, u64::MAX - 1);
    installing(&key, BINHOST, built, &scratch.join("cache"))
        .install_wave(&last, None, &mut Silent)
        .expect("one ordinal is left");
    assert_eq!(
        std::fs::read_to_string(last.join("var/db/pkg/sys-libs/zlib-1.3.2/COUNTER")).unwrap(),
        u64::MAX.to_string(),
    );
}

/// Registers `pf` under `category` in `root`'s database, as a stage3
/// would, with `files` inside the entry beside its `SLOT`.
fn registered(root: &Path, category: &str, pf: &str, slot: &str, files: &[(&str, &str)]) {
    let entry = root.join(DB_DIR).join(category).join(pf);
    std::fs::create_dir_all(&entry).expect("the entry is created");
    std::fs::write(entry.join("SLOT"), format!("{slot}\n")).expect("SLOT is written");
    for (name, text) in files {
        std::fs::write(entry.join(name), text).expect("an entry file is written");
    }
}

#[test]
fn a_plan_replayed_over_a_newer_version_in_its_slot_is_refused_before_anything_merges() {
    // The plan was resolved against a stage3 holding no zlib and is
    // replayed over one that ships 1.3.3 in slot 0. Merged, 1.3.2 would
    // overwrite 1.3.3's files and register beside it: two instances of one
    // slot, which a resolution refuses.
    let scratch = Scratch::for_test("gentoo", "replay-occupied");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let root = supplied_root(&scratch, "root");
    registered(&root, "sys-libs", "zlib-1.3.3", "0/1", &[]);

    let mut occupied = Vec::new();
    let err = installing(
        &key,
        BINHOST,
        container(&key, gpkg::fixture::Built::ordinary()),
        &scratch.join("cache"),
    )
    .install_wave(&root, None, &mut |event: GentooEvent<'_>| {
        if let GentooEvent::Occupied {
            held,
            second,
            installed,
            atom,
            wanted_by,
            ..
        } = event
        {
            occupied.push(format!("{held} {second} {installed} {atom} {wanted_by}"));
        }
    })
    .expect_err("the slot is the root's");
    assert!(
        ErrorChain::new(&err)
            .to_string()
            .contains("would occupy slot \"0\""),
        "{err}",
    );
    assert_eq!(
        occupied,
        ["sys-libs/zlib-1.3.3 sys-libs/zlib-1.3.2 build 1 true =sys-libs/zlib-1.3.2 the plan"],
    );
    assert!(
        !root.join("usr/lib/libz.so.1.3.2").exists(),
        "nothing merged"
    );
    assert!(!root.join("var/db/pkg/sys-libs/zlib-1.3.2").exists());

    // A blocker the root states against what the plan names refuses it
    // the same way.
    let root = supplied_root(&scratch, "blocking");
    registered(
        &root,
        "sys-apps",
        "openrc-0.62",
        "0",
        &[("RDEPEND", "!<sys-libs/zlib-2\n")],
    );
    let err = installing(
        &key,
        BINHOST,
        container(&key, gpkg::fixture::Built::ordinary()),
        &scratch.join("cache"),
    )
    .install_wave(&root, None, &mut Silent)
    .expect_err("the root blocks it");
    assert!(
        ErrorChain::new(&err)
            .to_string()
            .contains("which the root has, blocks"),
        "{err}",
    );
    assert!(
        !root.join("usr/lib/libz.so.1.3.2").exists(),
        "nothing merged"
    );
}

#[test]
fn a_plan_replayed_over_a_root_without_what_it_requires_is_refused_before_anything_merges() {
    // The plan was resolved against a stage3 that had glibc, and is
    // replayed over a root that has only xz-utils. A resolution would not
    // have chosen zlib without its runtime dependency, and the replay
    // refuses it the same way, naming what is missing.
    let scratch = Scratch::for_test("gentoo", "replay-unmet");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let root = scratch.join("root");
    registered(&root, "app-arch", "xz-utils-5.8.1", "0", &[]);

    let mut unmet = Vec::new();
    let err = installing(
        &key,
        BINHOST,
        container(&key, gpkg::fixture::Built::ordinary()),
        &scratch.join("cache"),
    )
    .install_wave(&root, None, &mut |event: GentooEvent<'_>| {
        if let GentooEvent::Unsatisfiable {
            atom, wanted_by, ..
        } = event
        {
            unmet.push(format!("{wanted_by} {atom}"));
        }
    })
    .expect_err("glibc is missing");
    assert!(
        ErrorChain::new(&err)
            .to_string()
            .contains("no build in the root or in the plan answers it"),
        "{err}",
    );
    assert_eq!(unmet, ["sys-libs/zlib-1.3.2 >=sys-libs/glibc-2.40"]);
    assert!(
        !root.join("usr/lib/libz.so.1.3.2").exists(),
        "nothing merged"
    );
    assert!(!root.join("var/db/pkg/sys-libs/zlib-1.3.2").exists());
}

#[test]
fn a_plan_replayed_over_a_root_that_has_its_package_installs_nothing() {
    // What the root holds as the very build the plan names is done, as an
    // atom the root answers is done: nothing is fetched or merged.
    let scratch = Scratch::for_test("gentoo", "replay-installed");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let root = supplied_root(&scratch, "root");
    registered(
        &root,
        "sys-libs",
        "zlib-1.3.2",
        "0/1",
        &[("USE", "minizip amd64\n")],
    );
    let mut gentoo = provisioner(&key, Box::new(Unreachable::default()));
    // No container is read, so the digest the plan records is never asked.
    gentoo.plan = Some(plan_from(BINHOST, &[]));
    gentoo.cache_dir = Some(scratch.join("cache"));

    gentoo
        .install_wave(&root, None, &mut Silent)
        .expect("there is nothing to install");
    assert!(!root.join("usr/lib/libz.so.1.3.2").exists());
    let preview = gentoo
        .resolve_packages(&root)
        .expect("the preview reads the root");
    assert!(preview.packages.is_empty(), "{:?}", preview.packages);
}

#[test]
fn a_plan_replayed_over_another_build_of_its_version_is_refused() {
    // The root holds zlib 1.3.2 in the plan's slot, built without the
    // `minizip` the plan's build has: the version alone is not the build,
    // so the replay refuses it as occupied rather than report the plan
    // installed over a build it does not record.
    let scratch = Scratch::for_test("gentoo", "replay-other-build");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let root = supplied_root(&scratch, "root");
    registered(
        &root,
        "sys-libs",
        "zlib-1.3.2",
        "0/1",
        &[("USE", "amd64\n")],
    );
    let err = installing(
        &key,
        BINHOST,
        container(&key, gpkg::fixture::Built::ordinary()),
        &scratch.join("cache"),
    )
    .install_wave(&root, None, &mut Silent)
    .expect_err("the slot holds another build");
    assert!(
        ErrorChain::new(&err)
            .to_string()
            .contains("would occupy slot \"0\""),
        "{err}",
    );
    assert!(
        !root.join("usr/lib/libz.so.1.3.2").exists(),
        "nothing merged"
    );
}

#[test]
fn the_phases_a_merge_leaves_unrun_are_read_from_the_package() {
    assert_eq!(
        merge_phases_defined(b"compile configure install postinst preinst setup\n"),
        ["setup", "preinst", "postinst"],
    );
    assert_eq!(merge_phases_defined(b"postinst"), ["postinst"]);
    // Phases a binary install does not run, and words that only contain
    // one, name nothing.
    assert!(merge_phases_defined(b"compile install prepare postinstall").is_empty());
    assert!(merge_phases_defined(b"").is_empty());
}

#[test]
fn a_merged_package_reports_the_phases_it_defines_and_did_not_run() {
    struct Phases(Vec<(String, Vec<String>)>);
    impl GentooObserver for Phases {
        fn progress(&mut self, event: GentooEvent<'_>) {
            if let GentooEvent::PhasesNotRun {
                package, phases, ..
            } = event
            {
                let phases = phases.iter().map(ToString::to_string).collect();
                self.0.push((package.to_string(), phases));
            }
        }
    }
    let scratch = Scratch::for_test("gentoo", "phases-not-run");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let root = supplied_root(&scratch, "root");
    let built = gpkg::fixture::Built {
        metadata: gpkg::fixture::metadata_with(&[(
            "DEFINED_PHASES",
            Some("compile install postinst setup\n"),
        )]),
        ..gpkg::fixture::Built::ordinary()
    };
    let mut phases = Phases(Vec::new());
    installing(
        &key,
        BINHOST,
        container(&key, built),
        &scratch.join("cache"),
    )
    .install_wave(&root, None, &mut phases)
    .expect("the package installs");
    assert_eq!(
        phases.0,
        [(
            "sys-libs/zlib".to_string(),
            vec!["setup".to_string(), "postinst".to_string()]
        )]
    );
}

#[test]
fn a_merge_continues_from_the_greatest_ordinal_the_database_records() {
    // A counter file that was removed or rolled back would otherwise hand
    // out an ordinal an entry already carries. Portage takes the greater
    // of the file and every entry's own.
    let scratch = Scratch::for_test("gentoo", "counter-entries");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let root = supplied_root(&scratch, "root");
    std::fs::create_dir_all(root.join("var/cache/edb")).unwrap();
    std::fs::write(root.join("var/cache/edb/counter"), "5").unwrap();
    registered(&root, "app-misc", "other-1.0", "0", &[("COUNTER", "391")]);

    installing(
        &key,
        BINHOST,
        container(&key, gpkg::fixture::Built::ordinary()),
        &scratch.join("cache"),
    )
    .install_wave(&root, None, &mut Silent)
    .expect("the package installs");
    assert_eq!(
        std::fs::read_to_string(root.join("var/db/pkg/sys-libs/zlib-1.3.2/COUNTER")).unwrap(),
        "392",
    );
    assert_eq!(
        std::fs::read_to_string(root.join("var/cache/edb/counter")).unwrap(),
        "392",
    );
}

#[test]
fn a_layered_provisioner_is_refused_as_a_whole_root_one() {
    // A provisioner with a base layer stages an increment over it.
    // Bootstrapping it would lay a stage3 down and install into that,
    // ignoring the base, and resolving it would name a stage3 a layered
    // build never downloads. Each is refused before anything is fetched.
    let scratch = Scratch::for_test("gentoo", "layered-whole-root");
    let (_key, mut gentoo) = current();
    gentoo.cache_dir = Some(scratch.join("cache"));
    gentoo.base_layer = Some(supplied_root(&scratch, "base"));
    let err = gentoo
        .resolve()
        .expect_err("a layered provisioner is not resolved as a whole root");
    assert!(
        matches!(&err, GentooError::Config { reason } if reason.contains("resolve_packages")),
        "{err}",
    );
    let whole = scratch.join("whole");
    let Err(err) = crate::provision::ensure(&whole, &mut gentoo) else {
        panic!("a base layer was set");
    };
    assert!(
        ErrorChain::new(&err).to_string().contains("stage_layer"),
        "{err}"
    );
    assert!(!whole.exists(), "nothing is published");
    assert!(
        !scratch.join("cache").exists(),
        "nothing was fetched into the cache"
    );
}

#[test]
fn a_failed_increment_removes_an_upper_it_created_and_leaves_one_it_found() {
    // The base already holds zlib 1.3.3, so the plan's 1.3.2 is refused
    // after the upper exists. A failure hands back no layer to drop, so the
    // upper is the call's to dispose of -- where the call created it. An
    // upper the caller already had may hold an earlier increment.
    let scratch = Scratch::for_test("gentoo", "failed-increment");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let base = supplied_root(&scratch, "base");
    registered(&base, "sys-libs", "zlib-1.3.3", "0/1", &[]);
    let staging = |upper: &Path| {
        let mut gentoo = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        );
        gentoo.base_layer = Some(base.clone());
        gentoo.stage_layer(upper)
    };

    let fresh = scratch.join("fresh");
    staging(&fresh).expect_err("the base holds the slot");
    assert!(!fresh.exists(), "the upper the call created went with it");

    let kept = scratch.join("kept");
    std::fs::create_dir_all(kept.join("usr/bin")).unwrap();
    std::fs::write(kept.join("usr/bin/earlier"), b"earlier work").unwrap();
    staging(&kept).expect_err("the base holds the slot");
    assert_eq!(
        std::fs::read(kept.join("usr/bin/earlier")).expect("the caller's upper survives"),
        b"earlier work",
    );
}

#[test]
fn an_increment_staged_over_a_merged_usr_base_keeps_the_bases_links() {
    // The layered path end to end, from a plan: a base whose `lib64` and
    // `sbin` are links into `usr`, as a stage3's are, and a package that
    // ships under both, as the binhost's lvm2 does. Merged into a bare
    // upper those paths become directories, which the overlay shows over
    // the base's links, and the merged `/lib64` loses the loader.
    let scratch = Scratch::new("gentoo-stage-layer");
    let base = scratch.join("base");
    for dir in ["usr/lib64", "usr/bin", "var/cache/edb"] {
        std::fs::create_dir_all(base.join(dir)).expect("the base is laid out");
    }
    std::os::unix::fs::symlink("usr/lib64", base.join("lib64")).expect("a link");
    std::os::unix::fs::symlink("usr/bin", base.join("sbin")).expect("a link");
    std::fs::write(base.join("usr/lib64/ld-linux-x86-64.so.2"), b"loader").expect("written");
    std::fs::write(base.join("var/cache/edb/counter"), b"391").expect("written");
    supply(&base);

    let key = fixture::signing_key("releng <releng@test.invalid>");
    let container = scratch.join("zlib.gpkg.tar");
    gpkg::fixture::Built {
        aliased: true,
        ..gpkg::fixture::Built::ordinary()
    }
    .write(&container, &key);
    let bytes = std::fs::read(&container).expect("the container reads");
    let mut plan = plan_from(BINHOST, &bytes);
    plan.packages[0].size = bytes.len() as u64;
    let served = HashMap::from([(binhost_url(&plan.packages[0].path), bytes)]);
    let mut gentoo = provisioner(&key, Box::new(Canned::new(served)));
    gentoo.plan = Some(plan);
    gentoo.base_layer = Some(base.clone());
    let upper = scratch.join("upper");

    let layer = gentoo.stage_layer(&upper).expect("the increment stages");

    // The files landed where the base's links point, in the upper, and the
    // links the merge passed through are the upper's too.
    assert_eq!(
        std::fs::read(upper.join("usr/lib64/libz.so.1")).expect("the library is merged"),
        b"ELF\n",
    );
    assert_eq!(
        std::fs::read(upper.join("usr/bin/zpipe")).expect("the tool is merged"),
        b"ELF\n",
    );
    for (link, target) in [("lib64", "usr/lib64"), ("sbin", "usr/bin")] {
        assert_eq!(
            std::fs::read_link(upper.join(link)).expect("the base's link is kept"),
            Path::new(target),
        );
    }
    // The database records each path as the image spells it, with the
    // digest of what is on disk, read through the same link.
    let entry = upper.join("var/db/pkg/sys-libs/zlib-1.3.2");
    let contents = std::fs::read_to_string(entry.join("CONTENTS")).expect("CONTENTS");
    for line in [
        "dir /lib64",
        "obj /lib64/libz.so.1 c80b8c1c189e1d042d2eb8fce52af5f0 1700000000",
        "dir /sbin",
        "obj /sbin/zpipe c80b8c1c189e1d042d2eb8fce52af5f0 1700000000",
    ] {
        assert!(
            contents.lines().any(|found| found == line),
            "{line} in {contents}",
        );
    }
    // The ordinal continues the base's, and the merged view holds the
    // increment's package.
    assert_eq!(
        std::fs::read_to_string(entry.join("COUNTER")).expect("COUNTER"),
        "392"
    );
    let merged = installed::merged(&base, &upper).expect("the merged view reads");
    assert!(
        merged
            .packages()
            .any(|package| package.name() == "sys-libs/zlib"),
        "the increment's package is in the merged view",
    );
    // The base was only read.
    assert!(!base.join("var/db/pkg/sys-libs/zlib-1.3.2").exists());
    assert!(!base.join("usr/lib64/libz.so.1").exists());
    drop(layer);
}
