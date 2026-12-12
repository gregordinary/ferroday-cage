use std::collections::HashMap;

use ferroday_cage_testkit::scratch::Scratch;
use pgp::types::KeyDetails as _;

use super::fixture::{
    ARCH, BINHOST, BUILD, archive, binhost_url, container, current, gzipped, index_body,
    installing, plan_from, pointer_body, provisioner, registered, supplied_root, supply,
    tarball_bytes, tarball_marking, tarball_sha512,
};
use super::keyring::{EMBEDDED_KEYRING, RELEASE_CERTIFICATES};
use super::*;
use crate::ErrorChain;
use crate::provision::digest::Algorithm;
use crate::provision::fetch::fixture::{Canned, Unreachable};
use crate::provision::openpgp::fixture;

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
    // whole bundle. GLSAMaker's certificate lapses a year before the release
    // certificates, and the archive does not sign with it, so a single
    // earliest-expiry number over the set would report the bundle as nearer
    // stale than the keys that matter. The release certificates share one
    // date today, and nothing makes them keep doing so.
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
            1_814_427_500, // 2027-07-01, GLSAMaker
            1_846_022_400, // 2028-07-01, the remaining seven
            1_858_797_406, // 2028-11-25, Gentoo Infra (petrel)
            1_858_797_442, // 2028-11-25, Gentoo Infra (finch)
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
fn a_resolution_without_a_variant_says_what_to_name() {
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let now = crate::provision::now_epoch().expect("the clock is after the epoch");
    let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
    gentoo.variant = None;
    let err = gentoo.resolve().expect_err("no variant was named");
    assert!(err.to_string().contains("Gentoo::variants"), "{err}");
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
            GentooEvent::Stage3Chosen { stage3 } => format!("resolved {}", stage3.build_id()),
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
            if let GentooEvent::Stage3Chosen { .. } = event {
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
            GentooEvent::Stage3Chosen { .. } => "resolved",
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
        gentoo.stage_layer(&base, upper)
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
fn a_layer_is_staged_over_a_root_and_into_a_directory_apart_from_it() {
    // The base and the upper are a call's two paths, and one given for the
    // other is refused before anything is made: the root would otherwise be
    // installed into as the upper, and removed with the layer.
    let scratch = Scratch::for_test("gentoo", "layer-apart");
    let key = fixture::signing_key("releng <releng@test.invalid>");
    let root = supplied_root(&scratch, "root");
    let empty = scratch.join("empty");
    std::fs::create_dir(&empty).unwrap();
    let refused = |base: &Path, upper: &Path, words: &str| {
        let mut gentoo = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        );
        let Err(err) = gentoo.stage_layer(base, upper) else {
            panic!("{} over {} is staged", upper.display(), base.display());
        };
        assert!(
            matches!(&err, ProvisionError::Other { .. }),
            "a configuration failure: {err:?}"
        );
        let text = ErrorChain::new(&err).to_string();
        assert!(text.contains(words), "{text}");
    };
    let holds = || installed(&root).expect("the root's database reads").len();
    let before = holds();

    // The two the wrong way round: an upper holds no package to be a base.
    refused(&empty, &root, "holds no installed package");
    // The root as its own upper, and an upper inside it.
    refused(&root, &root, " is the base ");
    refused(&root, &root.join("var/upper"), " lies inside the base ");

    assert_eq!(holds(), before, "the root is as it was");
    assert!(!root.join("var/upper").exists(), "nothing was made in it");
    assert!(std::fs::read_dir(&empty).unwrap().next().is_none());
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
    let upper = scratch.join("upper");

    let layer = gentoo
        .stage_layer(&base, &upper)
        .expect("the increment stages");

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
