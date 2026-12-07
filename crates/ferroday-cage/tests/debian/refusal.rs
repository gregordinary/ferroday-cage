//! What the provisioner refuses before or while it fetches: an archive
//! coordinate no repository can be addressed by, an unsigned archive it is
//! not told to trust, a package entry escaping its root, and a digest or a
//! size the index does not state.

use ferroday_cage::provision::debian::{Debian, DebianError, Repository};
use ferroday_cage::provision::{self, ProvisionError};

use super::common::deb_repo::{Pkg, Tar, deb, write_repo};
use crate::common;

#[test]
fn an_archive_coordinate_the_repository_cannot_be_addressed_by_is_refused() {
    // The suite, the components, and the architecture become path segments of
    // every URL a repository is fetched through, and words of the `deb` line
    // written into the finished rootfs. A `..` segment climbs out of the mirror
    // root — for a file:// mirror, a local read — and a control character splits
    // the request line the value is interpolated into, or adds a source line the
    // caller never wrote. They pass the same check the pool holds its own
    // coordinates to, so an archive this crate writes and one it reads agree on
    // what an archive may be called.
    let refused = |what: &str, build: Result<Debian, _>| match build {
        Err(ferroday_cage::provision::debian::DebianError::Config { reason, .. }) => {
            assert!(reason.contains(what), "{what}: {reason}");
        }
        other => panic!("{what} should be refused, got {other:?}"),
    };
    let base = || {
        Debian::builder("trixie")
            .mirror("file:///srv/debs")
            .trust_unsigned(true)
    };

    for suite in ["../../etc", "/etc", "a//b", "with space", "a\r\nX: 1"] {
        refused(
            "suite",
            Debian::builder(suite)
                .mirror("file:///srv/debs")
                .trust_unsigned(true)
                .build(),
        );
    }
    refused(
        "component",
        base().components(["main", "../../etc"]).build(),
    );
    refused("architecture", base().architecture("../../etc").build());
    // An architecture is one directory name; the other two may name a subtree.
    refused("architecture", base().architecture("linux/amd64").build());
    Debian::builder("buster/updates")
        .mirror("file:///srv/debs")
        .trust_unsigned(true)
        .components(["main/debian-installer"])
        .build()
        .expect("a slashed suite and component are real layouts");

    // An additional repository is held to the same rule, at its own build.
    match Repository::builder("../../etc")
        .mirror("file:///srv/debs")
        .trust_unsigned(true)
        .build()
    {
        Err(DebianError::Config { reason, .. }) => assert!(reason.contains("suite"), "{reason}"),
        other => panic!("an additional repository's suite is unchecked: {other:?}"),
    }
}

#[test]
fn the_unsigned_path_is_refused_without_trust_unsigned() {
    // The same unsigned file:// repository, but without trust_unsigned: the
    // default path requires a signed InRelease, which the repository does not
    // carry, so provisioning fails rather than silently trusting the plain
    // Release. This is the default-secure property the other hermetic tests,
    // which all pass trust_unsigned(true), do not exercise.
    let dir = common::scratch_dir("debian-unsigned-default");
    let base = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[Pkg::required("base", deb(&base), "")],
    );
    let rootfs = dir.join("rootfs");
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        // No trust_unsigned: the archive signature must be present and verify.
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .build()
        .expect("the builder validates");
    let err = provision::ensure(&rootfs, &mut debian)
        .expect_err("an unsigned repository must not provision without trust_unsigned");
    // The default path asks for the signed InRelease alone, and the refusal is
    // that request going unanswered: not a failure further on, after the plain
    // Release beside it had been read and trusted.
    let ProvisionError::Other { source, .. } = &err else {
        panic!("expected a Debian error, got {err:?}");
    };
    match source.downcast_ref::<DebianError>() {
        Some(DebianError::Fetch(provision::FetchError::NotFound { url, .. })) => {
            assert!(url.ends_with("/dists/trixie/InRelease"), "{url}");
        }
        _ => panic!("the refusal is the missing InRelease: {err:?}"),
    }
    assert!(!rootfs.exists(), "a refused bootstrap publishes nothing");
}

#[test]
fn hermetic_rejects_an_escaping_deb_entry() {
    // A package whose data.tar tries to write outside the root is refused by
    // the hardened extractor, and nothing is published.
    let dir = common::scratch_dir("debian-hostile");
    let evil = Tar::new().file("../escape", 0o644, b"pwned\n").finish();
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[Pkg::required("evil", deb(&evil), "")],
    );
    let rootfs = dir.join("rootfs");
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .build()
        .expect("the builder validates");
    let err = provision::ensure(&rootfs, &mut debian).unwrap_err();
    assert!(
        matches!(err, ProvisionError::EntryUnsafe { .. }),
        "an escaping entry is rejected: {err:?}"
    );
    assert!(!rootfs.exists(), "a failed bootstrap publishes nothing");
}

#[test]
fn hermetic_rejects_a_digest_mismatch() {
    // The index records a digest; a package whose bytes do not match it is
    // rejected rather than installed.
    let dir = common::scratch_dir("debian-mismatch");
    let repo = dir.join("repo");
    let good = Tar::new().file("./usr/bin/x", 0o755, b"ok\n").finish();
    write_repo(
        &repo,
        "trixie",
        "amd64",
        &[Pkg::required("base", deb(&good), "")],
    );
    // Corrupt the published package so its bytes no longer match the index,
    // without changing its length: the download is bounded by the size the
    // index records, and a longer body would be refused at that bound before
    // the digest was reached. This is the digest's own test.
    let pool_deb = repo.join("pool/base_1.0_amd64.deb");
    let mut bytes = std::fs::read(&pool_deb).unwrap();
    *bytes.last_mut().unwrap() ^= 0xff;
    std::fs::write(&pool_deb, &bytes).unwrap();

    let rootfs = dir.join("rootfs");
    let mirror = provision::file_url(&repo).expect("a file:// URL");
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .build()
        .expect("the builder validates");
    let err = provision::ensure(&rootfs, &mut debian).unwrap_err();
    let ProvisionError::Other { source: inner, .. } = &err else {
        panic!("expected a boxed Debian error, got {err:?}");
    };
    assert!(
        inner.to_string().contains("digest"),
        "a digest mismatch is reported: {inner}"
    );
    assert!(!rootfs.exists());
}

#[test]
fn hermetic_stops_a_package_at_the_size_the_index_recorded() {
    // The index records what the package weighs, so a mirror serving more is
    // serving something else. The download stops at that bound rather than
    // spending disk on the whole of it and discovering the substitution at the
    // digest afterward.
    let dir = common::scratch_dir("debian-oversized");
    let repo = dir.join("repo");
    let good = Tar::new().file("./usr/bin/x", 0o755, b"ok\n").finish();
    write_repo(
        &repo,
        "trixie",
        "amd64",
        &[Pkg::required("base", deb(&good), "")],
    );
    // Grow the published package well past its recorded size.
    let pool_deb = repo.join("pool/base_1.0_amd64.deb");
    let mut bytes = std::fs::read(&pool_deb).unwrap();
    bytes.resize(bytes.len() + 4 * 1024 * 1024, b'x');
    std::fs::write(&pool_deb, &bytes).unwrap();

    let rootfs = dir.join("rootfs");
    let cache = dir.join("cache");
    let mirror = provision::file_url(&repo).expect("a file:// URL");
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(&cache)
        .extract_only(true)
        .build()
        .expect("the builder validates");
    let err = provision::ensure(&rootfs, &mut debian).unwrap_err();
    let ProvisionError::Other { source: inner, .. } = &err else {
        panic!("expected a boxed Debian error, got {err:?}");
    };
    let reported = ferroday_cage::ErrorChain::new(&**inner).to_string();
    assert!(
        reported.contains("maximum size"),
        "the oversized body is refused at the bound: {reported}"
    );
    assert!(!rootfs.exists());
    // Nothing oversized was left in the cache, and nothing was published there.
    let cached: u64 = std::fs::read_dir(&cache)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.metadata().unwrap().len())
        .sum();
    assert!(
        cached < bytes.len() as u64,
        "the whole oversized body reached the cache",
    );
}
