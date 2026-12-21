use ferroday_cage_testkit::scratch::Scratch;

use super::archive::fixture::{data_tar, deb_of};
use super::*;
use crate::provision::digest::{Algorithm, Digest};
use crate::provision::fetch::fixture::Canned;
use crate::provision::{FetchError, cache};

/// An observer that lets `allowed` checks pass and cancels from then on,
/// counting how many times it was asked.
struct CancelAfter {
    allowed: usize,
    asked: usize,
}

impl DebianObserver for CancelAfter {
    fn cancelled(&mut self) -> bool {
        self.asked += 1;
        self.asked > self.allowed
    }
}

/// A release for `trixie` on amd64 whose one index is `index`, served
/// uncompressed, and the transport answering both from one mirror.
fn unsigned_archive(index: &[u8]) -> (Debian, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let release = format!(
        "Suite: trixie\nArchitectures: amd64\nComponents: main\nSHA256:\n {} {} \
             main/binary-amd64/Packages\n",
        Algorithm::Sha256.hex_of(index),
        index.len(),
    );
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let fetcher = Canned::recording(
        [
            (
                "https://mirror.example/debian/dists/trixie/Release".to_string(),
                release.into_bytes(),
            ),
            (
                "https://mirror.example/debian/dists/trixie/main/binary-amd64/Packages".to_string(),
                index.to_vec(),
            ),
        ]
        .into_iter()
        .collect(),
        &asked,
    );
    // Extract-only, so a host other than amd64 does not refuse a run at the
    // foreign-architecture preflight, which a full bootstrap meets before
    // anything is fetched. Nothing here runs a package's programs.
    let debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror("https://mirror.example/debian")
        .trust_unsigned(true)
        .extract_only(true)
        .fetcher(fetcher)
        .build()
        .expect("the builder validates");
    (debian, asked)
}

#[test]
fn the_merged_index_reports_what_it_offers_and_what_it_left_out() {
    /// Records every `Index` event as its two counts.
    struct Counts(Vec<(usize, usize)>);
    impl DebianObserver for Counts {
        fn progress(&mut self, event: DebianEvent<'_>) {
            if let DebianEvent::Index { packages, skipped } = event {
                self.0.push((packages, skipped));
            }
        }
    }

    let digest = "0".repeat(64);
    let stanza = |name: &str, architecture: &str, filename: &str, sha256: &str| {
        format!(
            "Package: {name}\nVersion: 1\nArchitecture: {architecture}\n\
                 Filename: {filename}\nSHA256: {sha256}\n\n"
        )
    };
    let index = [
        stanza("kept", "amd64", "pool/kept.deb", &digest),
        stanza("also-kept", "all", "pool/also-kept.deb", &digest),
        // Another architecture's is not this bootstrap's, and not counted.
        stanza("foreign", "arm64", "pool/foreign.deb", &digest),
        // Each of these is one this layer cannot act on.
        stanza("escaping", "amd64", "../../etc/passwd", &digest),
        stanza("undigested", "amd64", "pool/undigested.deb", "not-a-digest"),
        "Version: 1\nArchitecture: amd64\n\n".to_string(),
        stanza("Shouted", "amd64", "pool/shouted.deb", &digest),
        stanza("unversioned", "amd64", "pool/unversioned.deb", &digest)
            .replace("Version: 1", "Version: 1_0"),
    ]
    .concat();
    let (mut debian, _) = unsigned_archive(index.as_bytes());
    let mut counts = Counts(Vec::new());
    let available = debian
        .observe(&mut counts)
        .available()
        .expect("the index is read");
    assert!(available.contains("kept") && available.contains("also-kept"));
    assert_eq!(counts.0, [(2, 5)]);
}

#[test]
fn a_release_s_indexes_are_asked_of_the_mirror_that_served_it_first() {
    // A live mirror and a backstop, each publishing its own state under the
    // same names and at the same length. The live one serves no release, so
    // the backstop's is the one read, and the index it records is the
    // backstop's: the live mirror's, asked for first, would fail the digest
    // check, which ends a walk rather than advancing it.
    let dir = Scratch::new("index-from-the-serving-mirror");
    let stanza = |name: &str| {
        format!(
            "Package: {name}\nVersion: 1\nArchitecture: amd64\nFilename: pool/{name}.deb\n\
                 SHA256: {}\n",
            "0".repeat(64),
        )
    };
    let packages = "dists/trixie/main/binary-amd64/Packages";
    let live = dir.join("live");
    let backstop = dir.join("backstop");
    for (mirror, index) in [(&live, stanza("fresh")), (&backstop, stanza("stale"))] {
        let path = mirror.join(packages);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("a mirror tree");
        std::fs::write(path, index).expect("the index is written");
    }
    let recorded = stanza("stale");
    std::fs::write(
        backstop.join("dists/trixie/Release"),
        format!(
            "Suite: trixie\nArchitectures: amd64\nComponents: main\nSHA256:\n {} {} \
                 main/binary-amd64/Packages\n",
            Algorithm::Sha256.hex_of(recorded.as_bytes()),
            recorded.len(),
        ),
    )
    .expect("the release is written");

    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(crate::provision::file_url(&live).expect("a file:// URL"))
        .mirror_fallback(crate::provision::file_url(&backstop).expect("a file:// URL"))
        .trust_unsigned(true)
        .build()
        .expect("the builder validates");
    let available = debian
        .available()
        .expect("the index the backstop's release records is read");
    assert!(available.contains("stale"));
    assert!(!available.contains("fresh"));
}

#[test]
fn a_resolve_and_an_availability_query_stop_at_the_first_mirror_boundary() {
    // Neither runs inside a provisioning run, so the sink is the only thing
    // that can stop them, and the release walk is the first place it is
    // asked: nothing has been fetched yet.
    let (mut debian, asked) = unsigned_archive(b"");
    let mut stop = CancelAfter {
        allowed: 0,
        asked: 0,
    };
    assert!(matches!(
        debian.observe(&mut stop).resolve(),
        Err(DebianError::Cancelled)
    ));
    assert!(matches!(
        debian.observe(&mut stop).available(),
        Err(DebianError::Cancelled)
    ));
    assert!(
        asked.lock().unwrap().is_empty(),
        "{:?}",
        asked.lock().unwrap()
    );
}

#[test]
fn a_resolve_stops_between_the_release_and_the_index() {
    // The index walk asks at each mirror too, so a resolve stopped once the
    // release has arrived fetches no index.
    let (mut debian, asked) = unsigned_archive(b"Package: p\n");
    let mut stop = CancelAfter {
        allowed: 1,
        asked: 0,
    };
    assert!(matches!(
        debian.observe(&mut stop).resolve(),
        Err(DebianError::Cancelled)
    ));
    assert_eq!(
        *asked.lock().unwrap(),
        ["https://mirror.example/debian/dists/trixie/Release"],
    );
}

#[test]
fn a_bound_sink_cancels_a_provisioning_run() {
    // The sink's `cancelled` is the one its trait documents, so a run that
    // reports to it stops when it says so, as a resolve does; the run's own
    // observer is not the only one asked.
    let scratch = Scratch::new("debian-sink-cancels");
    let (mut debian, asked) = unsigned_archive(b"");
    let mut stop = CancelAfter {
        allowed: 0,
        asked: 0,
    };
    let outcome = crate::provision::ensure(scratch.join("root"), &mut debian.observe(&mut stop));
    assert!(
        matches!(outcome, Err(ProvisionError::Cancelled)),
        "{outcome:?}",
    );
    assert!(
        asked.lock().unwrap().is_empty(),
        "{:?}",
        asked.lock().unwrap()
    );
    assert!(
        !scratch.join("root").exists(),
        "a cancelled run publishes nothing"
    );
}

/// A release declaring `Acquire-By-Hash` whose one index is `index`, and a
/// transport answering the release and whatever `serve` adds.
fn by_hash_archive(
    index: &[u8],
    serve: &[(String, Vec<u8>)],
) -> (Debian, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let release = format!(
        "Suite: trixie\nArchitectures: amd64\nComponents: main\nAcquire-By-Hash: yes\n\
             SHA256:\n {} {} main/binary-amd64/Packages\n",
        Algorithm::Sha256.hex_of(index),
        index.len(),
    );
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut bodies: std::collections::HashMap<String, Vec<u8>> = serve.iter().cloned().collect();
    bodies.insert(
        "https://mirror.example/debian/dists/trixie/Release".to_string(),
        release.into_bytes(),
    );
    let fetcher = Canned::recording(bodies, &asked);
    let debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror("https://mirror.example/debian")
        .trust_unsigned(true)
        .fetcher(fetcher)
        .build()
        .expect("the builder validates");
    (debian, asked)
}

/// A release whose one index is `index`, listed under `sections` (each
/// `"SHA256"` or `"SHA512"`, with the digest it states for the index), with
/// `Acquire-By-Hash`, and a transport answering the release and `serve`.
fn sectioned_archive(
    index: &[u8],
    sections: &[(&str, String)],
    serve: &[(String, Vec<u8>)],
) -> (Debian, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let mut release = "Suite: trixie\nArchitectures: amd64\nComponents: main\n\
                           Acquire-By-Hash: yes\n"
        .to_string();
    for (section, digest) in sections {
        release.push_str(&format!(
            "{section}:\n {digest} {} main/binary-amd64/Packages\n",
            index.len()
        ));
    }
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut bodies: std::collections::HashMap<String, Vec<u8>> = serve.iter().cloned().collect();
    bodies.insert(
        "https://mirror.example/debian/dists/trixie/Release".to_string(),
        release.into_bytes(),
    );
    let fetcher = Canned::recording(bodies, &asked);
    let debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror("https://mirror.example/debian")
        .trust_unsigned(true)
        .fetcher(fetcher)
        .build()
        .expect("the builder validates");
    (debian, asked)
}

#[test]
fn an_index_is_held_to_every_digest_its_release_records() {
    let index = format!(
        "Package: pp\nVersion: 1\nArchitecture: amd64\nFilename: pool/p.deb\nSHA512: {}\n",
        "0".repeat(128)
    );
    let index = index.as_bytes();
    let sha256 = Algorithm::Sha256.hex_of(index);
    let sha512 = Algorithm::Sha512.hex_of(index);
    let base = "https://mirror.example/debian/dists/trixie/main/binary-amd64";
    let named = format!("{base}/Packages");

    // Listed under SHA512 alone, as Ubuntu's development series lists its
    // indexes: asked for by that digest, and its package read by its own.
    let by_sha512 = format!("{base}/by-hash/SHA512/{sha512}");
    let (mut debian, asked) = sectioned_archive(
        index,
        &[("SHA512", sha512.clone())],
        &[(by_sha512.clone(), index.to_vec())],
    );
    let available = debian
        .available()
        .expect("the index is read by its SHA-512");
    assert!(available.contains("pp"));
    assert_eq!(asked.lock().unwrap()[1..], [by_sha512]);

    // Listed under both, it is asked for by the stronger, and refused if
    // either digest differs, as apt refuses it, naming the one that does.
    for (stated256, stated512, differs) in [
        (sha256.clone(), "0".repeat(128), Algorithm::Sha512),
        ("0".repeat(64), sha512.clone(), Algorithm::Sha256),
    ] {
        let (mut debian, asked) = sectioned_archive(
            index,
            &[("SHA256", stated256), ("SHA512", stated512.clone())],
            &[
                (format!("{base}/by-hash/SHA512/{stated512}"), index.to_vec()),
                (named.clone(), index.to_vec()),
            ],
        );
        let err = debian.available().expect_err("one digest differs");
        match &err {
            DebianError::Digest {
                expected, actual, ..
            } => {
                assert_eq!(expected.algorithm(), differs);
                assert_eq!(*actual, Digest::of(differs, index));
                let rendered = err.to_string();
                let named = format!("the {} digest", differs.name());
                assert!(rendered.contains(&named), "{rendered}");
            }
            other => panic!("expected a digest refusal, got {other}"),
        }
        assert!(
            asked.lock().unwrap()[1].contains("/by-hash/SHA512/"),
            "{:?}",
            asked.lock().unwrap()
        );
    }
}

#[test]
fn a_mirror_without_the_by_hash_copies_serves_the_index_by_name() {
    // A partial mirror or a caching proxy carries the named index and not
    // the by-hash copies. apt asks for the digest first and the name last,
    // and so does this.
    let index = b"Package: pp\nVersion: 1\nArchitecture: amd64\nFilename: pool/p.deb\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000000\n";
    let named = "https://mirror.example/debian/dists/trixie/main/binary-amd64/Packages";
    let by_hash = format!(
        "https://mirror.example/debian/dists/trixie/main/binary-amd64/by-hash/SHA256/{}",
        Algorithm::Sha256.hex_of(index),
    );
    let (mut debian, asked) = by_hash_archive(index, &[(named.to_string(), index.to_vec())]);
    let available = debian.available().expect("the index is served by name");
    assert!(available.contains("pp"));
    assert_eq!(
        asked.lock().unwrap()[1..],
        [by_hash.clone(), named.to_string()],
        "the digest path first, the name last",
    );

    // Bytes that arrive at the digest path and do not match it are a
    // refusal, not a reason to ask elsewhere: the name is never asked.
    let (mut debian, asked) = by_hash_archive(
        index,
        &[
            (by_hash.clone(), b"something else".to_vec()),
            (named.to_string(), index.to_vec()),
        ],
    );
    let err = debian.available().expect_err("the by-hash bytes are wrong");
    assert!(matches!(err, DebianError::Digest { .. }), "{err}");
    assert!(
        !asked.lock().unwrap().iter().any(|url| url == named),
        "{:?}",
        asked.lock().unwrap(),
    );
}

/// One index stanza for `name` at `version`, its digest standing in for a
/// package nothing downloads, with `extra` fields.
fn index_stanza(name: &str, version: &str, extra: &str) -> String {
    index::fixture::stanza(
        name,
        version,
        &index::fixture::digest_of(&format!("{name}{version}")),
        extra,
    )
}

/// The release body of `suite`, offering one uncompressed index `index`,
/// with `extra` fields.
fn release_of(suite: &str, extra: &str, index: &str) -> String {
    format!(
        "Suite: {suite}\nArchitectures: amd64\nComponents: main\n{extra}SHA256:\n \
             {} {} main/binary-amd64/Packages\n",
        Algorithm::Sha256.hex_of(index.as_bytes()),
        index.len(),
    )
}

/// A trixie primary, and an `experimental` repository whose release is
/// signed by a key of the test's and marked as `experimental` is marked.
fn trixie_with_experimental(scratch: &Scratch) -> DebianBuilder {
    use crate::provision::openpgp::fixture;
    let primary = format!(
        "{}{}",
        index_stanza("base-files", "13.8", "Priority: required"),
        index_stanza("libc6", "2.41", "Priority: required"),
    );
    let experimental = format!(
        "{}{}{}",
        index_stanza("libc6", "2.43", "Priority: required"),
        index_stanza("tool", "2.0", "Depends: libc6 (>= 2.43)"),
        index_stanza("vendor-required", "1.0", "Priority: required"),
    );
    let key = fixture::signing_key("experimental <archive@test.invalid>");
    let keyring = scratch.join("experimental.gpg");
    std::fs::write(&keyring, fixture::binary([key.to_public_key()]))
        .expect("the keyring is writable");
    let signed = fixture::clearsign(
        &key,
        &release_of("experimental", "NotAutomatic: yes\n", &experimental),
    );
    let fetcher = Canned::new(
        [
            (
                "https://deb.example/debian/dists/trixie/Release".to_string(),
                release_of("trixie", "", &primary).into_bytes(),
            ),
            (
                "https://deb.example/debian/dists/trixie/main/binary-amd64/Packages".to_string(),
                primary.into_bytes(),
            ),
            (
                "https://exp.example/debian/dists/experimental/InRelease".to_string(),
                signed.into_bytes(),
            ),
            (
                "https://exp.example/debian/dists/experimental/main/binary-amd64/Packages"
                    .to_string(),
                experimental.into_bytes(),
            ),
        ]
        .into_iter()
        .collect(),
    );
    Debian::builder("trixie")
        .architecture("amd64")
        .mirror("https://deb.example/debian")
        .trust_unsigned(true)
        .repository(
            Repository::builder("experimental")
                .mirror("https://exp.example/debian")
                .keyring(&keyring)
                .build()
                .expect("the repository builds"),
        )
        .fetcher(fetcher)
}

#[test]
fn a_release_older_than_one_the_cache_recorded_from_its_mirror_is_refused() {
    // Debian's stable suite states no `Valid-Until`, so nothing but what
    // the mirror served before bounds how old a release it serves may be.
    use crate::provision::openpgp::fixture;

    let scratch = Scratch::new("debian-newest-release");
    let index = index_stanza("base-files", "13.8", "Priority: required");
    let key = fixture::signing_key("trixie <archive@test.invalid>");
    let keyring = scratch.join("trixie.gpg");
    std::fs::write(&keyring, fixture::binary([key.to_public_key()])).unwrap();
    let cache = scratch.join("cache");
    let debian = |date: &str, stale: bool| {
        let release = release_of("trixie", &format!("Date: {date}\n"), &index);
        let fetcher = Canned::new(
            [
                (
                    "https://deb.example/debian/dists/trixie/InRelease".to_string(),
                    fixture::clearsign(&key, &release).into_bytes(),
                ),
                (
                    "https://deb.example/debian/dists/trixie/main/binary-amd64/Packages"
                        .to_string(),
                    index.clone().into_bytes(),
                ),
            ]
            .into_iter()
            .collect(),
        );
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror("https://deb.example/debian")
            .keyring(&keyring)
            .cache_dir(&cache)
            .allow_stale_release(stale)
            .fetcher(fetcher)
            .build()
            .expect("the builder validates")
    };
    let (older, newer) = (
        "Sat, 10 May 2025 10:00:00 UTC",
        "Sat, 17 May 2025 10:00:00 UTC",
    );

    debian(newer, false)
        .available()
        .expect("the first release is accepted");
    let refused = debian(older, false).available();
    assert!(
        matches!(&refused, Err(DebianError::Release { reason, .. }) if reason.contains("before")),
        "{refused:?}",
    );
    debian(older, true)
        .available()
        .expect("a repository that allows a stale release is held to no record");
}

#[test]
fn every_mirror_of_a_repository_is_held_to_the_series_its_cache_recorded() {
    // `stable` states no `Valid-Until`, so a superseded series' release still
    // verifies. Failing the primary sends a run to a backstop that has served
    // nothing yet, and the series is the repository's, not one mirror's.
    use crate::provision::openpgp::fixture;

    let scratch = Scratch::new("debian-series-across-mirrors");
    let index = index_stanza("base-files", "13.8", "Priority: required");
    let key = fixture::signing_key("archive <archive@test.invalid>");
    let keyring = scratch.join("archive.gpg");
    std::fs::write(&keyring, fixture::binary([key.to_public_key()])).unwrap();
    let cache = scratch.join("cache");
    let primary = "https://primary.example/debian";
    let fallback = "https://fallback.example/debian";
    let snapshot = "https://snapshot.example/archive/debian/20260101T000000Z";
    let trixie = ("trixie", "Sat, 17 May 2025 10:00:00 UTC");
    let bookworm = ("bookworm", "Sat, 10 Jun 2023 10:00:00 UTC");
    // A run whose one answering mirror is `serving`, with the release of
    // `series`; the others answer missing, as a mirror failed on the path is.
    let run = |serving: &str, (codename, date): (&str, &str), backstop: &str| {
        let release = release_of(
            "stable",
            &format!("Codename: {codename}\nDate: {date}\n"),
            &index,
        );
        let fetcher = Canned::new(
            [
                (
                    format!("{serving}/dists/stable/InRelease"),
                    fixture::clearsign(&key, &release).into_bytes(),
                ),
                (
                    format!("{serving}/dists/stable/main/binary-amd64/Packages"),
                    index.clone().into_bytes(),
                ),
            ]
            .into_iter()
            .collect(),
        );
        let builder = Debian::builder("stable")
            .architecture("amd64")
            .mirror(primary)
            .keyring(&keyring)
            .cache_dir(&cache)
            .fetcher(fetcher);
        let builder = if backstop == snapshot {
            builder.snapshot_fallback(snapshot)
        } else {
            builder.mirror_fallback(backstop)
        };
        builder
            .build()
            .expect("the builder validates")
            .available()
            .map(drop)
    };
    let refused = |outcome: Result<(), DebianError>| match outcome {
        Err(DebianError::Release { reason, .. }) => reason,
        other => panic!("refused as another series: {other:?}"),
    };

    run(primary, trixie, fallback).expect("the first release is recorded");
    // The primary fails, and the backstop serves the earlier series: it has
    // no record of its own, and the primary's names the series.
    let reason = refused(run(fallback, bookworm, fallback));
    assert!(
        reason.contains(primary) && reason.contains("\"trixie\""),
        "{reason}"
    );
    // So does a snapshot backstop, held to no date of its own.
    let reason = refused(run(snapshot, bookworm, snapshot));
    assert!(reason.contains("\"trixie\""), "{reason}");
    // The current series is accepted from either, and the backstop's record
    // then holds it too.
    run(fallback, trixie, fallback).expect("the same series from the backstop");
    run(snapshot, trixie, snapshot).expect("the same series from the snapshot");
    let reason = refused(run(primary, bookworm, fallback));
    assert!(
        reason.contains(primary) && reason.contains(fallback),
        "every record naming the series is named: {reason}"
    );
    // A snapshot's release dates nothing, so it leaves no record.
    let records = ferroday_cage_testkit::scratch::entries(&cache)
        .into_iter()
        .filter(|name| name.starts_with(".fcage-release.") && !name.ends_with(".lock"))
        .count();
    assert_eq!(records, 2, "the primary's and the backstop's");
}

/// Each planned package's name, version, and the archive it came from.
fn planned(plan: &Plan) -> Vec<(String, String, usize)> {
    plan.packages
        .iter()
        .map(|p| (p.name.clone(), p.version.clone(), p.archive))
        .collect()
}

#[test]
fn a_release_marked_not_automatic_supplies_only_what_it_is_asked_for() {
    // experimental carries a newer libc6 and marks a package of its own
    // required. Named alongside the primary, it supplies neither: its
    // marking ranks it below trixie, and the base is seeded from the
    // primary alone.
    let scratch = Scratch::new("debian-not-automatic");
    let plan = trixie_with_experimental(&scratch)
        .build()
        .expect("the builder validates")
        .resolve()
        .expect("the merged plan resolves");
    assert_eq!(
        planned(&plan),
        [
            ("base-files".into(), "13.8".into(), 0),
            ("libc6".into(), "2.41".into(), 0)
        ],
    );

    // Asked for by release, experimental supplies the package and the
    // libc6 it needs, which trixie's cannot satisfy.
    let plan = trixie_with_experimental(&scratch)
        .include(["tool/experimental"])
        .build()
        .expect("the builder validates")
        .resolve()
        .expect("the merged plan resolves");
    assert_eq!(
        planned(&plan),
        [
            ("base-files".into(), "13.8".into(), 0),
            ("libc6".into(), "2.43".into(), 1),
            ("tool".into(), "2.0".into(), 1),
        ],
    );
}

#[test]
fn a_release_the_selection_names_must_be_one_a_repository_publishes() {
    let scratch = Scratch::new("debian-named-release");
    let refused = trixie_with_experimental(&scratch)
        .include(["tool/sid"])
        .build();
    assert!(
        matches!(&refused, Err(DebianError::Config { reason }) if reason.contains("\"sid\"")),
        "{refused:?}",
    );
    let refused = trixie_with_experimental(&scratch)
        .exclude(["libc6/experimental"])
        .build();
    assert!(
        matches!(&refused, Err(DebianError::Config { reason }) if reason.contains("exclude")),
        "{refused:?}",
    );
}

#[test]
fn a_release_that_states_the_uncompressed_length_bounds_the_index() {
    // End to end: the release lists the compressed index the mirror serves
    // and an uncompressed length shorter than what it expands to.
    let text = b"Package: p\nVersion: 1\nArchitecture: amd64\n".repeat(16);
    let compressed = ferroday_cage_testkit::compress::gzip(&text);
    let release = format!(
        "Suite: trixie\nArchitectures: amd64\nComponents: main\nSHA256:\n {} {} \
             main/binary-amd64/Packages.gz\n {} {} main/binary-amd64/Packages\n",
        Algorithm::Sha256.hex_of(&compressed),
        compressed.len(),
        Algorithm::Sha256.hex_of(&text),
        text.len() / 2,
    );
    let fetcher = Canned::new(
        [
            (
                "https://mirror.example/debian/dists/trixie/Release".to_string(),
                release.into_bytes(),
            ),
            (
                "https://mirror.example/debian/dists/trixie/main/binary-amd64/Packages.gz"
                    .to_string(),
                compressed,
            ),
        ]
        .into_iter()
        .collect(),
    );
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror("https://mirror.example/debian")
        .trust_unsigned(true)
        .fetcher(fetcher)
        .build()
        .expect("the builder validates");
    let err = debian
        .available()
        .expect_err("the index is longer than stated");
    assert!(
        matches!(&err, DebianError::Index { subject, .. } if subject.ends_with("Packages.gz")),
        "{err}",
    );
}

#[test]
fn a_release_listing_no_index_for_a_component_is_reported_against_the_release() {
    // The release offers the component and states no index for it, which is
    // the release not offering what was asked rather than an index failing.
    let release = "Suite: trixie\nArchitectures: amd64\nComponents: main\nSHA256:\n";
    let fetcher = Canned::new(
        [(
            "https://mirror.example/debian/dists/trixie/Release".to_string(),
            release.as_bytes().to_vec(),
        )]
        .into_iter()
        .collect(),
    );
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror("https://mirror.example/debian")
        .trust_unsigned(true)
        .fetcher(fetcher)
        .build()
        .expect("the builder validates");
    let err = debian.available().expect_err("the release lists no index");
    assert!(
        matches!(&err, DebianError::Release { subject, reason }
                if subject == "https://mirror.example/debian/dists/trixie/Release"
                    && reason.contains("no index for component main")),
        "{err}",
    );
}

#[test]
fn a_release_listing_no_architectures_or_components_is_held_to_its_digests() {
    // A release naming only its codename, as `apt-ftparchive release`
    // writes one configured with nothing else. It offers every
    // architecture and component, and serves only the indexes it lists.
    let index = index_stanza("tool", "1.0", "");
    let release = format!(
        "Codename: local\nSHA256:\n {} {} main/binary-amd64/Packages\n",
        Algorithm::Sha256.hex_of(index.as_bytes()),
        index.len(),
    );
    let archive = |components: &[&str]| {
        let fetcher = Canned::new(
            [
                (
                    "https://mirror.example/debian/dists/local/Release".to_string(),
                    release.clone().into_bytes(),
                ),
                (
                    "https://mirror.example/debian/dists/local/main/binary-amd64/Packages"
                        .to_string(),
                    index.clone().into_bytes(),
                ),
            ]
            .into_iter()
            .collect(),
        );
        Debian::builder("local")
            .architecture("amd64")
            .components(components.iter().copied())
            .mirror("https://mirror.example/debian")
            .trust_unsigned(true)
            .fetcher(fetcher)
            .build()
            .expect("the builder validates")
    };
    let available = archive(&["main"])
        .available()
        .expect("the listed index is read");
    assert!(available.contains("tool"));
    let err = archive(&["main", "contrib"])
        .available()
        .expect_err("the release lists no index for contrib");
    assert!(
        matches!(&err, DebianError::Release { reason, .. }
                if reason.contains("no index for component contrib")),
        "{err}",
    );
}

#[test]
fn a_release_is_accepted_expired_only_from_a_snapshot_backstop() {
    // A real release with a real expiry, long past, signed by the embedded
    // keyring. Served by the live mirror it is refused, however the
    // backstops are configured; served by a snapshot backstop it is
    // accepted, and the run goes on to ask for the index, which nothing
    // serves here. A plain backstop is held to freshness as the live
    // mirror is.
    const INRELEASE: &[u8] =
        include_bytes!("../../../tests/fixtures/debian-archive/forky-InRelease");
    const LIVE: &str = "http://live.example/debian";
    // A day into the week the release is valid for.
    const SNAPSHOT: &str = "http://snapshot.example/debian/20260722T000000Z";
    let answering = |mirror: &str, snapshot: bool| {
        let fetcher = Canned::new(
            [(
                format!("{mirror}/dists/forky/InRelease"),
                INRELEASE.to_vec(),
            )]
            .into_iter()
            .collect(),
        );
        let builder = Debian::builder("forky")
            .architecture("amd64")
            .mirror(LIVE)
            .fetcher(fetcher);
        let builder = if snapshot {
            builder.snapshot_fallback(SNAPSHOT)
        } else {
            builder.mirror_fallback(SNAPSHOT)
        };
        builder
            .build()
            .expect("the builder validates")
            .available()
            .expect_err("nothing serves the index")
    };

    for snapshot in [true, false] {
        let refused = answering(LIVE, snapshot);
        assert!(
            matches!(&refused, DebianError::Release { reason, .. } if reason.contains("expired")),
            "{refused:?}",
        );
    }
    let held = answering(SNAPSHOT, false);
    assert!(
        matches!(&held, DebianError::Release { reason, .. } if reason.contains("expired")),
        "{held:?}",
    );
    let accepted = answering(SNAPSHOT, true);
    assert!(
        matches!(&accepted, DebianError::Fetch(FetchError::NotFound { url }) if url.contains("Packages")),
        "{accepted:?}",
    );
}

#[test]
fn a_snapshot_s_release_is_held_to_the_moment_its_url_names() {
    // The release is dated 21 Jul 2026 14:11:47 and valid until a week
    // later. A snapshot taken before it was dated, or after it expired,
    // cannot be serving it, whatever else answers for the snapshot's URL;
    // one whose URL names no moment holds it to none.
    const INRELEASE: &[u8] =
        include_bytes!("../../../tests/fixtures/debian-archive/forky-InRelease");
    let serving = |snapshot: &str| {
        let fetcher = Canned::new(
            [(
                format!("{snapshot}/dists/forky/InRelease"),
                INRELEASE.to_vec(),
            )]
            .into_iter()
            .collect(),
        );
        Debian::builder("forky")
            .architecture("amd64")
            .mirror("http://live.example/debian")
            .snapshot_fallback(snapshot)
            .fetcher(fetcher)
            .build()
            .expect("the builder validates")
            .available()
            .expect_err("nothing serves the index")
    };
    for (snapshot, refusal) in [
        (
            "http://snapshot.example/archive/debian/20260721T141146Z",
            "the release is dated \"Tue, 21 Jul 2026 14:11:47 UTC\", after the snapshot \
                 serving it was taken at Tue, 21 Jul 2026 14:11:46 UTC",
        ),
        (
            "http://snapshot.example/archive/debian/20260728T141148Z",
            "the release expired at \"Tue, 28 Jul 2026 14:11:47 UTC\", before the \
                 snapshot serving it was taken at Tue, 28 Jul 2026 14:11:48 UTC",
        ),
    ] {
        let refused = serving(snapshot);
        assert!(
            matches!(&refused, DebianError::Release { reason, .. } if reason == refusal),
            "{refused:?}",
        );
    }
    for snapshot in [
        "http://snapshot.example/archive/debian/20260721T141147Z",
        "http://snapshot.example/archive/debian/20260728T141147Z",
        "http://snapshot.example/debian",
    ] {
        let accepted = serving(snapshot);
        assert!(
            matches!(&accepted, DebianError::Fetch(FetchError::NotFound { url }) if url.contains("Packages")),
            "{snapshot}: {accepted:?}",
        );
    }
}

#[test]
fn a_plan_naming_one_package_twice_is_refused() {
    // Two versions of one name would both be extracted, the later one's
    // files over the earlier's, into a root that registers one of them.
    let mut plan = one_package_plan(&"0".repeat(64), None);
    let mut again = plan.packages[0].clone();
    again.version = "2".to_string();
    again.filename = "pool/one-2.deb".to_string();
    plan.packages.push(again);
    let refused = Debian::builder("trixie")
        .architecture("amd64")
        .mirror("https://mirror.example/debian")
        .trust_unsigned(true)
        .plan(plan)
        .build();
    assert!(
        matches!(&refused, Err(DebianError::Config { reason })
                if reason.contains("names the package one twice, at 1 and at 2")),
        "{refused:?}",
    );
}

/// A plan is installed only by the calls that install its kind: a whole root
/// by a bootstrap and `resolve`, an increment by `stage_layer` and
/// `resolve_layer`. Each refuses the other kind before anything is read or
/// made: the fetcher serves nothing, and neither the base nor the root nor the
/// upper exists.
#[test]
fn a_plan_is_installed_only_as_the_kind_it_is() {
    let scratch = Scratch::new("debian-plan-kind");
    let provisioner = |plan: Plan| {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror("https://mirror.example/debian")
            .trust_unsigned(true)
            .plan(plan)
            .fetcher(Canned::new(std::collections::HashMap::new()))
            .build()
            .expect("the builder validates")
    };
    let whole = one_package_plan(&"0".repeat(64), None);
    assert_eq!(whole.kind, PlanKind::WholeRoot);
    let mut increment = whole.clone();
    increment.kind = PlanKind::Increment;
    let increment = Plan::parse_document(&increment.to_document().unwrap()).unwrap();
    assert_eq!(
        increment.kind,
        PlanKind::Increment,
        "the kind is kept in the document"
    );

    let refused = |err: &dyn std::fmt::Display, kind: &str| {
        let err = err.to_string();
        assert!(err.contains(&format!("the plan is {kind}")), "{err}");
    };
    let mut debian = provisioner(increment.clone());
    refused(&debian.resolve().unwrap_err(), "an increment");
    let Err(err) = crate::provision::ensure(scratch.join("root"), &mut debian) else {
        panic!("an increment is not bootstrapped as a whole root");
    };
    refused(&crate::ErrorChain::new(&err), "an increment");
    assert!(!scratch.join("root").exists(), "nothing was made");

    let mut debian = provisioner(whole);
    refused(
        &debian.resolve_layer(scratch.join("base")).unwrap_err(),
        "a whole root",
    );
    let Err(err) = debian.stage_layer(scratch.join("base"), scratch.join("upper")) else {
        panic!("a whole root is not staged as an increment");
    };
    refused(&crate::ErrorChain::new(&err), "a whole root");
    assert!(!scratch.join("upper").exists(), "nothing was made");

    // Each call that installs a kind takes a plan of it.
    assert!(
        !provisioner(increment.clone())
            .resolve_layer(scratch.join("base"))
            .map_err(|err| err.to_string())
            .err()
            .is_some_and(|err| err.contains("the plan is")),
        "an increment passes the kind check, and fails only at the base",
    );
}

/// A plan installing one package, `pool/one.deb` at `sha256`, from one
/// unsigned mirror, stating `size` for it where given.
fn one_package_plan(sha256: &str, size: Option<usize>) -> Plan {
    let size = size
        .map(|size| format!("Size: {size}\n"))
        .unwrap_or_default();
    Plan::parse_document(&format!(
        "Format: ferroday-cage-plan 3\nKind: whole-root\nSuite: trixie\nArchitecture: amd64\n\n\
             Archive: 0\nMirror: https://mirror.example/debian\nSuite: trixie\n\
             Components: main\nRelease-SHA256: {}\nSigned-By:\nSigning-Key:\n\n\
             Package: one\nVersion: 1\nArchitecture: amd64\nSHA256: {sha256}\n\
             Filename: pool/one.deb\nArchive: 0\n{size}",
        "0".repeat(64),
    ))
    .expect("the plan document reads")
}

/// An extract-only bootstrap of `plan`, from a mirror serving `deb` as its
/// one package, with `cache` as the caller's cache.
fn plan_bootstrap(plan: Plan, deb: Vec<u8>, cache: &Path) -> Debian {
    Debian::builder("trixie")
        .architecture("amd64")
        .mirror("https://mirror.example/debian")
        .trust_unsigned(true)
        .plan(plan)
        .extract_only(true)
        .cache_dir(cache)
        .fetcher(Canned::new(
            [(
                "https://mirror.example/debian/pool/one.deb".to_string(),
                deb,
            )]
            .into_iter()
            .collect(),
        ))
        .build()
        .expect("the builder validates")
}

#[test]
fn a_package_replaced_in_the_cache_after_it_was_acquired_is_not_installed() {
    // The run installs from a copy only it writes, so replacing the cache
    // entry once the package has been acquired changes nothing the run
    // reads: the extraction verifies the copy, and dpkg would read it too.
    let dir = Scratch::new("debian-cache-swap");
    let cache = dir.join("cache");
    let deb = deb_of(&data_tar(&[("./etc/marker", 0o644, 0, 0)]));
    let sha256 = Algorithm::Sha256.hex_of(&deb);
    let mut debian = plan_bootstrap(one_package_plan(&sha256, None), deb, &cache);

    let entry = cache.join(format!("{sha256}.deb"));
    let mut swap = |event: DebianEvent<'_>| {
        if let DebianEvent::Extracting { .. } = event {
            // Another writer to the shared cache, replacing the entry by
            // a rename, as anything publishing into a cache does.
            let planted = cache.join("planted");
            cache::seed(&planted, b"not the package");
            std::fs::rename(&planted, &entry).unwrap();
        }
    };
    crate::provision::ensure(dir.join("root"), &mut debian.observe(&mut swap))
        .expect("the run installs what it acquired");
    assert!(dir.join("root/etc/marker").is_file());
    assert_eq!(std::fs::read(&entry).unwrap(), b"not the package");
}

#[test]
fn a_plan_s_size_bounds_its_download() {
    // Installing a plan fetches no index, so the length the plan recorded is
    // the one the download is held to: a mirror answering with more is
    // refused before the bytes are spent, even where they would verify.
    let dir = Scratch::new("debian-plan-size");
    let deb = deb_of(&data_tar(&[("./etc/marker", 0o644, 0, 0)]));
    let sha256 = Algorithm::Sha256.hex_of(&deb);
    let mut debian = plan_bootstrap(
        one_package_plan(&sha256, Some(deb.len() - 1)),
        deb.clone(),
        &dir.join("cache"),
    );
    let outcome = crate::provision::ensure(dir.join("root"), &mut debian);
    assert!(outcome.is_err(), "a body past the plan's Size is refused");
    assert!(!dir.join("cache").join(format!("{sha256}.deb")).exists());

    // The exact length is accepted.
    let mut debian = plan_bootstrap(
        one_package_plan(&sha256, Some(deb.len())),
        deb,
        &dir.join("cache"),
    );
    crate::provision::ensure(dir.join("root"), &mut debian).expect("the plan installs");
}
