use super::archive::fixture::{data_tar, deb_of, installables};
use super::*;
use crate::provision::FetchError;
use crate::provision::digest::{Algorithm, Digest};
use crate::provision::fetch::fixture::Canned;
use crate::scratch::Scratch;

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
    format!(
        "Package: {name}\nVersion: {version}\nArchitecture: amd64\n\
             Filename: pool/{name}_{version}.deb\nSHA256: {}\n{extra}\n",
        Algorithm::Sha256.hex_of(format!("{name}{version}").as_bytes()),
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
        index_stanza("base-files", "13.8", "Priority: required\n"),
        index_stanza("libc6", "2.41", "Priority: required\n"),
    );
    let experimental = format!(
        "{}{}{}",
        index_stanza("libc6", "2.43", "Priority: required\n"),
        index_stanza("tool", "2.0", "Depends: libc6 (>= 2.43)\n"),
        index_stanza("vendor-required", "1.0", "Priority: required\n"),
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
    let index = index_stanza("base-files", "13.8", "Priority: required\n");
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
fn the_builder_requires_a_suite() {
    // A whitespace-only suite is rejected. `Debian` is not `Debug`
    // (it holds trait objects), so this matches rather than unwraps.
    assert!(matches!(
        Debian::builder("  ").build(),
        Err(DebianError::Config { .. })
    ));
}

#[test]
fn the_builder_defaults_are_applied() {
    let debian = Debian::builder("trixie").build().unwrap();
    // A single-mirror bootstrap has exactly the primary repository, carrying
    // the default mirror, components, suite, and a signed trust anchor.
    assert_eq!(debian.repositories.len(), 1);
    let primary = &debian.repositories[0];
    assert_eq!(primary.mirrors, [DEFAULT_MIRROR]);
    assert_eq!(primary.components, ["main"]);
    assert_eq!(primary.suite, "trixie");
    assert!(!primary.trust_unsigned());
    assert!(!debian.architecture.is_empty());
}

#[test]
fn the_primary_anchor_records_whose_keyring_it_is() {
    // The finished root names the keyring package's file for the embedded
    // keyring and writes a caller's at a stem of its own, so the primary
    // has to remember which of the two verified it, whatever the bytes.
    let default = Debian::builder("trixie").build().unwrap();
    assert!(matches!(
        default.repositories[0].trust,
        repository::Trust::Archive
    ));

    let scratch = Scratch::new("primary-anchor-provenance");
    let path = scratch.join("caller.gpg");
    // The embedded keyring's own bytes, named by the caller: still the
    // caller's to keep current.
    std::fs::write(&path, EMBEDDED_KEYRING).unwrap();
    let named = Debian::builder("trixie").keyring(&path).build().unwrap();
    assert!(matches!(
        &named.repositories[0].trust,
        repository::Trust::Signed(bytes) if bytes == EMBEDDED_KEYRING
    ));
}

#[test]
fn the_builder_carries_the_base_priority_and_excludes() {
    // The base priority defaults to required and the exclude list to empty;
    // both builder methods carry their values through to the provisioner.
    let default = Debian::builder("trixie").build().unwrap();
    assert_eq!(default.base_priority, Priority::Required);
    assert!(default.excludes.is_empty());

    let configured = Debian::builder("trixie")
        .base_priority(Priority::Important)
        .exclude(["isc-dhcp-client", "dhcpcd-base"])
        .build()
        .unwrap();
    assert_eq!(configured.base_priority, Priority::Important);
    assert_eq!(configured.excludes, ["isc-dhcp-client", "dhcpcd-base"]);
}

#[test]
fn a_source_date_epoch_reaches_the_maintainer_scripts_only_when_set() {
    let named = |env: &[(String, String)]| {
        env.iter()
            .find(|(name, _)| name == "SOURCE_DATE_EPOCH")
            .map(|(_, value)| value.clone())
    };
    assert_eq!(named(&maintainer_env(None)), None);
    assert_eq!(
        named(&maintainer_env(Some(1_700_000_000))).as_deref(),
        Some("1700000000"),
    );

    let mut debian = Debian::builder("trixie")
        .source_date_epoch(1_700_000_000)
        .build()
        .expect("the builder validates");
    let (config, _) = debian.split();
    assert_eq!(config.source_date_epoch, Some(1_700_000_000));
}

#[test]
fn an_extract_only_increment_is_refused() {
    // A layered build registers its increment by running dpkg over the
    // merged view, which an extract-only run never does.
    let refused = Debian::builder("trixie")
        .base_layer("/var/cache/build/base")
        .extract_only(true)
        .build();
    assert!(
        matches!(&refused, Err(DebianError::Config { reason }) if reason.contains("extract_only")),
        "{refused:?}",
    );
    // Either alone is a configuration.
    assert!(
        Debian::builder("trixie")
            .base_layer("/var/cache/build/base")
            .build()
            .is_ok()
    );
    assert!(Debian::builder("trixie").extract_only(true).build().is_ok());
}

#[test]
fn a_layered_provisioner_is_refused_as_a_whole_root_one() {
    // A provisioner with a base layer stages an increment over it, and a
    // plan set beside one is that increment. Bootstrapping it would install
    // the increment alone into an empty root, and resolving it would report
    // the increment as the whole root. Each is refused before anything is
    // fetched: the fetcher serves nothing.
    let scratch = Scratch::new("debian-layered-whole-root");
    let layered = |plan: Option<Plan>| {
        let builder = Debian::builder("trixie")
            .architecture("amd64")
            .mirror("https://mirror.example/debian")
            .trust_unsigned(true)
            .base_layer(scratch.join("base"))
            .fetcher(Canned::new(std::collections::HashMap::new()));
        match plan {
            Some(plan) => builder.plan(plan),
            None => builder,
        }
        .build()
        .expect("the builder validates")
    };
    for plan in [None, Some(one_package_plan(&"0".repeat(64), None))] {
        let planned = plan.is_some();
        let mut debian = layered(plan);
        let err = debian
            .resolve()
            .expect_err("a layered provisioner is not resolved as a whole root");
        assert!(
            matches!(&err, DebianError::Config { reason } if reason.contains("resolve_layer")),
            "planned {planned}: {err}",
        );
        let whole = scratch.join("whole");
        let Err(err) = crate::provision::ensure(&whole, &mut debian) else {
            panic!("planned {planned}: a base layer was set");
        };
        assert!(
            crate::ErrorChain::new(&err)
                .to_string()
                .contains("stage_layer"),
            "planned {planned}: {err}",
        );
        assert!(!whole.exists(), "planned {planned}: nothing is published");
    }
}

#[test]
fn a_keyring_named_for_a_primary_trusted_unsigned_is_refused() {
    // One setting asks for the release to be verified and the other for it
    // not to be, and neither may quietly win. The keyring is not read: the
    // path named here does not exist, and the refusal is the contradiction
    // rather than the missing file.
    let refused = Debian::builder("trixie")
        .mirror("file:///srv/debs")
        .keyring("/nonexistent/keyring.gpg")
        .trust_unsigned(true)
        .build();
    assert!(
        matches!(&refused, Err(DebianError::Config { reason })
                if reason.contains("trust_unsigned") && reason.contains("keyring.gpg")),
        "{refused:?}",
    );
    // Either alone is a configuration.
    assert!(
        Debian::builder("trixie")
            .mirror("file:///srv/debs")
            .trust_unsigned(true)
            .build()
            .is_ok()
    );
    let scratch = Scratch::new("debian-primary-keyring");
    let keyring = scratch.join("archive-keyring.gpg");
    std::fs::write(&keyring, EMBEDDED_KEYRING).expect("the keyring is writable");
    let mut debian = Debian::builder("trixie")
        .keyring(&keyring)
        .build()
        .expect("a keyring alone is a configuration");
    let (config, _) = debian.split();
    assert!(matches!(
        config.repositories[0].trust,
        repository::Trust::Signed(_)
    ));
}

#[test]
fn a_negative_source_date_epoch_is_refused() {
    // The account tools read the variable as unsigned and date from the
    // clock when it is negative, so the setting would silently do nothing.
    // Zero is 1970 and is a date they accept.
    let refused = Debian::builder("trixie").source_date_epoch(-1).build();
    assert!(
        matches!(&refused, Err(DebianError::Config { reason }) if reason.contains("negative")),
        "{refused:?}",
    );
    assert!(
        Debian::builder("trixie")
            .source_date_epoch(0)
            .build()
            .is_ok()
    );
}

#[test]
fn an_unsigned_http_primary_is_refused() {
    // The primary repository enforces the same unsigned-over-http refusal
    // the flattened configuration did.
    assert!(matches!(
        Debian::builder("trixie")
            .mirror("http://deb.debian.org/debian")
            .trust_unsigned(true)
            .build(),
        Err(DebianError::Config { .. })
    ));
}

#[test]
fn an_additional_repository_follows_the_primary() {
    let extra = Repository::builder("trixie")
        .mirror("file:///srv/local-debs")
        .trust_unsigned(true)
        .name("local")
        .build()
        .expect("the repository validates");
    let debian = Debian::builder("trixie")
        .repository(extra)
        .build()
        .expect("the builder validates");
    assert_eq!(debian.repositories.len(), 2);
    // The primary is element zero; the additional repository follows.
    assert_eq!(debian.repositories[0].mirrors, [DEFAULT_MIRROR]);
    assert_eq!(debian.repositories[1].name.as_deref(), Some("local"));
}

#[test]
fn two_packages_shipping_one_owned_path_derive_one_statoverride_record() {
    // dpkg treats two records for one path as an unrecoverable fatal error,
    // and a closure reaches that honestly: a package that `Replaces` files
    // of another without conflicting with it ships a path the other ships
    // too, and both are selected, and tar permits one data.tar to list a
    // path twice besides. Both shapes are here, and both have to collapse.
    let dir = Scratch::new("statoverride-duplicate");
    let archives = dir.join("archives");
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

    let first = deb_of(&data_tar(&[("./usr/sbin/helper", 0o2755, 0, 42)]));
    let second = deb_of(&data_tar(&[
        // The same path a second package already shipped, at another mode.
        ("./usr/sbin/helper", 0o4755, 0, 42),
        // And a path this one lists twice within its own data member.
        ("./usr/bin/tool", 0o2755, 0, 42),
        ("./usr/bin/tool", 0o755, 0, 42),
    ]));
    let install = installables(&archives, &[("first", first), ("second", second)]);

    let overrides = extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent)
        .expect("both packages extract");

    // One record per path, each carrying the mode of the file that survived
    // — the last entry to describe it, which is the extraction's own rule.
    assert_eq!(
        overrides.render(),
        "root root 755 /usr/bin/tool\nroot root 4755 /usr/sbin/helper\n",
    );
}

#[test]
fn an_unrepresentable_path_is_refused_naming_its_package_with_its_control_characters_escaped() {
    // The path is the package's own spelling, and the newline that makes
    // it unrepresentable in a statoverride record is a control character
    // the refusal would otherwise write to the terminal raw, beside
    // whatever else the path carries.
    let hostile = crate::failure::hostile::TEXT;
    let dir = Scratch::new("malformed-entry");
    let archives = dir.join("archives");
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
    let path = format!("./usr/sbin/{hostile}\nhelper");
    let shipped = deb_of(&data_tar(&[(path.as_str(), 0o4755, 0, 42)]));
    let install = installables(&archives, &[("shipper", shipped)]);

    let Err(ProvisionError::Other { source }) =
        extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent)
    else {
        panic!("the path is refused");
    };
    let refused = source
        .downcast_ref::<DebianError>()
        .expect("the refusal is the layer's own");
    assert!(
        matches!(refused, DebianError::MalformedEntry { package, .. } if package == "shipper"),
        "{refused:?}",
    );
    crate::failure::hostile::assert_escaped(&crate::ErrorChain::new(refused).to_string());
}

#[test]
fn an_increment_takes_its_layout_from_the_base_it_is_staged_over() {
    // A whole root is given the merged-usr farm; an increment is not, since
    // its base already decides what `/bin` is. Over a merged-usr base the
    // package's `bin/` entry goes through the base's link, carried up into
    // the upper. Over a base that keeps `/bin` a directory, it merges with
    // that directory, where a farm in the upper would have hidden it behind
    // a link.
    let dir = Scratch::new("layered-layout");
    let archives = dir.join("archives");
    let tool = deb_of(&data_tar(&[("./bin/tool", 0o755, 0, 0)]));
    let install = installables(&archives, &[("tool", tool)]);

    let merged = dir.join("merged-base");
    std::fs::create_dir_all(merged.join("usr/bin")).expect("the base is laid out");
    std::os::unix::fs::symlink("usr/bin", merged.join("bin")).expect("a link");
    let upper = dir.join("upper-merged");
    std::fs::create_dir_all(&upper).expect("the upper is creatable");
    extract_packages(
        &upper,
        Some((&merged, Ownership::default())),
        "amd64",
        &install,
        &archives,
        &mut Silent,
    )
    .expect("the increment extracts");
    assert!(upper.join("usr/bin/tool").is_file());
    assert_eq!(
        std::fs::read_link(upper.join("bin")).expect("the base's link is carried up"),
        Path::new("usr/bin"),
    );
    assert!(
        std::fs::symlink_metadata(upper.join("lib")).is_err(),
        "no farm is laid into the upper",
    );

    let split = dir.join("split-base");
    std::fs::create_dir_all(split.join("bin")).expect("the base is laid out");
    std::fs::create_dir_all(split.join("usr/bin")).expect("the base is laid out");
    let upper = dir.join("upper-split");
    std::fs::create_dir_all(&upper).expect("the upper is creatable");
    extract_packages(
        &upper,
        Some((&split, Ownership::default())),
        "amd64",
        &install,
        &archives,
        &mut Silent,
    )
    .expect("the increment extracts");
    assert!(
        std::fs::symlink_metadata(upper.join("bin"))
            .expect("the upper holds the directory")
            .is_dir(),
        "a directory that merges with the base's own",
    );
    assert!(upper.join("bin/tool").is_file());
    assert!(!upper.join("usr/bin/tool").exists());
}

#[test]
fn the_rootfs_root_takes_the_bootstrap_s_mode_and_not_a_package_s() {
    // Every `.deb` ships a `./` entry, so a tree assembled from several
    // would otherwise take the mode of whichever was extracted last — an
    // arbitrary choice among packages that describe their own contents and
    // say nothing about the tree being assembled from them. A package
    // shipping `./` as 0700 would leave a rootfs the caller has to chmod
    // before anything can traverse it.
    use std::os::unix::fs::PermissionsExt;

    let dir = Scratch::new("rootfs-root-mode");
    let archives = dir.join("archives");
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

    let closed = deb_of(&data_tar(&[
        ("./", 0o700, 0, 0),
        ("./usr/bin/x", 0o755, 0, 0),
    ]));
    let install = installables(&archives, &[("closed", closed)]);
    extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent)
        .expect("the package extracts");

    let mode = std::fs::metadata(&staging).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, ROOTFS_ROOT_MODE, "the package chose the root's mode");
}

#[test]
fn a_package_cannot_redirect_the_dpkg_database_out_of_the_tree() {
    // The database is initialized after every package's files are down, so
    // a package is free to have shipped its paths, a link out of the tree
    // among them. Both shapes: the status file itself, and the directory
    // the database lives in.
    let dir = Scratch::new("dpkg-database-links");
    let outside = dir.join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let target = outside.join("created-by-the-bootstrap");

    let mut status = ferroday_cage_testkit::tar::Tar::new();
    status
        .dir("./var/", 0o755)
        .dir("./var/lib/", 0o755)
        .dir("./var/lib/dpkg/", 0o755)
        .symlink("./var/lib/dpkg/status", target.to_str().unwrap());
    let mut database = ferroday_cage_testkit::tar::Tar::new();
    database
        .dir("./var/", 0o755)
        .dir("./var/lib/", 0o755)
        .symlink("./var/lib/dpkg", outside.to_str().unwrap());

    let stage = |tag: &str, data: &[u8]| {
        let archives = dir.join(format!("{tag}-archives"));
        let staging = dir.join(format!("{tag}-staging"));
        std::fs::create_dir_all(&staging).unwrap();
        let install = installables(&archives, &[("hostile", deb_of(data))]);
        let outcome = extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent);
        assert!(
            ferroday_cage_testkit::scratch::entries(&outside).is_empty(),
            "{tag}: the bootstrap wrote outside the tree: {:?}",
            ferroday_cage_testkit::scratch::entries(&outside),
        );
        (staging, outcome)
    };

    // A name the package took is left as the package laid it: the link
    // resolves inside the tree, which is what it means to dpkg reading it
    // from inside the sandbox, and nothing is written through it.
    let (staging, outcome) = stage("status", &status.finish());
    outcome.expect("the tree is staged");
    assert!(
        std::fs::symlink_metadata(staging.join("var/lib/dpkg/status"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(staging.join("var/lib/dpkg/available").is_file());

    // A database directory that resolves, inside the tree, to nothing is a
    // tree dpkg could not use either, and the staging fails rather than
    // creating the directory anywhere else.
    let (_, outcome) = stage("database", &database.finish());
    assert!(outcome.is_err(), "the dangling database is refused");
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

/// A plan installing one package, `pool/one.deb` at `sha256`, from one
/// unsigned mirror, stating `size` for it where given.
fn one_package_plan(sha256: &str, size: Option<usize>) -> Plan {
    let size = size
        .map(|size| format!("Size: {size}\n"))
        .unwrap_or_default();
    Plan::parse_document(&format!(
        "Format: ferroday-cage-plan 2\nSuite: trixie\nArchitecture: amd64\n\n\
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
