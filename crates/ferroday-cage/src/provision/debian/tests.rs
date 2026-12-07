use super::*;
use crate::provision::fetch::fixture::{Canned, Uniform};
use crate::scratch::Scratch;

#[test]
fn a_failed_wave_reads_as_the_step_and_the_packages() {
    // The names are the whole point of carrying them, so the rendering is
    // asserted rather than left to the Display arm's own care.
    let named = DebianError::Configure {
        wave: "configure",
        status: ExitStatus::exited(1),
        packages: vec!["systemd".to_string(), "udev".to_string()],
    };
    assert_eq!(
        named.to_string(),
        "the dpkg configure step exited with exit code 1, processing \"systemd\", \"udev\"",
    );
    let unnamed = DebianError::Configure {
        wave: "unpack",
        status: ExitStatus::exited(2),
        packages: Vec::new(),
    };
    assert_eq!(
        unnamed.to_string(),
        "the dpkg unpack step exited with exit code 2",
    );
}

/// One package to acquire, and what the mirror will answer for it.
fn wanted(name: &str, body: &[u8]) -> Wanted {
    Wanted {
        name: name.to_string(),
        digests: Digests::new(Some(Algorithm::Sha256.hex_of(body)), None).unwrap(),
        filename: format!("pool/{name}.deb"),
        size: Some(body.len() as u64),
        origin: 0,
    }
}

/// Acquires `packages` against a transport answering `bodies`, and reports
/// every URL it was asked for.
fn acquire(
    packages: &[Wanted],
    bodies: &[(String, Vec<u8>)],
    archives: &Path,
) -> (Result<Vec<Installable>, ProvisionError>, Vec<String>) {
    let repositories = vec![
        Repository::builder("trixie")
            // Acquisition takes a repository only for its mirror list, and
            // never reads its release; the scheme is what lets the builder
            // accept an unsigned one.
            .mirror("https://mirror.example/debian")
            .trust_unsigned(true)
            .build()
            .expect("the repository builds"),
    ];
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut fetcher = Canned::recording(bodies.iter().cloned().collect(), &asked);
    let outcome = acquire_debs(&mut fetcher, &repositories, packages, archives, &mut Silent);
    let urls = asked.lock().expect("the record is not poisoned").clone();
    (outcome, urls)
}

#[test]
fn a_package_the_batch_delivered_is_not_asked_for_again() {
    // The batch is an optimization over the walk, not a replacement for it,
    // so the two must not both fetch the same package: the walk asks only
    // for what is not in the cache when it runs.
    let scratch = Scratch::new("acquire-batched");
    let one = b"the first package".to_vec();
    let two = b"the second package".to_vec();
    let packages = vec![wanted("one", &one), wanted("two", &two)];
    let bodies = vec![
        (
            "https://mirror.example/debian/pool/one.deb".to_string(),
            one,
        ),
        (
            "https://mirror.example/debian/pool/two.deb".to_string(),
            two,
        ),
    ];

    let (installables, asked) = acquire(&packages, &bodies, scratch.as_ref());
    let installables = installables.expect("both packages arrive");
    assert_eq!(installables.len(), 2);
    assert_eq!(asked.len(), 2, "each package was fetched once: {asked:?}");
    for package in &packages {
        assert!(
            scratch.join(cache_name(&package.digests)).is_file(),
            "{} should be in the cache",
            package.name,
        );
    }
}

#[test]
fn a_package_the_batch_could_not_deliver_falls_to_the_walk() {
    // Nothing about the batch decides that a package is present. A job that
    // does not arrive leaves the cache without it, and the walk behind --
    // which has every mirror rather than the first -- fetches it as though
    // the batch had not run.
    let scratch = Scratch::new("acquire-batch-miss");
    let one = b"the first package".to_vec();
    let two = b"the second package".to_vec();
    let packages = vec![wanted("one", &one), wanted("two", &two)];
    // The transport answers `one` and knows nothing of `two`, so the batch
    // delivers one of the two and the walk asks again for the other.
    let bodies = vec![(
        "https://mirror.example/debian/pool/one.deb".to_string(),
        one.clone(),
    )];

    let (outcome, asked) = acquire(&packages, &bodies, scratch.as_ref());
    assert!(outcome.is_err(), "no mirror serves the second package");
    assert_eq!(
        asked.iter().filter(|url| url.ends_with("/two.deb")).count(),
        2,
        "the batch asked once and the walk asked again: {asked:?}",
    );
    assert!(scratch.join(cache_name(&packages[0].digests)).is_file());
}

#[test]
fn a_package_is_cached_under_its_sha256_where_there_is_one_and_held_to_every_digest() {
    let body = b"the package the index named".to_vec();
    let sha256 = Algorithm::Sha256.hex_of(&body);
    let sha512 = Algorithm::Sha512.hex_of(&body);
    let served = vec![(
        "https://mirror.example/debian/pool/one.deb".to_string(),
        body.clone(),
    )];
    let with = |sha256: Option<String>, sha512: Option<String>| Wanted {
        digests: Digests::new(sha256, sha512).unwrap(),
        ..wanted("one", &body)
    };

    // A SHA-512 alone names the entry, and a SHA-256 does where there is
    // one, so an entry an earlier run cached keeps its name.
    for (package, stem) in [
        (with(None, Some(sha512.clone())), &sha512),
        (with(Some(sha256.clone()), Some(sha512.clone())), &sha256),
    ] {
        let scratch = Scratch::new("acquire-digests");
        let (outcome, _) = acquire(std::slice::from_ref(&package), &served, scratch.as_ref());
        outcome.expect("the bytes are the package");
        assert!(scratch.join(format!("{stem}.deb")).is_file());
    }

    // Either digest differing refuses the bytes, and nothing is published.
    for package in [
        with(Some(sha256.clone()), Some("0".repeat(128))),
        with(Some("0".repeat(64)), Some(sha512.clone())),
    ] {
        let scratch = Scratch::new("acquire-digests-wrong");
        let (outcome, _) = acquire(std::slice::from_ref(&package), &served, scratch.as_ref());
        assert!(outcome.is_err(), "one digest differs");
        assert!(!scratch.join(cache_name(&package.digests)).is_file());
    }
}

#[test]
fn bytes_the_batch_could_not_verify_are_not_published() {
    // The rename is what decides a package is in the cache, and it happens
    // only over bytes whose digest matched. A mirror that serves the wrong
    // body through the batch therefore leaves nothing behind, and the run
    // ends there: the walk would ask the same mirror first and refuse the
    // same body.
    let scratch = Scratch::new("acquire-batch-wrong");
    let package = wanted("one", b"the package the index named");
    let bodies = vec![(
        "https://mirror.example/debian/pool/one.deb".to_string(),
        b"something else entirely".to_vec(),
    )];

    let (outcome, asked) = acquire(std::slice::from_ref(&package), &bodies, scratch.as_ref());
    assert!(outcome.is_err(), "the bytes are not the package");
    assert!(
        !scratch.join(cache_name(&package.digests)).is_file(),
        "nothing unverified reaches the cache",
    );
    // Nothing is left staged either.
    let leftovers: Vec<_> = std::fs::read_dir(scratch.as_ref())
        .expect("the cache directory is readable")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .collect();
    assert!(leftovers.is_empty(), "left behind: {leftovers:?}");
    assert_eq!(asked.len(), 1, "the batch asked, and the walk did not");
}

#[test]
fn a_corrupt_cache_entry_the_batch_misses_is_fetched_from_another_mirror() {
    // An entry left short by a crash is a download waiting to happen, and
    // the walk behind the batch is what has every mirror. Asked only whether
    // the entry exists, the walk would skip it, never ask the backstop, and
    // leave every later run to fail extracting the same corrupt file.
    let scratch = Scratch::new("acquire-corrupt-entry");
    let body = b"the real package".to_vec();
    let package = wanted("one", &body);
    let dest = scratch.join(cache_name(&package.digests));
    std::fs::write(&dest, b"short").expect("the corrupt entry is writable");
    let repositories = vec![
        Repository::builder("trixie")
            .mirror("https://live.example/debian")
            .mirror_fallback("https://snapshot.example/debian")
            .trust_unsigned(true)
            .build()
            .expect("the repository builds"),
    ];
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    // The live mirror has rotated the version out, so the batch, which asks
    // the first mirror only, does not deliver it.
    let mut fetcher = Canned::recording(
        [(
            "https://snapshot.example/debian/pool/one.deb".to_string(),
            body.clone(),
        )]
        .into_iter()
        .collect(),
        &asked,
    );

    acquire_debs(
        &mut fetcher,
        &repositories,
        std::slice::from_ref(&package),
        scratch.as_ref(),
        &mut Silent,
    )
    .expect("the backstop serves the package");

    assert_eq!(
        std::fs::read(&dest).unwrap(),
        body,
        "the entry was replaced"
    );
    let asked = asked.lock().unwrap().clone();
    assert_eq!(
        asked,
        [
            "https://live.example/debian/pool/one.deb",
            "https://live.example/debian/pool/one.deb",
            "https://snapshot.example/debian/pool/one.deb",
        ],
        "the batch, then the walk over every mirror",
    );
}

#[test]
fn a_download_is_announced_over_what_is_being_downloaded() {
    // The event fires for a cache miss and only for one, so counting the
    // plan's packages would report a fetch of one package out of two as
    // reaching two of two. `index` of `total` counts the downloads.
    let scratch = Scratch::new("acquire-download-count");
    let one = b"the first package".to_vec();
    let two = b"the second package".to_vec();
    let packages = vec![wanted("one", &one), wanted("two", &two)];
    // The first is cached already, the everyday state of a second run.
    cache::seed(&scratch.join(cache_name(&packages[0].digests)), &one);
    let repositories = vec![
        Repository::builder("trixie")
            .mirror("https://mirror.example/debian")
            .trust_unsigned(true)
            .build()
            .expect("the repository builds"),
    ];
    let mut fetcher = Canned::new(
        [(
            "https://mirror.example/debian/pool/two.deb".to_string(),
            two,
        )]
        .into_iter()
        .collect(),
    );

    let mut announced: Vec<(String, usize, usize)> = Vec::new();
    let mut sink = |event: DebianEvent<'_>| {
        if let DebianEvent::Downloading {
            package,
            index,
            total,
        } = event
        {
            announced.push((package.to_string(), index, total));
        }
    };
    acquire_debs(
        &mut fetcher,
        &repositories,
        &packages,
        scratch.as_ref(),
        &mut sink,
    )
    .expect("both packages are acquired");
    assert_eq!(announced, [("two".to_string(), 1, 1)]);
}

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

#[test]
fn an_index_that_expands_past_its_stated_length_is_refused() {
    // The release states the uncompressed index's length, and that bounds
    // the decompression the way the compressed length bounds the fetch: a
    // few megabytes of xz may expand into gigabytes the digest says nothing
    // about. Refused, not truncated, so no prefix of it is ever parsed.
    let text = b"Package: p\nVersion: 1\n".repeat(64);
    let compressed = ferroday_cage_testkit::compress::gzip(&text);
    let url = "https://mirror.example/debian/dists/trixie/main/binary-amd64/Packages.gz";

    let err = decompress_index(url, &compressed, text.len() as u64 - 1)
        .expect_err("an index longer than stated is refused");
    // Nothing failed beneath the length, so there is no cause to carry.
    assert!(
        matches!(&err, DebianError::Index { subject, reason, source: None }
                if subject == url && reason.contains("expands past")),
        "{err}",
    );
    assert_eq!(
        decompress_index(url, &compressed, text.len() as u64)
            .unwrap()
            .as_bytes(),
        &text[..],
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
fn a_stream_the_decoder_refuses_is_not_reported_as_too_long() {
    // A corrupt stream and an over-long one are different faults with
    // different remedies, so they read differently, and the decoder's own
    // refusal is the cause rather than a string folded into the reason.
    let text = b"Package: p\nVersion: 1\n".repeat(64);
    let mut corrupt = ferroday_cage_testkit::compress::gzip(&text);
    // Past the ten-byte header, inside the deflate stream.
    for byte in &mut corrupt[12..20] {
        *byte ^= 0xff;
    }
    let url = "https://mirror.example/debian/dists/trixie/main/binary-amd64/Packages.gz";

    let err =
        decompress_index(url, &corrupt, MAX_INDEX_BYTES).expect_err("a corrupt stream is refused");
    match &err {
        DebianError::Index {
            reason,
            source: Some(_),
            ..
        } => assert!(!reason.contains("expands past"), "{err}"),
        other => panic!("expected the decoder's refusal as the cause, got {other:?}"),
    }
    assert!(std::error::Error::source(&err).is_some());
}

#[test]
fn a_release_stating_more_than_the_index_ceiling_is_refused_before_a_fetch() {
    // Whatever a release states bounds an index read into memory, so a length
    // past the ceiling is refused rather than honoured, whichever of the
    // component's files it is stated for. The mirror serves no index at all:
    // asking it for one would be a fetch failure.
    let small = "1234";
    let over = (MAX_INDEX_BYTES + 1).to_string();
    for (packages, compressed) in [(over.as_str(), small), (small, over.as_str())] {
        let digest = Algorithm::Sha256.hex_of(b"");
        let release = format!(
            "Suite: trixie\nArchitectures: amd64\nComponents: main\nSHA256:\n \
             {digest} {compressed} main/binary-amd64/Packages.xz\n \
             {digest} {packages} main/binary-amd64/Packages\n",
        );
        let fetcher = Canned::new(
            [(
                "https://mirror.example/debian/dists/trixie/Release".to_string(),
                release.into_bytes(),
            )]
            .into_iter()
            .collect(),
        );
        let err = Debian::builder("trixie")
            .architecture("amd64")
            .mirror("https://mirror.example/debian")
            .trust_unsigned(true)
            .fetcher(fetcher)
            .build()
            .expect("the builder validates")
            .available()
            .expect_err("a release stating an index past the ceiling is refused");
        assert!(
            matches!(&err, DebianError::Release { reason, .. } if reason.contains(&over)),
            "{err:?}",
        );
    }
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
fn a_verified_release_reports_the_mirror_the_digest_and_the_signing_key() {
    // The three facts a plan's archive record carries that the release body
    // does not itself state, checked against a real Debian release signed by
    // the embedded keyring. The hermetic repository fixtures are unsigned,
    // so this is where the signed branch's wiring is proven.
    const INRELEASE: &[u8] =
        include_bytes!("../../../tests/fixtures/debian-archive/forky-InRelease");
    // The repository builder takes a keyring by path, so the embedded one
    // goes to a file the test owns.
    let scratch = Scratch::new("release-provenance");
    let keyring_path = scratch.join("archive-keyring.gpg");
    std::fs::write(&keyring_path, EMBEDDED_KEYRING).expect("the keyring is writable");

    let repository = Repository::builder("forky")
        .mirror("https://deb.example/debian")
        .keyring(&keyring_path)
        // The fixture is a real release with a real expiry, long past.
        .allow_stale_release(true)
        .build()
        .expect("the repository validates");

    let (release, served) = fetch_release(&mut Uniform::new(INRELEASE), &repository, &mut Silent)
        .expect("the embedded keyring verifies a real Debian release");

    assert_eq!(served.mirror, "https://deb.example/debian");
    assert_eq!(served.signed_by.len(), 1, "{:?}", served.signed_by);
    assert_eq!(served.signed_by[0].len(), 40, "{:?}", served.signed_by);

    // The digest is of the file the mirror served, signature included, so
    // `sha256sum` over the InRelease gives it.
    assert_eq!(served.sha256.hex(), Algorithm::Sha256.hex_of(INRELEASE));

    assert_eq!(release.date(), Some("Tue, 21 Jul 2026 14:11:47 UTC"));
    assert_eq!(release.valid_until(), Some("Tue, 28 Jul 2026 14:11:47 UTC"));
}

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
fn components_join_with_a_paragraph_break_between_them() {
    // An index ends with the last field of its last stanza, not with a
    // blank line, so joining two components end to end would fold the
    // second's first stanza into the first's last one. Nothing downstream
    // would report it: each component verifies against the release on its
    // own, and only the concatenation is wrong, so the packages that stanza
    // named simply stop existing.
    let mut merged = String::new();
    append_component(&mut merged, "Package: a\nVersion: 1\n");
    append_component(&mut merged, "Package: b\nVersion: 2\n");
    assert_eq!(merged, "Package: a\nVersion: 1\n\nPackage: b\nVersion: 2\n");
    let names: Vec<_> = crate::provision::document::parse(&merged)
        .filter_map(|stanza| stanza.get("Package"))
        .collect();
    assert_eq!(names, ["a", "b"], "a component's stanza was absorbed");

    // The join is the same however a component's own file terminates, so a
    // producer that does end its index with a blank line -- or with several
    // -- does not open a gap in the merged text.
    let mut spaced = String::new();
    append_component(&mut spaced, "Package: a\nVersion: 1\n\n\n");
    append_component(&mut spaced, "Package: b\nVersion: 2");
    assert_eq!(spaced, merged);

    // An empty component contributes nothing, and does not leave a stray
    // paragraph break behind: a pool declared before the build that fills
    // it is published empty, and is a component like any other.
    let mut with_empty = String::new();
    append_component(&mut with_empty, "");
    append_component(&mut with_empty, "Package: a\nVersion: 1\n");
    append_component(&mut with_empty, "   \n");
    assert_eq!(with_empty, "Package: a\nVersion: 1\n");
}

/// An uncompressed tar of `(path, mode, uid, gid)` entries: the shape of a
/// `.deb`'s `data.tar`. A path ending in `/` is a directory, which is how
/// the oldest writers marked one and how the parser reads it — so the
/// entries are written as regular files and the trailing slash is what the
/// reader keys on.
fn data_tar(entries: &[(&str, u32, u32, u32)]) -> Vec<u8> {
    let mut tar = ferroday_cage_testkit::tar::Tar::new();
    for (path, mode, uid, gid) in entries {
        tar.file_owned(path, *mode, *uid, *gid, b"");
    }
    tar.finish()
}

/// A `.deb` around a `data.tar`, with the members that precede it: an empty
/// control member, since extraction never reads one.
fn deb_of(data: &[u8]) -> Vec<u8> {
    ferroday_cage_testkit::deb::deb(data)
}

/// Writes each `.deb` into `archives` under its digest, as the download
/// does, and returns the install set naming them.
fn installables(archives: &Path, debs: &[(&str, Vec<u8>)]) -> Vec<Installable> {
    std::fs::create_dir_all(archives).expect("the archive directory is creatable");
    debs.iter()
        .map(|(name, bytes)| {
            let sha256 = Algorithm::Sha256.hex_of(bytes);
            cache::seed(&archives.join(format!("{sha256}.deb")), bytes);
            Installable {
                name: (*name).to_string(),
                deb_path: format!("{}/{sha256}.deb", bootstrap::ARCHIVES),
                digests: Digests::new(Some(sha256), None).unwrap(),
            }
        })
        .collect()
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
fn packages_from_a_callers_cache_are_installed_from_a_private_copy() {
    // dpkg reads each package again minutes after the extraction verified
    // it, by path. From a cache that outlives the run and may be shared,
    // that read is of a file anything with access to the cache can
    // replace, so both read a copy only this run writes.
    let dir = Scratch::new("debian-private-copy");
    let cache = dir.join("cache");
    let tree = dir.join("tree");
    let install = installables(&cache, &[("one", deb_of(&data_tar(&[])))]);
    let name = cache_name(&install[0].digests);

    let private = private_copy(&tree, Some(&cache), &install)
        .expect("the packages are copied")
        .expect("a caller's cache is copied from");
    assert_eq!(private.path(), PackageCache::derived(&tree, DEB_CACHE));
    assert_eq!(
        std::fs::read(private.path().join(&name)).unwrap(),
        std::fs::read(cache.join(&name)).unwrap(),
    );
    // A different file, rather than another name for the same one.
    use std::os::unix::fs::MetadataExt;
    assert_ne!(
        std::fs::metadata(private.path().join(&name)).unwrap().ino(),
        std::fs::metadata(cache.join(&name)).unwrap().ino(),
    );
    let copied = private.path().to_path_buf();
    drop(private);
    assert!(!copied.exists(), "the copy goes with the run");
    assert!(cache.join(&name).is_file(), "the caller's cache stays");

    // Without a cache of the caller's, the run downloaded into its own
    // directory already, and nothing is copied.
    assert!(private_copy(&tree, None, &install).unwrap().is_none());
    // Nor when the caller named that very directory, which stays theirs.
    // The download has created it by the time the copy is asked about.
    let own = PackageCache::derived(&tree, DEB_CACHE);
    let in_own = installables(&own, &[("one", deb_of(&data_tar(&[])))]);
    assert!(private_copy(&tree, Some(&own), &in_own).unwrap().is_none());
    // The same directory spelled another way is the same directory: taken
    // for a copy of the run's own, it would go with the run, and the
    // caller's cache with it.
    std::os::unix::fs::symlink(".", dir.join("via")).expect("the link is creatable");
    let aliased = dir.join(format!("via/tree{DEB_CACHE}"));
    assert_ne!(aliased, own, "the spellings differ");
    assert!(
        private_copy(&tree, Some(&aliased), &in_own)
            .unwrap()
            .is_none()
    );
    assert!(own.join(&name).is_file(), "the caller's cache stays");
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
