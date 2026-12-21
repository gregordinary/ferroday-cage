//! Publishing a local pool: what a provisioner reads back from it, how
//! publishes keep each version, the bytes of a pool file and of its index,
//! and what a pipe, a link or a package's own control fields cannot make a
//! publish do.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use ferroday_cage::provision::debian::{Debian, DebianError, Pool, Repository};
use ferroday_cage::provision::{self, Provisioned};

use super::common::deb_repo::{Pkg, Tar, deb, deb_with_control, write_repo};
use crate::common;

/// The pool the pool tests publish into: a fixed suite, component, and
/// architecture, so each test names only what it is varying.
fn trixie_pool(dir: &Path) -> Pool {
    Pool::at(dir)
        .suite("trixie")
        .component("main")
        .architecture("amd64")
}

#[test]
fn published_pool_is_consumable_by_the_provisioner() {
    // Pool::publish writes a dists/-structured trusted pool from a freshly-built
    // .deb; the provisioner then resolves and extracts against it as an
    // additional repository. The round-trip proves the writer's output parses
    // through the reader, and the pool's bytes are fetchable and extractable.
    let dir = common::scratch_dir("debian-pool-writer");

    let base = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let library = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/lib/libdep.so", 0o644, b"lib\n")
        .finish();
    let primary = write_repo(
        &dir.join("primary"),
        "trixie",
        "amd64",
        &[
            Pkg::required("base", deb(&base), "libdep"),
            Pkg::ordinary("libdep", deb(&library)),
        ],
    );

    // A freshly-built custom package that depends on the primary's library.
    let custom_data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/custom", 0o755, b"#!/bin/true\n")
        .finish();
    let custom_deb = deb_with_control(
        "Package: custom\nVersion: 1.0\nArchitecture: amd64\nMaintainer: test\n\
         Depends: libdep\nDescription: a custom package\n",
        &custom_data,
    );
    let deb_path = dir.join("custom_1.0_amd64.deb");
    std::fs::write(&deb_path, &custom_deb).unwrap();

    let pool = dir.join("pool");
    trixie_pool(&pool)
        .publish([&deb_path])
        .expect("the pool publishes");

    let pool_repo = Repository::builder("trixie")
        .mirror(provision::file_url(&pool).expect("a file:// URL"))
        .trust_unsigned(true)
        .name("localpool")
        .build()
        .expect("the pool repository validates");

    let rootfs = dir.join("rootfs");
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(primary)
        .trust_unsigned(true)
        .include(["custom"])
        .repository(pool_repo)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .build()
        .expect("the builder validates");

    let plan = debian
        .resolve()
        .expect("resolves against the published pool");
    let mut names: Vec<_> = plan.packages.iter().map(|p| p.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["base", "custom", "libdep"]);

    // The custom entry carries the pool path the writer chose and the archive
    // digest of the .deb published there — read from its control member and
    // computed over its bytes.
    let custom = plan
        .packages
        .iter()
        .find(|p| p.name == "custom")
        .expect("the custom package resolved from the pool");
    assert_eq!(custom.version, "1.0");
    assert_eq!(custom.filename, "pool/main/c/custom/custom_1.0_amd64.deb");
    assert_eq!(
        custom.digest.hex(),
        common::deb_repo::sha256_hex(&custom_deb)
    );

    assert_eq!(
        provision::ensure(&rootfs, &mut debian).expect("the bootstrap runs"),
        Provisioned::Created,
    );
    assert!(rootfs.join("usr/bin/custom").is_file());
}

#[test]
fn a_second_component_does_not_retire_the_first() {
    // A pool's release names the sections a reader may resolve, and a reader
    // consults it before it knows which digests to ask for. So publishing a
    // second component into one suite has to leave the first named: the index
    // an earlier publish wrote survives on disk either way, but a section the
    // release does not name cannot be resolved, and the by-hash copies are no
    // escape from that. The proof is the provisioner drawing a package out of
    // each component after both have been published.
    let dir = common::scratch_dir("debian-pool-two-components");

    let base = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let primary = write_repo(
        &dir.join("primary"),
        "trixie",
        "amd64",
        &[Pkg::required("base", deb(&base), "")],
    );

    // One package per component, each with contents of its own, so the two
    // indexes differ and a digest carried across a publish is meaningful.
    let build = |name: &str| {
        let data = Tar::new()
            .dir("./usr", 0o755)
            .file(&format!("./usr/bin/{name}"), 0o755, b"#!/bin/true\n")
            .finish();
        let bytes = deb_with_control(
            &format!(
                "Package: {name}\nVersion: 1.0\nArchitecture: amd64\nMaintainer: test\n\
                 Description: the {name} package\n"
            ),
            &data,
        );
        let path = dir.join(format!("{name}_1.0_amd64.deb"));
        std::fs::write(&path, bytes).unwrap();
        path
    };
    let in_main = build("mainpkg");
    let in_contrib = build("contribpkg");

    let pool = dir.join("pool");
    let publish = |component: &str, package: &Path| {
        Pool::at(&pool)
            .suite("trixie")
            .architecture("amd64")
            .component(component)
            .publish([package])
            .unwrap_or_else(|err| panic!("publishing into {component}: {err}"));
    };
    publish("main", &in_main);
    publish("contrib", &in_contrib);

    let release_text = || std::fs::read_to_string(pool.join("dists/trixie/Release")).unwrap();
    let release = release_text();
    assert!(
        release.contains("Components: contrib main\n"),
        "the second publish retired the first component: {release}",
    );

    // The digest a section is recorded under is what a reader verifies its
    // fetch against, so republishing one component must leave the other's
    // exactly as it was. Anything else breaks a reader that is midway through
    // resolving a component this publish has nothing to do with.
    let digest_of = |release: &str, section: &str| -> String {
        release
            .lines()
            .find(|line| line.ends_with(section))
            .unwrap_or_else(|| panic!("the release does not name {section}: {release}"))
            .split_whitespace()
            .next()
            .expect("a section line begins with its digest")
            .to_string()
    };
    let contrib_before = digest_of(&release, "contrib/binary-amd64/Packages");
    publish("main", &in_main);
    assert_eq!(
        digest_of(&release_text(), "contrib/binary-amd64/Packages"),
        contrib_before,
        "republishing main changed the digest contrib's index is recorded under",
    );

    // Reachability, end to end: resolution verifies each index it fetches
    // against the digest the release records, so drawing a package out of both
    // components is only possible if the release names both sections.
    let pool_repo = Repository::builder("trixie")
        .mirror(provision::file_url(&pool).expect("a file:// URL"))
        .components(["main", "contrib"])
        .trust_unsigned(true)
        .name("localpool")
        .build()
        .expect("the pool repository validates");

    let rootfs = dir.join("rootfs");
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(primary)
        .trust_unsigned(true)
        .include(["mainpkg", "contribpkg"])
        .repository(pool_repo)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .build()
        .expect("the builder validates");

    let plan = debian
        .resolve()
        .expect("both components resolve out of one pool");
    let mut names: Vec<_> = plan.packages.iter().map(|p| p.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["base", "contribpkg", "mainpkg"]);

    assert_eq!(
        provision::ensure(&rootfs, &mut debian).expect("the bootstrap runs"),
        Provisioned::Created,
    );
    // Each package came from its own component's pool directory.
    assert!(rootfs.join("usr/bin/mainpkg").is_file());
    assert!(rootfs.join("usr/bin/contribpkg").is_file());
}

#[test]
fn empty_published_pool_is_a_valid_repository() {
    // A pool published with no .debs is a valid, empty repository: its Release
    // declares the architecture and component, so the provisioner's release
    // check passes and the empty package set contributes nothing. This is the
    // create-the-pool-up-front case before the first component has built.
    let dir = common::scratch_dir("debian-empty-pool");
    let base = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let primary = write_repo(
        &dir.join("primary"),
        "trixie",
        "amd64",
        &[Pkg::required("base", deb(&base), "")],
    );

    let pool = dir.join("pool");
    trixie_pool(&pool)
        .publish::<&Path>([])
        .expect("an empty pool publishes");

    let pool_repo = Repository::builder("trixie")
        .mirror(provision::file_url(&pool).expect("a file:// URL"))
        .trust_unsigned(true)
        .name("empty")
        .build()
        .expect("the empty pool repository validates");

    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(primary)
        .trust_unsigned(true)
        .repository(pool_repo)
        .build()
        .expect("the builder validates");
    let plan = debian
        .resolve()
        .expect("resolution succeeds with an empty pool declared");
    let names: Vec<_> = plan.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["base"], "the empty pool contributes nothing");
}

#[test]
fn published_pool_keeps_the_highest_version_across_calls() {
    // Pool::publish is incremental and idempotent: publishing a higher version
    // supersedes a lower one, and re-publishing the lower one afterward does not
    // regress the index. The resolver draws the highest version, matching the
    // pool's own dedupe.
    let dir = common::scratch_dir("debian-pool-dedupe");
    let base = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let primary = write_repo(
        &dir.join("primary"),
        "trixie",
        "amd64",
        &[Pkg::required("base", deb(&base), "")],
    );

    let data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/tool", 0o755, b"v\n")
        .finish();
    let v1 = deb_with_control(
        "Package: tool\nVersion: 1.0\nArchitecture: amd64\nDescription: a tool\n",
        &data,
    );
    let v2 = deb_with_control(
        "Package: tool\nVersion: 2.0\nArchitecture: amd64\nDescription: a tool\n",
        &data,
    );
    let p1 = dir.join("tool_1.0.deb");
    let p2 = dir.join("tool_2.0.deb");
    std::fs::write(&p1, &v1).unwrap();
    std::fs::write(&p2, &v2).unwrap();

    let pool = dir.join("pool");
    trixie_pool(&pool).publish([&p1]).unwrap();
    trixie_pool(&pool).publish([&p2]).unwrap();
    // Re-publishing the older version must not win over the newer one.
    trixie_pool(&pool).publish([&p1]).unwrap();

    let pool_repo = Repository::builder("trixie")
        .mirror(provision::file_url(&pool).expect("a file:// URL"))
        .trust_unsigned(true)
        .name("pool")
        .build()
        .unwrap();
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(primary)
        .trust_unsigned(true)
        .include(["tool"])
        .repository(pool_repo)
        .build()
        .unwrap();
    let plan = debian.resolve().expect("resolves");
    let tool = plan
        .packages
        .iter()
        .find(|p| p.name == "tool")
        .expect("the tool resolved from the pool");
    assert_eq!(
        tool.version, "2.0",
        "the highest version wins across publish calls",
    );
}

#[test]
fn concurrent_publishes_keep_every_package() {
    // Publishing rebuilds the index from what the pool already holds, so
    // concurrent publishes that each started from the same prior index would
    // silently drop each other's packages. Every package a publish reported as
    // written must be in the final index.
    let dir = common::scratch_dir("debian-pool-concurrent");
    let data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/tool", 0o755, b"v\n")
        .finish();

    // One .deb per publisher, each a distinct package name, so a lost update
    // shows up as a missing name rather than a version regression.
    let names: Vec<String> = (0..8).map(|i| format!("component{i}")).collect();
    let paths: Vec<std::path::PathBuf> = names
        .iter()
        .map(|name| {
            let bytes = deb_with_control(
                &format!(
                    "Package: {name}\nVersion: 1.0\nArchitecture: amd64\nDescription: a part\n"
                ),
                &data,
            );
            let path = dir.join(format!("{name}.deb"));
            std::fs::write(&path, &bytes).unwrap();
            path
        })
        .collect();

    let pool = dir.join("pool");
    let publishers: Vec<_> = paths
        .into_iter()
        .map(|path| {
            let pool = pool.clone();
            std::thread::spawn(move || trixie_pool(&pool).publish([&path]))
        })
        .collect();
    for publisher in publishers {
        publisher
            .join()
            .unwrap()
            .expect("a concurrent publish succeeds");
    }

    let packages =
        std::fs::read_to_string(pool.join("dists/trixie/main/binary-amd64/Packages")).unwrap();
    for name in &names {
        assert!(
            packages.contains(&format!("Package: {name}\n")),
            "{name} was dropped from the index by a concurrent publish",
        );
    }
}

#[test]
fn a_published_release_keeps_resolving_after_later_publishes() {
    // The property that lets a pipeline resolve against the pool while other
    // components publish into it: a reader holding a Release resolves the
    // indexes that Release described, however many publishes land afterward.
    // The Release declares Acquire-By-Hash, and the by-hash copies it names are
    // never rewritten or removed.
    let dir = common::scratch_dir("debian-pool-by-hash");
    let data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/tool", 0o755, b"v\n")
        .finish();
    let write_deb = |name: &str| {
        let bytes = deb_with_control(
            &format!("Package: {name}\nVersion: 1.0\nArchitecture: amd64\nDescription: a part\n"),
            &data,
        );
        let path = dir.join(format!("{name}.deb"));
        std::fs::write(&path, &bytes).unwrap();
        path
    };

    let pool = dir.join("pool");
    trixie_pool(&pool).publish([write_deb("first")]).unwrap();

    // What a reader would have read before the later publishes.
    let release_path = pool.join("dists/trixie/Release");
    let captured = std::fs::read_to_string(&release_path).unwrap();
    assert!(
        captured.contains("Acquire-By-Hash: yes"),
        "the release must direct readers at the immutable index copies",
    );
    let digests: Vec<String> = captured
        .lines()
        .filter(|line| line.starts_with(' '))
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_string)
        .collect();
    assert_eq!(
        digests.len(),
        2,
        "the release names Packages and Packages.gz"
    );

    for name in ["second", "third", "fourth"] {
        trixie_pool(&pool).publish([write_deb(name)]).unwrap();
    }

    // The captured Release is now stale, but everything it named still resolves
    // to the bytes it described.
    let by_hash = pool.join("dists/trixie/main/binary-amd64/by-hash/SHA256");
    for digest in &digests {
        let body = std::fs::read(by_hash.join(digest)).unwrap_or_else(|err| {
            panic!("the index {digest} named by a read Release is gone: {err}")
        });
        assert_eq!(
            common::deb_repo::sha256_hex(&body),
            *digest,
            "a by-hash index must hold the bytes its name claims",
        );
    }

    // And the current Release names the current index, which has everything.
    let packages =
        std::fs::read_to_string(pool.join("dists/trixie/main/binary-amd64/Packages")).unwrap();
    for name in ["first", "second", "third", "fourth"] {
        assert!(
            packages.contains(&format!("Package: {name}\n")),
            "{name} missing"
        );
    }
}

#[test]
fn republishing_identical_bytes_does_not_rewrite_the_pool_file() {
    // Copying identical bytes over themselves would be the only routine rewrite
    // of a file a reader may be fetching, so an unchanged .deb is left alone.
    let dir = common::scratch_dir("debian-pool-idempotent");
    let data = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/tool", 0o755, b"v\n")
        .finish();
    let bytes = deb_with_control(
        "Package: tool\nVersion: 1.0\nArchitecture: amd64\nDescription: a tool\n",
        &data,
    );
    let source = dir.join("tool.deb");
    std::fs::write(&source, &bytes).unwrap();

    let pool = dir.join("pool");
    trixie_pool(&pool).publish([&source]).unwrap();

    let published = pool.join("pool/main/t/tool/tool_1.0_amd64.deb");
    let first = std::fs::metadata(&published).unwrap();

    trixie_pool(&pool).publish([&source]).unwrap();

    let second = std::fs::metadata(&published).unwrap();
    assert_eq!(
        (first.ino(), first.modified().unwrap()),
        (second.ino(), second.modified().unwrap()),
        "republishing identical bytes replaced the pool file",
    );
    assert_eq!(std::fs::read(&published).unwrap(), bytes);
}

/// The `Filename`, `Size`, and `SHA256` the published index records for
/// `package`.
fn published_fields(pool: &Path, package: &str) -> (String, u64, String) {
    let packages =
        std::fs::read_to_string(pool.join("dists/trixie/main/binary-amd64/Packages")).unwrap();
    let stanza = packages
        .split("\n\n")
        .find(|block| {
            block
                .lines()
                .any(|line| line == format!("Package: {package}"))
        })
        .unwrap_or_else(|| panic!("{package} is not in the published index"));
    let field = |name: &str| {
        stanza
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}: ")))
            .unwrap_or_else(|| panic!("the {package} stanza has no {name}"))
            .to_string()
    };
    (
        field("Filename"),
        field("Size").parse().expect("Size is a number"),
        field("SHA256"),
    )
}

#[test]
fn rewriting_a_source_deb_does_not_change_the_pool() {
    // The pool's copy is its own inode, never an alias of the caller's file. A
    // clone shares storage and nothing else, and the streamed fallback shares
    // nothing at all, so a caller that rewrites its .deb in place cannot change
    // bytes a reader is resolving against. A hard link into the pool would be
    // cheaper still and would break exactly this.
    let dir = common::scratch_dir("debian-pool-independent");
    let bytes = deb_with_control(
        "Package: tool\nVersion: 1.0\nArchitecture: amd64\nDescription: a tool\n",
        &Tar::new()
            .dir("./usr", 0o755)
            .file("./usr/bin/tool", 0o755, b"v1\n")
            .finish(),
    );
    let source = dir.join("tool.deb");
    std::fs::write(&source, &bytes).unwrap();

    let pool = dir.join("pool");
    trixie_pool(&pool).publish([&source]).unwrap();

    let published = pool.join("pool/main/t/tool/tool_1.0_amd64.deb");
    assert_ne!(
        std::fs::metadata(&published).unwrap().ino(),
        std::fs::metadata(&source).unwrap().ino(),
        "the pool must hold its own inode, not an alias of the caller's",
    );

    // Rewrite the caller's .deb in place at a different length, then at the
    // same length: a shared inode would carry either straight into the pool.
    let rebuilt = deb_with_control(
        "Package: tool\nVersion: 1.0\nArchitecture: amd64\nDescription: a rebuilt tool\n",
        &Tar::new()
            .dir("./usr", 0o755)
            // Enough to span more tar blocks than the original, so the rewrite
            // genuinely changes the file's length.
            .file("./usr/bin/tool", 0o755, &vec![b'v'; 4096])
            .finish(),
    );
    assert_ne!(rebuilt.len(), bytes.len(), "the rewrite must change length");
    std::fs::write(&source, &rebuilt).unwrap();
    assert_eq!(
        std::fs::read(&published).unwrap(),
        bytes,
        "rewriting the source at a new length changed the pool's copy",
    );

    let mut flipped = bytes.clone();
    *flipped.last_mut().unwrap() ^= 0xff;
    std::fs::write(&source, &flipped).unwrap();
    assert_eq!(
        std::fs::read(&published).unwrap(),
        bytes,
        "rewriting the source in place changed the pool's copy",
    );

    // And the index still describes the file the pool holds.
    let (filename, size, digest) = published_fields(&pool, "tool");
    assert_eq!(filename, "pool/main/t/tool/tool_1.0_amd64.deb");
    assert_eq!(size, bytes.len() as u64);
    assert_eq!(digest, common::deb_repo::sha256_hex(&bytes));
}

#[test]
fn republishing_changed_bytes_replaces_the_file_and_its_digest() {
    // The documented republish case: the archive layout stores one version at
    // one path, so different bytes at the same version replace what is there.
    // The index must follow the file rather than go on describing what the file
    // used to be — the recorded digest and the stored bytes are one claim.
    let dir = common::scratch_dir("debian-pool-republish-changed");
    let control = "Package: tool\nVersion: 1.0\nArchitecture: amd64\nDescription: a tool\n";
    let first = deb_with_control(
        control,
        &Tar::new()
            .dir("./usr", 0o755)
            .file("./usr/bin/tool", 0o755, b"v1\n")
            .finish(),
    );
    // Both payloads fit the same number of tar blocks, so the two .debs are the
    // same length and only their content differs. That is deliberate: it takes
    // the comparison past the length check and onto the digests, the path a
    // rebuild of one component actually takes.
    let second = deb_with_control(
        control,
        &Tar::new()
            .dir("./usr", 0o755)
            .file("./usr/bin/tool", 0o755, b"v2\n")
            .finish(),
    );

    let source = dir.join("tool.deb");
    let pool = dir.join("pool");
    std::fs::write(&source, &first).unwrap();
    trixie_pool(&pool).publish([&source]).unwrap();
    std::fs::write(&source, &second).unwrap();
    trixie_pool(&pool).publish([&source]).unwrap();

    let published = pool.join("pool/main/t/tool/tool_1.0_amd64.deb");
    assert_eq!(
        std::fs::read(&published).unwrap(),
        second,
        "the pool must hold the bytes most recently published",
    );
    let (_, size, digest) = published_fields(&pool, "tool");
    assert_eq!(size, second.len() as u64);
    assert_eq!(digest, common::deb_repo::sha256_hex(&second));
}

#[test]
fn two_builds_of_one_version_in_one_publish_leave_the_index_naming_the_file() {
    // Two components' outputs both built `tool 1.0`, and one of the two is the
    // build the pool already holds. Whichever order they come in, the index
    // and the file at the version's one path describe the later of them.
    let dir = common::scratch_dir("debian-pool-two-builds");
    let control = "Package: tool\nVersion: 1.0\nArchitecture: amd64\nDescription: a tool\n";
    let build = |name: &str, contents: &[u8]| {
        let bytes = deb_with_control(
            control,
            &Tar::new()
                .dir("./usr", 0o755)
                .file("./usr/bin/tool", 0o755, contents)
                .finish(),
        );
        let path = dir.join(name);
        std::fs::write(&path, &bytes).unwrap();
        (path, bytes)
    };
    let (held, held_bytes) = build("held.deb", b"the build the pool holds\n");
    let (other, other_bytes) = build("other.deb", b"another build of it\n");
    let described = |pool: &Path| {
        let (filename, size, digest) = published_fields(pool, "tool");
        let file = std::fs::read(pool.join(&filename)).unwrap();
        assert_eq!(
            (size, digest),
            (file.len() as u64, common::deb_repo::sha256_hex(&file)),
            "the index describes a file other than the one the pool holds",
        );
        file
    };

    for (order, last, name) in [
        ([&other, &held], &held_bytes, "held-last"),
        ([&held, &other], &other_bytes, "other-last"),
    ] {
        let pool = dir.join(name);
        trixie_pool(&pool).publish([&held]).unwrap();
        trixie_pool(&pool).publish(order).unwrap();
        assert_eq!(&described(&pool), last, "published {name}");
    }
}

#[test]
fn a_version_sharing_a_pool_path_never_replaces_the_file_the_index_names() {
    // The archive layout drops the epoch, so `1:1.0-1` and `1.0-1` are stored
    // at one path. The index keeps the higher, and the file at that path must
    // be the one its digest names, whichever publish brings each version and
    // in whichever order.
    let dir = common::scratch_dir("debian-pool-epoch");
    let build = |version: &str, contents: &[u8]| {
        let bytes = deb_with_control(
            &format!(
                "Package: tool\nVersion: {version}\nArchitecture: amd64\nDescription: a tool\n"
            ),
            &Tar::new()
                .dir("./usr", 0o755)
                .file("./usr/bin/tool", 0o755, contents)
                .finish(),
        );
        let path = dir.join(format!("tool-{}.deb", version.replace(':', "-epoch-")));
        std::fs::write(&path, &bytes).unwrap();
        (path, bytes)
    };
    let (epoch, epoch_bytes) = build("1:1.0-1", b"with an epoch\n");
    let (plain, plain_bytes) = build("1.0-1", b"without one\n");
    assert_ne!(epoch_bytes, plain_bytes);

    let held = |pool: &Path| {
        let (filename, size, digest) = published_fields(pool, "tool");
        assert_eq!(filename, "pool/main/t/tool/tool_1.0-1_amd64.deb");
        let file = std::fs::read(pool.join(&filename)).unwrap();
        assert_eq!(
            (size, digest),
            (file.len() as u64, common::deb_repo::sha256_hex(&file)),
            "the index describes a file other than the one the pool holds",
        );
        file
    };

    // The higher version first, then the lower in a later publish: the lower
    // is neither indexed nor written.
    let pool = dir.join("later");
    trixie_pool(&pool).publish([&epoch]).unwrap();
    trixie_pool(&pool).publish([&plain]).unwrap();
    assert_eq!(held(&pool), epoch_bytes);

    // Both in one publish, in either order.
    for (order, name) in [([&epoch, &plain], "falling"), ([&plain, &epoch], "rising")] {
        let pool = dir.join(name);
        trixie_pool(&pool).publish(order).unwrap();
        assert_eq!(held(&pool), epoch_bytes, "published {name}");
    }

    // The lower version first, then the higher: the higher replaces the file
    // and the index follows it.
    let pool = dir.join("upgraded");
    trixie_pool(&pool).publish([&plain]).unwrap();
    assert_eq!(held(&pool), plain_bytes);
    trixie_pool(&pool).publish([&epoch]).unwrap();
    assert_eq!(held(&pool), epoch_bytes);
}

#[test]
fn a_pool_file_another_index_names_keeps_its_bytes() {
    // Every architecture's index names an `Architecture: all` package at one
    // path, and so does every suite publishing it into one component. A publish
    // replacing that file with other bytes would leave the other indexes naming
    // a digest the file no longer has, so it is refused where one of them names
    // the bytes there now, and changes nothing.
    let dir = common::scratch_dir("debian-pool-shared-path");
    let build = |file: &str, package: &str, version: &str, contents: &[u8]| {
        let bytes = deb_with_control(
            &format!(
                "Package: {package}\nVersion: {version}\nArchitecture: all\nDescription: a tool\n"
            ),
            &Tar::new()
                .dir("./usr", 0o755)
                .file("./usr/bin/tool", 0o755, contents)
                .finish(),
        );
        let path = dir.join(file);
        std::fs::write(&path, &bytes).unwrap();
        (path, bytes)
    };
    let (first, first_bytes) = build("first.deb", "tool", "1.0-1", b"one build\n");
    let (second, second_bytes) = build("second.deb", "tool", "1.0-1", b"another build\n");
    let (epoch, _) = build("epoch.deb", "tool", "1:1.0-1", b"with an epoch\n");
    let (other, _) = build("other.deb", "helper", "1.0-1", b"another package\n");
    let shared = "pool/main/t/tool/tool_1.0-1_all.deb";
    let pool_for = |pool: &Path, suite: &str, architecture: &str| {
        Pool::at(pool)
            .suite(suite)
            .component("main")
            .architecture(architecture)
    };
    // The digest an index records for the shared file.
    let recorded = |pool: &Path, index: &str| {
        let packages = std::fs::read_to_string(pool.join(index)).unwrap();
        packages
            .split("\n\n")
            .find(|stanza| stanza.contains(&format!("Filename: {shared}\n")))
            .and_then(|stanza| {
                stanza
                    .lines()
                    .find_map(|line| line.strip_prefix("SHA256: "))
            })
            .unwrap_or_else(|| panic!("{index} does not name {shared}"))
            .to_string()
    };
    let refused_naming = |result: Result<(), DebianError>, index: &str| match result {
        Err(DebianError::Deb { reason, .. }) => assert!(
            reason.contains(shared) && reason.contains(index),
            "the refusal names the file and the index: {reason}"
        ),
        other => panic!("the publish replaced a file {index} names: {other:?}"),
    };
    let amd64 = "dists/trixie/main/binary-amd64/Packages";
    let arm64 = "dists/trixie/main/binary-arm64/Packages";

    // Another architecture's index. The same bytes go into both; other bytes
    // at the same version, or at a version differing only by its epoch, are
    // refused from either side, even in a call that also publishes something
    // the pool can take.
    let pool = dir.join("architectures");
    pool_for(&pool, "trixie", "amd64")
        .publish([&first])
        .unwrap();
    pool_for(&pool, "trixie", "arm64")
        .publish([&first])
        .unwrap();
    refused_naming(pool_for(&pool, "trixie", "arm64").publish([&second]), amd64);
    refused_naming(
        pool_for(&pool, "trixie", "amd64").publish([&other, &second]),
        arm64,
    );
    refused_naming(pool_for(&pool, "trixie", "amd64").publish([&epoch]), arm64);
    assert_eq!(std::fs::read(pool.join(shared)).unwrap(), first_bytes);
    let digest = common::deb_repo::sha256_hex(&first_bytes);
    assert_eq!(recorded(&pool, amd64), digest);
    assert_eq!(recorded(&pool, arm64), digest);
    assert!(
        !pool
            .join("pool/main/h/helper/helper_1.0-1_all.deb")
            .exists(),
        "a refused publish placed none of its packages",
    );

    // Another suite's index, in the same component. Another component is
    // another path, and shares nothing.
    let pool = dir.join("suites");
    pool_for(&pool, "trixie", "amd64")
        .publish([&first])
        .unwrap();
    refused_naming(pool_for(&pool, "forky", "amd64").publish([&second]), amd64);
    Pool::at(&pool)
        .suite("forky")
        .component("contrib")
        .architecture("amd64")
        .publish([&second])
        .unwrap();
    assert_eq!(std::fs::read(pool.join(shared)).unwrap(), first_bytes);

    // An index already naming other bytes than the file holds is not made
    // worse by replacing them, and does not stand in the way of the repair.
    let pool = dir.join("damaged");
    pool_for(&pool, "trixie", "amd64")
        .publish([&first])
        .unwrap();
    pool_for(&pool, "trixie", "arm64")
        .publish([&first])
        .unwrap();
    std::fs::write(pool.join(shared), b"damaged out of band").unwrap();
    pool_for(&pool, "trixie", "amd64")
        .publish([&second])
        .unwrap();
    assert_eq!(std::fs::read(pool.join(shared)).unwrap(), second_bytes);
    assert_eq!(
        recorded(&pool, amd64),
        common::deb_repo::sha256_hex(&second_bytes)
    );
}

/// A named pipe planted at a name a publish meets, which the publish must not
/// open: an open for reading waits for a writer that never comes.
///
/// The test holds the pipe by a descriptor of its own, so it can still ask
/// after the pipe once a publish has replaced the name it was planted at.
struct Pipe {
    /// The pipe itself, held without being opened for reading or writing.
    held: std::os::fd::OwnedFd,
    /// Where it was planted.
    path: std::path::PathBuf,
}

impl Pipe {
    /// Makes a named pipe at `path`.
    fn plant(path: &Path) -> Pipe {
        use rustix::fs::{CWD, FileType, Mode, OFlags, mknodat};
        mknodat(CWD, path, FileType::Fifo, Mode::from_raw_mode(0o644), 0)
            .unwrap_or_else(|errno| panic!("a named pipe at {}: {errno}", path.display()));
        let held = rustix::fs::open(
            path,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap_or_else(|errno| panic!("the named pipe at {}: {errno}", path.display()));
        Pipe {
            held,
            path: path.to_path_buf(),
        }
    }

    /// Whether anything has the pipe open for reading, or is waiting in an
    /// open to.
    ///
    /// An open for writing that does not wait fails with `ENXIO` exactly
    /// where nothing reads, and a reader waiting in its open counts. One that
    /// succeeds also releases that reader, and closing it at once hands the
    /// reader an end of input, so a publish caught waiting goes on.
    fn has_reader(&self) -> bool {
        use rustix::fs::{Mode, OFlags};
        use std::os::fd::AsRawFd as _;
        let reopened = format!("/proc/self/fd/{}", self.held.as_raw_fd());
        match rustix::fs::open(
            reopened.as_str(),
            OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(_writer) => true,
            Err(rustix::io::Errno::NXIO) => false,
            Err(errno) => panic!("the named pipe at {}: {errno}", self.path.display()),
        }
    }
}

/// Publishes `debs` into `pool` on a thread of its own, failing the test if the
/// publish opens one of `pipes`.
///
/// Each pipe is asked after while the publish runs, so a publish that opens one
/// fails the test as soon as it does, and a slow one does not. Past a deadline
/// far beyond any publish, one that has neither returned nor opened a pipe
/// fails the test as well, and its thread is left behind, which ends with the
/// test process.
fn publish_beside(
    pool: &Path,
    debs: Vec<std::path::PathBuf>,
    pipes: &[&Pipe],
) -> Result<(), ferroday_cage::provision::debian::DebianError> {
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::{Duration, Instant};

    const PATIENCE: Duration = Duration::from_secs(60);
    let pool = pool.to_path_buf();
    let (done, outcome) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(trixie_pool(&pool).publish(debs)));
    let deadline = Instant::now().checked_add(PATIENCE).expect("a deadline");
    loop {
        let returned = match outcome.recv_timeout(Duration::from_millis(20)) {
            Ok(returned) => Some(returned),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => panic!("the publish's thread panicked"),
        };
        for pipe in pipes {
            assert!(
                !pipe.has_reader(),
                "the publish opened the named pipe at {}",
                pipe.path.display()
            );
        }
        if let Some(returned) = returned {
            return returned;
        }
        assert!(
            Instant::now() < deadline,
            "the publish neither returned nor opened a named pipe in {PATIENCE:?}"
        );
    }
}

#[test]
fn a_pipe_or_link_at_a_pool_file_is_replaced_rather_than_read() {
    // A republish reads the file the pool already holds at a package's name,
    // and the copy of each index it already holds under its digest, to decide
    // whether to write them again. Neither name is the pool's to trust blindly:
    // a named pipe there would stall the publish on its open, and a link would
    // be followed out of the pool and its target's bytes taken as the pool's.
    // Each is replaced by the file the publish writes instead.
    let dir = common::scratch_dir("debian-pool-planted");
    let bytes = deb_with_control(
        "Package: tool\nVersion: 1.0\nArchitecture: amd64\nDescription: a tool\n",
        &Tar::new()
            .dir("./usr", 0o755)
            .file("./usr/bin/tool", 0o755, b"v\n")
            .finish(),
    );
    let source = dir.join("tool.deb");
    std::fs::write(&source, &bytes).unwrap();
    let pool = dir.join("pool");
    trixie_pool(&pool).publish([&source]).unwrap();

    let published = pool.join("pool/main/t/tool/tool_1.0_amd64.deb");
    let by_hash = pool.join("dists/trixie/main/binary-amd64/by-hash/SHA256");
    let index_digest = common::deb_repo::sha256_hex(
        &std::fs::read(pool.join("dists/trixie/main/binary-amd64/Packages")).unwrap(),
    );
    let index_copy = by_hash.join(&index_digest);
    let is_file = |path: &Path| {
        std::fs::symlink_metadata(path)
            .unwrap()
            .file_type()
            .is_file()
    };
    assert!(is_file(&published) && is_file(&index_copy));

    // A pipe at both names: the republish returns, and each name holds the file
    // the pool wrote.
    let pipes = [&published, &index_copy].map(|planted| {
        std::fs::remove_file(planted).unwrap();
        Pipe::plant(planted)
    });
    publish_beside(&pool, vec![source.clone()], &[&pipes[0], &pipes[1]])
        .expect("the republish succeeds");
    assert!(is_file(&published), "the pipe at the package was replaced");
    assert_eq!(std::fs::read(&published).unwrap(), bytes);
    assert!(
        is_file(&index_copy),
        "the pipe at the index copy was replaced"
    );

    // A link to the same bytes outside the pool reads as already published
    // when it is followed, which would leave the pool serving a file it does
    // not hold. It is replaced with the pool's own copy instead.
    let outside = dir.join("outside.deb");
    std::fs::write(&outside, &bytes).unwrap();
    std::fs::remove_file(&published).unwrap();
    std::os::unix::fs::symlink(&outside, &published).unwrap();
    publish_beside(&pool, vec![source], &[]).expect("the republish succeeds");
    assert!(is_file(&published), "the link at the package was replaced");
    assert_eq!(std::fs::read(&published).unwrap(), bytes);
}

#[test]
fn a_pipe_at_the_index_a_publish_merges_into_fails_it_promptly() {
    // A publish merges into the index the pool already holds, so it cannot go on
    // without reading it: one it skipped would drop every package published
    // before. A named pipe there fails the publish, naming the index, instead of
    // stalling it on the open.
    let dir = common::scratch_dir("debian-pool-planted-index");
    let pool = dir.join("pool");
    trixie_pool(&pool).publish::<&Path>([]).unwrap();
    let index = pool.join("dists/trixie/main/binary-amd64/Packages");
    std::fs::remove_file(&index).unwrap();
    let pipe = Pipe::plant(&index);

    match publish_beside(&pool, Vec::new(), &[&pipe]) {
        Err(ferroday_cage::provision::debian::DebianError::Io { path, .. }) => {
            assert_eq!(path, index, "the failure names the index");
        }
        other => panic!("a pipe at the index is a host failure naming it: {other:?}"),
    }
}

#[test]
fn a_pipe_or_link_offered_as_a_deb_is_refused_without_being_read() {
    // A pipeline publishes what its build sandbox left in a directory the
    // sandbox could write. A named pipe there called `x.deb` would hold the
    // publish forever on its open, and a link called `x.deb` would have the
    // host read a file the sandbox chose and copy it into the pool. Each is
    // refused, promptly, naming the path, and the pool gains nothing.
    let dir = common::scratch_dir("debian-pool-planted-input");
    let pool = dir.join("pool");
    trixie_pool(&pool).publish::<&Path>([]).unwrap();
    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();

    let pipe = out.join("pipe.deb");
    let planted_pipe = Pipe::plant(&pipe);
    let outside = dir.join("outside.deb");
    std::fs::write(
        &outside,
        deb_with_control(
            "Package: planted\nVersion: 1.0\nArchitecture: amd64\nDescription: chosen\n",
            &Tar::new().dir("./usr", 0o755).finish(),
        ),
    )
    .unwrap();
    let link = out.join("link.deb");
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    for planted in [pipe, link] {
        match publish_beside(&pool, vec![planted.clone()], &[&planted_pipe]) {
            Err(ferroday_cage::provision::debian::DebianError::Io { path, .. }) => {
                assert_eq!(path, planted, "the failure names the path offered");
            }
            other => panic!(
                "{} is refused as a host failure: {other:?}",
                planted.display()
            ),
        }
    }
    assert!(
        !pool.join("pool/main/p").exists(),
        "nothing the link named was copied into the pool",
    );
}

/// A package file in `dir` to publish, of the name given and nothing else of
/// note.
fn built(dir: &Path, name: &str) -> std::path::PathBuf {
    let data = Tar::new()
        .file(&format!("./usr/share/{name}"), 0o644, name.as_bytes())
        .finish();
    let path = dir.join(format!("{name}.deb"));
    let control = format!(
        "Package: {name}\nVersion: 1.0\nArchitecture: amd64\nMaintainer: test\n\
         Description: the {name} package\n"
    );
    std::fs::write(&path, deb_with_control(&control, &data)).unwrap();
    path
}

#[test]
fn a_refused_publish_leaves_the_pool_signed() {
    let dir = common::scratch_dir("debian-pool-refused-signed");
    let pool = dir.join("pool");
    trixie_pool(&pool)
        .publish([built(&dir, "tool")])
        .expect("the pool publishes");
    let signed: Vec<_> = ["InRelease", "Release.gpg"]
        .into_iter()
        .map(|name| pool.join("dists/trixie").join(name))
        .collect();
    for path in &signed {
        std::fs::write(path, b"a signature over the release\n").unwrap();
    }
    let broken = dir.join("broken.deb");
    std::fs::write(&broken, b"no package\n").unwrap();
    trixie_pool(&pool)
        .publish([built(&dir, "second"), broken])
        .expect_err("the second file is no package");
    for path in &signed {
        assert!(path.is_file(), "{} went with the refusal", path.display());
    }
    trixie_pool(&pool)
        .publish([built(&dir, "second")])
        .expect("the pool publishes");
    for path in &signed {
        assert!(!path.exists(), "{} outlived its release", path.display());
    }
}

#[test]
fn a_link_at_another_components_index_is_not_named() {
    // Each publish rescans the suite and names every index it holds, so the
    // scan reads indexes this publish did not write. A link at one of them is
    // looked at rather than followed: the release names only the files the
    // pool holds, and a link to bytes elsewhere is not one.
    let dir = common::scratch_dir("debian-pool-linked-index");
    let pool = dir.join("pool");
    trixie_pool(&pool).publish::<&Path>([]).unwrap();
    let contrib = pool.join("dists/trixie/contrib/binary-amd64");
    std::fs::create_dir_all(&contrib).unwrap();
    let outside = dir.join("Packages");
    std::fs::write(&outside, b"").unwrap();
    std::os::unix::fs::symlink(&outside, contrib.join("Packages")).unwrap();
    let pipe = Pipe::plant(&contrib.join("Packages.gz"));

    publish_beside(&pool, Vec::new(), &[&pipe]).expect("the publish succeeds");
    let release = std::fs::read_to_string(pool.join("dists/trixie/Release")).unwrap();
    assert!(
        !release.contains("contrib/"),
        "a link or a pipe was named as an index: {release}",
    );
    assert!(
        release.contains("main/binary-amd64/Packages\n"),
        "{release}"
    );
}

/// A control stanza for `name` at `version`, with the fields every `.deb`
/// carries and nothing else.
fn control_of(name: &str, version: &str) -> String {
    format!(
        "Package: {name}\nVersion: {version}\nArchitecture: amd64\nMaintainer: test\n\
         Description: a test package\n",
    )
}

/// The names of every file under `dir`, recursively, in no particular order.
fn files_under(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            found.extend(files_under(&entry.path()));
        } else {
            found.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    found
}

#[test]
fn a_deb_cannot_choose_where_in_the_pool_it_is_written() {
    // The pool path a `.deb` is stored at is derived from the package's own
    // control stanza, and `Path::join` does not normalize: a `..` in the name
    // survives into the syscall and the kernel resolves it, so a publish would
    // create directories and write a file outside the pool root, as the
    // publishing user. The version reaches the same path through the file-name
    // component. Both are held to the alphabet Debian policy gives them before
    // any path is built from them.
    //
    // The pool is nested several levels inside the scratch directory so that a
    // regression here writes there rather than somewhere a test has no business
    // touching.
    let dir = common::scratch_dir("debian-pool-traversal");
    let pool = dir.join("a/b/c/d/e/pool");
    let data = Tar::new().file("./usr/bin/x", 0o755, b"ok\n").finish();

    let refused = |control: String, note: &str| {
        let path = dir.join("candidate.deb");
        std::fs::write(&path, deb_with_control(&control, &data)).unwrap();
        let reason = trixie_pool(&pool)
            .publish([&path])
            .expect_err(note)
            .to_string();
        assert!(
            reason.contains("Debian policy permits"),
            "{note} was refused for the wrong reason: {reason}",
        );
    };

    refused(control_of("../../../../escaped", "1.0"), "a climbing name");
    refused(control_of("..", "1.0"), "a name that is `..`");
    refused(control_of(".", "1.0"), "a name that is `.`");
    refused(control_of("evil/../../x", "1.0"), "a name with a separator");
    refused(control_of("Evil", "1.0"), "an upper-case name");
    refused(control_of("x", "1.0"), "a one-character name");
    refused(control_of("-lead", "1.0"), "a name starting with a dash");
    refused(control_of("tool", "1.0/../../evil"), "a slashed version");
    refused(control_of("tool", "1.0 2.0"), "a spaced version");
    refused(control_of("tool", ""), "an empty version");

    // Nothing was created along the way to any of those paths: the pool tree a
    // published package lives in was never opened.
    assert!(
        !pool.join("pool").exists(),
        "a refused publish created a pool tree",
    );
    let stray: Vec<String> = files_under(&dir)
        .into_iter()
        .filter(|name| name.contains("escaped") || name.contains("evil"))
        .collect();
    assert!(stray.is_empty(), "a refused publish wrote {stray:?}");

    // An ordinary package still publishes, epoch and all: the check is of the
    // alphabet, not of the punctuation a real version uses.
    let path = dir.join("ok.deb");
    let control = control_of("tool", "2:1.3-1~bpo12+1");
    std::fs::write(&path, deb_with_control(&control, &data)).unwrap();
    trixie_pool(&pool)
        .publish([&path])
        .expect("an ordinary package publishes");
    assert!(
        pool.join("pool/main/t/tool/tool_1.3-1~bpo12+1_amd64.deb")
            .is_file(),
        "the published file is not where the archive convention puts it",
    );
}

#[test]
fn a_deb_cannot_write_its_own_index_entry() {
    // A pool entry is the control file verbatim with Filename, Size, and SHA256
    // appended, and a deb822 reader resolves a field by its first occurrence. A
    // control file carrying one of those would shadow the archive's value: the
    // recorded digest would be one the package chose rather than one taken from
    // the bytes on disk, and the recorded Filename could name another package's
    // file in the same pool.
    //
    // A control file of several paragraphs reaches the same place by another
    // route: the appended fields land on the last, which is then the paragraph
    // that reads back as the entry — under whatever name and version it
    // declares, while the dedupe that placed it keyed on the first. A pool is
    // consumed as [trusted=yes] and ranks alongside the primary archive, where
    // the higher version wins, so an entry a package wrote for itself
    // supersedes the primary archive's.
    let dir = common::scratch_dir("debian-pool-shadowing");
    let pool = dir.join("pool");
    let data = Tar::new().file("./usr/bin/x", 0o755, b"ok\n").finish();

    let refused = |control: String, expected: &str, note: &str| {
        let path = dir.join("candidate.deb");
        std::fs::write(&path, deb_with_control(&control, &data)).unwrap();
        let reason = trixie_pool(&pool)
            .publish([&path])
            .expect_err(note)
            .to_string();
        assert!(
            reason.contains(expected),
            "{note} was refused for the wrong reason: {reason}",
        );
    };

    for field in ["Filename", "Size", "SHA256", "SHA512"] {
        refused(
            format!(
                "{}{field}: pool/main/o/other/other_1.0_amd64.deb\n",
                control_of("tool", "1.0")
            ),
            field,
            &format!("a control file carrying {field}"),
        );
    }
    refused(
        format!(
            "{}\n{}",
            control_of("tool", "1.0"),
            control_of("libc6", "99.0"),
        ),
        "paragraphs",
        "a control file of two paragraphs",
    );

    assert!(
        !pool.join("pool").exists(),
        "a refused publish created a pool tree",
    );

    // The well-formed case still publishes, and the index it writes carries the
    // archive's own values: the digest of the bytes in the pool, and the path
    // the pool chose.
    let path = dir.join("ok.deb");
    let deb = deb_with_control(&control_of("tool", "1.0"), &data);
    std::fs::write(&path, &deb).unwrap();
    trixie_pool(&pool)
        .publish([&path])
        .expect("a well-formed package publishes");
    let index =
        std::fs::read_to_string(pool.join("dists/trixie/main/binary-amd64/Packages")).unwrap();
    assert!(
        index.contains(&format!("SHA256: {}", common::deb_repo::sha256_hex(&deb))),
        "the index does not record the digest of the published bytes: {index}",
    );
    assert!(
        index.contains("Filename: pool/main/t/tool/tool_1.0_amd64.deb"),
        "the index does not record the path the pool chose: {index}",
    );
}

#[test]
fn a_suite_beneath_another_is_no_component_of_it() {
    // A suite may be a path, so one suite's directory can hold another's. The
    // outer one's release lists what was published into it.
    let dir = common::scratch_dir("debian-pool-nested-suite");
    let pool = dir.join("pool");
    let publish = |suite: &str, component: &str, name: &str| {
        Pool::at(&pool)
            .suite(suite)
            .component(component)
            .architecture("amd64")
            .publish([built(&dir, name)])
            .unwrap_or_else(|err| panic!("publishing into {suite}: {err}"));
    };
    publish("buster/updates", "main", "fix");
    publish("buster", "main", "tool");
    publish("buster", "main/debian-installer", "udeb");
    let release = |suite: &str| {
        std::fs::read_to_string(pool.join("dists").join(suite).join("Release")).unwrap()
    };
    let outer = release("buster");
    assert!(
        outer.contains("Components: main main/debian-installer\n") && !outer.contains("updates"),
        "{outer}",
    );
    assert!(release("buster/updates").contains("Components: main\n"));
}

#[test]
fn a_component_named_as_an_index_directory_is_refused() {
    let dir = common::scratch_dir("debian-pool-index-component");
    let package = built(&dir, "tool");
    let pool = |suite: &str, component: &str| {
        Pool::at(dir.join("pool"))
            .suite(suite)
            .component(component)
            .architecture("amd64")
            .publish([&package])
    };
    for (suite, component) in [
        ("trixie", "binary-x"),
        ("trixie", "main/binary-x"),
        ("binary-x", "main"),
    ] {
        let err = pool(suite, component).expect_err("nothing would find the index again");
        assert!(
            matches!(&err, DebianError::Config { .. }) && err.to_string().contains("binary-x"),
            "{err}",
        );
    }
    assert!(!dir.join("pool").exists(), "nothing was written");
}
