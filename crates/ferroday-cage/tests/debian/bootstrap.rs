//! A bootstrap from a fixture repository, without the network: what it
//! extracts, the plan it reports, two repositories merged, the caller's
//! identity-map delegate, a fallback mirror, and what a failed one leaves.

use ferroday_cage::provision::debian::{Debian, DebianEvent, Plan};
use ferroday_cage::provision::{self, ProvisionError, Provisioned};

use super::common::deb_repo::{Pkg, Tar, deb, write_repo};
use super::common::delegate::{Asked, Scripted};
use crate::common;

#[test]
fn hermetic_extract_only_bootstrap() {
    // A self-contained file:// repository, no network and no signature, so
    // the whole acquisition and extraction pipeline runs in CI.
    let dir = common::scratch_dir("debian-hermetic");
    let base = Tar::new()
        .dir("./usr", 0o755)
        .dir("./usr/bin", 0o755)
        .dir("./usr/sbin", 0o755)
        .file("./usr/bin/hello", 0o755, b"#!/bin/true\n")
        // A setgid helper owned by a non-root group, as the base set's
        // shadow helpers are: it extracts root-owned, keeping its mode.
        .file_owned("./usr/sbin/helper", 0o2755, 0, 42, b"x\n")
        .symlink("./bin", "usr/bin")
        .finish();
    let dependency = Tar::new()
        .dir("./usr", 0o755)
        .dir("./usr/lib", 0o755)
        .file("./usr/lib/libdep.so", 0o644, b"lib\n")
        .finish();
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[
            Pkg::required("base", deb(&base), "libdep"),
            Pkg::ordinary("libdep", deb(&dependency)),
        ],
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
    assert_eq!(
        provision::ensure(&rootfs, &mut debian).expect("the hermetic bootstrap runs"),
        Provisioned::Created,
    );

    assert!(rootfs.join("usr/bin/hello").is_file());
    // The dependency was resolved from the base package's Depends and
    // extracted, and the merged-usr symlink is in place.
    assert!(rootfs.join("usr/lib/libdep.so").is_file());
    assert!(rootfs.join("bin").is_symlink());
    let mode = ferroday_cage_testkit::scratch::mode_of(rootfs.join("usr/sbin/helper"));
    assert_eq!(mode, 0o2755, "the setgid bit is preserved");
}

#[test]
fn hermetic_a_bootstrap_establishes_its_map_through_the_callers_delegate() {
    // A range map only a site-specific delegate can establish is one the
    // bundled chain cannot, so every place a bootstrap establishes the map has
    // to ask the caller's delegate: the preflight before any download, and the
    // cage each dpkg wave runs in.
    // The host's own architecture, so a full bootstrap meets no
    // foreign-architecture preflight on a host other than amd64.
    let arch = ferroday_cage::provision::debian::host_architecture();
    let dir = common::scratch_dir("debian-delegate");
    let base = Tar::new()
        .dir("./usr", 0o755)
        .dir("./usr/bin", 0o755)
        .file("./usr/bin/hello", 0o755, b"#!/bin/true\n")
        .finish();
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        &arch,
        &[Pkg::required("base", deb(&base), "")],
    );
    let bootstrap = |delegate: &Scripted, at: &str| {
        let mut debian = Debian::builder("trixie")
            .architecture(&arch)
            .mirror(mirror.clone())
            .trust_unsigned(true)
            .cache_dir(dir.join(format!("{at}-cache")))
            .identity_map(ferroday_cage::IdentityMap::Subordinate)
            .id_mapper(delegate.clone())
            .build()
            .expect("the builder validates");
        let err = provision::ensure(dir.join(at), &mut debian)
            .expect_err("the delegate fails the bootstrap");
        let ProvisionError::Other { source, .. } = err else {
            panic!("expected a Debian error, got {err:?}");
        };
        *source
            .downcast::<ferroday_cage::provision::debian::DebianError>()
            .expect("a Debian error")
    };

    // The preflight asks the delegate, and its refusal stops the bootstrap
    // before a package is downloaded.
    let refusing = Scripted::refusing("the caller's delegate refuses");
    match bootstrap(&refusing, "refused") {
        ferroday_cage::provision::debian::DebianError::Config { reason, .. } => {
            assert!(reason.contains("the caller's delegate refuses"), "{reason}");
        }
        other => panic!("a refused map is a configuration refusal: {other:?}"),
    }
    assert_eq!(
        refusing.asked(),
        [Asked::Resolve(ferroday_cage::IdentityMap::Subordinate)]
    );
    let downloaded = std::fs::read_dir(dir.join("refused-cache"))
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(downloaded, 0, "a package was downloaded before the refusal");

    // So does staging a layer, before it reads the base.
    let refusing = Scripted::refusing("the caller's delegate refuses");
    let mut layered = Debian::builder("trixie")
        .architecture(&arch)
        .mirror(mirror.clone())
        .trust_unsigned(true)
        .identity_map(ferroday_cage::IdentityMap::Subordinate)
        .id_mapper(refusing.clone())
        .build()
        .expect("the builder validates");
    let err = layered
        .stage_layer(dir.join("no-base"), dir.join("upper"))
        .expect_err("the delegate refuses the layer's map");
    let message = ferroday_cage::ErrorChain::new(&err).to_string();
    assert!(
        message.contains("the caller's delegate refuses"),
        "{message}"
    );
    assert_eq!(
        refusing.asked(),
        [Asked::Resolve(ferroday_cage::IdentityMap::Subordinate)]
    );

    // The dpkg wave's cage is launched through it too. Launching one needs a
    // user namespace, which is where the delegate is asked to apply the map.
    if !common::require::userns() {
        return;
    }
    let obliging = Scripted::caller().refusing_to_apply("the caller's delegate will not apply");
    match bootstrap(&obliging, "launched") {
        ferroday_cage::provision::debian::DebianError::Launch(
            ferroday_cage::Error::IdentityMap(refusal),
        ) => {
            assert!(refusal.to_string().contains("will not apply"), "{refusal}");
        }
        other => panic!("the wave's launch fails at the delegate: {other:?}"),
    }
    let asked = obliging.asked();
    assert!(
        matches!(asked.last(), Some(Asked::Apply(_))),
        "the wave's cage was not launched through the delegate: {asked:?}",
    );
}

#[test]
fn hermetic_resolve_reports_the_plan_without_downloading() {
    // resolve() fetches and verifies the release and index and resolves the
    // closure, but downloads no package. Proven by deleting the pool .debs
    // after building the repository: resolve() must still succeed, reading only
    // the release and the index, and report the archive's recorded digests.
    let dir = common::scratch_dir("debian-resolve");
    let repo = dir.join("repo");
    let base = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let dependency = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/lib/libdep.so", 0o644, b"lib\n")
        .finish();
    let base_deb = deb(&base);
    let mirror = write_repo(
        &repo,
        "trixie",
        "amd64",
        &[
            Pkg::required("base", base_deb.clone(), "libdep"),
            Pkg::ordinary("libdep", deb(&dependency)),
        ],
    );
    // Remove the pool so any download would fail; resolve() must not need it.
    std::fs::remove_file(repo.join("pool/base_1.0_amd64.deb")).unwrap();
    std::fs::remove_file(repo.join("pool/libdep_1.0_amd64.deb")).unwrap();

    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .build()
        .expect("the builder validates");
    let plan = debian
        .resolve()
        .expect("resolve reads only the release and index");

    assert_eq!(plan.suite, "trixie");
    assert_eq!(plan.architecture, "amd64");
    // The required base package pulls its dependency; the plan is sorted by name.
    let names: Vec<_> = plan.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["base", "libdep"]);

    let base_plan = plan
        .packages
        .iter()
        .find(|p| p.name == "base")
        .expect("base is in the plan");
    assert_eq!(base_plan.version, "1.0");
    assert_eq!(base_plan.architecture, "amd64");
    assert_eq!(base_plan.filename, "pool/base_1.0_amd64.deb");
    // The reported digest is the archive's, chained from the verified index.
    assert_eq!(
        base_plan.digest.hex(),
        common::deb_repo::sha256_hex(&base_deb)
    );

    // Resolution is deterministic: a second call yields an identical plan.
    assert_eq!(debian.resolve().expect("resolve again"), plan);
}

#[test]
fn hermetic_two_repositories_merge_and_fetch_origin_correctly() {
    // A primary mirror plus an additional trusted file:// repository shipping a
    // custom package. The custom package lives only in the second repository's
    // pool and depends on a library that lives only in the primary; a full
    // extraction succeeds only if each package is fetched from its own
    // repository's mirror, proving origin-correct acquisition and a merged
    // resolution that closes the custom package's dependency against the mirror.
    let dir = common::scratch_dir("debian-two-repos");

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

    let custom_tar = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/custom", 0o755, b"#!/bin/true\n")
        .finish();
    // An ordinary package that depends on the primary's library, so resolving
    // it exercises a cross-repository dependency closure.
    let custom = Pkg::ordinary("custom", deb(&custom_tar)).depending_on("libdep");
    let feature = write_repo(&dir.join("feature"), "trixie", "amd64", &[custom]);

    let feature_repo = ferroday_cage::provision::debian::Repository::builder("trixie")
        .mirror(feature)
        .trust_unsigned(true)
        .name("feature")
        .build()
        .expect("the feature repository validates");

    let rootfs = dir.join("rootfs");
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(primary)
        .trust_unsigned(true)
        .include(["custom"])
        .repository(feature_repo)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .build()
        .expect("the builder validates");

    // The plan draws from both repositories: the base and its library from the
    // primary, the custom package from the feature repository.
    let plan = debian.resolve().expect("the merged plan resolves");
    let mut names: Vec<_> = plan.packages.iter().map(|p| p.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["base", "custom", "libdep"]);

    assert_eq!(
        provision::ensure(&rootfs, &mut debian).expect("the two-repository bootstrap runs"),
        Provisioned::Created,
    );
    // Every package's files are present: the custom package could only have been
    // fetched from the feature repository, its dependency and the base only from
    // the primary.
    assert!(rootfs.join("usr/bin/custom").is_file());
    assert!(rootfs.join("usr/lib/libdep.so").is_file());
    assert!(rootfs.join("usr/bin/x").is_file());
}

#[test]
fn hermetic_resolved_event_reports_the_bootstrap_plan() {
    // A full bootstrap emits DebianEvent::Resolved once the closure is resolved
    // and before the first download, carrying the same plan a standalone
    // resolve() reports. Captured through a progress sink over an extract-only
    // bootstrap, so no configuration wave is needed.
    let dir = common::scratch_dir("debian-resolved-event");
    let base = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let dependency = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/lib/libdep.so", 0o644, b"lib\n")
        .finish();
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[
            Pkg::required("base", deb(&base), "libdep"),
            Pkg::ordinary("libdep", deb(&dependency)),
        ],
    );

    // The sink borrows `reported` for the run; the block scopes that borrow so
    // the plan can be read out afterward.
    let reported: std::cell::RefCell<Option<Plan>> = std::cell::RefCell::new(None);
    let rootfs = dir.join("rootfs");
    {
        let mut sink = |event: DebianEvent<'_>| {
            if let DebianEvent::Resolved { plan, .. } = event {
                *reported.borrow_mut() = Some(plan.clone());
            }
        };
        let mut debian = Debian::builder("trixie")
            .architecture("amd64")
            .mirror(mirror)
            .trust_unsigned(true)
            .cache_dir(dir.join("cache"))
            .extract_only(true)
            .build()
            .expect("the builder validates");
        provision::ensure(&rootfs, &mut debian.observe(&mut sink)).expect("the bootstrap runs");
    }

    let plan = reported
        .into_inner()
        .expect("a Resolved event carried the plan");
    assert_eq!(plan.suite, "trixie");
    assert_eq!(plan.architecture, "amd64");
    let names: Vec<_> = plan.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["base", "libdep"]);
}

#[test]
fn hermetic_mirror_fallback_serves_a_missing_primary() {
    // The primary mirror points at a directory that does not exist, so every
    // fetch 404s there and falls through to the backstop, which serves the whole
    // repository. A successful bootstrap proves the ordered-URL failover.
    let dir = common::scratch_dir("debian-fallback");
    let payload = Tar::new()
        .dir("./usr", 0o755)
        .file("./usr/bin/x", 0o755, b"ok\n")
        .finish();
    let backstop = write_repo(
        &dir.join("backstop"),
        "trixie",
        "amd64",
        &[Pkg::required("base", deb(&payload), "")],
    );
    // A file:// URL to a path that was never created: every resource under it is
    // reported missing, the signal the mirror walk advances past.
    let missing = provision::file_url(&dir.join("does-not-exist")).expect("a file:// URL");

    let rootfs = dir.join("rootfs");
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(missing)
        .mirror_fallback(backstop)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .build()
        .expect("the builder validates");
    assert_eq!(
        provision::ensure(&rootfs, &mut debian).expect("the fallback bootstrap runs"),
        Provisioned::Created,
    );
    assert!(rootfs.join("usr/bin/x").is_file());
}

#[test]
fn hermetic_a_failed_bootstrap_leaves_no_package_cache_behind() {
    // Without a cache directory the packages are downloaded into a sibling of
    // the staging tree — a sibling because an extracted package's entries land
    // under the staging root, so a cache beneath it could be overwritten before
    // it is read. Nothing else clears that sibling: the publication's own
    // cleanup removes the staging tree, and provision::remove removes the
    // destination and its lock. So a failure partway has to take it, or a failed
    // bootstrap leaves a base system's worth of .debs beside a rootfs that was
    // never published.
    //
    // The failure is an escaping archive entry, which happens after the download
    // has populated the cache.
    let dir = common::scratch_dir("debian-failed-cache");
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
        .extract_only(true)
        .build()
        .expect("the builder validates");
    provision::ensure(&rootfs, &mut debian).expect_err("an escaping entry fails the bootstrap");

    assert!(!rootfs.exists(), "a failed bootstrap publishes nothing");
    // The staging tree and the cache beside it, by the names the run derives.
    assert!(!dir.join(".rootfs.staging").exists(), "the staging tree");
    assert!(
        !dir.join(".rootfs.staging.fcage-debs").exists(),
        "the package cache",
    );
    // And nothing else either: what is left is the repository the test wrote
    // and the publication lock, which `provision::remove` clears.
    assert_eq!(common::entries(&dir), ["repo", "rootfs.lock"]);
}
