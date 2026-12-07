//! Integration tests for the Debian userland provisioner.

#[path = "../common/mod.rs"]
mod common;

use std::path::Path;

use common::deb_repo::{Pkg, Tar, deb, write_repo};
use ferroday_cage::provision::debian::{Debian, DebianError, Plan, Repository, UnheldReason};
use ferroday_cage::provision::digest::{Algorithm, Digest};
use ferroday_cage::provision::{self, Provisioned};
mod available;
mod bootstrap;
mod layer;
mod live;
mod plan;
mod pool;
mod refusal;

/// A payload for a fixture package: one file under `/usr/bin` named for it.
fn payload(name: &str) -> Vec<u8> {
    deb(&Tar::new()
        .dir("./usr", 0o755)
        .dir("./usr/bin", 0o755)
        .file(&format!("./usr/bin/{name}"), 0o755, b"#!/bin/true\n")
        .finish())
}

/// A fetcher that records every URL it is asked for and otherwise reads from
/// the `file://` mirrors the hermetic fixtures write.
///
/// The `.deb` fetch has to work for a pinned install to finish, so this wraps
/// the ordinary transport rather than replacing it: the assertion is about what
/// was *not* asked for.
#[derive(Default)]
struct Watching {
    asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl ferroday_cage::provision::Fetch for Watching {
    fn fetch(
        &mut self,
        request: &ferroday_cage::provision::FetchRequest<'_>,
        sink: &mut dyn std::io::Write,
    ) -> Result<(), ferroday_cage::provision::FetchError> {
        self.asked
            .lock()
            .expect("the URL log is not poisoned")
            .push(request.url().to_string());
        ferroday_cage::provision::HttpFetch::new().fetch(request, sink)
    }
}

/// A package at an explicit version, which [`Pkg::ordinary`] fixes at `1.0`.
fn at_version(name: &str, version: &str, deb: Vec<u8>) -> Pkg {
    Pkg {
        version: version.to_string(),
        ..Pkg::ordinary(name, deb)
    }
}

/// A payload at a fixed path carrying the given bytes, so two builds of one
/// package are told apart by what they installed rather than by where.
fn payload_holding(contents: &[u8]) -> Vec<u8> {
    deb(&Tar::new()
        .dir("./usr", 0o755)
        .dir("./usr/bin", 0o755)
        .file("./usr/bin/x", 0o755, contents)
        .finish())
}

#[test]
fn hermetic_a_pin_selects_its_version_where_the_archive_offers_a_higher_one() {
    // What a pin is for: the archive has published since the plan was taken and
    // still offers both versions, as a snapshot mirror does. The unpinned
    // resolution takes the newer one and the pinned resolution does not, from
    // the same archive in the same test.
    let dir = common::scratch_dir("debian-pin-selects");
    let repo = dir.join("repo");
    let old = payload_holding(b"one\n");
    let new = payload_holding(b"two\n");
    let mirror = write_repo(
        &repo,
        "trixie",
        "amd64",
        &[
            Pkg {
                priority: "required".to_string(),
                ..at_version("base", "1.0", old.clone())
            },
            Pkg {
                priority: "required".to_string(),
                ..at_version("base", "2.0", new)
            },
        ],
    );

    let build = || {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(mirror.clone())
            .trust_unsigned(true)
            .cache_dir(dir.join("cache"))
            .extract_only(true)
    };

    // Unpinned, the archive's newest wins.
    let live = build().build().expect("the builder validates");
    let live = live_resolve(live);
    assert_eq!(live.packages[0].version, "2.0");

    // Pinned to the older one, the resolution holds there — and reports the
    // digest of the version it held to, not the one it passed over.
    let mut pin = live.clone();
    pin.packages[0].version = "1.0".to_string();
    pin.packages[0].digest = Digest::new(Algorithm::Sha256, &common::deb_repo::sha256_hex(&old))
        .expect("a SHA-256 is a digest");
    pin.packages[0].filename = "pool/base_1.0_amd64.deb".to_string();

    let mut debian = build().pin(pin).build().expect("the pin validates");
    let held = debian.resolve().expect("the pinned version is offered");
    assert_eq!(held.packages[0].version, "1.0");
    assert_eq!(
        held.packages[0].digest.hex(),
        common::deb_repo::sha256_hex(&old)
    );

    // And the bootstrap installs what the pin held to, not what the archive
    // would have chosen.
    let rootfs = dir.join("rootfs");
    assert_eq!(
        provision::ensure(&rootfs, &mut debian).expect("the pinned bootstrap runs"),
        Provisioned::Created,
    );
    assert_eq!(std::fs::read(rootfs.join("usr/bin/x")).unwrap(), b"one\n");
}

/// Resolves a bootstrap, taking it by value so a builder chain reads in one
/// expression.
fn live_resolve(mut debian: Debian) -> Plan {
    debian.resolve().expect("the resolution runs")
}

#[test]
fn hermetic_a_pin_the_archive_has_moved_past_names_what_it_offers() {
    // The archive replaced the version rather than keeping both, which is what
    // an ordinary suite does. The pin cannot be held, and the refusal says what
    // is there instead rather than only that something is missing.
    let dir = common::scratch_dir("debian-pin-moved");
    let repo = dir.join("repo");
    let mirror = write_repo(
        &repo,
        "trixie",
        "amd64",
        &[Pkg {
            priority: "required".to_string(),
            ..at_version("base", "1.0", payload_holding(b"one\n"))
        }],
    );
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror.clone())
        .trust_unsigned(true)
        .build()
        .expect("the builder validates");
    let pin = debian.resolve().expect("the first resolution runs");

    // The archive publishes 2.0 over 1.0, and drops the package `gone`
    // entirely — the two failures a pin distinguishes.
    write_repo(
        &repo,
        "trixie",
        "amd64",
        &[Pkg {
            priority: "required".to_string(),
            ..at_version("base", "2.0", payload_holding(b"two\n"))
        }],
    );

    let mut dropped = pin.clone();
    let mut gone = dropped.packages[0].clone();
    gone.name = "gone".to_string();
    dropped.packages.push(gone);

    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .pin(dropped)
        .build()
        .expect("the pin validates against the configuration");

    let refusal = debian.resolve().expect_err("the pin cannot be held");
    let rendered = refusal.to_string();
    assert!(rendered.contains("base is pinned to 1.0"), "{rendered}");
    assert!(rendered.contains("offer 2.0"), "{rendered}");
    assert!(
        rendered.contains("gone is pinned to 1.0 and the archives offer no version of it"),
        "{rendered}",
    );
    // Reported in name order, so a diff across two archive publishes is stable.
    assert!(
        rendered.find("base is pinned").unwrap() < rendered.find("gone is pinned").unwrap(),
        "{rendered}",
    );
}

#[test]
fn hermetic_a_pin_holds_the_archive_half_and_lets_a_local_build_float() {
    // The shape a pin exists for. The archive half of a build is fixed by a
    // committed document; the half the build compiles for itself is published
    // to a local repository and pinned by nothing, because a compile that is
    // not byte-reproducible produces a different digest each time. Handing the
    // whole plan to plan() refuses that build; pinning only the archive half
    // resolves it.
    let dir = common::scratch_dir("debian-pin-local");
    let archive = write_repo(
        &dir.join("archive"),
        "trixie",
        "amd64",
        &[Pkg::required("base", payload_holding(b"base\n"), "")],
    );
    let local = dir.join("local");
    let built = write_repo(
        &local,
        "trixie",
        "amd64",
        &[at_version(
            "kernel",
            "6.12",
            payload_holding(b"first compile\n"),
        )],
    );

    let local_repo = Repository::builder("trixie")
        .mirror(built.clone())
        .trust_unsigned(true)
        .name("local")
        .build()
        .expect("the local repository validates");
    // A plan names every package to install, so the replay below composes with
    // no include(); the selecting builds carry one and the replay does not.
    let base = |repo: Repository| {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(archive.clone())
            .trust_unsigned(true)
            .repository(repo)
            .cache_dir(dir.join("cache"))
            .extract_only(true)
    };
    let build = |repo: Repository| base(repo).include(["kernel"]);

    let mut debian = build(local_repo.clone())
        .build()
        .expect("the builder validates");
    let plan = debian.resolve().expect("the first resolution runs");
    assert_eq!(plan.packages.len(), 2, "{plan:?}");

    // The kernel is compiled again and differs in a byte, as a build that is
    // not byte-reproducible does.
    write_repo(
        &local,
        "trixie",
        "amd64",
        &[at_version(
            "kernel",
            "6.12",
            payload_holding(b"second compile\n"),
        )],
    );

    // The whole plan replayed verbatim fetches by the digest of the first
    // compile, which nothing now serves.
    let mut verbatim = base(local_repo.clone())
        .plan(plan.clone())
        .build()
        .expect("the plan validates against the configuration");
    let rootfs = dir.join("replayed");
    let refusal = provision::ensure(&rootfs, &mut verbatim)
        .expect_err("the recompiled kernel does not match the recorded digest");
    let reported = ferroday_cage::ErrorChain::new(&refusal).to_string();
    assert!(
        reported.contains("digest the archive recorded"),
        "{reported}",
    );

    // The same plan with the locally built half dropped holds the archive and
    // resolves the kernel at whatever the local repository now serves.
    let mut pin = plan;
    pin.packages.retain(|package| package.name != "kernel");
    let mut debian = build(local_repo)
        .pin(pin)
        .build()
        .expect("the pin validates against the configuration");
    let rootfs = dir.join("pinned");
    assert_eq!(
        provision::ensure(&rootfs, &mut debian).expect("the pinned bootstrap runs"),
        Provisioned::Created,
    );
    assert_eq!(
        std::fs::read(rootfs.join("usr/bin/x")).unwrap(),
        b"second compile\n",
    );
}

#[test]
fn hermetic_one_version_published_twice_over_different_bytes_is_refused() {
    // The version matches and the bytes do not, which is the event a recorded
    // digest exists to catch. Nothing else in the resolution notices: the
    // archive's own index is internally consistent and its release signs it.
    let dir = common::scratch_dir("debian-pin-rebuilt");
    let repo = dir.join("repo");
    let mirror = write_repo(
        &repo,
        "trixie",
        "amd64",
        &[Pkg::required("base", payload_holding(b"one\n"), "")],
    );
    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror.clone())
        .trust_unsigned(true)
        .build()
        .expect("the builder validates");
    let pin = debian.resolve().expect("the first resolution runs");

    // Republished at the same version over different bytes.
    write_repo(
        &repo,
        "trixie",
        "amd64",
        &[Pkg::required("base", payload_holding(b"two\n"), "")],
    );

    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .pin(pin)
        .build()
        .expect("the pin validates against the configuration");
    let refusal = debian
        .resolve()
        .expect_err("the archive records other bytes for the pinned version")
        .to_string();
    assert!(
        refusal.contains("base 1.0 is pinned to the SHA-256 digest"),
        "{refusal}"
    );
}

#[test]
fn hermetic_a_pin_composes_with_the_selection_a_plan_contradicts() {
    // The whole of what separates a pin from a plan: a plan names every package
    // to install, so include() has nothing to add and is refused; a pin names
    // the versions a selection resolves to and says nothing about what is
    // selected, so the same include() composes with it.
    let dir = common::scratch_dir("debian-pin-composes");
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[
            Pkg::required("base", payload_holding(b"base\n"), ""),
            Pkg::ordinary("extra", payload_holding(b"extra\n")),
        ],
    );
    let build = || {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(mirror.clone())
            .trust_unsigned(true)
    };
    let mut debian = build().build().expect("the builder validates");
    let plan = debian.resolve().expect("the base resolution runs");

    // The same plan, the same include, and opposite outcomes.
    let refusal = build()
        .include(["extra"])
        .plan(plan.clone())
        .build()
        .expect_err("a plan and an include contradict")
        .to_string();
    assert!(refusal.contains("include()"), "{refusal}");

    let mut debian = build()
        .include(["extra"])
        .pin(plan.clone())
        .build()
        .expect("a pin and an include compose");
    let resolved = debian.resolve().expect("the pinned resolution runs");
    let names: Vec<_> = resolved.packages.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["base", "extra"]);

    // A plan and a pin at once are refused: a plan resolves nothing, so there
    // is no resolution left for a pin to hold.
    let refusal = build()
        .plan(plan.clone())
        .pin(plan.clone())
        .build()
        .expect_err("a plan and a pin contradict")
        .to_string();
    assert!(refusal.contains("drop one of the two"), "{refusal}");

    // A pin resolved for another coordinate is refused where it cannot mean
    // anything, exactly as a plan is.
    let mut foreign = plan;
    foreign.architecture = "riscv64".to_string();
    let refusal = build()
        .pin(foreign)
        .build()
        .expect_err("a pin for another architecture is refused")
        .to_string();
    assert!(refusal.contains("riscv64"), "{refusal}");
}

/// Writes a repository for `suite` into `dir` that ranks itself as a backports
/// suite does, `NotAutomatic` and `ButAutomaticUpgrades`, and declares it.
fn backports_repository(dir: &Path, suite: &str, packages: &[Pkg]) -> Repository {
    let mirror = write_repo(dir, suite, "amd64", packages);
    let release = dir.join(format!("dists/{suite}/Release"));
    let mut text = std::fs::read_to_string(&release).unwrap();
    text.push_str("NotAutomatic: yes\nButAutomaticUpgrades: yes\n");
    std::fs::write(&release, text).unwrap();
    Repository::builder(suite)
        .mirror(mirror)
        .trust_unsigned(true)
        .name("backports")
        .build()
        .expect("the backports repository validates")
}

#[test]
fn hermetic_a_pin_refuses_a_release_that_does_not_offer_the_pinned_version() {
    // The pin holds the kernel at the version trixie offers, and the install
    // list asks for it from backports, which offers a newer one. Taking
    // backports' version would resolve the kernel around its pin, and taking
    // trixie's would ignore the release the entry names, so the pin refuses.
    let dir = common::scratch_dir("debian-pin-release");
    let archive = write_repo(
        &dir.join("archive"),
        "trixie",
        "amd64",
        &[
            Pkg::required("base", payload_holding(b"base\n"), ""),
            at_version("kernel", "6.12", payload_holding(b"6.12\n")),
        ],
    );
    let backports = backports_repository(
        &dir.join("backports"),
        "trixie-backports",
        &[at_version("kernel", "6.16~bpo", payload_holding(b"6.16\n"))],
    );
    let build = || {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(archive.clone())
            .trust_unsigned(true)
            .repository(backports.clone())
    };
    let pin = live_resolve(build().include(["kernel"]).build().unwrap());
    let kernel = pin.packages.iter().find(|p| p.name == "kernel").unwrap();
    assert_eq!((kernel.version.as_str(), kernel.archive), ("6.12", 0));

    let mut debian = build()
        .include(["kernel/trixie-backports"])
        .pin(pin)
        .build()
        .expect("the pin validates against the configuration");
    match debian.resolve() {
        Err(DebianError::Pin { unheld, .. }) => {
            assert_eq!(unheld.len(), 1, "{unheld:?}");
            assert_eq!(
                (unheld[0].package.as_str(), unheld[0].version.as_str()),
                ("kernel", "6.12"),
            );
            assert!(
                matches!(
                    &unheld[0].reason,
                    UnheldReason::Release { release, archive, .. }
                        if release == "trixie-backports" && archive == "6.16~bpo"
                ),
                "{:?}",
                unheld[0],
            );
        }
        other => panic!("expected the pin refused, got {other:?}"),
    }
}

#[test]
fn hermetic_a_pin_holds_a_dependency_a_release_switches() {
    // `app/trixie-backports` needs a libfoo only backports offers, which the
    // switch to the release would take. The pin holds libfoo at trixie's
    // version, so the resolution refuses the pin, naming who needed what.
    let dir = common::scratch_dir("debian-pin-switch");
    let archive = write_repo(
        &dir.join("archive"),
        "trixie",
        "amd64",
        &[
            Pkg::required("base", payload_holding(b"base\n"), ""),
            at_version("libfoo", "1.0", payload_holding(b"libfoo 1\n")),
            at_version("app", "1.0", payload_holding(b"app 1\n")).depending_on("libfoo"),
        ],
    );
    let backports = backports_repository(
        &dir.join("backports"),
        "trixie-backports",
        &[
            at_version("libfoo", "2.0~bpo", payload_holding(b"libfoo 2\n")),
            at_version("app", "2.0~bpo", payload_holding(b"app 2\n"))
                .depending_on("libfoo (>= 2.0~bpo)"),
        ],
    );
    let build = || {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(archive.clone())
            .trust_unsigned(true)
            .repository(backports.clone())
    };
    // The pin holds what trixie supplied, and leaves the entry's own name to
    // float, so the only thing in the way is the dependency.
    let mut pin = live_resolve(build().include(["app"]).build().unwrap());
    pin.packages.retain(|package| package.name != "app");
    let libfoo = pin.packages.iter().find(|p| p.name == "libfoo").unwrap();
    assert_eq!(libfoo.version, "1.0");

    let mut debian = build()
        .include(["app/trixie-backports"])
        .pin(pin)
        .build()
        .expect("the pin validates against the configuration");
    match debian.resolve() {
        Err(DebianError::Pin { unheld, .. }) => {
            assert_eq!(unheld.len(), 1, "{unheld:?}");
            assert_eq!(
                (unheld[0].package.as_str(), unheld[0].version.as_str()),
                ("libfoo", "1.0"),
            );
            assert!(
                matches!(
                    &unheld[0].reason,
                    UnheldReason::Requirement { requirement, required_by, .. }
                        if requirement == "libfoo (>= 2.0~bpo)" && required_by == "app"
                ),
                "{:?}",
                unheld[0],
            );
        }
        other => panic!("expected the pin refused, got {other:?}"),
    }
}

#[test]
fn hermetic_a_pin_holds_what_a_layer_upgrades_over_its_base() {
    // The base holds libfoo1 1.0-1, the pin holds trixie's 1.0-2, and a
    // security release ranked like trixie offers 1.0-2+deb13u1. An increment
    // needing 1.0-2 or newer upgrades libfoo1, and the upgrade is the pinned
    // version rather than the newest one.
    let dir = common::scratch_dir("debian-pin-layer");
    let archive = write_repo(
        &dir.join("archive"),
        "trixie",
        "amd64",
        &[
            at_version("libfoo1", "1.0-2", payload_holding(b"1.0-2\n")),
            at_version("app", "1.0", payload_holding(b"app\n")).depending_on("libfoo1 (>= 1.0-2)"),
        ],
    );
    let security_mirror = write_repo(
        &dir.join("security"),
        "trixie-security",
        "amd64",
        &[at_version(
            "libfoo1",
            "1.0-2+deb13u1",
            payload_holding(b"1.0-2+deb13u1\n"),
        )],
    );
    let security = Repository::builder("trixie-security")
        .mirror(security_mirror)
        .trust_unsigned(true)
        .name("security")
        .build()
        .expect("the security repository validates");

    let base_dir = dir.join("base");
    let dpkg = base_dir.join("var/lib/dpkg");
    std::fs::create_dir_all(&dpkg).unwrap();
    std::fs::write(
        dpkg.join("status"),
        "Package: libfoo1\nStatus: install ok installed\nVersion: 1.0-1\n",
    )
    .unwrap();

    let build = || {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(archive.clone())
            .trust_unsigned(true)
    };
    let pin = live_resolve(build().include(["libfoo1"]).build().unwrap());
    assert_eq!(pin.packages.len(), 1, "{pin:?}");

    let layered = || build().repository(security.clone()).include(["app"]);
    let upgrade = |plan: &Plan| {
        let libfoo1 = plan.packages.iter().find(|p| p.name == "libfoo1").unwrap();
        (libfoo1.version.clone(), libfoo1.archive)
    };
    let unpinned = layered()
        .build()
        .unwrap()
        .resolve_layer(&base_dir)
        .expect("the unpinned layer resolves");
    assert_eq!(upgrade(&unpinned), ("1.0-2+deb13u1".to_string(), 1));

    let pinned = layered()
        .pin(pin)
        .build()
        .expect("the pin validates against the configuration")
        .resolve_layer(&base_dir)
        .expect("the pinned layer resolves");
    assert_eq!(upgrade(&pinned), ("1.0-2".to_string(), 0));
}
