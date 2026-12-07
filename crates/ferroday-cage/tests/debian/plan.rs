//! Plans: what one records of the archive it resolved against, the install
//! it pins, its document form and the guide's sample of it, and the
//! settings it refuses.

use ferroday_cage::provision::debian::{Debian, Plan, Repository};
use ferroday_cage::provision::digest::{Algorithm, Digest};
use ferroday_cage::provision::{self, ProvisionError};

use super::common::deb_repo::{Pkg, write_repo};
use crate::{Watching, common, payload};

#[test]
fn a_plan_records_the_archive_state_it_resolved_against() {
    // A plan naming a package set says what was selected and not what it was
    // selected from, and the same suite resolves to different versions a week
    // apart. The archive record is what makes the plan a description of a
    // moment in an archive's life.
    let dir = common::scratch_dir("debian-plan-archives");
    let repo = dir.join("repo");
    let mirror = write_repo(
        &repo,
        "trixie",
        "amd64",
        &[
            Pkg::required("base", payload("base"), "libdep"),
            Pkg::ordinary("libdep", payload("libdep")),
        ],
    );

    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror.clone())
        .trust_unsigned(true)
        .build()
        .expect("the builder validates");
    let plan = debian.resolve().expect("the plan resolves");

    assert_eq!(plan.archives.len(), 1);
    let archive = &plan.archives[0];
    assert_eq!(archive.mirror, mirror);
    assert_eq!(archive.suite, "trixie");
    assert_eq!(archive.components, ["main"]);
    // The digest is of the release body that was read, which for an unsigned
    // repository is the Release file itself.
    let release = std::fs::read(repo.join("dists/trixie/Release")).unwrap();
    assert_eq!(
        archive.release_sha256.hex(),
        common::deb_repo::sha256_hex(&release)
    );
    // Nothing verified it, so no key is named. An empty list is the record of
    // that, not an omission.
    assert!(archive.signed_by.is_empty(), "{:?}", archive.signed_by);
    // Every package resolved from the only archive there is.
    assert!(plan.packages.iter().all(|package| package.archive == 0));
}

#[test]
fn a_plan_records_the_mirror_that_served_rather_than_the_one_configured_first() {
    // A repository with a snapshot backstop resolves against whichever URL
    // answered. Recording the configured list would describe a choice rather
    // than the choice made, and a caller replaying the plan would go to a
    // mirror that never served it.
    let dir = common::scratch_dir("debian-plan-backstop");
    let backstop = write_repo(
        &dir.join("backstop"),
        "trixie",
        "amd64",
        &[Pkg::required("base", payload("base"), "")],
    );
    let missing = provision::file_url(&dir.join("does-not-exist")).expect("a file:// URL");

    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(missing.clone())
        .mirror_fallback(backstop.clone())
        .trust_unsigned(true)
        .build()
        .expect("the builder validates");
    let plan = debian.resolve().expect("the backstop serves the resolve");

    assert_eq!(plan.archives.len(), 1);
    assert_eq!(plan.archives[0].mirror, backstop);
    assert_ne!(plan.archives[0].mirror, missing);
}

#[test]
fn a_plan_indexes_each_package_to_the_archive_its_version_came_from() {
    // Each name resolves to one version across the merged repositories, so
    // with more than one configured the archive index is the only thing that
    // says where a package will actually be fetched from.
    let dir = common::scratch_dir("debian-plan-multirepo");
    let primary = write_repo(
        &dir.join("primary"),
        "trixie",
        "amd64",
        &[Pkg::required("base", payload("base"), "")],
    );
    let feature = write_repo(
        &dir.join("feature"),
        "trixie",
        "amd64",
        &[Pkg::ordinary("custom", payload("custom"))],
    );
    let feature_repo = Repository::builder("trixie")
        .mirror(feature.clone())
        .trust_unsigned(true)
        .name("feature")
        .build()
        .expect("the feature repository validates");

    let mut debian = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(primary.clone())
        .trust_unsigned(true)
        .include(["custom"])
        .repository(feature_repo)
        .build()
        .expect("the builder validates");
    let plan = debian.resolve().expect("the plan resolves");

    assert_eq!(plan.archives.len(), 2, "one record per repository");
    assert_eq!(plan.archives[0].mirror, primary, "the primary leads");
    assert_eq!(plan.archives[1].mirror, feature);

    let index_of = |name: &str| {
        plan.packages
            .iter()
            .find(|package| package.name == name)
            .unwrap_or_else(|| panic!("{name} is in the plan"))
            .archive
    };
    assert_eq!(index_of("base"), 0, "the primary's package");
    assert_eq!(index_of("custom"), 1, "the second repository's package");
    // And the index names a real archive, so a caller can follow it to a URL.
    assert_eq!(plan.archives[index_of("custom")].mirror, feature);
}

/// Builds a two-package hermetic repository and returns its scratch directory,
/// its mirror URL, and the plan a resolve against it produces.
fn resolved_fixture(name: &str) -> (std::path::PathBuf, String, Plan) {
    let dir = common::scratch_dir(name);
    let mirror = write_repo(
        &dir.join("repo"),
        "trixie",
        "amd64",
        &[
            Pkg::required("base", payload("base"), "libdep"),
            Pkg::ordinary("libdep", payload("libdep")),
        ],
    );
    let plan = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror.clone())
        .trust_unsigned(true)
        .build()
        .expect("the builder validates")
        .resolve()
        .expect("the plan resolves");
    (dir, mirror, plan)
}

#[test]
fn a_pinned_plan_installs_the_tree_the_resolve_that_made_it_would_have() {
    // The primitive a reproduce mode is missing: resolve once, install from
    // that, and get what the inline resolution would have laid down.
    let (dir, mirror, plan) = resolved_fixture("debian-pinned-same-tree");

    let inline_rootfs = dir.join("inline");
    let mut inline = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror.clone())
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .build()
        .expect("the builder validates");
    provision::ensure(&inline_rootfs, &mut inline).expect("the inline bootstrap runs");

    let pinned_rootfs = dir.join("pinned");
    let mut pinned = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .plan(plan)
        .build()
        .expect("the pinned builder validates");
    provision::ensure(&pinned_rootfs, &mut pinned).expect("the pinned bootstrap runs");

    for entry in ["usr/bin/base", "usr/bin/libdep"] {
        assert!(
            pinned_rootfs.join(entry).is_file(),
            "{entry} is missing from the pinned tree",
        );
        assert_eq!(
            std::fs::read(inline_rootfs.join(entry)).unwrap(),
            std::fs::read(pinned_rootfs.join(entry)).unwrap(),
            "{entry} differs between the two trees",
        );
    }
}

#[test]
fn a_plan_kept_as_a_document_installs_what_the_plan_it_came_from_would_have() {
    // The reproduce case the same-process handoff does not cover: resolve on
    // one machine, keep the plan on disk, and replay it later. The document is
    // the whole interchange — nothing else travels — so a plan that survives it
    // must install byte for byte what the plan it was written from would have.
    let (dir, mirror, plan) = resolved_fixture("debian-plan-document");

    let kept = dir.join("trixie.plan");
    std::fs::write(&kept, plan.to_document().expect("the plan renders")).unwrap();
    let read = ferroday_cage::provision::debian::Plan::parse_document(
        &std::fs::read_to_string(&kept).unwrap(),
    )
    .expect("the kept document reads");
    assert_eq!(read, plan, "the document did not carry the plan intact");

    let inline_rootfs = dir.join("inline");
    let mut inline = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror.clone())
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .plan(plan)
        .build()
        .expect("the builder validates");
    provision::ensure(&inline_rootfs, &mut inline).expect("the in-process plan installs");

    let replayed_rootfs = dir.join("replayed");
    let mut replayed = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .plan(read)
        .build()
        .expect("the replayed builder validates");
    provision::ensure(&replayed_rootfs, &mut replayed).expect("the kept plan installs");

    for entry in ["usr/bin/base", "usr/bin/libdep"] {
        assert_eq!(
            std::fs::read(inline_rootfs.join(entry)).unwrap(),
            std::fs::read(replayed_rootfs.join(entry)).unwrap(),
            "{entry} differs between the in-process plan and the kept one",
        );
    }
}

/// The Debian plan format and the Alpine one are two formats, and the reason
/// each document names its own: their fields describe different archives, and
/// a reader that took one for the other would report a plan that was never
/// resolved.
///
/// Needs the Alpine layer beside this one, which a Debian build alone does
/// not have.
#[cfg(feature = "alpine")]
#[test]
fn the_debian_format_and_the_alpine_one_cannot_be_read_as_each_other() {
    use ferroday_cage::provision::alpine;

    let debian = Plan::parse_document(
        "Format: ferroday-cage-plan 3\nKind: whole-root\nSuite: trixie\nArchitecture: amd64\n\n",
    )
    .expect("a Debian plan reads there");
    let alpine = alpine::Plan::parse_document(
        "Format: ferroday-cage-alpine-plan 2\nKind: whole-root\nRelease: v3.23\n\
         Architecture: x86_64\n\n",
    )
    .expect("an Alpine plan reads there");
    assert!(
        alpine::Plan::parse_document(&debian.to_document().unwrap()).is_err(),
        "a Debian plan is not an Alpine one",
    );
    assert!(
        Plan::parse_document(&alpine.to_document().unwrap()).is_err(),
        "and an Alpine plan is not a Debian one",
    );
}

/// The guide prints a sample plan document. It is only worth printing if it is
/// what the library actually emits, so it is parsed and re-rendered here rather
/// than trusted: a change to the format that nobody carried into the guide
/// leaves a sample that reads plausibly and is wrong.
///
/// A locked-down sample only covers the cases it contains, so the sample is
/// itself checked for the ones this test exists to catch. The rendering of an
/// empty field is the first of them: `Signed-By: ` with a trailing space was
/// the defect that made this a test rather than a one-off check, and a sample
/// whose every archive is signed would have rendered identically before and
/// after that fix.
#[test]
fn the_guides_sample_document_is_what_the_library_emits() {
    const GUIDE: &str = include_str!("../../../../docs/src/debian.md");

    let start = GUIDE
        .find("### Keeping a plan")
        .expect("the guide still has the plan-document section");
    let block = GUIDE[start..]
        .split_once("```text\n")
        .expect("the section still prints a sample")
        .1
        .split_once("```")
        .expect("the sample is fenced")
        .0;

    // An empty field, so the bare-colon rendering is exercised rather than
    // only described in the prose beside it.
    assert!(
        block.contains("\nSigned-By:\n"),
        "the sample has no unsigned archive, so it does not cover the empty-field \
         rendering this test was written for:\n{block}",
    );
    // And an archive a package actually refers to by index, so the sample
    // covers a plan with more than one repository.
    assert!(block.contains("\nArchive: 1\n"), "{block}");

    let plan = ferroday_cage::provision::debian::Plan::parse_document(block)
        .expect("the guide's sample reads");
    let rendered = plan.to_document().expect("and renders");
    // Every stanza ends in a blank line, so a document ends in two newlines. A
    // fenced block cannot show that last blank line, so it is the one
    // difference the comparison allows.
    assert_eq!(
        rendered.trim_end_matches('\n'),
        block.trim_end_matches('\n'),
        "the guide's sample is not what the library emits",
    );
    assert!(rendered.ends_with("\n\n"), "{rendered:?}");
}

#[test]
fn a_configured_plan_is_what_resolve_answers_with() {
    // `resolve` and `ensure` are documented as one code path, and the plan is
    // recommended as a build-cache key. Resolving afresh on a provisioner that
    // already carries a plan answered with a whole fresh closure while `ensure`
    // on the same value installed the plan's, so the key described a rootfs
    // nothing built.
    let (dir, mirror, plan) = resolved_fixture("debian-plan-resolve-agrees");
    let mut trimmed = plan.clone();
    trimmed.packages.truncate(1);

    let answered = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .plan(trimmed.clone())
        .build()
        .expect("the builder validates")
        .resolve()
        .expect("a configured plan needs no archive to answer");
    assert_eq!(
        answered
            .packages
            .iter()
            .map(|package| package.name.clone())
            .collect::<Vec<_>>(),
        trimmed
            .packages
            .iter()
            .map(|package| package.name.clone())
            .collect::<Vec<_>>(),
        "resolve answered with a closure the same value would not install",
    );
}

#[test]
fn a_pinned_install_fetches_no_release_and_no_index() {
    // The whole win, asserted through the fetcher seam: skipping the release
    // and the index is what removes a 9 MB download from a reproduce run, and
    // it is checkable without a network.
    let (dir, mirror, plan) = resolved_fixture("debian-pinned-no-index");

    let watcher = Watching::default();
    let asked = std::sync::Arc::clone(&watcher.asked);
    let mut pinned = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .plan(plan)
        .fetcher(watcher)
        .build()
        .expect("the pinned builder validates");
    provision::ensure(dir.join("rootfs"), &mut pinned).expect("the pinned bootstrap runs");

    let urls = asked.lock().unwrap().clone();
    assert!(!urls.is_empty(), "the packages were still fetched");
    for url in &urls {
        assert!(
            !url.contains("/dists/"),
            "a pinned install touched archive metadata: {url}",
        );
        assert!(url.contains("/pool/"), "only packages are fetched: {url}");
    }
}

#[test]
fn a_pinned_install_survives_an_archive_that_has_moved_on() {
    // The point of pinning. The repository republishes with a newer version
    // and without the one the plan names; the plan still installs its own
    // versions, because it never consults the index that no longer offers them.
    let dir = common::scratch_dir("debian-pinned-moved-on");
    let repo = dir.join("repo");
    let mirror = write_repo(
        &repo,
        "trixie",
        "amd64",
        &[Pkg::required("base", payload("base"), "")],
    );
    let plan = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror.clone())
        .trust_unsigned(true)
        .build()
        .expect("the builder validates")
        .resolve()
        .expect("the plan resolves");
    let pinned_version = plan.packages[0].version.clone();

    // The archive publishes on: a new version, and the index no longer names
    // the old one. The pool file the plan points at is left in place, as a real
    // archive leaves a superseded .deb until it is culled.
    let mut newer = Pkg::required("base", payload("base-2"), "");
    newer.version = "2.0".to_string();
    write_repo(&repo, "trixie", "amd64", &[newer]);

    let rootfs = dir.join("rootfs");
    let mut pinned = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .plan(plan)
        .build()
        .expect("the pinned builder validates");
    provision::ensure(&rootfs, &mut pinned).expect("the pinned bootstrap runs");

    assert_eq!(pinned_version, "1.0");
    assert!(rootfs.join("usr/bin/base").is_file());
}

#[test]
fn a_pinned_install_whose_package_is_gone_fails_naming_the_package() {
    // The failure a caller has to be able to read: the plan is intact and the
    // archive no longer holds what it names, which is a different problem from
    // a resolution that found nothing.
    let (dir, mirror, plan) = resolved_fixture("debian-pinned-missing-deb");
    let gone = plan.packages[0].filename.clone();
    std::fs::remove_file(dir.join("repo").join(&gone)).expect("the pool file is removable");

    let mut pinned = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .plan(plan)
        .build()
        .expect("the pinned builder validates");
    let err = provision::ensure(dir.join("rootfs"), &mut pinned).unwrap_err();
    let ProvisionError::Other { source: inner, .. } = &err else {
        panic!("expected a boxed Debian error, got {err:?}");
    };
    let message = ferroday_cage::ErrorChain::new(&**inner).to_string();
    assert!(
        message.contains(&gone),
        "the report names the package: {message}"
    );
}

#[test]
fn a_pinned_install_refuses_a_digest_mismatch_without_trying_elsewhere() {
    // The plan is the trust anchor, so the digest it records is the whole of
    // what a fetched .deb is held to. A mismatch means the bytes are not the
    // ones the plan was made from; another mirror cannot make that true.
    let (dir, mirror, plan) = resolved_fixture("debian-pinned-mismatch");
    let pool_deb = dir.join("repo").join(&plan.packages[0].filename);
    let mut bytes = std::fs::read(&pool_deb).unwrap();
    // Altered in place rather than extended: the plan records the length too,
    // and a body longer than that is refused before its digest is taken.
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&pool_deb, &bytes).unwrap();

    let mut pinned = Debian::builder("trixie")
        .architecture("amd64")
        .mirror(mirror)
        // A backstop that would serve, so this proves the failure is terminal
        // rather than merely unrecoverable for want of an alternative.
        .mirror_fallback(provision::file_url(&dir.join("repo")).expect("a file:// URL"))
        .trust_unsigned(true)
        .cache_dir(dir.join("cache"))
        .extract_only(true)
        .plan(plan)
        .build()
        .expect("the pinned builder validates");
    let err = provision::ensure(dir.join("rootfs"), &mut pinned).unwrap_err();
    let ProvisionError::Other { source: inner, .. } = &err else {
        panic!("expected a boxed Debian error, got {err:?}");
    };
    assert!(
        inner.to_string().contains("digest"),
        "a digest mismatch is reported: {inner}",
    );
}

#[test]
fn a_plan_refuses_every_setting_that_would_shape_a_resolution() {
    // Each refusal names what conflicts, rather than the build picking a silent
    // precedence between a plan and a setting that contradicts it.
    let (_dir, mirror, plan) = resolved_fixture("debian-pinned-conflicts");

    let base = |plan: Plan| {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(mirror.clone())
            .trust_unsigned(true)
            .plan(plan)
    };
    let refusal = |builder: ferroday_cage::provision::debian::DebianBuilder| match builder.build() {
        Err(ferroday_cage::provision::debian::DebianError::Config { reason, .. }) => reason,
        other => panic!("expected a configuration refusal, got {other:?}"),
    };

    assert!(refusal(base(plan.clone()).include(["git"])).contains("include()"));
    assert!(refusal(base(plan.clone()).exclude(["git"])).contains("exclude()"));
    assert!(
        refusal(
            base(plan.clone()).base_priority(ferroday_cage::provision::debian::Priority::Important)
        )
        .contains("base_priority()"),
    );

    // A plan for another suite or architecture describes a different tree.
    let mut elsewhere = plan.clone();
    elsewhere.suite = "bookworm".to_string();
    assert!(refusal(base(elsewhere)).contains("bookworm"));
    let mut foreign = plan.clone();
    foreign.architecture = "riscv64".to_string();
    assert!(refusal(base(foreign)).contains("riscv64"));

    // And a plan resolved against more archives than there are repositories has
    // packages naming a mirror that is not configured.
    let mut wider = plan.clone();
    let extra = wider.archives[0].clone();
    wider.archives.push(extra);
    assert!(refusal(base(wider)).contains("2 archives"));

    // The archive count bounds a plan whose packages agree with its own archive
    // list, which is every plan a document produced. `Plan` is public and
    // `Clone`, though, so a caller can take one from `resolve()` and edit a
    // package's archive index past the end — and the index is what a bootstrap
    // slices the repository list with, so an unchecked one is a panic partway
    // through a download rather than a refusal at build time.
    let mut edited = plan.clone();
    edited.packages[0].archive = 7;
    let reason = refusal(base(edited));
    assert!(reason.contains("archive 7"), "{reason}");

    // Same route, and the field that becomes a URL rather than an index. The
    // pool path is interpolated verbatim into the fetch URL, so an edited one
    // could ask a mirror for something above its root.
    let mut traversing = plan.clone();
    traversing.packages[0].filename = "../../../etc/passwd".to_string();
    let reason = refusal(base(traversing));
    assert!(reason.contains("asked for"), "{reason}");

    // The digest is compared with a plain `==`, so one spelled any other way
    // could only ever mismatch, and it cannot be made: a digest's shape is
    // held when it is made rather than when a plan is handed over.
    let shouted = plan.packages[0].digest.hex().to_uppercase();
    assert_eq!(Digest::new(Algorithm::Sha256, &shouted), None);
}
