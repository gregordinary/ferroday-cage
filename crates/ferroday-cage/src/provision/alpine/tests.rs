use std::collections::HashMap;
use std::io::Write;
use std::os::unix::fs::PermissionsExt as _;

use super::*;
use crate::ErrorChain;
use crate::provision::FetchRequest;
use crate::provision::fetch::fixture::{Canned, Unreachable};
use crate::scratch::Scratch;

/// A transport that refuses one mirror's URLs the way the built-in client
/// refuses one it cannot parse or whose scheme it does not speak, and
/// delegates everything else.
struct Unusable {
    refuse: &'static str,
    rest: Canned,
}

impl Fetch for Unusable {
    fn fetch(
        &mut self,
        request: &FetchRequest<'_>,
        sink: &mut dyn Write,
    ) -> Result<(), FetchError> {
        if request.url().starts_with(self.refuse) {
            return Err(FetchError::url(request.url(), "unsupported scheme"));
        }
        self.rest.fetch(request, sink)
    }
}

/// A transport serving the two published index fixtures at the paths their
/// repositories publish them under.
fn canned() -> Canned {
    Canned::new(HashMap::from([
        (
            "http://mirror.invalid/alpine/v3.23/main/x86_64/APKINDEX.tar.gz".to_string(),
            fixtures::INDEX.to_vec(),
        ),
        (
            "http://mirror.invalid/pmos/v26.06/x86_64/APKINDEX.tar.gz".to_string(),
            fixtures::POSTMARKETOS_INDEX.to_vec(),
        ),
    ]))
}

/// The postmarketOS repository, as a caller configures one.
fn postmarketos() -> Repository {
    Repository::builder("v26.06")
        .mirror("http://mirror.invalid/pmos")
        .keys(KeySet::postmarketos())
        .build()
        .expect("the repository validates")
}

#[test]
fn a_negative_source_date_epoch_is_refused() {
    // /etc/shadow counts days from 1970. Zero is 1970 itself, which is a
    // valid epoch: its accounts are recorded with no day rather than day
    // zero, which `dated` covers.
    let refused = Alpine::builder("v3.23").source_date_epoch(-1).build();
    assert!(
        matches!(&refused, Err(AlpineError::Config { reason }) if reason.contains("negative")),
        "{refused:?}",
    );
    let built = Alpine::builder("v3.23")
        .source_date_epoch(0)
        .build()
        .expect("the builder validates");
    assert_eq!(built.source_date_epoch, Some(0));
}

#[test]
fn a_published_index_is_read_through_the_transport_and_verified() {
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let available = alpine.available().expect("the published index verifies");
    assert!(available.contains("busybox"));
    assert!(available.contains("alpine-base"));
    assert!(
        !available.contains("systemd"),
        "and nothing Alpine does not publish"
    );
    assert!(
        available.contains("so:libc.musl-x86_64.so.1"),
        "a virtual name the index provides",
    );
    assert!(
        available
            .providers("so:libc.musl-x86_64.so.1")
            .any(|name| name == "musl"),
        "and the package that provides it",
    );
}

#[test]
fn a_local_repository_is_read_through_the_built_in_transport() {
    // The canned transport above proves the reader; this proves the URL a
    // repository formats and the bundled transport that fetches it, by
    // laying the published index out at the path Alpine publishes it under
    // and reading it back through `file://`.
    let scratch = Scratch::new("alpine-repository");
    let component = scratch.join("v3.23/main/x86_64");
    std::fs::create_dir_all(&component).expect("the repository tree is creatable");
    std::fs::write(component.join("APKINDEX.tar.gz"), fixtures::INDEX)
        .expect("the index is writable");

    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(crate::provision::file_url(scratch.path()).expect("the path is nameable"))
        .build()
        .expect("the bootstrap configures");
    assert!(
        alpine
            .available()
            .expect("the local index verifies")
            .contains("busybox"),
    );
}

#[test]
fn two_repositories_merge_in_the_order_they_were_configured() {
    // postmarketOS is Alpine's repositories plus its own, on a path one
    // level shallower and under a key of its own. Nothing here is
    // postmarketOS-specific but the fixture.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .repository(postmarketos())
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let available = alpine.available().expect("both indexes verify");
    assert!(available.contains("alpine-base"), "from Alpine");
    assert!(available.contains("postmarketos-base"), "from postmarketOS",);
}

#[test]
fn an_observed_catalogue_reports_the_index_it_is_fetching() {
    // The call is nothing but the index walk, which spends one mirror
    // timeout per unreachable mirror, so an observed caller has no other
    // way to learn what a long silence is waiting on.
    struct Sink(Vec<String>);
    impl AlpineObserver for Sink {
        fn progress(&mut self, event: AlpineEvent<'_>) {
            if let AlpineEvent::Fetching { url } = event {
                self.0.push(url.to_string());
            }
        }
    }

    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .repository(postmarketos())
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let mut sink = Sink(Vec::new());
    alpine
        .observe(&mut sink)
        .available()
        .expect("both indexes verify");
    assert_eq!(
        sink.0,
        [
            "http://mirror.invalid/alpine/v3.23/main/x86_64/APKINDEX.tar.gz",
            "http://mirror.invalid/pmos/v26.06/x86_64/APKINDEX.tar.gz",
        ],
    );
}

/// A transport serving `index` at `release`'s `main` index and nothing else.
fn serving(release: &str, index: &[u8]) -> Canned {
    Canned::new(HashMap::from([(
        format!("http://mirror.invalid/alpine/{release}/main/x86_64/APKINDEX.tar.gz"),
        index.to_vec(),
    )]))
}

#[test]
fn a_genuine_index_of_another_release_is_refused() {
    // Alpine's v3.23 index, verified by the key that signs every release
    // since v3.15, served where another release was asked for. Its signature
    // verifies; its own DESCRIPTION is what says it is not that release.
    for release in ["v3.22", "v3.24", "edge"] {
        let mut alpine = Alpine::builder(release)
            .architecture("x86_64")
            .mirror("http://mirror.invalid/alpine")
            .fetcher(serving(release, fixtures::INDEX))
            .build()
            .expect("the bootstrap configures");
        let err = alpine
            .available()
            .expect_err("the index is not this release's");
        let AlpineError::Index { subject, reason } = &err else {
            panic!("{release}: expected an index refusal, got {err:?}");
        };
        assert!(subject.contains(&format!("/{release}/main/")), "{subject}");
        assert!(reason.contains("v3.23.5-112-gd78b27bd62b"), "{reason}");
        assert!(reason.contains(release), "{reason}");
    }

    // The same bytes as the release they are, and as the name the archive
    // also publishes its newest stable release under.
    for release in ["v3.23", "latest-stable"] {
        let mut alpine = Alpine::builder(release)
            .architecture("x86_64")
            .mirror("http://mirror.invalid/alpine")
            .fetcher(serving(release, fixtures::INDEX))
            .build()
            .expect("the bootstrap configures");
        let available = alpine.available().expect("the index is this release's");
        assert!(available.contains("busybox"), "{release}");
    }
}

#[test]
fn a_postmarketos_index_is_not_bound_to_a_release() {
    // postmarketOS describes an index by the time it was built, which names
    // no release, so its v26.06 index verifies wherever it is served. This
    // is the gap an `https://` transport closes, and the test records it.
    let elsewhere = Repository::builder("v25.12")
        .mirror("http://mirror.invalid/pmos")
        .keys(KeySet::postmarketos())
        .build()
        .expect("the repository validates");
    let mut fetcher = canned();
    fetcher.served.insert(
        "http://mirror.invalid/pmos/v25.12/x86_64/APKINDEX.tar.gz".to_string(),
        fixtures::POSTMARKETOS_INDEX.to_vec(),
    );
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .repository(elsewhere)
        .fetcher(fetcher)
        .build()
        .expect("the bootstrap configures");
    assert!(
        alpine
            .available()
            .expect("nothing binds a postmarketOS index")
            .contains("postmarketos-baselayout"),
    );
}

#[test]
fn a_repository_verified_against_the_wrong_keys_is_refused() {
    // The postmarketOS index under Alpine's keys: the same format, a key
    // the set does not hold.
    let wrong = Repository::builder("v26.06")
        .mirror("http://mirror.invalid/pmos")
        .keys(KeySet::alpine("x86_64").expect("x86_64 is in the bundle"))
        .build()
        .expect("the repository validates");
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .repository(wrong)
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let err = alpine
        .available()
        .expect_err("postmarketOS does not sign with Alpine's key");
    assert!(matches!(err, AlpineError::Signature { .. }), "{err}");
}

#[test]
fn an_index_of_another_architecture_is_refused_where_one_was_asked_for() {
    // x86 and x86_64 share a key through v3.14, as every postmarketOS
    // architecture does, so another architecture's index verifies. Every
    // record of it would be dropped, and the repository would offer
    // nothing without saying so.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("aarch64")
        .mirror("http://mirror.invalid/alpine")
        .keys(KeySet::alpine("x86_64").expect("x86_64 is in the bundle"))
        .fetcher(Canned::new(HashMap::from([(
            "http://mirror.invalid/alpine/v3.23/main/aarch64/APKINDEX.tar.gz".to_string(),
            fixtures::INDEX.to_vec(),
        )])))
        .build()
        .expect("the bootstrap configures");
    let err = alpine
        .available()
        .expect_err("the index served is x86_64's");
    assert!(
        matches!(&err, AlpineError::Index { subject, reason }
                if subject.ends_with("/aarch64/APKINDEX.tar.gz")
                    && reason.contains("\"aarch64\"")
                    && reason.contains("\"x86_64\"")),
        "{err}",
    );
}

#[test]
fn an_index_description_is_recorded_on_one_line() {
    // A repository of the caller's own may describe an index in several
    // lines, which a plan document's field cannot carry; the resolution
    // records it on one rather than becoming a plan no document can hold.
    assert_eq!(
        description_of(b"v3.23.5-111-g2a2e55ba802\n").as_deref(),
        Some("v3.23.5-111-g2a2e55ba802"),
    );
    let several = description_of(b"  built by\r\n\n  the caller\tat noon \n")
        .expect("the member describes something");
    assert_eq!(several, "built by the caller at noon");
    assert_eq!(description_of(b" \n\t "), None);

    let mut plan = provisioner(&["busybox"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("busybox resolves");
    plan.indexes[0].description = Some(several.clone());
    let document = plan.to_document().expect("the plan is writable");
    assert_eq!(
        Plan::parse_document(&document)
            .expect("the document reads back")
            .indexes[0]
            .description
            .as_deref(),
        Some(several.as_str()),
    );
}

#[test]
fn a_mirror_that_does_not_serve_the_index_is_walked_past() {
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://empty.invalid/alpine")
        .mirror_fallback("http://mirror.invalid/alpine")
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    assert!(
        alpine
            .available()
            .expect("the backstop serves it")
            .contains("busybox"),
    );
}

#[test]
fn a_mirror_the_transport_will_not_accept_stops_the_walk() {
    // A `Url` failure is the caller's configuration rather than the
    // mirror's state, so it is reported against the mirror that carries it
    // instead of advancing. The backstop here does serve the index, which is
    // what makes the difference observable: a walk that advanced past the
    // refusal would succeed and say nothing about the unusable URL.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://unusable.invalid/alpine")
        .mirror_fallback("http://mirror.invalid/alpine")
        .fetcher(Unusable {
            refuse: "http://unusable.invalid/",
            rest: canned(),
        })
        .build()
        .expect("the bootstrap configures");
    let err = alpine
        .available()
        .expect_err("the primary's URL is not one the transport accepts");
    assert!(
        matches!(err, AlpineError::Fetch(FetchError::Url { .. })),
        "{err}",
    );
}

#[test]
fn no_mirror_serving_the_index_is_reported_as_the_fetch_failure_it_is() {
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://empty.invalid/alpine")
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let err = alpine.available().expect_err("no mirror serves it");
    assert!(matches!(err, AlpineError::Fetch(_)), "{err}");
    // And it names the mirror that was asked, not the path alone: the walk
    // keeps the last failure so the diagnostic survives the walk.
    let reason = ErrorChain::new(&err).to_string();
    assert!(reason.contains("http://empty.invalid/alpine"), "{reason}");
}

#[test]
fn an_exhausted_walk_is_reported_against_the_mirror_it_asked_last() {
    // Attribution, which is the whole value of keeping the last failure:
    // three mirrors, none serving, and the answer has to name the one the
    // walk ended on rather than the one it started with.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://empty.invalid/first")
        .mirror_fallback("http://empty.invalid/second")
        .mirror_fallback("http://empty.invalid/last")
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let err = alpine.available().expect_err("no mirror serves it");
    let reason = ErrorChain::new(&err).to_string();
    assert!(reason.contains("http://empty.invalid/last"), "{reason}");
    assert!(!reason.contains("/first"), "{reason}");
}

#[test]
fn an_architecture_the_bundle_has_no_keys_for_needs_keys_of_its_own() {
    let err = Alpine::builder("v3.23")
        .architecture("sparc64")
        .build()
        .expect_err("the bundle has no sparc64 keys");
    assert!(matches!(err, AlpineError::Config { .. }), "{err}");
    // And naming them is the whole remedy: the architecture itself is not
    // refused, since a mirror may serve one this crate has never heard of.
    let mut keys = KeySet::new();
    keys.insert(
        fixtures::ALPINE_KEY_NAME,
        include_str!("keyring/alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub"),
    )
    .expect("the key parses");
    Alpine::builder("v3.23")
        .architecture("sparc64")
        .keys(keys)
        .build()
        .expect("a key set of the caller's own is enough");
}

#[test]
fn an_architecture_that_is_not_one_path_segment_is_refused() {
    for architecture in ["../etc", "x86_64/sub", "", "  ", "x86 64"] {
        let err = Alpine::builder("v3.23")
            .architecture(architecture)
            .build()
            .expect_err("the architecture is not addressable");
        assert!(
            matches!(err, AlpineError::Config { .. }),
            "{architecture:?}: {err}",
        );
    }
}

#[test]
fn the_primary_defaults_to_main_and_an_empty_list_is_the_other_layout() {
    let default = Alpine::builder("v3.23")
        .architecture("x86_64")
        .build()
        .expect("the bootstrap configures");
    assert_eq!(
        default.repositories[0].indexes("x86_64"),
        [(
            Some("main"),
            "v3.23/main/x86_64/APKINDEX.tar.gz".to_string()
        )],
    );
    let shallow = Alpine::builder("v26.06")
        .architecture("x86_64")
        .components::<[&str; 0], &str>([])
        .build()
        .expect("the bootstrap configures");
    assert_eq!(
        shallow.repositories[0].indexes("x86_64"),
        [(None, "v26.06/x86_64/APKINDEX.tar.gz".to_string())],
    );
}

#[test]
fn a_published_index_resolves_a_closure_and_records_what_it_resolved_against() {
    // The whole read half against 5,869 records an archive actually
    // published: the grammar, the merge, and the provider ranking all meet
    // real data here rather than the shapes a test writes.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .include(["alpine-base"])
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let plan = alpine.resolve().expect("alpine-base resolves");

    assert_eq!(plan.release, "v3.23");
    assert_eq!(plan.architecture, "x86_64");
    let names: Vec<&str> = plan
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    assert!(names.contains(&"alpine-base"), "{names:?}");
    assert!(names.contains(&"busybox"), "pulled through the closure");
    assert!(
        names.contains(&"musl"),
        "and so is the provider of so:libc.musl-x86_64.so.1",
    );
    assert!(names.windows(2).all(|pair| pair[0] < pair[1]), "{names:?}");

    let busybox = plan
        .packages
        .iter()
        .find(|package| package.name == "busybox")
        .expect("busybox is in the closure");
    assert!(busybox.control_identity.starts_with("Q1"));
    assert!(busybox.size.is_some_and(|size| size > 0));
    assert_eq!(
        busybox.file_name(),
        format!("busybox-{}.apk", busybox.version),
    );
    assert_eq!(busybox.index, 0);

    let [index] = &plan.indexes[..] else {
        panic!("one component was configured: {:?}", plan.indexes);
    };
    assert_eq!(index.mirror, "http://mirror.invalid/alpine");
    assert_eq!(index.component.as_deref(), Some("main"));
    assert_eq!(index.signed_by, fixtures::ALPINE_KEY_NAME);
    assert_eq!(
        index.sha256.hex(),
        Algorithm::Sha256.hex_of(fixtures::INDEX)
    );
    assert!(
        index
            .description
            .as_deref()
            .is_some_and(|built| built.starts_with("v3.23")),
        "{:?}",
        index.description,
    );
}

#[test]
fn a_package_is_attributed_to_the_index_that_offered_it() {
    // With two repositories configured, the plan's index number is the only
    // thing that says where a package's bytes will be fetched from — and an
    // apk package is addressed relative to its own index's directory.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .repository(postmarketos())
        // Not `postmarketos-base`: its closure reaches Alpine's
        // `community`, which these two fixtures do not carry. The overlay
        // is a real overlay, so most of what it publishes needs more of
        // Alpine than one component.
        .include(["postmarketos-baselayout"])
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let plan = alpine.resolve().expect("the closure resolves");

    let base = plan
        .packages
        .iter()
        .find(|package| package.name == "postmarketos-baselayout")
        .expect("it was asked for");
    assert_eq!(base.index, 1, "the second index is postmarketOS's");
    assert_eq!(plan.indexes[1].component, None, "the shallower layout");
    assert!(
        plan.indexes[1].signed_by.contains("postmarketos"),
        "{}",
        plan.indexes[1].signed_by,
    );
    // And what it needs from Alpine is attributed to Alpine's.
    assert!(
        plan.packages
            .iter()
            .any(|package| package.name == "musl" && package.index == 0),
        "musl comes from Alpine's main",
    );
}

/// Lays `index` out at `path` under `root`, as an archive publishes it.
fn publish_index(root: &std::path::Path, path: &str, index: &[u8]) {
    let directory = root.join(path);
    std::fs::create_dir_all(&directory).expect("the repository tree is creatable");
    std::fs::write(directory.join("APKINDEX.tar.gz"), index).expect("the index is writable");
}

#[test]
fn an_overlay_repository_is_read_from_the_layout_it_publishes() {
    // The whole of what postmarketOS costs this layer, end to end and over
    // the bundled transport rather than a canned one: two archives, each at
    // the path it really publishes -- Alpine's
    // <release>/<component>/<architecture> and postmarketOS's
    // <release>/<architecture> -- each verified against its own keys, merged
    // into one closure.
    let scratch = Scratch::new("alpine-overlay");
    let alpine_mirror = scratch.join("alpine");
    let overlay_mirror = scratch.join("pmos");
    publish_index(&alpine_mirror, "v3.23/main/x86_64", fixtures::INDEX);
    publish_index(
        &overlay_mirror,
        "v26.06/x86_64",
        fixtures::POSTMARKETOS_INDEX,
    );

    let overlay = Repository::builder("v26.06")
        .mirror(crate::provision::file_url(&overlay_mirror).expect("the path is nameable"))
        .keys(KeySet::postmarketos())
        .build()
        .expect("the repository validates");
    let plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(crate::provision::file_url(&alpine_mirror).expect("the path is nameable"))
        .repository(overlay)
        // `akms` is one of the two names both archives publish, and the only
        // one whose closure both together can supply.
        .include(["akms"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("both indexes verify and the closure resolves");

    let akms = plan
        .packages
        .iter()
        .find(|package| package.name == "akms")
        .expect("it was asked for");
    assert_eq!(akms.index, 1, "the overlay's version is the one selected");
    assert_eq!(akms.version, "99990.3.0-r1");
    assert!(
        plan.packages
            .iter()
            .any(|package| package.name == "bubblewrap" && package.index == 0),
        "and what it needs from Alpine comes from Alpine",
    );

    // The two layouts, recorded as the plan saw them.
    assert_eq!(plan.indexes[0].component.as_deref(), Some("main"));
    assert_eq!(plan.indexes[0].signed_by, fixtures::ALPINE_KEY_NAME);
    assert_eq!(plan.indexes[1].component, None);
    assert_eq!(plan.indexes[1].signed_by, "build.postmarketos.org.rsa.pub");
}

#[test]
fn an_overlay_can_answer_a_name_by_providing_it() {
    // postmarketOS's second way of overriding an Alpine package, and the
    // reason a postmarketOS root is not assembled by naming `alpine-base`:
    // `postmarketos-base` provides that name at `1000-r0`, a version no
    // Alpine release reaches, so the provider answers it. `apk` resolves the
    // two repositories the same way, down to which dependencies it then
    // cannot find.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .repository(postmarketos())
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let available = alpine.available().expect("both indexes verify");
    assert!(
        available
            .providers("alpine-base")
            .any(|name| name == "postmarketos-base"),
        "the overlay provides the name Alpine publishes as a package",
    );
}

#[test]
fn an_overlay_package_is_bound_to_the_index_that_resolved_it() {
    // The chain closed over two archives, from bytes each of them published:
    // the postmarketOS index verifies against postmarketOS's key, the plan
    // records the `C:` that index carries, and the package the mirror serves
    // is accepted because it recomputes to that identity. Nothing here
    // consults the package's own signature, which is made by a builder key
    // no anchor holds.
    let scratch = Scratch::new("alpine-overlay-binding");
    let alpine_mirror = scratch.join("alpine");
    let overlay_mirror = scratch.join("pmos");
    publish_index(&alpine_mirror, "v3.23/main/x86_64", fixtures::INDEX);
    publish_index(
        &overlay_mirror,
        "v26.06/x86_64",
        fixtures::POSTMARKETOS_INDEX,
    );

    let overlay = Repository::builder("v26.06")
        .mirror(crate::provision::file_url(&overlay_mirror).expect("the path is nameable"))
        .keys(KeySet::postmarketos())
        .build()
        .expect("the repository validates");
    let plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(crate::provision::file_url(&alpine_mirror).expect("the path is nameable"))
        .repository(overlay)
        .include(["postmarketos-baselayout"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("the closure resolves");

    let planned = plan
        .packages
        .iter()
        .find(|package| package.name == "postmarketos-baselayout")
        .expect("it was asked for");
    let path = scratch.join(planned.file_name());
    cache::seed(&path, fixtures::POSTMARKETOS_BASELAYOUT);
    let (held, _) = read_acquired(
        File::open(&path).expect("the package opens"),
        &path,
        planned,
        "x86_64",
    )
    .expect("the served package is the one the index named");
    assert_eq!(held.package.info.name, "postmarketos-baselayout");

    // And the binding is doing real work: the same file refused where the
    // plan names another version of it.
    let mut moved = planned.clone();
    moved.version = "61-r0".to_string();
    let err = read_acquired(
        File::open(&path).expect("the package opens"),
        &path,
        &moved,
        "x86_64",
    )
    .expect_err("the mirror served a package the plan did not name");
    assert!(matches!(err, AlpineError::Config { .. }), "{err}");
}

#[test]
fn an_overlay_overrides_by_version_rather_than_by_position() {
    // How postmarketOS overrides most Alpine packages it republishes: at a
    // version no Alpine release will reach -- `akms` at `99990.3.0-r1`
    // against Alpine's `0.3.0-r0` -- rather than by its position. So the
    // same package is selected with the repositories in either order; only
    // a tie at equal version turns on which is configured first.
    let scratch = Scratch::new("alpine-overlay-order");
    let alpine_mirror = scratch.join("alpine");
    let overlay_mirror = scratch.join("pmos");
    publish_index(&alpine_mirror, "v3.23/main/x86_64", fixtures::INDEX);
    publish_index(
        &overlay_mirror,
        "v26.06/x86_64",
        fixtures::POSTMARKETOS_INDEX,
    );
    let alpine_url = crate::provision::file_url(&alpine_mirror).expect("the path is nameable");
    let overlay_url = crate::provision::file_url(&overlay_mirror).expect("the path is nameable");

    // The overlay as the primary, with Alpine merged in after it.
    let alpine = Repository::builder("v3.23")
        .mirror(&alpine_url)
        .components(["main"])
        .keys(KeySet::alpine("x86_64").expect("x86_64 is in the bundle"))
        .build()
        .expect("the repository validates");
    let plan = Alpine::builder("v26.06")
        .architecture("x86_64")
        .mirror(&overlay_url)
        .components::<[&str; 0], &str>([])
        .keys(KeySet::postmarketos())
        .repository(alpine)
        .include(["akms"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("both indexes verify and the closure resolves");

    let akms = plan
        .packages
        .iter()
        .find(|package| package.name == "akms")
        .expect("it was asked for");
    assert_eq!(akms.version, "99990.3.0-r1");
    assert_eq!(akms.index, 0, "the overlay is the primary here");
}

/// A provisioner over the published Alpine fixture, installing `world`.
fn provisioner(world: &[&str]) -> AlpineBuilder {
    Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .include(world.iter().copied())
        .fetcher(canned())
}

#[test]
fn a_plan_pins_the_resolution_it_came_from() {
    // The round trip a reproduce case is: resolve, keep the plan, and
    // resolve again holding to it. Nothing has moved, so the closure is the
    // same one -- and it went through the whole check rather than round the
    // side of it.
    let plan = provisioner(&["alpine-base"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("alpine-base resolves");
    let again = provisioner(&["alpine-base"])
        .pin(plan.clone())
        .build()
        .expect("the pin is read")
        .resolve()
        .expect("the repositories still supply it");
    assert_eq!(again, plan);
}

#[test]
fn a_pin_the_repositories_have_moved_past_is_refused_naming_every_package() {
    // A publish moves many packages together, so the failure reports them
    // all at once rather than one rebuild at a time.
    let mut plan = provisioner(&["alpine-base"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("alpine-base resolves");
    for package in &mut plan.packages {
        package.version = format!("{}9", package.version);
    }
    let err = provisioner(&["alpine-base"])
        .pin(plan.clone())
        .build()
        .expect("the pin is read")
        .resolve()
        .expect_err("the repositories offer none of those versions");
    match &err {
        AlpineError::Pin { unheld } => {
            assert_eq!(unheld.len(), plan.packages.len());
            let names: Vec<&str> = unheld.iter().map(|one| one.package.as_str()).collect();
            assert!(names.windows(2).all(|pair| pair[0] < pair[1]), "{names:?}");
            assert!(
                unheld
                    .iter()
                    .all(|one| matches!(one.reason, UnheldReason::Version { .. })),
                "{unheld:?}",
            );
        }
        other => panic!("expected a pin refusal, got {other}"),
    }
}

#[test]
fn a_version_republished_over_different_bytes_is_refused() {
    // The event a recorded control identity exists to catch, and the one a
    // version comparison alone cannot see.
    let mut plan = provisioner(&["busybox"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("busybox resolves");
    plan.packages[0].control_identity = sign::identity_for_test("other bytes");
    let err = provisioner(&["busybox"])
        .pin(plan)
        .build()
        .expect("the pin is read")
        .resolve()
        .expect_err("the index records other bytes for that version");
    assert!(
        matches!(&err, AlpineError::Pin { unheld }
                if matches!(unheld[0].reason, UnheldReason::Identity { .. })),
        "{err}",
    );
}

#[test]
fn a_pin_naming_one_package_twice_is_refused_where_it_is_given() {
    let mut plan = provisioner(&["busybox"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("busybox resolves");
    let first = plan.packages[0].clone();
    plan.packages.push(first);
    let err = provisioner(&["busybox"])
        .pin(plan)
        .build()
        .expect_err("there is no version to hold it at");
    assert!(
        matches!(&err, AlpineError::Config { reason } if reason.contains("twice")),
        "{err}",
    );
}

#[test]
fn the_order_include_names_packages_in_changes_nothing() {
    // Against Alpine's published index: one plan, and one world, whichever
    // order the packages were named in.
    let forward = ["alpine-base", "build-base", "musl"];
    let mut backward = forward;
    backward.reverse();
    let plan = |world: &[&str]| {
        provisioner(world)
            .build()
            .expect("the bootstrap configures")
            .resolve()
            .expect("the closure resolves")
            .to_document()
            .expect("the plan renders")
    };
    assert_eq!(plan(&forward), plan(&backward));

    let built = provisioner(&["musl", "alpine-base", "musl"])
        .build()
        .expect("the bootstrap configures");
    assert_eq!(
        built.world,
        ["alpine-base", "musl"],
        "what /etc/apk/world lists"
    );
}

#[test]
fn a_resolution_with_nothing_included_is_refused() {
    // apk publishes no priority field, so there is no set the repositories
    // nominate on the caller's behalf and an empty world is an empty root.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let err = alpine.resolve().expect_err("nothing was included");
    assert!(
        matches!(&err, AlpineError::Config { reason } if reason.contains("include()")),
        "{err}",
    );
}

#[test]
fn a_requested_name_the_repositories_do_not_offer_is_refused() {
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .include(["systemd"])
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures");
    let err = alpine.resolve().expect_err("Alpine publishes no systemd");
    assert!(
        matches!(&err, AlpineError::Resolve { reason } if reason.contains("systemd")),
        "{err}",
    );
}

#[test]
fn a_requested_name_carrying_a_version_is_refused_where_it_is_named() {
    // Rather than at the resolution, as a package nothing offers: the
    // caller wrote a constraint where a name goes, and the message that
    // says so belongs at the setter.
    for name in ["busybox>=1.37", "musl=1.2.5-r23", "python3~3.12"] {
        let err = Alpine::builder("v3.23")
            .architecture("x86_64")
            .include([name])
            .build()
            .expect_err("a constraint is not a package name");
        assert!(matches!(err, AlpineError::Config { .. }), "{name}: {err}");
    }
}

#[test]
fn a_requested_name_carrying_a_repository_tag_is_refused_where_it_is_named() {
    // apk's world spells a tagged repository `name@tag`. No repository here
    // carries a tag, so the name would otherwise reach the resolution and
    // fail late as a package nothing offers.
    for (include, exclude) in [
        (&["busybox@edge"][..], &[][..]),
        (&["busybox@edge>=1.37"][..], &[][..]),
        (&["busybox"][..], &["musl@testing"][..]),
    ] {
        let err = Alpine::builder("v3.23")
            .architecture("x86_64")
            .include(include.iter().copied())
            .exclude(exclude.iter().copied())
            .build()
            .expect_err("a tag names no configured repository");
        assert!(
            matches!(&err, AlpineError::Config { reason } if reason.contains("repository tag")),
            "{include:?} {exclude:?}: {err}",
        );
    }
}

/// A plan entry for a committed package, read out of the package itself.
///
/// The identity is recomputed rather than written down so the plan is one
/// the binding accepts; what the test is about is the record, and a
/// hand-typed digest would only ever prove that it was typed correctly.
fn planned_from(container: &[u8], architecture: &str) -> PlannedPackage {
    let read = apk::read_package(
        "the fixture",
        &mut apk::Segments::new(container),
        MAX_CONTROL_SEGMENT,
    )
    .expect("the fixture reads");
    PlannedPackage {
        name: read.info.name.clone(),
        version: read.info.version.clone(),
        architecture: architecture.to_string(),
        control_identity: read.control_identity,
        size: Some(container.len() as u64),
        installed_size: read.info.installed_size,
        origin: read.info.origin.clone(),
        index: 0,
        carried: crate::provision::document::Carried::new(),
    }
}

#[test]
fn the_database_written_is_the_one_apk_writes() {
    // The whole point of the writer, measured against the tool it has to
    // agree with: these are the records `apk` itself produced for two of
    // the committed packages, lifted out of Alpine's published minirootfs.
    // Every field, every file line, every digest and every mode has to come
    // back the same, in the same order.
    let scratch = Scratch::new("alpine-database");
    let cache = scratch.join("cache");
    std::fs::create_dir_all(&cache).expect("the cache is creatable");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

    let mut acquired: Vec<Acquired> = Vec::new();
    for container in [fixtures::ALPINE_BASELAYOUT, fixtures::MUSL] {
        let planned = planned_from(container, "x86_64");
        let path = cache.join(planned.file_name());
        cache::seed(&path, container);
        acquired.push(acquired_at(&path, &planned));
    }

    let order: Vec<usize> = (0..acquired.len()).collect();
    let (database, subjects) = lay_down(
        &staging,
        None,
        Carried::default(),
        &acquired,
        "x86_64",
        &order,
        &mut Silent,
    )
    .expect("the closure lays down");

    assert_eq!(
        String::from_utf8(database.installed()).expect("the database is text"),
        String::from_utf8(fixtures::MINIROOTFS_INSTALLED.to_vec()).expect("the fixture is text"),
    );

    // And the tree it laid down is the one the records describe.
    assert!(staging.join("lib/ld-musl-x86_64.so.1").is_file());
    assert_eq!(
        std::fs::read_link(staging.join("lib/libc.musl-x86_64.so.1")).expect("musl ships the link"),
        std::path::Path::new("ld-musl-x86_64.so.1"),
    );
    assert!(staging.join("etc/profile.d/README").is_file());

    // The scripts travelled with it, in the order they are archived.
    let baselayout = subjects
        .iter()
        .find(|subject| subject.name == "alpine-baselayout")
        .expect("it was laid down");
    let carried: Vec<&str> = baselayout
        .scripts
        .iter()
        .map(|(kind, _)| kind.name())
        .collect();
    assert_eq!(
        carried,
        ["pre-install", "post-install", "pre-upgrade", "post-upgrade"],
    );
}

/// An apk container of a package stating `pkginfo`, whose file tree is
/// `tree`: a signature segment no anchor holds, the control segment, and
/// the data segment the control segment's `datahash` binds.
fn container_of(pkginfo: &str, tree: &[u8]) -> Vec<u8> {
    use ferroday_cage_testkit::compress::gzip;
    let data = gzip(tree);
    let pkginfo = format!(
        "{pkginfo}datahash = {}\n",
        crate::provision::digest::Algorithm::Sha256.hex_of(&data),
    );
    let control = gzip(
        &ferroday_cage_testkit::tar::Tar::new()
            .file(".PKGINFO", 0o644, pkginfo.as_bytes())
            .finish(),
    );
    let signature = gzip(
        &ferroday_cage_testkit::tar::Tar::new()
            .file(".SIGN.RSA.nobody.rsa.pub", 0o644, &[0; 512])
            .finish(),
    );
    [signature, control, data].concat()
}

/// `container`, acquired through the cache entry `cache` holds for it.
fn acquired_from(cache: &Path, container: &[u8]) -> Acquired {
    let planned = planned_from(container, "x86_64");
    let path = cache.join(planned.file_name());
    cache::seed(&path, container);
    acquired_at(&path, &planned)
}

/// The x86_64 package at `path`, read as the cache pass reads it, without
/// the descriptor it was read through.
fn acquired_at(path: &Path, planned: &PlannedPackage) -> Acquired {
    let (acquired, _) = read_acquired(
        File::open(path).expect("the package opens"),
        path,
        planned,
        "x86_64",
    )
    .expect("the package answers the plan entry");
    acquired
}

#[test]
fn the_recorded_size_is_the_index_s_and_not_the_file_s() {
    // The signature segment is covered by no digest, so a package served
    // with a longer signature still answers the plan; what the database
    // records is the size the index stated, whichever file was served.
    let scratch = Scratch::new("alpine-recorded-size");
    let empty = ferroday_cage_testkit::tar::Tar::new().finish();
    let container = container_of(
        "pkgname = tool\npkgver = 1-r0\narch = x86_64\nsize = 1\n",
        &empty,
    );
    let mut planned = planned_from(&container, "x86_64");
    let path = scratch.join(planned.file_name());
    cache::seed(&path, &container);

    planned.size = Some(container.len() as u64 + 632);
    assert_eq!(
        acquired_at(&path, &planned).size,
        container.len() as u64 + 632
    );

    // Where the index stated none, the file's own length is what there is.
    planned.size = None;
    assert_eq!(acquired_at(&path, &planned).size, container.len() as u64);
}

#[test]
fn a_package_its_install_if_brought_in_is_installed_after_the_condition() {
    // apk adds an `install_if` package to a transaction only once what the
    // condition names is in it. The launch helper needs nothing of `dbus`,
    // and its group is the one `dbus`'s pre-install creates, so ordered by
    // its dependencies alone it would be given its owner before the group
    // exists.
    let scratch = Scratch::new("alpine-install-if-order");
    let empty = ferroday_cage_testkit::tar::Tar::new().finish();
    let acquired = [
        acquired_from(
            &scratch,
            &container_of(
                "pkgname = dbus-daemon-launch-helper\npkgver = 1-r0\narch = x86_64\n\
                     size = 1\ninstall_if = dbus=1-r0\n",
                &empty,
            ),
        ),
        acquired_from(
            &scratch,
            &container_of(
                "pkgname = dbus\npkgver = 1-r0\narch = x86_64\nsize = 1\n",
                &empty,
            ),
        ),
    ];
    let names: Vec<&str> = install_order(&acquired)
        .expect("the packages read as records")
        .into_iter()
        .map(|at| acquired[at].package.info.name.as_str())
        .collect();
    assert_eq!(names, ["dbus", "dbus-daemon-launch-helper"]);
}

#[test]
fn an_entry_stating_another_owner_is_laid_down_as_root_and_declared() {
    // `dbus-daemon-launch-helper` as Alpine ships it: the archive's gid is
    // 0, and only its group name says `messagebus`. The extraction lays it
    // down as the calling user, the database records the root that is, and
    // the entry is handed on, as it lies on disk, for the configure wave to
    // give the owner the name resolves to.
    let scratch = Scratch::new("alpine-declared");
    let cache = scratch.join("cache");
    std::fs::create_dir_all(&cache).expect("the cache is creatable");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

    let mut tree = ferroday_cage_testkit::tar::Tar::new();
    tree.dir("usr", 0o755).dir("usr/libexec", 0o755);
    tree.file("usr/libexec/plain", 0o755, b"#!/bin/sh\n");
    tree.owner_names("root", "messagebus");
    tree.file("usr/libexec/helper", 0o4750, b"#!/bin/sh\n");
    tree.owner_names("messagebus", "messagebus");
    tree.dir_owned("var", 0o755, 0, 0);
    tree.owner_names("root", "root");
    tree.dir_owned("var/numeric", 0o750, 100, 101);
    let container = container_of(
        "pkgname = dbus-daemon-launch-helper\npkgver = 1.16.2-r1\narch = x86_64\n\
             size = 1\norigin = dbus\n",
        &tree.finish(),
    );
    let planned = planned_from(&container, "x86_64");
    let path = cache.join(planned.file_name());
    cache::seed(&path, &container);
    let acquired = [acquired_at(&path, &planned)];
    let (database, subjects) = lay_down(
        &staging,
        None,
        Carried::default(),
        &acquired,
        "x86_64",
        &[0],
        &mut Silent,
    )
    .expect("the package lays down");

    let installed = String::from_utf8(database.installed()).expect("the database is text");
    assert!(installed.contains("R:helper\na:0:0:4750\n"), "{installed}");
    assert!(
        installed.contains("F:var/numeric\nM:0:0:750\n"),
        "{installed}"
    );

    let [subject] = &subjects[..] else {
        panic!("one package, one subject");
    };
    // Each as `path user:group uid:gid`, and a directory marked by its
    // trailing slash.
    let declared: Vec<String> = subject
        .declared
        .iter()
        .map(|entry| {
            format!(
                "{}{} {}:{} {}:{}",
                String::from_utf8_lossy(&entry.path),
                if entry.directory { "/" } else { "" },
                String::from_utf8_lossy(&entry.uname),
                String::from_utf8_lossy(&entry.gname),
                entry.uid,
                entry.gid,
            )
        })
        .collect();
    assert_eq!(
        declared,
        [
            "usr/libexec/helper root:messagebus 0:0",
            "var/ messagebus:messagebus 0:0",
            "var/numeric/ root:root 100:101",
        ],
        "in path order, and none for an entry root owns",
    );
    let helper = &subject.declared[0];
    let on_disk = std::fs::symlink_metadata(staging.join("usr/libexec/helper"))
        .expect("the helper is laid down");
    assert_eq!(
        helper.laid,
        Some(Laid {
            dev: std::os::unix::fs::MetadataExt::dev(&on_disk),
            ino: std::os::unix::fs::MetadataExt::ino(&on_disk),
        }),
        "the entry is named as it lies on disk",
    );
}

#[test]
fn a_cache_entry_replaced_after_the_cache_pass_is_not_laid_down() {
    // The cache pass closes each package's file once it is checked, and the
    // lay-down opens the entry again. What it extracts has to be what it
    // checks then, not what the cache pass checked: here the entry is
    // replaced in between by another validly signed package.
    let scratch = Scratch::new("alpine-replaced-entry");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
    let planned = planned_from(fixtures::MUSL, "x86_64");
    let path = scratch.join(planned.file_name());
    cache::seed(&path, fixtures::MUSL);
    let acquired = [acquired_at(&path, &planned)];

    cache::seed(&path, fixtures::ALPINE_BASELAYOUT);
    let err = lay_down(
        &staging,
        None,
        Carried::default(),
        &acquired,
        "x86_64",
        &[0],
        &mut Silent,
    )
    .err()
    .expect("the entry is no longer the package the plan names");
    assert!(
        matches!(
            std::error::Error::source(&err).and_then(|source| source.downcast_ref()),
            Some(AlpineError::Digest { .. }),
        ),
        "{err:?}",
    );
    assert!(
        std::fs::read_dir(&staging)
            .expect("the staging tree is readable")
            .next()
            .is_none(),
        "nothing of either package was laid down",
    );
}

/// Names the role this test binary plays when it runs itself as the child
/// process of [`a_closure_larger_than_the_open_file_limit_installs`], and
/// the directory the child works in.
const NOFILE_LIMITED: &str = "FERRODAY_CAGE_TEST_ALPINE_NOFILE";

/// The soft open-file limit the child process runs under.
const NOFILE_LIMIT: u64 = 64;

/// How many packages the child's closure holds: well past
/// [`NOFILE_LIMIT`], so a descriptor held per package fails it.
const NOFILE_CLOSURE: usize = 160;

/// A closure of more packages than the process may hold files open installs,
/// from a cold cache and from a warm one.
///
/// The limit is process-wide, so the test runs this test binary as a child
/// process under it, which plays [`closure_past_the_limit_installs`].
#[test]
fn a_closure_larger_than_the_open_file_limit_installs() {
    if let Some(dir) = std::env::var_os(NOFILE_LIMITED) {
        let limit = rustix::process::Rlimit {
            current: Some(NOFILE_LIMIT),
            maximum: rustix::process::getrlimit(rustix::process::Resource::Nofile).maximum,
        };
        rustix::process::setrlimit(rustix::process::Resource::Nofile, limit)
            .expect("the open-file limit lowers");
        closure_past_the_limit_installs(Path::new(&dir));
        std::fs::write(Path::new(&dir).join("done"), b"").expect("the marker is written");
        return;
    }

    let dir = Scratch::new("alpine-nofile");
    let child = ferroday_cage_testkit::process::run_bounded(
        ferroday_cage_testkit::process::rerun(
            "provision::alpine::tests::a_closure_larger_than_the_open_file_limit_installs",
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

/// The child's half of the open-file test, in a repository, a cache and two
/// roots under `dir`.
fn closure_past_the_limit_installs(dir: &Path) {
    // The fixture index resolves a plan, whose packages are then replaced by
    // a closure of synthetic ones the repository serves beside it. A plan
    // names each package's control identity, which is all that
    // authenticates a package, so none needs an index record.
    let component = dir.join("mirror/v3.23/main/x86_64");
    std::fs::create_dir_all(&component).expect("the repository tree is creatable");
    std::fs::write(component.join("APKINDEX.tar.gz"), fixtures::INDEX)
        .expect("the index is writable");
    std::fs::write(component.join("musl-1.2.5-r23.apk"), fixtures::MUSL)
        .expect("the package is writable");
    let mirror = crate::provision::file_url(&dir.join("mirror")).expect("the path is nameable");
    let mut plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["musl"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("musl resolves");
    plan.packages = (0..NOFILE_CLOSURE)
        .map(|at| {
            let name = format!("closure-{at:04}");
            let mut tree = ferroday_cage_testkit::tar::Tar::new();
            tree.dir("usr", 0o755).dir("usr/share", 0o755).file(
                &format!("usr/share/{name}"),
                0o644,
                name.as_bytes(),
            );
            let container = container_of(
                &format!("pkgname = {name}\npkgver = 1.0-r0\narch = x86_64\nsize = 1\n"),
                &tree.finish(),
            );
            let planned = planned_from(&container, "x86_64");
            std::fs::write(component.join(planned.file_name()), &container)
                .expect("the package is writable");
            planned
        })
        .collect();

    let cache = dir.join("cache");
    for root in ["cold", "warm"] {
        let mut alpine = Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror(&mirror)
            .plan(plan.clone())
            .extract_only(true)
            .cache_dir(&cache)
            .build()
            .expect("the bootstrap configures");
        let root = dir.join(root);
        crate::provision::ensure(&root, &mut alpine).unwrap_or_else(|err| {
            panic!("the closure installs: {}", ErrorChain::new(&err));
        });
        for at in [0, NOFILE_CLOSURE - 1] {
            assert!(root.join(format!("usr/share/closure-{at:04}")).is_file());
        }
    }
    assert_eq!(
        std::fs::read_dir(&cache)
            .expect("the cache is readable")
            .count(),
        NOFILE_CLOSURE,
        "every package is cached once, and the warm run downloaded nothing",
    );
}

#[test]
fn a_package_that_is_not_the_one_the_plan_names_is_refused() {
    // The index-to-package binding, which is what makes a per-package
    // signature worth checking: this package is validly signed by a key the
    // repository publishes, and it is still not the one that was asked for.
    let scratch = Scratch::new("alpine-binding");
    let path = scratch.join("musl-1.2.5-r23.apk");
    cache::seed(&path, fixtures::MUSL);

    let mut planned = planned_from(fixtures::ALPINE_BASELAYOUT, "x86_64");
    planned.name = "musl".to_string();
    planned.version = "1.2.5-r23".to_string();
    let err = read_acquired(
        File::open(&path).expect("the package opens"),
        &path,
        &planned,
        "x86_64",
    )
    .expect_err("the served package is not the one the plan identified");
    assert!(matches!(err, AlpineError::Digest { .. }), "{err}");

    // And a plan whose own fields contradict the package it identifies.
    let mut planned = planned_from(fixtures::MUSL, "x86_64");
    planned.name = "not-musl".to_string();
    let err = read_acquired(
        File::open(&path).expect("the package opens"),
        &path,
        &planned,
        "x86_64",
    )
    .expect_err("the plan names a package the container does not");
    assert!(
        matches!(&err, AlpineError::Config { reason } if reason.contains("not-musl")),
        "{err}",
    );
}

#[test]
fn a_package_from_an_unpublished_architecture_is_refused() {
    let scratch = Scratch::new("alpine-architecture");
    let path = scratch.join("musl-1.2.5-r23.apk");
    cache::seed(&path, fixtures::MUSL);
    let planned = planned_from(fixtures::MUSL, "aarch64");
    let err = read_acquired(
        File::open(&path).expect("the package opens"),
        &path,
        &planned,
        "aarch64",
    )
    .expect_err("an x86_64 package is not an aarch64 one");
    assert!(
        matches!(&err, AlpineError::Config { reason } if reason.contains("architecture")),
        "{err}",
    );
}

#[test]
fn a_local_repository_bootstraps_a_root_that_records_what_it_holds() {
    // The whole layer end to end and entirely offline: a repository laid
    // out at the paths Alpine publishes, read through the bundled
    // `file://` transport, resolved, verified, unpacked, and registered.
    // Extract-only because the committed fixtures are chosen for their
    // container shapes rather than for making a runnable root — there is no
    // `busybox` here to interpret a script.
    let scratch = Scratch::new("alpine-bootstrap");
    let component = scratch.join("v3.23/main/x86_64");
    std::fs::create_dir_all(&component).expect("the repository tree is creatable");
    std::fs::write(component.join("APKINDEX.tar.gz"), fixtures::INDEX)
        .expect("the index is writable");
    std::fs::write(component.join("musl-1.2.5-r23.apk"), fixtures::MUSL)
        .expect("the package is writable");

    let root = scratch.join("root");
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(crate::provision::file_url(scratch.path()).expect("the path is nameable"))
        .include(["musl"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    assert_eq!(
        crate::provision::ensure(&root, &mut alpine).expect("the root is provisioned"),
        crate::provision::Provisioned::Created,
    );

    // The files the package ships, including the link that makes it a C
    // library rather than a directory of objects.
    assert!(root.join("lib/ld-musl-x86_64.so.1").is_file());
    assert_eq!(
        std::fs::read_link(root.join("lib/libc.musl-x86_64.so.1")).expect("the link is there"),
        std::path::Path::new("ld-musl-x86_64.so.1"),
    );

    // And the state that makes it a root apk recognizes rather than a
    // directory of files.
    let installed = std::fs::read_to_string(root.join("lib/apk/db/installed"))
        .expect("the database is written");
    assert!(installed.contains("\nP:musl\n"), "{installed}");
    assert!(
        installed.ends_with("\n\n"),
        "a record ends with a blank line"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("etc/apk/world")).expect("the world is written"),
        "musl\n",
        "what was asked for, not the closure",
    );
    assert_eq!(
        std::fs::read_to_string(root.join("etc/apk/arch")).expect("the arch is written"),
        "x86_64\n",
    );
    let sources = std::fs::read_to_string(root.join("etc/apk/repositories"))
        .expect("the repositories are written");
    assert!(sources.trim_end().ends_with("/v3.23/main"), "{sources}");
    assert!(
        !sources.contains("x86_64"),
        "apk appends the architecture itself: {sources}",
    );

    // The trust anchor, written because nothing in this closure ships one.
    assert!(
        root.join("etc/apk/keys")
            .join(fixtures::ALPINE_KEY_NAME)
            .is_file(),
    );
    // Nothing ran, so nothing was left behind by a script.
    assert!(!root.join("lib/apk/exec").exists());
    assert_eq!(
        std::fs::read(root.join("lib/apk/db/triggers")).expect("the file is written"),
        b"",
        "musl watches nothing",
    );
}

/// A repository laid out at the paths Alpine publishes, serving the index
/// and each named fixture, and the `file://` URL of its root.
fn published(scratch: &Scratch, packages: &[(&str, &[u8])]) -> String {
    let component = scratch.join("v3.23/main/x86_64");
    std::fs::create_dir_all(&component).expect("the repository tree is creatable");
    std::fs::write(component.join("APKINDEX.tar.gz"), fixtures::INDEX)
        .expect("the index is writable");
    for (name, body) in packages {
        std::fs::write(component.join(name), body).expect("the package is writable");
    }
    crate::provision::file_url(scratch.path()).expect("the path is nameable")
}

/// A base root holding `world`, provisioned offline from `mirror`.
///
/// Extract-only because the committed fixtures are chosen for their
/// container shapes rather than for making a runnable root: there is no
/// `busybox` here to interpret a script. Everything a layered build reads
/// off a base is written either way, which is the point of registration
/// being a file format.
fn provisioned_base(mirror: &str, at: &Path, world: &[&str]) -> PathBuf {
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(mirror)
        .include(world.iter().copied())
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    crate::provision::ensure(at, &mut alpine).expect("the base is provisioned");
    at.to_path_buf()
}

/// A hand-written base database holding one package at one version each,
/// for the resolution cases a committed fixture cannot express, and a world
/// naming every one of them, so the root is one apk keeps as it is.
fn base_recording(scratch: &Scratch, tag: &str, records: &[(&str, &str, &str)]) -> PathBuf {
    let base = scratch.join(tag);
    std::fs::create_dir_all(base.join("lib/apk/db")).expect("the tree is creatable");
    std::fs::create_dir_all(base.join("etc/apk")).expect("the tree is creatable");
    let mut database = String::new();
    let mut world = String::new();
    for (at, (name, version, fields)) in records.iter().enumerate() {
        // A distinct well-formed control identity per record, which the
        // reader checks the shape of and nothing here reads.
        let identity = sign::identity_for_test(&format!("{at} {name}"));
        database.push_str(&format!(
            "C:{identity}\nP:{name}\nV:{version}\nA:x86_64\nS:1024\nI:2048\n{fields}\n",
        ));
        world.push_str(&format!("{name}\n"));
    }
    std::fs::write(base.join("lib/apk/db/installed"), database).expect("the database is writable");
    std::fs::write(base.join(bootstrap::WORLD), world).expect("the world is writable");
    base
}

#[test]
fn an_increment_resolves_only_what_the_base_does_not_carry() {
    // The layered read half: the base answers for what it holds, so the
    // closure that comes back is the delta and nothing else.
    let scratch = Scratch::new("alpine-resolve-layer");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    let base = provisioned_base(&mirror, &scratch.join("base"), &["musl"]);

    let plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["busybox", "musl"])
        .build()
        .expect("the bootstrap configures")
        .resolve_layer()
        .expect("the increment resolves");
    let names: Vec<&str> = plan
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["busybox"],
        "musl is in the base, and so is the so: name busybox needs",
    );

    // And the whole-root resolution of the same request, for contrast: the
    // base is the only difference between them.
    let whole = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["busybox", "musl"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("the closure resolves");
    let names: Vec<&str> = whole
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    assert_eq!(names, ["busybox", "musl"]);
}

#[test]
fn an_increment_that_would_replace_a_base_package_is_refused() {
    // The base answers at the version it records rather than merely by name,
    // so a dependency its version cannot meet is reported as the upgrade apk
    // would make. `alpine-baselayout` needs its data package at exactly its
    // own version, and this base carries an older one.
    let scratch = Scratch::new("alpine-upgrade");
    let mirror = published(&scratch, &[]);
    let base = base_recording(
        &scratch,
        "base",
        &[
            ("alpine-baselayout-data", "3.7.0-r0", ""),
            ("busybox-binsh", "1.37.0-r30", "k:100\np:/bin/sh"),
        ],
    );

    let err = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["alpine-baselayout"])
        .build()
        .expect("the bootstrap configures")
        .resolve_layer()
        .expect_err("the base carries an older alpine-baselayout-data");
    assert!(
        matches!(&err, AlpineError::Resolve { reason }
                if reason.contains("alpine-baselayout-data at 3.7.0-r0")
                    && reason.contains("upgrade it to 3.7.2-r0")),
        "{err}",
    );

    // The same base, with the data package at the version the closure needs:
    // now the increment is `alpine-baselayout` alone.
    let base = base_recording(
        &scratch,
        "current",
        &[
            ("alpine-baselayout-data", "3.7.2-r0", ""),
            ("busybox-binsh", "1.37.0-r30", "k:100\np:/bin/sh"),
        ],
    );
    let plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["alpine-baselayout"])
        .build()
        .expect("the bootstrap configures")
        .resolve_layer()
        .expect("the base answers both of its dependencies");
    let names: Vec<&str> = plan
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .collect();
    assert_eq!(names, ["alpine-baselayout"]);
}

#[test]
fn an_increment_that_would_remove_a_base_package_is_refused() {
    // `apk add` over a root removes what the root's world no longer
    // reaches, and an increment cannot remove what its base holds.
    let scratch = Scratch::new("alpine-remove");
    let mirror = published(&scratch, &[]);
    let base = base_recording(
        &scratch,
        "base",
        &[
            ("busybox-binsh", "1.37.0-r30", "k:100\np:/bin/sh"),
            ("orphan", "1.0-r0", ""),
        ],
    );
    std::fs::write(base.join(bootstrap::WORLD), "busybox-binsh\n").expect("the world is writable");

    let err = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["alpine-baselayout-data"])
        .build()
        .expect("the bootstrap configures")
        .resolve_layer()
        .expect_err("the base's world does not reach orphan");
    assert!(
        matches!(&err, AlpineError::Resolve { reason }
                if reason.contains("orphan at 1.0-r0")
                    && reason.contains("would remove it")
                    && reason.contains("nothing requires it")),
        "{err}",
    );
}

#[test]
fn a_layered_entry_point_without_a_base_is_refused_where_it_is_called() {
    let scratch = Scratch::new("alpine-no-base");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    // Extract-only, so a host other than x86_64 does not refuse the staging
    // at the foreign-architecture preflight before it reaches the missing
    // base.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["musl"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    let err = alpine.resolve_layer().expect_err("no base layer was set");
    assert!(
        matches!(&err, AlpineError::Config { reason } if reason.contains("resolve_layer")),
        "{err}",
    );
    let Err(err) = alpine.stage_layer(scratch.join("upper")) else {
        panic!("no base layer was set");
    };
    assert!(
        ErrorChain::new(&err).to_string().contains("stage_layer"),
        "{err}"
    );

    // And the other way round: a provisioner that has a base is a layered
    // one, and bootstrapping a whole root into the caller's directory would
    // be answering a question they did not ask.
    let base = provisioned_base(&mirror, &scratch.join("base"), &["musl"]);
    let mut layered = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["musl"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    let Err(err) = crate::provision::ensure(scratch.join("whole"), &mut layered) else {
        panic!("a base layer was set");
    };
    assert!(
        ErrorChain::new(&err).to_string().contains("stage_layer"),
        "{err}"
    );
}

#[test]
fn an_increment_stages_into_the_upper_and_records_the_merged_root() {
    // The layered write half, entirely offline. The base is provisioned
    // first, then an increment is staged over it: the increment's files land
    // in the upper, the base is not written to, and the database the upper
    // carries describes both.
    let scratch = Scratch::new("alpine-stage-layer");
    let mirror = published(
        &scratch,
        &[
            ("musl-1.2.5-r23.apk", fixtures::MUSL),
            ("alpine-keys-2.6-r0.apk", fixtures::ALPINE_KEYS),
        ],
    );
    let base = provisioned_base(&mirror, &scratch.join("base"), &["alpine-keys"]);
    let upper = scratch.join("upper");

    {
        let layer = Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror(&mirror)
            .base_layer(&base)
            .include(["musl", "alpine-keys"])
            .extract_only(true)
            .build()
            .expect("the bootstrap configures")
            .stage_layer(&upper)
            .expect("the increment stages");
        assert_eq!(layer.path(), upper.as_path());

        // The increment's files are in the upper and the base is untouched.
        assert!(upper.join("lib/ld-musl-x86_64.so.1").is_file());
        assert!(
            !base.join("lib/ld-musl-x86_64.so.1").exists(),
            "the base is the read-only lower and is never written to",
        );
        // `alpine-keys` was already in the base, so it is not staged again.
        assert!(!upper.join("usr/share/apk/keys").exists());

        // The database the upper carries describes the merged root: the
        // base's record byte for byte, and the increment's sorted in among
        // them.
        let installed = std::fs::read_to_string(upper.join("lib/apk/db/installed"))
            .expect("the database is written");
        let names: Vec<&str> = installed
            .lines()
            .filter_map(|line| line.strip_prefix("P:"))
            .collect();
        assert_eq!(names, ["alpine-keys", "musl"]);
        let carried = std::fs::read_to_string(base.join("lib/apk/db/installed"))
            .expect("the base's database is there");
        assert!(
            installed.contains(carried.trim_end_matches('\n')),
            "the base's record is carried through unchanged",
        );

        // And so does the rest of the state.
        assert_eq!(
            std::fs::read_to_string(upper.join("etc/apk/world")).expect("the world is written"),
            "alpine-keys\nmusl\n",
            "what the base asked for and what the increment asked for",
        );
        // The base already holds the trust anchor and the overlay makes it
        // visible, so writing one here would shadow a file rather than add
        // one.
        assert!(!upper.join("etc/apk/keys").exists());
        let sources = std::fs::read_to_string(upper.join("etc/apk/repositories"))
            .expect("the repositories are written");
        assert_eq!(sources.lines().count(), 1, "not written twice: {sources}");
    }

    // Dropping the layer discards the increment and leaves the base.
    assert!(!upper.exists(), "the upper went with the handle");
    assert!(base.join("lib/apk/db/installed").is_file());
}

#[test]
fn a_download_is_announced_over_what_is_being_downloaded() {
    // The event is emitted for a cache miss and only for one, so counting
    // the plan's packages reports a fetch of one package as reaching two of
    // two. What `index` of `total` means has to be the downloads.
    let scratch = Scratch::new("alpine-download-count");
    let mirror = published(
        &scratch,
        &[
            ("musl-1.2.5-r23.apk", fixtures::MUSL),
            ("alpine-keys-2.6-r0.apk", fixtures::ALPINE_KEYS),
        ],
    );
    let cache = scratch.join("cache");
    std::fs::create_dir_all(&cache).expect("the cache is creatable");
    // One of the two already in the cache, which is the everyday state of a
    // second run, under the name its control identity gives it.
    cache::seed(
        &cache.join("musl-1.2.5-r23.1b6c50426d3c0656e9c5a567a5a59601c7f4307a.apk"),
        fixtures::MUSL,
    );

    #[derive(Default)]
    struct Counting(Vec<(String, usize, usize)>);
    impl AlpineObserver for Counting {
        fn progress(&mut self, event: AlpineEvent<'_>) {
            if let AlpineEvent::Downloading {
                package,
                index,
                total,
            } = event
            {
                self.0.push((package.to_string(), index, total));
            }
        }
    }

    let mut counting = Counting::default();
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["musl", "alpine-keys"])
        .cache_dir(&cache)
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    crate::provision::ensure(scratch.join("root"), &mut alpine.observe(&mut counting))
        .expect("the bootstrap runs");

    assert_eq!(
        counting.0,
        vec![("alpine-keys".to_string(), 1, 1)],
        "one package is downloaded, and it is the first of one",
    );
}

#[test]
fn a_layered_provisioner_is_read_through_resolve_layer() {
    // `provision::ensure` refuses a provisioner with a base layer, and the
    // read half has to agree: reporting the whole-root closure answers a
    // question this provisioner never asks, and reads as the plan it would
    // install.
    let scratch = Scratch::new("alpine-layered-resolve");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    let base = provisioned_base(&mirror, &scratch.join("base"), &["musl"]);
    let err = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["musl"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect_err("a layered provisioner is not read this way");
    assert!(
        matches!(&err, AlpineError::Config { reason } if reason.contains("resolve_layer")),
        "{err}",
    );
}

#[test]
fn an_increment_the_base_already_satisfies_still_says_what_it_wants() {
    // Every requested package is in the base, so there is nothing to
    // download and no script to run -- but the increment's own state is
    // still written. What a caller reads back from the merged view cannot
    // depend on whether the delta happened to be empty, and a base holding
    // a package says nothing about whether its world names one: every
    // package a resolution pulled in as a dependency is installed and
    // unwanted.
    let scratch = Scratch::new("alpine-empty-increment");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    let base = provisioned_base(&mirror, &scratch.join("base"), &["musl"]);
    std::fs::write(base.join("etc/apk/world"), b"").expect("the base's world is writable");
    let upper = scratch.join("upper");

    let layer = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["musl"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures")
        .stage_layer(&upper)
        .expect("the increment stages");
    assert!(layer.path().is_dir());
    assert_eq!(
        std::fs::read_to_string(upper.join("etc/apk/world")).expect("the world is written"),
        "musl\n",
        "the increment's request reaches the merged view",
    );
    // Nothing was downloaded and nothing ran, which is still true.
    assert!(!upper.join("lib/apk/exec").exists());
    assert!(!upper.join("lib/ld-musl-x86_64.so.1").exists());
}

#[test]
fn an_increment_with_nothing_in_it_is_staged_as_any_other_is() {
    // Whether the packages asked for were already in the base is no reason for
    // the root to differ: the pre-configure overlay is the caller's
    // configuration of the build root, the root's own mode is a rootfs's, and a
    // root keeps no machine id.
    let scratch = Scratch::new("alpine-empty-overlay");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    let base_dir = provisioned_base(&mirror, &scratch.join("base"), &["musl"]);
    let overlay = scratch.join("overlay");
    std::fs::create_dir_all(overlay.join("etc")).expect("the overlay is creatable");
    std::fs::write(overlay.join("etc/build.conf"), b"jobs=4\n").expect("written");
    std::fs::write(overlay.join("etc/machine-id"), b"0123456789abcdef\n").expect("written");

    for (tag, extract_only) in [("configured", false), ("extracted", true)] {
        let upper = scratch.join(tag);
        std::fs::create_dir(&upper).expect("the upper is creatable");
        std::fs::set_permissions(&upper, std::fs::Permissions::from_mode(0o700))
            .expect("the upper's mode is settable");
        let mut alpine = Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror(&mirror)
            .base_layer(&base_dir)
            .include(["musl"])
            .pre_configure_overlay(&overlay)
            .extract_only(extract_only)
            .build()
            .expect("the bootstrap configures");
        // Past the preflights, which ask for the sandbox a script would run
        // in: an increment of nothing runs none.
        let base = alpine.read_base_layer("stage_layer").expect("a base");
        install(&mut alpine, &upper, Some(&base), &mut Silent).expect("it stages");

        assert_eq!(
            std::fs::read(upper.join("etc/build.conf")).expect("the overlay is laid"),
            b"jobs=4\n",
            "{tag}",
        );
        assert_eq!(
            std::fs::metadata(&upper)
                .expect("the upper")
                .permissions()
                .mode()
                & 0o7777,
            ROOTFS_ROOT_MODE,
            "{tag}",
        );
        // An extract-only run runs no script, and takes no id a script wrote
        // away, over an increment of nothing as over any other.
        assert_eq!(
            upper.join("etc/machine-id").exists(),
            extract_only,
            "{tag}: a root that is configured keeps no machine id",
        );
        assert!(upper.join("lib/apk/db/installed").is_file(), "{tag}");
        assert!(!upper.join("lib/apk/exec").exists(), "{tag}");
    }
}

#[test]
fn a_failed_staging_disposes_of_the_upper_it_created() {
    // The upper is created before the increment resolves, and a failure
    // hands the caller no handle to drop — so the failure path has to
    // dispose of it.
    let scratch = Scratch::new("alpine-failed-staging");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    let base = provisioned_base(&mirror, &scratch.join("base"), &["musl"]);
    let upper = scratch.join("upper");

    let Err(err) = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["systemd"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures")
        .stage_layer(&upper)
    else {
        panic!("Alpine publishes no systemd");
    };
    assert!(
        ErrorChain::new(&err).to_string().contains("systemd"),
        "{err}"
    );
    assert!(
        !upper.exists(),
        "the upper it created went with the failure"
    );

    // An upper that was already there is the caller's, and a failure
    // leaves it, and the earlier work it holds, in place.
    std::fs::create_dir_all(upper.join("usr/bin")).expect("the upper is laid out");
    std::fs::write(upper.join("usr/bin/earlier"), b"earlier work").expect("written");
    Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["systemd"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures")
        .stage_layer(&upper)
        .expect_err("Alpine publishes no systemd");
    assert_eq!(
        std::fs::read(upper.join("usr/bin/earlier")).expect("the caller's upper survives"),
        b"earlier work",
    );
}

#[test]
fn the_preflight_asks_the_callers_delegate_for_a_range_map() {
    // A map only a site-specific delegate can establish is one the bundled
    // chain cannot, so the refusal that stops a bootstrap before any
    // download has to come from the delegate the caller supplied.
    #[derive(Debug, Clone, Default)]
    struct Refusing {
        asked: Arc<std::sync::Mutex<usize>>,
    }
    impl IdMapper for Refusing {
        fn resolve(&self, _request: &IdentityMap) -> Result<crate::ResolvedMap, crate::IdMapError> {
            *self.asked.lock().unwrap() += 1;
            Err(crate::IdMapError::unsatisfiable(
                "the caller's delegate refuses",
            ))
        }
        fn apply(&self, _pid: u32, _map: &crate::ResolvedMap) -> Result<(), crate::IdMapError> {
            unreachable!("a refused map is never applied")
        }
    }

    let delegate = Refusing::default();
    let alpine = Alpine::builder("v3.23")
        .architecture(host_architecture())
        .identity_map(IdentityMap::Subordinate)
        .id_mapper(delegate.clone())
        .build()
        .expect("the bootstrap configures");
    let err = preflight(&alpine).expect_err("the delegate refuses the map");
    assert!(
        matches!(&err, AlpineError::Config { reason, .. } if reason.contains("the caller's delegate refuses")),
        "{err}",
    );
    assert_eq!(*delegate.asked.lock().unwrap(), 1);
}

#[test]
fn the_rules_a_resolution_follows_are_reported_beside_the_apk_tools_offered() {
    let offering = |versions: &[&str]| {
        let records: Vec<String> = versions
            .iter()
            .map(|version| index::fixture::record("apk-tools", version, "x86_64", version, ""))
            .collect();
        apk_tools_of(&index::fixture::merged(&records))
    };
    let reported = |version: &str, measured: bool| (Some(version.to_string()), measured);
    assert_eq!(offering(&["3.0.9-r0"]), reported("3.0.9-r0", true));
    // An Alpine rebuild of the release is that release.
    assert_eq!(offering(&["3.0.9-r4"]), reported("3.0.9-r4", true));
    // The highest of several.
    assert_eq!(
        offering(&["3.0.9-r1", "3.0.8-r0"]),
        reported("3.0.9-r1", true)
    );
    // Another release of the series, and a series no dialect follows,
    // are resolved by the same rules and reported.
    assert_eq!(offering(&["3.0.10-r0"]), reported("3.0.10-r0", false));
    assert_eq!(offering(&["2.14.13-r0"]), reported("2.14.13-r0", false));
    assert_eq!(offering(&[]), (None, false));
}

#[test]
fn a_bootstrap_reports_what_it_is_doing_and_can_be_stopped() {
    let scratch = Scratch::new("alpine-observed");
    let component = scratch.join("v3.23/main/x86_64");
    std::fs::create_dir_all(&component).expect("the repository tree is creatable");
    std::fs::write(component.join("APKINDEX.tar.gz"), fixtures::INDEX)
        .expect("the index is writable");
    std::fs::write(component.join("musl-1.2.5-r23.apk"), fixtures::MUSL)
        .expect("the package is writable");

    /// Records the events it sees, and stops once it has seen a download.
    struct Watch {
        seen: Vec<String>,
        stop: bool,
    }

    impl AlpineObserver for Watch {
        fn progress(&mut self, event: AlpineEvent<'_>) {
            match event {
                AlpineEvent::Rules {
                    apk_tools,
                    measured_against,
                    measured,
                } => self
                    .seen
                    .push(format!("rules {apk_tools:?} {measured_against} {measured}")),
                AlpineEvent::Resolving => self.seen.push("resolving".to_string()),
                AlpineEvent::Resolved { plan } => {
                    self.seen.push(format!("resolved {}", plan.packages.len()));
                }
                AlpineEvent::Downloading { package, .. } => {
                    self.seen.push(format!("downloading {package}"));
                }
                AlpineEvent::Extracting { package } => {
                    self.seen.push(format!("extracting {package}"));
                }
                _ => {}
            }
        }

        fn cancelled(&mut self) -> bool {
            // Once the closure is known, which is the first boundary a
            // caller watching the plan would decide at.
            self.stop && self.seen.iter().any(|seen| seen.starts_with("resolved"))
        }
    }

    let mirror = crate::provision::file_url(scratch.path()).expect("the path is nameable");
    let mut watch = Watch {
        seen: Vec::new(),
        stop: false,
    };
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["musl"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    crate::provision::ensure(scratch.join("root"), &mut alpine.observe(&mut watch))
        .expect("the root is provisioned");
    assert_eq!(
        watch.seen,
        [
            // The fixture index is v3.23's `main` as it stood before
            // apk-tools 3.0.9.
            "rules Some(\"3.0.7-r0\") 3.0.9 false",
            "resolving",
            "resolved 1",
            "downloading musl",
            "extracting musl",
        ],
    );

    // And stopping, from the sink bound with `observe`: the same watch,
    // told to stop, stops the run once the closure is known, and the
    // staging tree goes with it.
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["musl"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    let mut watch = Watch {
        seen: Vec::new(),
        stop: true,
    };
    let watched = scratch.join("watched");
    let err = crate::provision::ensure(&watched, &mut alpine.observe(&mut watch))
        .expect_err("the sink asked it to stop");
    assert!(
        matches!(err, crate::provision::ProvisionError::Cancelled),
        "{err}",
    );
    assert_eq!(
        watch.seen,
        [
            "rules Some(\"3.0.7-r0\") 3.0.9 false",
            "resolving",
            "resolved 1"
        ]
    );
    assert!(!watched.exists());

    // And from the run's own observer, which is the one a caller driving
    // several provisioners shares. The Alpine events never reach it, since
    // the shared vocabulary has no place for them, and it stops the run
    // whether a sink is bound or not.
    struct StopAtOnce {
        asked: bool,
    }

    impl crate::provision::ProvisionObserver for StopAtOnce {
        fn cancelled(&mut self) -> bool {
            self.asked = true;
            true
        }
    }

    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["musl"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    let stopped = scratch.join("stopped");
    let mut stop = StopAtOnce { asked: false };
    let err = crate::provision::Provision::new(&stopped)
        .observe(&mut stop)
        .run(&mut alpine)
        .expect_err("the run's observer asked it to stop");
    assert!(
        matches!(err, crate::provision::ProvisionError::Cancelled),
        "{err}",
    );
    assert!(
        stop.asked,
        "a run with no sink bound asks the run's observer"
    );
    assert!(!stopped.exists());

    // A bound sink that never stops leaves the run's observer free to.
    let mut watch = Watch {
        seen: Vec::new(),
        stop: false,
    };
    let mut stop = StopAtOnce { asked: false };
    let err = crate::provision::Provision::new(&stopped)
        .observe(&mut stop)
        .run(&mut alpine.observe(&mut watch))
        .expect_err("the run's observer asked it to stop");
    assert!(
        matches!(err, crate::provision::ProvisionError::Cancelled),
        "{err}",
    );
    assert!(
        stop.asked,
        "a run with a sink bound asks the run's observer too"
    );
    assert!(
        !watch
            .seen
            .iter()
            .any(|step| step.starts_with("downloading")),
        "{:?}",
        watch.seen,
    );
    assert!(!stopped.exists());
}

#[test]
fn a_mirror_url_the_roots_repositories_file_cannot_hold_is_refused_at_build() {
    // A finished root lists its mirrors one to a line in
    // `/etc/apk/repositories`, so a newline in one would add a repository
    // nobody configured. A `file://` mirror or a transport of the caller's
    // would otherwise carry it all the way there; the builder refuses it
    // before anything is fetched or written.
    let planted = "file:///srv/alpine\nhttp://planted.example/alpine";
    for built in [
        Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror(planted)
            .build()
            .map(drop),
        Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror_fallback(planted)
            .build()
            .map(drop),
        Repository::builder("v3.23")
            .mirror("file:///srv/alpine")
            .mirror_fallback(planted)
            .keys(KeySet::postmarketos())
            .build()
            .map(drop),
    ] {
        let err = built.expect_err("the mirror is refused");
        assert!(
            matches!(&err, AlpineError::Config { reason } if reason.contains("planted.example")),
            "{err}",
        );
    }
}

#[test]
fn an_index_read_stops_between_mirrors_once_cancelled() {
    // Reading the indexes walks every configured mirror past one that does
    // not answer, and each unreachable one costs a connect timeout, so the
    // read half of a run is long enough to want stopping: a resolve and
    // `available` both stop between one mirror and the next.
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

    /// Stops once it has heard one fetch announced.
    struct StopAfterOne(usize);

    impl AlpineObserver for StopAfterOne {
        fn progress(&mut self, event: AlpineEvent<'_>) {
            if let AlpineEvent::Fetching { .. } = event {
                self.0 += 1;
            }
        }

        fn cancelled(&mut self) -> bool {
            self.0 > 0
        }
    }

    let alpine = || {
        Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror("http://first.invalid/alpine")
            .mirror_fallback("http://second.invalid/alpine")
            .include(["musl"])
            .fetcher(Unreachable {
                asked: std::sync::Arc::clone(&asked),
            })
            .build()
            .expect("the bootstrap configures")
    };

    let err = alpine()
        .observe(&mut StopAfterOne(0))
        .available()
        .expect_err("the observer asked it to stop");
    assert!(matches!(err, AlpineError::Cancelled), "{err:?}");
    assert_eq!(
        asked.lock().unwrap().len(),
        1,
        "{:?}",
        asked.lock().unwrap()
    );

    asked.lock().unwrap().clear();
    let err = alpine()
        .observe(&mut StopAfterOne(0))
        .resolve()
        .expect_err("the observer asked it to stop");
    assert!(matches!(err, AlpineError::Cancelled), "{err:?}");
    assert_eq!(
        asked.lock().unwrap().len(),
        1,
        "{:?}",
        asked.lock().unwrap()
    );
}

#[test]
fn a_plan_installs_without_reading_an_index() {
    // What installing from a plan saves is the resolution, and this is the
    // proof: the repository serves the package and no index at all.
    let scratch = Scratch::new("alpine-planned");
    let component = scratch.join("v3.23/main/x86_64");
    std::fs::create_dir_all(&component).expect("the repository tree is creatable");
    std::fs::write(component.join("APKINDEX.tar.gz"), fixtures::INDEX)
        .expect("the index is writable");
    std::fs::write(component.join("musl-1.2.5-r23.apk"), fixtures::MUSL)
        .expect("the package is writable");
    let mirror = crate::provision::file_url(scratch.path()).expect("the path is nameable");

    let plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["musl"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("musl resolves");

    // Round-tripped through the document, which is how a plan actually
    // travels between the machine that resolved it and the one that
    // installs it.
    let document = plan.to_document().expect("the plan is writable");
    let kept = Plan::parse_document(&document).expect("the document reads back");
    assert_eq!(kept, plan);

    std::fs::remove_file(component.join("APKINDEX.tar.gz")).expect("the index is removable");
    let root = scratch.join("root");
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .plan(kept)
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    crate::provision::ensure(&root, &mut alpine).expect("the plan installs");
    assert!(root.join("lib/ld-musl-x86_64.so.1").is_file());
    let installed = std::fs::read_to_string(root.join("lib/apk/db/installed"))
        .expect("the database is written");
    assert!(installed.contains("\nP:musl\n"), "{installed}");
}

#[test]
fn a_plan_is_what_a_resolve_of_it_answers() {
    // A plan is the resolution, and forbids the packages a resolution is asked
    // for, so the read half answers with the plan an install would lay down
    // and reads no index: the repository publishes none once the plan is kept.
    let scratch = Scratch::new("alpine-plan-resolved");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    let builder = || {
        Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror(&mirror)
            .extract_only(true)
    };
    let plan = builder()
        .include(["musl"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("musl resolves");
    let carrying = provisioned_base(&mirror, &scratch.join("carrying"), &["musl"]);
    std::fs::remove_file(scratch.join("v3.23/main/x86_64/APKINDEX.tar.gz"))
        .expect("the index is removable");

    let answered = builder()
        .plan(plan.clone())
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("the plan is the answer");
    assert_eq!(answered, plan);

    // And over a base, which is read as a staging reads it: an increment may
    // not name a package the base holds, and the read half says so too.
    let bare = scratch.join("bare");
    copy_database_of_another(&carrying, &bare);
    let answered = builder()
        .plan(plan.clone())
        .base_layer(&bare)
        .build()
        .expect("the increment configures")
        .resolve_layer()
        .expect("the plan is the increment");
    assert_eq!(answered, plan);
    let err = builder()
        .plan(plan)
        .base_layer(&carrying)
        .build()
        .expect("the increment configures")
        .resolve_layer()
        .expect_err("the base carries musl already");
    assert!(
        matches!(&err, AlpineError::Config { reason } if reason.contains("musl")),
        "{err}",
    );
}

/// Lays out at `to` a base recording one package that is not musl: the database
/// of the root at `from`, with its one record renamed.
fn copy_database_of_another(from: &Path, to: &Path) {
    let database = "lib/apk/db/installed";
    let recorded = std::fs::read_to_string(from.join(database)).expect("the database reads");
    std::fs::create_dir_all(to.join("lib/apk/db")).expect("the base is creatable");
    std::fs::write(
        to.join(database),
        recorded.replace("\nP:musl\n", "\nP:other\n"),
    )
    .expect("the database is writable");
}

#[test]
fn a_download_that_is_not_the_package_never_reaches_the_cache() {
    // A download is checked as a cache hit is, before it is renamed into
    // the cache, so a mirror serving another package under the planned
    // package's name leaves nothing at the cache path for a later run, or
    // another run sharing the cache, to meet.
    let scratch = Scratch::new("alpine-download-checked");
    let repository = scratch.join("mirror/v3.23/main/x86_64");
    std::fs::create_dir_all(&repository).expect("the repository tree is creatable");
    std::fs::write(repository.join("APKINDEX.tar.gz"), fixtures::INDEX)
        .expect("the index is writable");
    std::fs::write(repository.join("musl-1.2.5-r23.apk"), fixtures::MUSL)
        .expect("the package is writable");
    let mirror = crate::provision::file_url(&scratch.join("mirror")).expect("the path is nameable");
    let plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["musl"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("musl resolves");

    // The mirror now answers for musl with a validly signed package that is
    // not musl.
    std::fs::write(
        repository.join("musl-1.2.5-r23.apk"),
        fixtures::ALPINE_BASELAYOUT,
    )
    .expect("the package is writable");
    let cache = scratch.join("cache");
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .plan(plan)
        .extract_only(true)
        .cache_dir(&cache)
        .build()
        .expect("the bootstrap configures");
    let err = crate::provision::ensure(scratch.join("root"), &mut alpine)
        .expect_err("the package served is not the one planned");
    assert!(ErrorChain::new(&err).to_string().contains("musl"), "{err}");
    let held: Vec<_> = std::fs::read_dir(&cache)
        .expect("the cache was created")
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(held.is_empty(), "the cache holds {held:?}");
}

#[test]
fn a_package_missing_from_the_primary_is_served_by_the_backstop() {
    // The plan records the mirror that served the index, and a package is
    // fetched over the configured mirror list rather than that record. The
    // primary keeps the index the plan resolved from and loses the package,
    // which is what a rebuild does to a live mirror; a walk that stopped at
    // the recorded mirror could not recover from it.
    let scratch = Scratch::new("alpine-package-backstop");
    let primary = scratch.join("primary/v3.23/main/x86_64");
    let backstop = scratch.join("backstop/v3.23/main/x86_64");
    for tree in [&primary, &backstop] {
        std::fs::create_dir_all(tree).expect("the repository tree is creatable");
    }
    std::fs::write(primary.join("APKINDEX.tar.gz"), fixtures::INDEX)
        .expect("the index is writable");
    std::fs::write(primary.join("musl-1.2.5-r23.apk"), fixtures::MUSL)
        .expect("the package is writable");

    let primary_url =
        crate::provision::file_url(&scratch.join("primary")).expect("the path is nameable");
    let backstop_url =
        crate::provision::file_url(&scratch.join("backstop")).expect("the path is nameable");

    let plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&primary_url)
        .include(["musl"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("musl resolves");

    // The package rotates off the primary onto the backstop. The index it
    // was resolved from stays exactly where it was.
    std::fs::rename(
        primary.join("musl-1.2.5-r23.apk"),
        backstop.join("musl-1.2.5-r23.apk"),
    )
    .expect("the package is movable");

    // Without a backstop there is nowhere else to look, which is what makes
    // the success below the walk's doing rather than the primary's.
    let mut alone = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&primary_url)
        .plan(plan.clone())
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    crate::provision::ensure(scratch.join("alone"), &mut alone)
        .expect_err("the primary no longer serves the package");

    let root = scratch.join("root");
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&primary_url)
        .mirror_fallback(&backstop_url)
        .plan(plan)
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    crate::provision::ensure(&root, &mut alpine).expect("the backstop serves the package");
    assert!(root.join("lib/ld-musl-x86_64.so.1").is_file());
}

#[test]
fn a_plan_pins_the_closure_it_installed() {
    // `plan()` forbids `include()`, so the configured world is empty and an
    // empty `/etc/apk/world` is what a plan-based root carried: apk reads
    // that as nothing being wanted, and acts on it. A plan names every
    // package rather than the seeds a resolution closed over, so its names
    // are what the root wants.
    let scratch = Scratch::for_test("alpine", "plan-world");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    let plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .include(["musl"])
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("musl resolves");
    let mut names: Vec<String> = plan
        .packages
        .iter()
        .map(|package| package.name.clone())
        .collect();
    assert!(names.iter().any(|name| name == "musl"), "{names:?}");
    names.sort();

    let root = scratch.join("planned");
    let mut alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .plan(plan)
        .extract_only(true)
        .build()
        .expect("the bootstrap configures");
    crate::provision::ensure(&root, &mut alpine).expect("the plan installs");
    let world = std::fs::read_to_string(root.join("etc/apk/world")).expect("a world is written");
    let mut wanted: Vec<String> = world.lines().map(str::to_string).collect();
    wanted.sort();
    assert_eq!(wanted, names, "the plan's packages are what the root wants");
}

#[test]
fn a_plan_resolved_against_more_indexes_than_are_configured_is_refused() {
    // A package names the index it came from, and the mirrors it is fetched
    // over are the ones the repository publishing that index is configured
    // with. A plan the configuration cannot account for therefore names no
    // mirror, and says so before anything is downloaded.
    let plan = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .repository(postmarketos())
        .include(["busybox"])
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("busybox resolves");
    assert_eq!(plan.indexes.len(), 2, "one index from each repository");

    let err = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .plan(plan)
        .extract_only(true)
        .fetcher(canned())
        .build()
        .expect_err("the second repository is not configured");
    assert!(
        matches!(&err, AlpineError::Config { reason } if reason.contains("name no mirror")),
        "{err}",
    );
}

/// A one-entry uncompressed tar holding `path` with `contents`, as a
/// package's data segment lays a file down.
fn one_file_archive(path: &str, contents: &[u8]) -> Vec<u8> {
    ferroday_cage_testkit::tar::Tar::new()
        .file(path, 0o644, contents)
        .finish()
}

/// A record for a package named `name` that carries the extra `.PKGINFO`
/// lines in `extra` — `replaces` and `replaces_priority`, for the collision
/// policy.
fn record_of(name: &str, extra: &str) -> installed::Record {
    let info = pkginfo::PkgInfo::parse(
        name,
        format!("pkgname = {name}\npkgver = 1.0-r0\narch = x86_64\n{extra}").as_bytes(),
    )
    .expect("the .PKGINFO reads");
    installed::Record::open(&info, "x86_64", 1024, format!("Q1{name}"), name.to_string())
}

#[test]
fn an_apk_file_checksum_record_is_held_to_its_form_on_every_entry() {
    // apk writes one for every file and symbolic link of a data segment,
    // and the database's `Z:` field is it. One that is not a SHA-1 in
    // lowercase hex, on any entry, is not one apk wrote: skipping it would
    // leave a file unverified while the package claimed a digest for it.
    let segment = |name: &[u8], typeflag: u8, value: &[u8]| {
        let record = ferroday_cage_testkit::tar::pax_record(b"APK-TOOLS.checksum.SHA1", value);
        let mut tar = ferroday_cage_testkit::tar::Tar::new();
        tar.header(b"PaxHeader/entry", b'x', 0o644, record.len() as u64, 0, b"")
            .body(&record)
            .header(name, typeflag, 0o755, 0, 0, b"");
        tar.finish()
    };
    let hex = b"000102030405060708090a0b0c0d0e0f10111213";
    for (name, typeflag) in [(&b"usr/bin/tool"[..], b'0'), (b"usr/share/", b'5')] {
        let (_scratch, laid) = lay(&[("pkg", "", segment(name, typeflag, hex))]);
        if let Err(err) = laid {
            panic!("{} with its record: {err:?}", typeflag as char);
        }
        for spelled in [
            &hex[2..],
            b"g00102030405060708090a0b0c0d0e0f10111213",
            b"000102030405060708090A0B0C0D0E0F10111213",
            b"+f0102030405060708090a0b0c0d0e0f10111213",
        ] {
            let (_scratch, laid) = lay(&[("pkg", "", segment(name, typeflag, spelled))]);
            let err = laid.err().expect("the record is refused");
            assert!(
                matches!(&err, ProvisionError::EntryRefused { reason, .. } if reason.contains("lowercase hex")),
                "{} {spelled:?}: {err:?}",
                typeflag as char,
            );
        }
    }
}

/// Lays `packages` — each a name, its extra `.PKGINFO` lines, and its data
/// segment — down in order into a fresh tree, and returns that tree with
/// the database written over it, or the failure that stopped it.
///
/// Drives the real [`Extraction`] through the real [`lay_package`], which
/// is the pairing the collision policy lives in: `claim` alone cannot say
/// whether the tree agrees with the record of it.
fn lay(packages: &[(&str, &str, Vec<u8>)]) -> (Scratch, Result<Database, ProvisionError>) {
    let scratch = Scratch::new("alpine-collision");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

    let mut extraction = Extraction::new(&staging).expect("the root opens");
    let tree = Rooted::open(&staging).expect("the root opens");
    let mut database = Database::default();
    for (name, extra, archive) in packages {
        let at = database.add(record_of(name, extra));
        let mut reader = TarReader::in_memory(&archive[..]);
        if let Err(err) = lay_package(
            &mut extraction,
            &tree,
            &mut database,
            at,
            &mut reader,
            &mut |_| Ok(false),
            &mut |_, _, _| {},
            &mut || false,
        ) {
            return (scratch, Err(err));
        }
    }
    extraction.finalize(&staging).expect("the metadata applies");
    (scratch, Ok(database))
}

/// Lays `packages` — each a name, its extra `.PKGINFO` lines, and the
/// contents it ships at `usr/bin/tool` — down in order, none of them
/// colliding.
fn lay_contested(packages: &[(&str, &str, &[u8])]) -> (Scratch, Database) {
    let packages: Vec<(&str, &str, Vec<u8>)> = packages
        .iter()
        .map(|(name, extra, contents)| (*name, *extra, one_file_archive("usr/bin/tool", contents)))
        .collect();
    let (scratch, laid) = lay(&packages);
    (scratch, laid.expect("nothing collides"))
}

/// The collision that stopped `laid`, as its owner, claimant, and the
/// package that ships the path as a directory.
fn collision_of(laid: Result<Database, ProvisionError>) -> (String, String, Option<String>) {
    let err = laid.err().expect("the two collide");
    let Some(AlpineError::Collision {
        owner,
        claimant,
        directory,
        path,
    }) = std::error::Error::source(&err).and_then(|source| source.downcast_ref())
    else {
        panic!("expected a collision, got {err:?}");
    };
    assert_eq!(path, "usr/lib/thing", "{err}");
    (owner.clone(), claimant.clone(), directory.clone())
}

/// A package shipping `usr/lib/thing` as a file.
fn as_file() -> Vec<u8> {
    ferroday_cage_testkit::tar::Tar::new()
        .dir("usr", 0o755)
        .dir("usr/lib", 0o755)
        .file("usr/lib/thing", 0o644, b"a file")
        .finish()
}

/// A package shipping `usr/lib/thing` as a directory, holding `inside` where
/// it is given.
fn as_directory(inside: Option<&str>) -> Vec<u8> {
    let mut tar = ferroday_cage_testkit::tar::Tar::new();
    tar.dir("usr", 0o755)
        .dir("usr/lib", 0o755)
        .dir("usr/lib/thing", 0o755);
    if let Some(name) = inside {
        tar.file(&format!("usr/lib/thing/{name}"), 0o644, b"inside");
    }
    tar.finish()
}

/// A package shipping `usr/lib/thing` as a link to `target`, and
/// `usr/lib/real` as a directory.
fn as_link(target: &str) -> Vec<u8> {
    ferroday_cage_testkit::tar::Tar::new()
        .dir("usr", 0o755)
        .dir("usr/lib", 0o755)
        .dir("usr/lib/real", 0o755)
        .symlink("usr/lib/thing", target)
        .finish()
}

/// One entry a fixture package ships.
enum Ships {
    /// A directory at a mode.
    Dir(u32),
    /// A file at a mode, and its contents, with the checksum record apk writes.
    File(u32, &'static [u8]),
    /// A symbolic link to a target.
    Link(&'static str),
}

/// The container of a package `name`, stating `extra` in its `.PKGINFO` and
/// shipping `entries`.
fn package_of(name: &str, extra: &str, entries: &[(&str, Ships)]) -> Vec<u8> {
    let mut tree = ferroday_cage_testkit::tar::Tar::new();
    for (path, ships) in entries {
        match ships {
            Ships::Dir(mode) => tree.dir(path, *mode),
            Ships::Link(target) => tree.symlink(path, target),
            Ships::File(mode, contents) => {
                // Any forty digits that differ with the contents: the record is
                // the package's word, carried into the database as it is.
                let digest = crate::provision::digest::Algorithm::Sha256.hex_of(contents);
                let record = ferroday_cage_testkit::tar::pax_record(
                    b"APK-TOOLS.checksum.SHA1",
                    &digest.as_bytes()[..40],
                );
                tree.header(b"PaxHeader/entry", b'x', 0o644, record.len() as u64, 0, b"")
                    .body(&record)
                    .file(path, *mode, contents)
            }
        };
    }
    container_of(
        &format!("pkgname = {name}\npkgver = 1.0-r0\narch = x86_64\nsize = 1\n{extra}"),
        &tree.finish(),
    )
}

/// Lays `packages` down in order into `staging`, over a base's root where one is
/// given, with the database they leave written into it, which is returned.
fn lay_root(
    scratch: &Scratch,
    staging: &Path,
    base: Option<&Path>,
    packages: &[Vec<u8>],
) -> Result<String, ProvisionError> {
    let cache = scratch.join("cache");
    std::fs::create_dir_all(&cache).expect("the cache is creatable");
    std::fs::create_dir_all(staging).expect("the staging tree is creatable");
    let acquired: Vec<Acquired> = packages
        .iter()
        .map(|package| acquired_from(&cache, package))
        .collect();
    let order: Vec<usize> = (0..acquired.len()).collect();
    let carried = match base {
        Some(base) => layer::Base::read(base, "x86_64")
            .expect("the base reads")
            .carried(),
        None => Carried::default(),
    };
    let (database, _) = lay_down(
        staging,
        base.map(|base| (base, Ownership::default())),
        carried,
        &acquired,
        "x86_64",
        &order,
        &mut Silent,
    )?;
    let installed = database.installed();
    let written = staging.join("lib/apk/db");
    std::fs::create_dir_all(&written).expect("the database directory is creatable");
    std::fs::write(written.join("installed"), &installed).expect("the database is writable");
    Ok(String::from_utf8(installed).expect("the database is text"))
}

/// A base holding `first` with `second` staged over it, and one root holding
/// both: the base and the upper, the whole root, and the database of each.
struct Two {
    scratch: Scratch,
    layered: Result<String, ProvisionError>,
    whole: Result<String, ProvisionError>,
}

impl Two {
    fn install(first: Vec<u8>, second: Vec<u8>) -> Two {
        let scratch = Scratch::new("alpine-two");
        let base = scratch.join("base");
        lay_root(&scratch, &base, None, std::slice::from_ref(&first)).expect("the base lays down");
        let layered = lay_root(
            &scratch,
            &scratch.join("upper"),
            Some(&base),
            std::slice::from_ref(&second),
        );
        let whole = lay_root(&scratch, &scratch.join("whole"), None, &[first, second]);
        Two {
            scratch,
            layered,
            whole,
        }
    }

    /// The database both come to.
    fn agreed(&self) -> &str {
        let whole = self.whole.as_ref().expect("one root of both");
        let layered = self.layered.as_ref().expect("one over the other");
        assert_eq!(layered, whole, "the two come to one database");
        whole
    }

    /// What the merged view of the base and the upper holds at `path`, which
    /// the whole root holds too.
    fn file(&self, path: &str) -> String {
        let merged = [self.scratch.join("upper"), self.scratch.join("base")]
            .map(|layer| Rooted::open(&layer).expect("the layer opens"));
        let shown = Rooted::read_merged(
            &[&merged[0], &merged[1]],
            path,
            1024,
            crate::provision::overlay::AncestorLink::PassesDown,
        )
        .expect("the merged view reads")
        .expect("the merged view holds it");
        let whole = std::fs::read(self.scratch.join("whole").join(path)).expect("the whole root");
        assert_eq!(shown, whole, "{path}");
        String::from_utf8(shown).expect("text")
    }
}

/// `usr/only` and a file `x` in it, holding `contents`, beside `rest`.
fn only(contents: &'static [u8], rest: Vec<(&'static str, Ships)>) -> Vec<(&'static str, Ships)> {
    let mut entries = vec![
        ("usr", Ships::Dir(0o755)),
        ("usr/only", Ships::Dir(0o755)),
        ("usr/only/x", Ships::File(0o640, contents)),
    ];
    entries.extend(rest);
    entries
}

#[test]
fn an_increment_s_claims_are_settled_against_its_base_s_packages() {
    // What `apk add` does with the second package over a root holding the
    // first, measured against apk 3.0.9: the files and the records it comes to
    // are those of one install of both. The base's `z` is there to show the
    // rest of its record is untouched.
    let first = |extra: &str| {
        package_of(
            "aa",
            extra,
            &only(b"of aa", vec![("usr/only/z", Ships::File(0o755, b"z"))]),
        )
    };
    let second = |extra: &str| package_of("bb", extra, &only(b"of bb", Vec::new()));
    let digest = |contents: &[u8]| {
        let hex = crate::provision::digest::Algorithm::Sha256.hex_of(contents);
        let bytes: [u8; 20] =
            crate::provision::digest::unhex(&hex.as_bytes()[..40]).expect("forty digits");
        sign::identity(&bytes)
    };
    // Each file's lines in a record: what it lists, and what describes it.
    let lines = |name: &str, mode: &str, contents: &[u8]| {
        format!("R:{name}\na:0:0:{mode}\nZ:{}\n", digest(contents))
    };
    let of_aa = lines("x", "640", b"of aa");
    let of_bb = lines("x", "640", b"of bb");
    let z = lines("z", "755", b"z");

    // The later takes the path, and the base's record gives it up, the lines
    // that describe it with it, and keeps its directory and every other file.
    for (case, earlier, later) in [
        ("the later replaces the earlier", "", "replaces = aa\n"),
        ("one source", "origin = src\n", "origin = src\n"),
        (
            "each replaces the other, the later more strongly",
            "replaces = bb\nreplaces_priority = 5\n",
            "replaces = aa\nreplaces_priority = 10\n",
        ),
        (
            "each replaces the other, as strongly",
            "replaces = bb\nreplaces_priority = 5\n",
            "replaces = aa\nreplaces_priority = 5\n",
        ),
    ] {
        let two = Two::install(first(earlier), second(later));
        let installed = two.agreed();
        assert!(
            installed.contains(&format!("F:usr\nF:usr/only\n{z}\n")),
            "{case}: the base's record keeps the rest: {installed}",
        );
        assert!(!installed.contains(&of_aa), "{case}: {installed}");
        assert!(installed.contains(&of_bb), "{case}: {installed}");
        assert_eq!(two.file("usr/only/x"), "of bb", "{case}");
        assert_eq!(two.file("usr/only/z"), "z", "{case}");
    }

    // The earlier keeps it: nothing of the later's is laid over the base's
    // file, which the merged view shows, and neither record changes.
    for (case, earlier, later) in [
        ("the earlier replaces the later", "replaces = bb\n", ""),
        (
            "each replaces the other, the earlier more strongly",
            "replaces = bb\nreplaces_priority = 10\n",
            "replaces = aa\nreplaces_priority = 5\n",
        ),
    ] {
        let two = Two::install(first(earlier), second(later));
        let installed = two.agreed();
        assert!(
            installed.contains(&format!("F:usr\nF:usr/only\n{of_aa}{z}\n")),
            "{case}: {installed}",
        );
        assert!(!installed.contains(&of_bb), "{case}: {installed}");
        assert_eq!(two.file("usr/only/x"), "of aa", "{case}");
        assert!(
            !two.scratch.join("upper/usr/only/x").exists(),
            "{case}: the base's file is the one shown",
        );
    }

    // Neither says anything, and one that names a version the base's package is
    // not.
    for (earlier, later) in [("", ""), ("", "replaces = aa<1.0\n")] {
        let two = Two::install(first(earlier), second(later));
        for laid in [two.layered, two.whole] {
            let err = laid.expect_err("the two collide");
            let source = std::error::Error::source(&err);
            assert!(
                matches!(
                    source.and_then(|source| source.downcast_ref()),
                    Some(AlpineError::Collision { owner, claimant, path, directory: None })
                        if owner == "aa" && claimant == "bb" && path == "usr/only/x"
                ),
                "{err:?}",
            );
        }
    }
}

#[test]
fn an_increment_s_kinds_are_settled_against_its_base_s_tree() {
    // A directory and an entry that is not one never share a path, whichever
    // the base holds, and the base's link satisfies a directory where it
    // resolves to one. The base's database does not say which of its entries
    // are links, so its tree does.
    let collides = |first: Vec<u8>, second: Vec<u8>| {
        let two = Two::install(first, second);
        for (laid, how) in [(two.layered, "layered"), (two.whole, "whole")] {
            let err = laid.expect_err(how);
            let source = std::error::Error::source(&err);
            let Some(AlpineError::Collision {
                owner,
                claimant,
                directory: Some(directory),
                ..
            }) = source.and_then(|source| source.downcast_ref())
            else {
                panic!("{how}: {err:?}");
            };
            assert_eq!((owner.as_str(), claimant.as_str()), ("aa", "bb"), "{how}");
            assert!(["aa", "bb"].contains(&directory.as_str()), "{how}");
        }
    };
    let usr = || ("usr", Ships::Dir(0o755));
    // A file over the base's directory, and the base's file, and a link of the
    // base's that resolves to no directory, under a directory.
    collides(
        package_of("aa", "", &only(b"of aa", Vec::new())),
        package_of(
            "bb",
            "replaces = aa\n",
            &[usr(), ("usr/only", Ships::File(0o644, b"a file"))],
        ),
    );
    for base in [Ships::File(0o644, b"a file"), Ships::Link("nowhere")] {
        collides(
            package_of("aa", "", &[usr(), ("usr/thing", base)]),
            package_of(
                "bb",
                "replaces = aa\n",
                &[
                    usr(),
                    ("usr/thing", Ships::Dir(0o755)),
                    ("usr/thing/y", Ships::File(0o644, b"y")),
                ],
            ),
        );
    }

    let two = Two::install(
        package_of(
            "aa",
            "",
            &[
                usr(),
                ("usr/real", Ships::Dir(0o755)),
                ("usr/link", Ships::Link("real")),
            ],
        ),
        package_of(
            "bb",
            "",
            &[
                usr(),
                ("usr/link", Ships::Dir(0o755)),
                ("usr/link/y", Ships::File(0o644, b"of bb")),
            ],
        ),
    );
    let installed = two.agreed();
    assert!(
        installed.contains("F:usr/link\nR:y\n"),
        "recorded as the package spells it: {installed}"
    );
    assert_eq!(two.file("usr/real/y"), "of bb");
}

/// The permission bits of the directory at `path`.
fn dir_mode(path: &Path) -> u32 {
    let stat = std::fs::symlink_metadata(path).expect("the directory is there");
    assert!(stat.is_dir(), "{}", path.display());
    stat.permissions().mode() & 0o7777
}

#[test]
fn a_directory_two_packages_ship_has_one_package_s_mode_and_each_record_its_own() {
    // `foo` keeps its state to itself and `foo-plugin`, installed after it,
    // ships the directory at the default mode to hold a file in it. apk leaves
    // the directory as `foo` states it, whichever is installed first, and each
    // package's record says what the package does.
    let shipping = |name: &str, extra: &str, mode| {
        package_of(
            name,
            extra,
            &[
                ("srv", Ships::Dir(0o755)),
                ("srv/foo", Ships::Dir(mode)),
                (
                    if name == "foo" {
                        "srv/foo/state"
                    } else {
                        "srv/foo/plugin"
                    },
                    Ships::File(0o644, b"x"),
                ),
            ],
        )
    };
    let records = |foo: &str, plugin: &str| {
        let lines = |mode: &str, file: &str| format!("F:srv\nF:srv/foo\n{mode}R:{file}\n");
        (lines(foo, "state"), lines(plugin, "plugin"))
    };
    for (extra, want, reversed) in [
        ("", 0o700, false),
        ("", 0o700, true),
        ("replaces_priority = 1\n", 0o755, false),
        ("replaces_priority = 1\n", 0o755, true),
    ] {
        let mut packages = vec![
            shipping("foo", "", 0o700),
            shipping("foo-plugin", extra, 0o755),
        ];
        if reversed {
            packages.reverse();
        }
        let scratch = Scratch::new("alpine-shared-directory");
        let root = scratch.join("root");
        let installed =
            lay_root(&scratch, &root, None, &packages).expect("the directory is shared");
        assert_eq!(
            dir_mode(&root.join("srv/foo")),
            want,
            "{extra:?} {reversed}"
        );
        let (foo, plugin) = records("M:0:0:700\n", "");
        assert!(installed.contains(&foo), "{installed}");
        assert!(installed.contains(&plugin), "{installed}");
        for file in ["state", "plugin"] {
            assert!(root.join("srv/foo").join(file).is_file());
        }
    }
}

#[test]
fn an_increment_leaves_a_directory_the_base_holds_as_the_base_holds_it() {
    // apk add leaves a directory a root already holds as it finds it, whoever
    // put it there, whatever the package states and whatever its priority. The
    // merged view is what a layered build leaves, and a directory of the
    // upper's is the one the view shows.
    let scratch = Scratch::new("alpine-base-directory");
    let base = scratch.join("base");
    lay_root(
        &scratch,
        &base,
        None,
        &[package_of(
            "foo",
            "",
            &[("srv", Ships::Dir(0o755)), ("srv/foo", Ships::Dir(0o711))],
        )],
    )
    .expect("the base lays down");
    // One no package of the base records, as a script makes one, and one the
    // base's package records and something since has given another mode.
    for (path, mode) in [("srv/made", 0o700), ("srv", 0o751)] {
        let path = base.join(path);
        std::fs::create_dir_all(&path).expect("the directory is creatable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("settable");
    }

    let upper = scratch.join("upper");
    let installed = lay_root(
        &scratch,
        &upper,
        Some(&base),
        &[
            package_of(
                "bar",
                "replaces_priority = 9\n",
                &[
                    ("srv", Ships::Dir(0o755)),
                    ("srv/foo", Ships::Dir(0o755)),
                    ("srv/foo/bar", Ships::File(0o644, b"bar")),
                    ("srv/made", Ships::Dir(0o755)),
                    ("srv/new", Ships::Dir(0o750)),
                ],
            ),
            // Once the upper holds the directory, to hold the file above.
            package_of(
                "baz",
                "",
                &[("srv", Ships::Dir(0o755)), ("srv/foo", Ships::Dir(0o700))],
            ),
        ],
    )
    .expect("the increment lays down");
    assert_eq!(
        dir_mode(&upper.join("srv/foo")),
        0o711,
        "it holds the increment's file, at the base's mode"
    );
    assert_eq!(dir_mode(&upper.join("srv")), 0o751);
    assert!(
        !upper.join("srv/made").exists(),
        "the base's directory shows through"
    );
    assert_eq!(
        dir_mode(&upper.join("srv/new")),
        0o750,
        "the increment's own"
    );
    assert!(
        installed.contains("P:bar\n")
            && installed.contains("F:srv\nF:srv/foo\nR:bar\n")
            && installed.contains("F:srv/made\nF:srv/new\nM:0:0:750\n"),
        "the increment's record says what its package does: {installed}"
    );
    assert!(
        installed.contains("F:srv\nF:srv/foo\nM:0:0:711\n"),
        "{installed}"
    );
}

#[test]
fn a_package_s_record_states_the_owner_it_does_whoever_the_directory_has() {
    // Three packages ship one directory, and each states an owner for it. The
    // directory is given the owner of the package that describes it, and each
    // package's record states its own, so each is declared against its package,
    // and the two that give nothing say so.
    let scratch = Scratch::new("alpine-declared-directory");
    let staging = scratch.join("root");
    std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
    let shipping = |name: &str, ids: Option<u32>| {
        let mut tree = ferroday_cage_testkit::tar::Tar::new();
        tree.dir("srv", 0o755);
        match ids {
            Some(id) => tree.dir_owned("srv/shared", 0o750, id, id),
            None => tree.dir("srv/shared", 0o755),
        };
        acquired_from(
            &scratch,
            &container_of(
                &format!("pkgname = {name}\npkgver = 1.0-r0\narch = x86_64\nsize = 1\n"),
                &tree.finish(),
            ),
        )
    };
    let declared = |packages: &[Acquired]| -> Vec<(String, u32, bool)> {
        let root = staging.join(packages.len().to_string());
        std::fs::create_dir_all(&root).expect("creatable");
        let order: Vec<usize> = (0..packages.len()).collect();
        let (_, subjects) = lay_down(
            &root,
            None,
            Carried::default(),
            packages,
            "x86_64",
            &order,
            &mut Silent,
        )
        .expect("the packages lay down");
        let mut declared = Vec::new();
        for (at, subject) in subjects.iter().enumerate() {
            for entry in &subject.declared {
                assert_eq!(entry.record, at);
                assert_eq!(entry.path, b"srv/shared");
                declared.push((subject.name.clone(), entry.uid, entry.laid.is_some()));
            }
        }
        declared
    };
    // `aa` describes it, laid down after one it outranks and before another.
    assert_eq!(
        declared(&[
            shipping("bb", Some(5)),
            shipping("aa", Some(7)),
            shipping("cc", Some(9)),
        ]),
        [
            ("bb".to_string(), 5, false),
            ("aa".to_string(), 7, true),
            ("cc".to_string(), 9, false),
        ],
    );
    // And where the package that describes it states root, nothing is given and
    // the other's record says what it states.
    assert_eq!(
        declared(&[shipping("bb", Some(5)), shipping("aa", None)]),
        [("bb".to_string(), 5, false)],
    );
}

#[test]
fn a_path_one_increment_package_takes_from_the_base_is_its_own_to_lose() {
    // The second of the increment's packages is judged against the first, which
    // took the path from the base, and not against the base.
    let ships = |contents| only(contents, Vec::new());
    let scratch = Scratch::new("alpine-taken-twice");
    let base = scratch.join("base");
    lay_root(
        &scratch,
        &base,
        None,
        &[package_of("aa", "", &ships(b"of aa"))],
    )
    .expect("the base lays down");
    let installed = lay_root(
        &scratch,
        &scratch.join("upper"),
        Some(&base),
        &[
            package_of("bb", "replaces = aa\n", &ships(b"of bb")),
            package_of("cc", "replaces = bb\n", &ships(b"of cc")),
        ],
    )
    .expect("each takes the path from the last");
    assert_eq!(installed.matches("R:x\n").count(), 1, "{installed}");
    assert_eq!(
        std::fs::read(scratch.join("upper/usr/only/x")).expect("laid"),
        b"of cc",
    );
    // The base's own database is what it was, and is the lower's to keep.
    let untouched = std::fs::read_to_string(base.join("lib/apk/db/installed")).expect("the base");
    assert_eq!(untouched.matches("R:x\n").count(), 1, "{untouched}");

    let err = lay_root(
        &scratch,
        &scratch.join("refused"),
        Some(&base),
        &[
            package_of("bb", "replaces = aa\n", &ships(b"of bb")),
            package_of("cc", "replaces = aa\n", &ships(b"of cc")),
        ],
    )
    .expect_err("cc names the package the path was taken from");
    assert!(
        matches!(
            std::error::Error::source(&err).and_then(|source| source.downcast_ref()),
            Some(AlpineError::Collision { owner, claimant, .. })
                if owner == "bb" && claimant == "cc"
        ),
        "{err:?}",
    );
}

#[test]
fn a_directory_and_a_file_at_one_path_collide_whichever_is_laid_first() {
    // The extraction alone would let the later one win, silently: a
    // directory entry replaces a file, and a file replaces an empty
    // directory. Which survived depended on the unpack order, and the
    // earlier package's record went on describing what was gone.
    // `replaces` does not settle it, as it does not for apk.
    for replaces in ["", "replaces = file\nreplaces = directory\n"] {
        for inside in [Some("child"), None] {
            let (_, laid) = lay(&[
                ("file", replaces, as_file()),
                ("directory", replaces, as_directory(inside)),
            ]);
            assert_eq!(
                collision_of(laid),
                (
                    "file".to_string(),
                    "directory".to_string(),
                    Some("directory".to_string())
                ),
                "the file first, {inside:?}, {replaces:?}",
            );
            let (_, laid) = lay(&[
                ("directory", replaces, as_directory(inside)),
                ("file", replaces, as_file()),
            ]);
            assert_eq!(
                collision_of(laid),
                (
                    "directory".to_string(),
                    "file".to_string(),
                    Some("directory".to_string())
                ),
                "the directory first, {inside:?}, {replaces:?}",
            );
        }
    }
}

#[test]
fn a_link_to_a_directory_satisfies_a_later_directory_entry() {
    // The merged-usr shape, and `var/run -> ../run`: the later package's
    // files land through the link, which stays the earlier package's.
    let (scratch, laid) = lay(&[
        ("link", "", as_link("real")),
        ("directory", "", as_directory(Some("child"))),
    ]);
    laid.expect("a link to a directory is not a collision");
    let thing = scratch.join("root/usr/lib/thing");
    assert!(
        std::fs::symlink_metadata(&thing)
            .expect("the link is there")
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        std::fs::read(scratch.join("root/usr/lib/real/child")).expect("the file landed"),
        b"inside",
    );
}

#[test]
fn a_link_that_is_not_to_a_directory_collides_with_a_directory_either_way() {
    // A dangling link is replaced by the extraction, which the tree shows
    // afterwards. A link laid where a directory is collides at once.
    let (_, laid) = lay(&[
        ("link", "", as_link("nowhere")),
        ("directory", "", as_directory(Some("child"))),
    ]);
    assert_eq!(
        collision_of(laid),
        (
            "link".to_string(),
            "directory".to_string(),
            Some("directory".to_string())
        ),
    );
    let (_, laid) = lay(&[
        ("directory", "", as_directory(Some("child"))),
        ("link", "", as_link("real")),
    ]);
    assert_eq!(
        collision_of(laid),
        (
            "directory".to_string(),
            "link".to_string(),
            Some("directory".to_string())
        ),
    );
}

#[test]
fn a_collision_reads_as_what_it_is() {
    let file = AlpineError::Collision {
        owner: "one".to_string(),
        claimant: "two".to_string(),
        path: "usr/bin/tool".to_string(),
        directory: None,
    };
    assert!(file.to_string().contains("neither declares"), "{file}");
    let kinds = AlpineError::Collision {
        owner: "one".to_string(),
        claimant: "two".to_string(),
        path: "usr/lib/thing".to_string(),
        directory: Some("two".to_string()),
    };
    assert_eq!(
        kinds.to_string(),
        "two ships \"usr/lib/thing\" as a directory and one as an entry that is not one, \
             which no replaces settles",
    );
    let itself = AlpineError::Collision {
        owner: "one".to_string(),
        claimant: "one".to_string(),
        path: "usr/lib/thing".to_string(),
        directory: Some("one".to_string()),
    };
    assert_eq!(
        itself.to_string(),
        "one ships \"usr/lib/thing\" both as a directory and as an entry that is not one",
    );
}

#[test]
fn a_collision_quotes_the_path_its_archives_named() {
    // The path is an archive entry's name, which nothing vouches for, so a
    // control character in it reaches the rendering escaped.
    let path = format!("usr/lib/{}", crate::failure::hostile::TEXT);
    // Two files, two kinds of entry, and one package shipping both kinds:
    // each of the three renderings.
    for (claimant, directory) in [("two", None), ("two", Some("two")), ("one", Some("one"))] {
        let collision = AlpineError::Collision {
            owner: "one".to_string(),
            claimant: claimant.to_string(),
            path: path.clone(),
            directory: directory.map(str::to_string),
        };
        crate::failure::hostile::assert_escaped(&collision.to_string());
    }
}

#[test]
fn a_path_holding_a_newline_is_refused_before_it_is_recorded() {
    // Recorded as it stands, the path would be read back as lines of its
    // own: a record of a package the root does not hold.
    let path = "usr/lib/x\n\nC:Q1forged=\nP:musl\nV:9999-r0\nF:usr";
    let (scratch, laid) = lay(&[("one", "", one_file_archive(path, b"forged"))]);
    let Err(err) = laid else {
        panic!("the path cannot be recorded");
    };
    assert!(
        matches!(&err, ProvisionError::EntryRefused { reason, .. } if reason.contains("newline")),
        "{err}"
    );
    assert!(
        !scratch.join("root/usr/lib").exists()
            || ferroday_cage_testkit::scratch::entries(&scratch.join("root/usr/lib")).is_empty(),
        "nothing of the entry was written"
    );
}

#[test]
fn a_kept_claim_leaves_the_earlier_package_s_file_on_disk() {
    // The record says the earlier package still owns the path, so the
    // earlier package's bytes have to be what is there. Without a way to
    // tell the extractor to skip the entry, the later package's bytes
    // overwrote them and the finished root disagreed with its own `Z:`
    // digest — which `apk audit` reports as a modified file.
    let (scratch, database) = lay_contested(&[
        (
            "aaa-earlier",
            "replaces = zzz-later\nreplaces_priority = 1\n",
            b"earlier",
        ),
        ("zzz-later", "", b"later"),
    ]);
    assert_eq!(
        std::fs::read(scratch.join("root/usr/bin/tool")).expect("the file is there"),
        b"earlier",
    );
    let installed = String::from_utf8(database.installed()).expect("the database is text");
    assert_eq!(installed.matches("R:tool").count(), 1, "{installed}");
}

#[test]
fn a_replacing_claim_leaves_one_owner_whichever_way_the_names_sort() {
    // The replacer taking the path over has to take the file line with it.
    // Alpine's own case has the replacer sorting after the replaced, which
    // hides a stale earlier line: `apk` reads records in name order, so the
    // replacer's digest survives and matches the disk by luck. Reversing the
    // sort is what exposes it.
    for (earlier, later) in [
        ("aaa-replaced", "zzz-replacer"),
        ("zzz-replaced", "aaa-replacer"),
    ] {
        let (scratch, database) = lay_contested(&[
            (earlier, "", b"earlier"),
            (later, &format!("replaces = {earlier}\n"), b"later"),
        ]);
        assert_eq!(
            std::fs::read(scratch.join("root/usr/bin/tool")).expect("the file is there"),
            b"later",
            "{later} replaces {earlier}",
        );
        // One owner, and it is the one whose bytes are on disk.
        let installed = String::from_utf8(database.installed()).expect("the database is text");
        assert_eq!(
            installed.matches("R:tool").count(),
            1,
            "{earlier} then {later}:\n{installed}",
        );
        let owner = installed
            .split("\n\n")
            .find(|record| record.contains("R:tool"))
            .expect("some record holds it");
        assert!(owner.contains(&format!("P:{later}")), "{owner}");
    }
}

/// A plan the canned repository would resolve, for the refusals below to
/// start from something valid.
#[cfg(test)]
fn resolved_plan() -> Plan {
    Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .include(["busybox"])
        .fetcher(canned())
        .build()
        .expect("the bootstrap configures")
        .resolve()
        .expect("busybox resolves")
}

/// The refusal `build()` gives for `plan`, under `configure`.
fn refuses_plan(plan: Plan, configure: impl FnOnce(AlpineBuilder) -> AlpineBuilder) -> String {
    let builder = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .extract_only(true)
        .fetcher(canned())
        .plan(plan);
    match configure(builder).build() {
        Err(AlpineError::Config { reason }) => reason,
        other => panic!("expected a configuration refusal, got {other:?}"),
    }
}

#[test]
fn a_plan_resolved_for_another_architecture_is_refused_at_build() {
    // Refused where the configuration is frozen, rather than after the
    // first package has downloaded, as a per-package "states architecture"
    // error the run would otherwise end in.
    let mut plan = resolved_plan();
    plan.architecture = "aarch64".to_string();
    let reason = refuses_plan(plan, |builder| builder);
    assert!(reason.contains("aarch64"), "{reason}");
    assert!(reason.contains("x86_64"), "{reason}");
}

#[test]
fn what_a_plan_or_a_pin_states_reaches_a_refusal_with_its_control_characters_escaped() {
    // A plan document is a file the caller may have taken from elsewhere,
    // and nothing holds its header or its index stanzas to an alphabet.
    use crate::failure::hostile::{TEXT as HOSTILE, assert_escaped};
    let mut plan = resolved_plan();
    plan.architecture = HOSTILE.to_string();
    let reason = refuses_plan(plan.clone(), |builder| builder);
    assert!(
        reason.contains("the plan resolves architecture"),
        "{reason}"
    );
    assert_escaped(&reason);
    let pinned = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .fetcher(canned())
        .pin(plan)
        .build();
    match pinned {
        Err(AlpineError::Config { reason }) => {
            assert!(reason.contains("the pin resolves architecture"), "{reason}");
            assert_escaped(&reason);
        }
        other => panic!("expected the pin refused, got {other:?}"),
    }

    for (release, component) in [(HOSTILE, Some("main")), ("v3.23", Some(HOSTILE))] {
        let mut plan = resolved_plan();
        plan.indexes[0].release = release.to_string();
        plan.indexes[0].component = component.map(str::to_string);
        let reason = refuses_plan(plan, |builder| builder);
        assert!(reason.contains("the plan's index 0"), "{reason}");
        assert_escaped(&reason);
    }

    // A package's name is admitted before a refusal names it bare, so one
    // that names no index the plan records is refused for its name first.
    let mut plan = resolved_plan();
    plan.packages[0].name = HOSTILE.to_string();
    plan.packages[0].index = plan.indexes.len();
    let reason = refuses_plan(plan, |builder| builder);
    assert!(reason.contains("addressed by"), "{reason}");
    assert_escaped(&reason);
}

#[test]
fn a_plan_naming_one_package_twice_is_refused_at_build() {
    // A root holds one package of a name. Installed, the second entry would
    // write a second installed record, archive its scripts twice and run
    // them twice; the refusal is the one a pin naming a package twice gets.
    let mut plan = resolved_plan();
    let mut again = plan.packages[0].clone();
    again.version = "0.1-r0".to_string();
    plan.packages.push(again);
    let reason = refuses_plan(plan.clone(), |builder| builder);
    assert!(reason.contains("twice"), "{reason}");
    assert!(reason.contains(&plan.packages[0].name), "{reason}");

    // Identical entries are no less a duplicate.
    let mut plan = resolved_plan();
    let first = plan.packages[0].clone();
    plan.packages.push(first);
    let reason = refuses_plan(plan, |builder| builder);
    assert!(reason.contains("twice"), "{reason}");
}

#[test]
fn a_builder_naming_no_architecture_adopts_the_plans() {
    // The other half of the check above, and the reason it is not a trap: a
    // plan states which architecture it is for, so refusing one the caller
    // never contradicted — over a host default they never chose — would be a
    // confusing rejection. The Debian builder adopts a plan's architecture
    // for exactly this reason, and a pin's the same way.
    let mut plan = resolved_plan();
    plan.architecture = "aarch64".to_string();
    for package in &mut plan.packages {
        package.architecture = "aarch64".to_string();
    }
    let alpine = Alpine::builder("v3.23")
        .mirror("http://mirror.invalid/alpine")
        .extract_only(true)
        .fetcher(canned())
        .plan(plan)
        .build()
        .expect("the plan states the architecture");
    assert_eq!(alpine.architecture, "aarch64");
}

#[test]
fn a_plan_whose_index_is_not_the_one_configured_in_that_slot_is_refused() {
    // The correspondence is positional and a package's URL is composed from
    // the configured mirror with the plan's own release and component, so a
    // mismatched slot composes a directory no mirror serves. Without this
    // the whole mirror walk 404s and blames mirrors that were never asked
    // for that directory.
    let mut plan = resolved_plan();
    plan.indexes[0].component = Some("community".to_string());
    let reason = refuses_plan(plan, |builder| builder);
    assert!(reason.contains("v3.23/community"), "{reason}");
    assert!(reason.contains("v3.23/main"), "{reason}");

    // The mirror is deliberately not compared: a plan carried to another
    // configuration fetches from that configuration's mirrors, which is
    // what makes it portable.
    let mut moved = resolved_plan();
    moved.indexes[0].mirror = "http://elsewhere.invalid/alpine".to_string();
    Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .extract_only(true)
        .fetcher(canned())
        .plan(moved)
        .build()
        .expect("a plan resolved elsewhere still installs here");
}

#[test]
fn a_plan_naming_a_package_by_a_path_is_refused_at_build() {
    // `Plan` is public and `Clone`, so a plan taken from `resolve()` and
    // edited reaches `build()` without having passed the index's gate. The
    // name composes the cache path the downloaded bytes are published at,
    // before anything has checked what they are.
    let mut plan = resolved_plan();
    plan.packages[0].name = "../../escaped".to_string();
    let reason = refuses_plan(plan, |builder| builder);
    assert!(reason.contains("addressed by"), "{reason}");
}

#[test]
fn a_plan_entry_no_index_could_have_published_is_refused_at_build() {
    // The same gates a document passes as it is read, for a `Plan` edited
    // in code: an entry's architecture is written into the installed
    // database as it stands, and its identity is compared exactly.
    let mut plan = resolved_plan();
    plan.packages[0].architecture = "aarch64".to_string();
    let reason = refuses_plan(plan, |builder| builder);
    assert!(reason.contains("aarch64"), "{reason}");

    let mut plan = resolved_plan();
    plan.packages[0].architecture = "noarch".to_string();
    Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror("http://mirror.invalid/alpine")
        .extract_only(true)
        .fetcher(canned())
        .plan(plan)
        .build()
        .expect("noarch belongs to every architecture");

    let mut plan = resolved_plan();
    plan.packages[0].control_identity = "Q1short=".to_string();
    let reason = refuses_plan(plan, |builder| builder);
    assert!(reason.contains("control identity"), "{reason}");
}

#[test]
fn a_plan_beside_a_resolution_of_its_own_is_refused() {
    // Each of these describes a resolution, and a plan is one already; the
    // bootstrap would install the plan and silently drop the rest.
    for (what, configure) in [
        (
            "include",
            Box::new(|builder: AlpineBuilder| builder.include(["busybox"]))
                as Box<dyn FnOnce(AlpineBuilder) -> AlpineBuilder>,
        ),
        (
            "exclude",
            Box::new(|builder: AlpineBuilder| builder.exclude(["busybox"])),
        ),
        (
            "pin",
            Box::new(|builder: AlpineBuilder| builder.pin(resolved_plan())),
        ),
    ] {
        let reason = refuses_plan(resolved_plan(), configure);
        assert!(reason.contains(what), "{what}: {reason}");
        assert!(reason.contains("drop one of the two"), "{what}: {reason}");
    }
}

#[test]
fn a_rendering_reports_the_configuration_and_not_the_transport() {
    let alpine = Alpine::builder("v3.23")
        .architecture("x86_64")
        .build()
        .expect("the bootstrap configures");
    let rendering = format!("{alpine:?}");
    assert!(rendering.contains("x86_64"), "{rendering}");
    assert!(rendering.contains("v3.23"), "{rendering}");
    assert!(rendering.contains(fixtures::ALPINE_KEY_NAME), "{rendering}");
    assert!(!rendering.contains("BEGIN PUBLIC KEY"), "{rendering}");
}

/// A base recording busybox, laid out merged-usr: its `lib`, the
/// database's directory among it, is a link to `usr/lib`.
fn merged_usr_base(scratch: &Scratch) -> PathBuf {
    let base = base_recording(scratch, "base", &[("busybox", "1.37.0-r30", "p:/bin/sh")]);
    std::fs::create_dir(base.join("usr")).expect("the base is laid out");
    std::fs::rename(base.join("lib"), base.join("usr/lib")).expect("the base is laid out");
    std::os::unix::fs::symlink("usr/lib", base.join("lib")).expect("a link");
    base
}

#[test]
fn an_increment_over_a_merged_usr_base_keeps_the_bases_links() {
    // musl ships `lib/ld-musl-x86_64.so.1`. Over a base whose `lib` is a
    // link to `usr/lib`, as a merged-usr root's is, the loader belongs at
    // `usr/lib` in the upper, and so does the database `apk` reads at
    // `lib/apk/db`; a real `lib` directory in the upper would hide the
    // base's link, and everything else the base keeps under `usr/lib`,
    // from the merged view.
    let scratch = Scratch::new("alpine-layered-merged-usr");
    let mirror = published(&scratch, &[("musl-1.2.5-r23.apk", fixtures::MUSL)]);
    let base = merged_usr_base(&scratch);
    let upper = scratch.join("upper");

    let layer = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["musl"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures")
        .stage_layer(&upper)
        .expect("the increment stages");

    assert_eq!(
        std::fs::read_link(upper.join("lib")).expect("the base's link is kept"),
        Path::new("usr/lib"),
    );
    assert!(upper.join("usr/lib/ld-musl-x86_64.so.1").is_file());
    assert_eq!(
        std::fs::read_link(upper.join("usr/lib/libc.musl-x86_64.so.1")).expect("musl's own link"),
        Path::new("ld-musl-x86_64.so.1"),
    );
    // The database records the path as the package spells it, and is
    // written where the merged view reads it.
    let installed = std::fs::read_to_string(upper.join("usr/lib/apk/db/installed"))
        .expect("the merged database is written through the link");
    assert!(installed.contains("\nP:musl\n"), "{installed}");
    assert!(
        installed.contains("\nF:lib\nR:ld-musl-x86_64.so.1\n"),
        "{installed}"
    );
    assert!(installed.contains("P:busybox\n"), "{installed}");
    // The base was only read.
    assert!(!base.join("usr/lib/ld-musl-x86_64.so.1").exists());
    drop(layer);
}

#[test]
fn an_increment_that_ships_nothing_under_lib_writes_its_database_through_the_link() {
    // alpine-keys ships under `etc` and `usr/share` alone, so no entry of
    // the increment's carries the base's `lib` link up. The database
    // written afterwards still goes where the merged view reads it.
    let scratch = Scratch::new("alpine-layered-database");
    let mirror = published(
        &scratch,
        &[("alpine-keys-2.6-r0.apk", fixtures::ALPINE_KEYS)],
    );
    let base = merged_usr_base(&scratch);
    let upper = scratch.join("upper");

    let layer = Alpine::builder("v3.23")
        .architecture("x86_64")
        .mirror(&mirror)
        .base_layer(&base)
        .include(["alpine-keys"])
        .extract_only(true)
        .build()
        .expect("the bootstrap configures")
        .stage_layer(&upper)
        .expect("the increment stages");

    assert_eq!(
        std::fs::read_link(upper.join("lib")).expect("the base's link is kept"),
        Path::new("usr/lib"),
    );
    let installed = std::fs::read_to_string(upper.join("usr/lib/apk/db/installed"))
        .expect("the merged database is written through the link");
    assert!(installed.contains("\nP:alpine-keys\n"), "{installed}");
    drop(layer);
}
