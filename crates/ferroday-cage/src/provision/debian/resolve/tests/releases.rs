//! Which version a name resolves to: the release that outranks the rest, a
//! release an install list entry names with the dependencies switched to it,
//! and what a layer takes over the version its base holds.

use super::*;

#[test]
fn a_name_resolves_to_the_release_that_outranks_the_rest() {
    // Without a release named, experimental supplies nothing trixie offers.
    let selected = resolve(&experimental_app(), &[], &["app".into()], &[]).into_packages();
    assert_eq!(
        chosen(&selected),
        [
            ("app".into(), "1.0".into(), 0),
            ("libfoo".into(), "1.0".into(), 0)
        ],
    );
}

#[test]
fn a_release_named_in_the_install_list_supplies_what_it_needs_and_no_more() {
    // apt's `app/experimental`: the entry's own version, and each
    // versioned dependency the candidate cannot meet from the same
    // release. libc6 2.41 meets `>= 2.30` and stays trixie's; `helper` is
    // unversioned, which a switch cannot help, and stays trixie's.
    let selected =
        resolve(&experimental_app(), &[], &["app/experimental".into()], &[]).into_packages();
    assert_eq!(
        chosen(&selected),
        [
            ("app".into(), "2.0".into(), 2),
            ("helper".into(), "0.5".into(), 0),
            ("libc6".into(), "2.41".into(), 0),
            ("libfoo".into(), "2.0".into(), 2),
        ],
    );
}

#[test]
fn a_switched_dependency_is_seeded_at_its_switched_version() {
    // The switch happens before anything is selected, as apt makes it when
    // it reads the command line, so a base package the entry needs newer is
    // seeded once, at the version the entry needs.
    let selected = resolve(
        &experimental_app(),
        &["libfoo".into()],
        &["app/experimental".into()],
        &[],
    )
    .into_packages();
    let libfoo = selected.iter().find(|p| p.name == "libfoo").unwrap();
    assert_eq!((libfoo.version.as_str(), libfoo.origin), ("2.0", 2));
}

#[test]
fn a_candidate_that_meets_the_constraint_but_needs_the_release_is_walked() {
    // The backports kernel's shape: the metapackage names an image only
    // backports carries, so that image's candidate already meets the
    // exact constraint, and the image needs a newer linux-base than the
    // default release's. A candidate that cannot be installed as things
    // stand is no answer, so it is walked as a switch is.
    let index = ranked(
        &stanza_at("linux-base", "4.12", "", ""),
        &format!(
            "{}{}{}",
            stanza_at(
                "linux-image-amd64",
                "7.2",
                "linux-image-7.2-amd64 (= 7.2)",
                ""
            ),
            stanza_at("linux-image-7.2-amd64", "7.2", "linux-base (>= 4.17~)", ""),
            stanza_at("linux-base", "4.17~bpo", "", ""),
        ),
        "",
    );
    let selected = resolve(
        &index,
        &[],
        &["linux-image-amd64/trixie-backports".into()],
        &[],
    )
    .into_packages();
    assert_eq!(
        chosen(&selected),
        [
            ("linux-base".into(), "4.17~bpo".into(), 1),
            ("linux-image-7.2-amd64".into(), "7.2".into(), 1),
            ("linux-image-amd64".into(), "7.2".into(), 1),
        ],
    );
}

#[test]
fn a_chain_of_switches_as_long_as_an_index_makes_it_is_walked() {
    // Each version experimental offers needs the next one's, which only
    // experimental carries: a chain of switches a link per package, longer
    // than a thread's stack holds a call per link for.
    const LINKS: usize = 20_000;
    let name = |at: usize| format!("link{at}");
    let mut primary = String::new();
    let mut experimental = String::new();
    for at in 0..LINKS {
        primary.push_str(&stanza_at(&name(at), "1.0", "", ""));
        let next = if at + 1 < LINKS {
            format!("{} (>= 2.0)", name(at + 1))
        } else {
            String::new()
        };
        experimental.push_str(&stanza_at(&name(at), "2.0", &next, ""));
    }
    let index = ranked(&primary, "", &experimental);
    let selected = resolve(&index, &[], &["link0/experimental".into()], &[]).into_packages();
    assert_eq!(selected.len(), LINKS);
    assert!(
        selected
            .iter()
            .all(|package| package.version == "2.0" && package.origin == 2)
    );
}

#[test]
fn a_lower_ranked_package_needing_more_than_the_candidates_names_the_release() {
    // A name only experimental offers is its to supply, but its
    // dependencies resolve to their candidates, as apt's would. The refusal
    // says which release has the version that would do, which is what an
    // entry naming that release takes.
    let rendered = unsatisfiable(resolve(&experimental_app(), &[], &["newtool".into()], &[]));
    assert!(rendered.contains("libfoo 1.0 in the archive"), "{rendered}");
    assert!(
        rendered.contains("libfoo 2.0 in experimental"),
        "{rendered}"
    );
    let selected = resolve(
        &experimental_app(),
        &[],
        &["newtool/experimental".into()],
        &[],
    )
    .into_packages();
    assert_eq!(names(&selected), ["libfoo", "newtool"]);
}

#[test]
fn a_release_that_does_not_carry_the_name_is_refused() {
    let refusal = resolve(
        &experimental_app(),
        &[],
        &["libfoo/trixie-backports".into()],
        &[],
    )
    .into_refusal();
    assert!(matches!(
        &refusal,
        Refusal::NotInRelease { entry, release }
            if entry == "libfoo/trixie-backports" && release == "trixie-backports"
    ));
    assert_eq!(refusal.required_by(), THE_INSTALL_LIST);
}

#[test]
fn a_layer_takes_a_release_named_for_a_name_its_base_holds_older() {
    // The base has trixie's libfoo 1.0. The entry needs 2.0, which the base
    // does not meet, so experimental's is switched to and installed into
    // the increment; the entry naming exactly what the base holds would
    // select nothing.
    let selected = resolve_seeded(
        &experimental_app(),
        &[],
        &["app/experimental".into()],
        &[],
        &assumed_at(&[("libfoo", "1.0"), ("libc6", "2.41"), ("helper", "0.5")]),
    )
    .into_packages();
    assert_eq!(
        chosen(&selected),
        [
            ("app".into(), "2.0".into(), 2),
            ("libfoo".into(), "2.0".into(), 2)
        ],
    );
    let held = resolve_seeded(
        &experimental_app(),
        &[],
        &["libfoo/trixie".into()],
        &[],
        &assumed_at(&[("libfoo", "1.0")]),
    )
    .into_packages();
    assert!(held.is_empty(), "{:?}", names(&held));
}

#[test]
fn a_layer_upgrades_what_its_base_holds_only_as_apt_would() {
    // Where an increment needs a newer version of something its base has
    // installed, the version taken is the one apt would upgrade to: never
    // experimental's, backports' only for a package backports supplied, and
    // a default release's whenever it is newer. Nothing is downgraded.
    let index = ranked(
        &format!(
            "{}{}{}",
            stanza_at("from-main", "1.0", "", ""),
            stanza_at("from-bpo", "0.9", "", ""),
            stanza_at(
                "app",
                "1.0",
                "from-main (>= 1.1~), from-bpo (>= 1.1~), old (<< 2.0)",
                ""
            ),
        ),
        &format!(
            "{}{}",
            stanza_at("from-main", "1.1~bpo", "", ""),
            stanza_at("from-bpo", "1.1~bpo", "", ""),
        ),
        &format!(
            "{}{}",
            stanza_at("from-main", "2.0", "", ""),
            stanza_at("old", "1.0", "", ""),
        ),
    );
    let (packages, refusals) = resolve_seeded(
        &index,
        &[],
        &["app".into()],
        &[],
        &assumed_at(&[
            ("from-main", "1.0"),
            ("from-bpo", "1.0~bpo"),
            ("old", "2.0"),
        ]),
    );
    assert_eq!(
        chosen(&packages),
        [
            ("app".into(), "1.0".into(), 0),
            ("from-bpo".into(), "1.1~bpo".into(), 1)
        ],
    );
    let refused: Vec<&str> = refusals.iter().map(Refusal::requirement).collect();
    assert_eq!(refused, ["from-main (>= 1.1~)", "old (<< 2.0)"]);
}
