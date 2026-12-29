//! A resolution over a base: what the base answers and the increment leaves
//! out, and the merged set's check, which holds the root an upgrade leaves to
//! every dependency it carries.

use super::*;

/// Builds an assume-installed set from names, each supplied at version
/// `1.0` — the version the test stanzas use, so an unconstrained test reads
/// exactly as it did before versions were enforced.
fn assumed(names: &[&str]) -> InstalledSet {
    let mut set = InstalledSet::default();
    for name in names {
        set.install(name, Some("1.0"), Vec::new());
    }
    set
}

/// Builds an assume-installed set from `(name, version, depends)`, each
/// package depending on what a `Depends` field stating `depends` would,
/// for the cases where what the base keeps needs something of the root.
fn base_depending(entries: &[(&str, &str, &str)]) -> InstalledSet {
    let mut set = InstalledSet::default();
    for (name, version, depends) in entries {
        set.install(
            name,
            Some(version),
            crate::provision::debian::index::parse_relations(depends, "amd64"),
        );
    }
    set
}

/// Resolves `includes` over `base` in the order given and in the reverse
/// order, for a test holding that the order decides nothing.
fn both_orders(
    index: &Index,
    includes: &[&str],
    base: &InstalledSet,
) -> [(Vec<Package>, Refusals); 2] {
    let forward: Vec<String> = includes.iter().map(|name| name.to_string()).collect();
    let reverse: Vec<String> = forward.iter().rev().cloned().collect();
    [forward, reverse].map(|includes| resolve_seeded(index, &[], &includes, &[], base))
}

#[test]
fn an_assumed_dependency_is_not_reselected() {
    // `aa` depends on `bb`; the base already carries `bb`, so resolving the
    // increment selects only `aa` and leaves `bb` to the base.
    let text = format!("{}{}", stanza("aa", "bb", ""), stanza("bb", "", ""));
    let selected =
        resolve_seeded(&index(&text), &[], &["aa".into()], &[], &assumed(&["bb"])).into_packages();
    assert_eq!(names(&selected), ["aa"]);
}

#[test]
fn an_assumed_virtual_satisfies_a_dependency() {
    // `aa` depends on the virtual `awk`; the base carries a provider, so the
    // base's set includes the virtual name and the group is satisfied without
    // pulling any provider into the increment.
    let text = format!(
        "{}{}",
        stanza("aa", "awk", ""),
        stanza("gawk", "", "Provides: awk"),
    );
    let selected = resolve_seeded(
        &index(&text),
        &[],
        &["aa".into()],
        &[],
        &assumed(&["gawk", "awk"]),
    )
    .into_packages();
    assert_eq!(names(&selected), ["aa"]);
}

#[test]
fn an_assumed_include_selects_nothing() {
    // A requested package the base already supplies is satisfied by the base:
    // the increment is empty.
    let text = stanza("aa", "", "");
    let selected =
        resolve_seeded(&index(&text), &[], &["aa".into()], &[], &assumed(&["aa"])).into_packages();
    assert!(selected.is_empty());
}

#[test]
fn a_package_the_base_only_provides_is_installed_when_it_is_included() {
    // `apt-get install vim` over a root holding `vim-nox` installs `vim`: the
    // name is a package's, and the root does not hold that package.
    let mut base = InstalledSet::default();
    base.install("vim-nox", Some("1.0"), Vec::new());
    let provided = |name: &str| crate::provision::debian::index::Provided {
        name: name.to_string(),
        version: None,
    };
    base.provide("vim-nox", &provided("vim"));
    base.provide("vim-nox", &provided("editor"));
    let text = format!(
        "{}{}",
        stanza("vim", "", ""),
        stanza("vim-nox", "", "Provides: vim, editor"),
    );
    let selected = resolve_seeded(&index(&text), &[], &["vim".into()], &[], &base).into_packages();
    assert_eq!(names(&selected), ["vim"]);

    // A name that is no package's is answered by what provides it.
    let selected =
        resolve_seeded(&index(&text), &[], &["editor".into()], &[], &base).into_packages();
    assert_eq!(names(&selected), Vec::<String>::new());
}

#[test]
fn only_the_assumed_dependency_is_omitted() {
    // `aa` depends on `bb` and `cc`; the base carries `bb` but not `cc`, so the
    // increment is `aa` and `cc` — the assume-installed set omits exactly what
    // the base supplies and no more.
    let text = format!(
        "{}{}{}",
        stanza("aa", "bb, cc", ""),
        stanza("bb", "", ""),
        stanza("cc", "", ""),
    );
    let selected =
        resolve_seeded(&index(&text), &[], &["aa".into()], &[], &assumed(&["bb"])).into_packages();
    assert_eq!(names(&selected), ["aa", "cc"]);
}

/// An index offering an upgrade of `libcore` to 2.0, `app-new` needing it,
/// and whatever `extra` adds.
fn libcore_upgrade(extra: &str) -> Index<'static> {
    index(&format!(
        "{}{}{extra}",
        stanza_at("libcore", "2.0", "", ""),
        stanza_at("app-new", "1.0", "libcore (>= 2.0)", ""),
    ))
}

#[test]
fn an_upgrade_breaking_a_selected_dependency_is_refused_in_either_order() {
    // The base has libcore 1.0. app-new needs 2.0, so the layer upgrades
    // it, and app-old needs exactly the 1.0 the upgrade replaces. The two
    // cannot share a root, and apt refuses them together. The walk meets
    // app-old's dependency before the upgrade in one order and after it in
    // the other, and refuses it the same way in both.
    let index = libcore_upgrade(&stanza_at("app-old", "1.0", "libcore (= 1.0)", ""));
    let base = assumed_at(&[("libcore", "1.0")]);
    for resolution in both_orders(&index, &["app-new", "app-old"], &base) {
        let refusal = resolution.into_refusal();
        assert!(matches!(refusal, Refusal::Broken { .. }), "{refusal}");
        assert_eq!(
            refusal.to_string(),
            "app-old requires \"libcore (= 1.0)\", and the increment replaces libcore 1.0 \
                 with 2.0, leaving nothing that satisfies it (offered: \"libcore 2.0 in the \
                 increment\")",
        );
    }
}

#[test]
fn a_base_package_stating_no_version_is_one_the_root_keeps() {
    // A status stanza with no version, or a malformed one, is a package the
    // base holds all the same. xx unselects bb here, so the resolution sweeps
    // what only bb needed and the refusals no package of the root states, and
    // neither sweep may take a package of the base's for one that is not there.
    let unselecting = format!(
        "{}{}{}{}{}{}",
        stanza("aa", "mm, ww", ""),
        stanza("mm", "bb | cc", ""),
        stanza("bb", "stated (>= 2.0)", ""),
        stanza("cc", "", ""),
        stanza("ww", "xx", ""),
        stanza("xx", "", "Conflicts: bb"),
    );
    let depends = |text| crate::provision::debian::index::parse_relations(text, "amd64");

    // The dependency of one the base keeps, which the increment breaks.
    let index = libcore_upgrade(&unselecting);
    let mut base = assumed_at(&[("libcore", "1.0")]);
    base.install("kept", None, depends("libcore (= 1.0)"));
    let refusal =
        resolve_seeded(&index, &[], &["app-new".into(), "aa".into()], &[], &base).into_refusal();
    assert_eq!(refusal.required_by(), "kept", "{refusal}");

    // And one the increment replaces, which a package the base keeps needs at
    // the version that replaces it.
    let index = crate::provision::debian::resolve::tests::index(&format!(
        "{unselecting}{}",
        stanza_at("stated", "2.0", "", "")
    ));
    let mut base = assumed_at(&[]);
    base.install("stated", None, Vec::new());
    base.install("kept", Some("1.0"), depends("stated (>= 2.0)"));
    let selected = resolve_seeded(&index, &[], &["aa".into()], &[], &base).into_packages();
    assert_eq!(
        names(&selected),
        ["aa", "cc", "mm", "stated", "ww", "xx"],
        "stated stays for kept, though bb, which selected it, is gone"
    );
}

#[test]
fn a_dependency_an_upgrade_breaks_takes_its_next_alternative_in_either_order() {
    // app-old takes libcore 1.0 or libcompat. Once app-new's upgrade
    // replaces libcore 1.0, libcompat answers, whichever entry comes first:
    // the check asks again what the walk answered from the base.
    let index = libcore_upgrade(&format!(
        "{}{}",
        stanza_at("app-old", "1.0", "libcore (= 1.0) | libcompat", ""),
        stanza_at("libcompat", "1.0", "", ""),
    ));
    let base = assumed_at(&[("libcore", "1.0")]);
    for resolution in both_orders(&index, &["app-new", "app-old"], &base) {
        let selected = resolution.into_packages();
        assert_eq!(
            names(&selected),
            ["app-new", "app-old", "libcompat", "libcore"]
        );
    }
}

#[test]
fn an_upgrade_takes_away_the_versioned_provides_it_replaces() {
    // The base's libv 1 provides v at 1, and the libv 2 the layer upgrades
    // it to provides v at 2. needs-v1 asks for v at 1, which went with the
    // libv it replaced.
    let index = index(&format!(
        "{}{}{}",
        stanza_at("libv", "2", "", "Provides: v (= 2)"),
        stanza_at("needs-v1", "1.0", "v (= 1)", ""),
        stanza_at("wants-libv2", "1.0", "libv (>= 2)", ""),
    ));
    let mut base = assumed_at(&[("libv", "1")]);
    base.supply("v", "libv", Some("1"));
    for resolution in both_orders(&index, &["wants-libv2", "needs-v1"], &base) {
        assert_eq!(
            resolution.into_refusal().to_string(),
            "needs-v1 requires \"v (= 1)\", and the increment replaces libv 1 with 2, \
                 leaving nothing that satisfies it (offered: \"v 2 in the increment\")",
        );
    }
}

#[test]
fn an_install_list_entry_the_base_answered_is_asked_again_after_an_upgrade() {
    // The base's mawk 1.3 provides awk, which answers the entry. The mawk
    // 1.4 app needs provides nothing, so gawk answers it instead, as apt
    // takes it; with no other provider, the entry is refused, naming the
    // upgrade that took awk away.
    let text = format!(
        "{}{}",
        stanza_at("mawk", "1.4", "", ""),
        stanza_at("app", "1.0", "mawk (>= 1.4)", ""),
    );
    let mut base = assumed_at(&[("mawk", "1.3")]);
    base.supply("awk", "mawk", None);
    let with_gawk = index(&format!("{text}{}", stanza("gawk", "", "Provides: awk")));
    for resolution in both_orders(&with_gawk, &["awk", "app"], &base) {
        assert_eq!(names(&resolution.into_packages()), ["app", "gawk", "mawk"]);
    }
    for resolution in both_orders(&index(&text), &["awk", "app"], &base) {
        let refusal = resolution.into_refusal();
        assert_eq!(refusal.required_by(), THE_INSTALL_LIST);
        assert_eq!(
            refusal.reason(),
            "the increment replaces mawk 1.3 with 1.4, leaving nothing that satisfies it",
        );
    }
}

#[test]
fn a_base_package_an_upgrade_breaks_is_upgraded_with_it() {
    // The base's dep 1.0 needs exactly the libcore 1.0 the layer upgrades
    // for app-new, and the archive's dep 1.1 needs the 2.0 that replaces
    // it. apt upgrades dep with libcore, and so does the layer.
    let index = libcore_upgrade(&stanza_at("dep", "1.1", "libcore (= 2.0)", ""));
    let base = base_depending(&[("libcore", "1.0", ""), ("dep", "1.0", "libcore (= 1.0)")]);
    let selected = resolve_seeded(&index, &[], &["app-new".into()], &[], &base)
        .expecting("dep is upgraded with libcore");
    assert_eq!(
        chosen(&selected),
        [
            ("app-new".into(), "1.0".into(), 0),
            ("dep".into(), "1.1".into(), 0),
            ("libcore".into(), "2.0".into(), 0),
        ],
    );
}

#[test]
fn upgrading_libc6_upgrades_the_libc_bin_that_holds_its_range() {
    // libc-bin holds libc6 to one upstream version, so a layer upgrading
    // libc6 past it upgrades libc-bin too, as apt does.
    let index = index(&format!(
        "{}{}{}",
        stanza_at("libc6", "2.42-1", "", ""),
        stanza_at("libc-bin", "2.42-1", "libc6 (>> 2.42), libc6 (<< 2.43)", ""),
        stanza_at("app", "1.0", "libc6 (>= 2.42)", ""),
    ));
    let base = base_depending(&[
        ("libc6", "2.41-10", ""),
        ("libc-bin", "2.41-10", "libc6 (>> 2.41), libc6 (<< 2.42)"),
    ]);
    let selected = resolve_seeded(&index, &[], &["app".into()], &[], &base)
        .expecting("libc-bin is upgraded with libc6");
    assert_eq!(
        chosen(&selected),
        [
            ("app".into(), "1.0".into(), 0),
            ("libc-bin".into(), "2.42-1".into(), 0),
            ("libc6".into(), "2.42-1".into(), 0),
        ],
    );
}

#[test]
fn a_base_package_an_upgrade_breaks_and_nothing_upgrades_is_refused() {
    // The archive's dep is the version the base holds, so nothing replaces
    // it. apt removes dep to install app-new; a layer removes nothing from
    // its base, so it refuses, naming dep and the upgrade that broke it.
    let index = libcore_upgrade(&stanza_at("dep", "1.0", "libcore (= 1.0)", ""));
    let base = base_depending(&[("libcore", "1.0", ""), ("dep", "1.0", "libcore (= 1.0)")]);
    let refusal = resolve_seeded(&index, &[], &["app-new".into()], &[], &base).into_refusal();
    assert_eq!(
        refusal.to_string(),
        "dep requires \"libcore (= 1.0)\", and the increment replaces libcore 1.0 with \
             2.0, leaving nothing that satisfies it (offered: \"libcore 2.0 in the \
             increment\")",
    );
    // An excluded package is not one to upgrade either.
    let index = libcore_upgrade(&stanza_at("dep", "1.1", "libcore (= 2.0)", ""));
    let refusal =
        resolve_seeded(&index, &[], &["app-new".into()], &["dep".into()], &base).into_refusal();
    assert_eq!(refusal.required_by(), "dep");
}

#[test]
fn an_upgrade_that_breaks_nothing_leaves_the_base_as_it_was() {
    // dep accepts any libcore from 1.0, so the upgrade breaks nothing, and
    // the base keeps dep 1.0 though the archive offers 1.1: only a broken
    // dependency is a reason to upgrade what the base keeps.
    let index = libcore_upgrade(&stanza_at("dep", "1.1", "libcore (>= 1.0)", ""));
    let base = base_depending(&[("libcore", "1.0", ""), ("dep", "1.0", "libcore (>= 1.0)")]);
    let selected = resolve_seeded(&index, &[], &["app-new".into()], &[], &base)
        .expecting("the upgrade breaks nothing");
    assert_eq!(names(&selected), ["app-new", "libcore"]);
}

#[test]
fn a_base_package_whose_dependency_the_base_left_unmet_is_refused() {
    // Nothing the increment selects broke it, and nothing in the root
    // answers it: the base itself left dep's dependency unmet. apt refuses
    // to act on such a system, and the refusal names no replacement.
    let index = index(&stanza("tool", "", ""));
    let base = base_depending(&[("dep", "1.0", "absent")]);
    let refusal = resolve_seeded(&index, &[], &["tool".into()], &[], &base).into_refusal();
    assert_eq!(
        refusal.to_string(),
        "dep requires \"absent\", and nothing the base layer keeps or the increment \
             installs satisfies it",
    );
}

#[test]
fn a_relation_a_base_records_reaches_a_refusal_with_its_control_characters_escaped() {
    // A base package's relations are its status database's text, which
    // the base's own scripts can write.
    let hostile = ferroday_cage_testkit::hostile::TEXT;
    let base = base_depending(&[("dep", "1.0", hostile)]);
    let refusal = resolve_seeded(
        &index(&stanza("tool", "", "")),
        &[],
        &["tool".into()],
        &[],
        &base,
    )
    .into_refusal();
    assert_eq!(refusal.required_by(), "dep");
    ferroday_cage_testkit::hostile::assert_escaped(&refusal.to_string());
}
