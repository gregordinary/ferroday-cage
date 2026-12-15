//! `Conflicts` and `Breaks`: an alternative or a provider passed over for a
//! clash, what an entry names, a clash no choice avoids, a package unselected
//! for one, and a clash with what a base keeps.

use super::*;

#[test]
fn a_name_unselected_while_the_selection_settles_is_passed_over() {
    // Settling resolves each selected package's groups in turn. `bb`'s
    // `xx` conflicts with `uu`, which `pp`'s alternative chose, so it
    // unselects names that come after it in the selection: the walk
    // must pass over them rather than look them up.
    let text = format!(
        "{}{}{}{}{}{}{}",
        stanza("aa", "qq, pp", ""),
        stanza("qq", "", ""),
        stanza("pp", "cc | uu", ""),
        stanza("cc", "", "Conflicts: qq"),
        stanza("uu", "", ""),
        stanza("bb", "xx", ""),
        stanza("xx", "", "Conflicts: uu"),
    );
    let (selected, refusals) = resolve(&index(&text), &["aa".into(), "bb".into()], &[], &[]);
    // Every choice of `pp`'s clashes with something the install list
    // needs, so the clash the selection is left with is refused.
    assert!(
        refusals
            .describe()
            .contains("cc 1.0 states \"Conflicts: qq\""),
        "resolved {:?}, refusing {}",
        names(&selected),
        refusals.describe()
    );
}

// The conflict tests pin what apt 2.8.4 answers for the same index: each
// was measured with `apt-get --simulate install`, against a flat `file:`
// repository holding these stanzas and a status database holding the
// base, before it was written here.

#[test]
fn an_alternative_that_clashes_with_the_selection_is_passed_over() {
    // apt takes cc for aa's `bb | cc` whichever of bb and xx states the
    // clash, and whether it is a Conflicts or a Breaks.
    for (b, x) in [
        ("Conflicts: xx", ""),
        ("", "Conflicts: bb"),
        ("Breaks: xx", ""),
        ("", "Breaks: bb"),
    ] {
        let text = format!(
            "{}{}{}{}",
            stanza("aa", "bb | cc", ""),
            stanza("bb", "", b),
            stanza("cc", "", ""),
            stanza("xx", "", x),
        );
        let selected = install(&index(&text), &["xx", "aa"]).into_packages();
        assert_eq!(names(&selected), ["aa", "cc", "xx"], "{b:?} {x:?}");
    }
}

#[test]
fn a_provider_that_clashes_is_passed_over_for_the_next() {
    // p1 is the provider the resolver takes first, the one the index
    // mentions last, and it conflicts with xx, so p2 answers. Where every
    // provider clashes, the next alternative does.
    let text = format!(
        "{}{}{}{}{}",
        stanza("aa", "vv", ""),
        stanza("p2", "", "Provides: vv"),
        stanza("p1", "", "Provides: vv\nConflicts: xx"),
        stanza("xx", "", ""),
        stanza("dd", "ww | cc", ""),
    );
    let text = format!(
        "{text}{}{}",
        stanza("qq", "", "Provides: ww\nBreaks: xx"),
        stanza("cc", "", ""),
    );
    let index = index(&text);
    assert_eq!(
        names(&install(&index, &["xx", "aa"]).into_packages()),
        ["aa", "p2", "xx"],
    );
    assert_eq!(
        names(&install(&index, &["aa"]).into_packages()),
        ["aa", "p1"],
        "a clash with nothing selected is no reason to pass p1 over",
    );
    assert_eq!(
        names(&install(&index, &["xx", "dd"]).into_packages()),
        ["cc", "dd", "xx"],
    );
}

#[test]
fn a_versioned_breaks_names_only_the_versions_it_states() {
    // bb breaks the xx before 2, so xx 2 stands beside it and xx 1 does
    // not.
    for (version, expected) in [("2", ["aa", "bb", "xx"]), ("1", ["aa", "cc", "xx"])] {
        let text = format!(
            "{}{}{}{}",
            stanza("aa", "bb | cc", ""),
            stanza("bb", "", "Breaks: xx (<< 2)"),
            stanza("cc", "", ""),
            stanza_at("xx", version, "", ""),
        );
        let selected = install(&index(&text), &["xx", "aa"]).into_packages();
        assert_eq!(names(&selected), expected, "xx {version}");
    }
}

#[test]
fn a_package_conflicting_with_a_name_it_provides_keeps_out_only_the_others() {
    // The idiom every mail transport agent states: it conflicts with,
    // provides, and replaces `mail-transport-agent`, so no two are
    // installed, and each stands beside its own provide.
    let mta = "Provides: mta\nConflicts: mta\nReplaces: mta";
    let text = format!(
        "{}{}{}",
        stanza("aa", "mta", ""),
        stanza("exim", "", mta),
        stanza("postfix", "", mta),
    );
    let index = index(&text);
    assert_eq!(
        names(&install(&index, &["postfix", "aa"]).into_packages()),
        ["aa", "postfix"],
    );
    assert_eq!(
        conflicts(install(&index, &["postfix", "exim"])),
        [
            "exim 1.0 states \"Conflicts: mta\", and the resolution selects postfix 1.0 too",
            "postfix 1.0 states \"Conflicts: mta\", and the resolution selects exim 1.0 too",
        ],
    );
}

#[test]
fn a_clash_on_a_virtual_name_names_each_provider_its_constraint_accepts() {
    // An unversioned entry names every provider. A versioned one names a
    // provider only at a version it states that the constraint accepts,
    // as a versioned dependency is answered only by one.
    let text = format!(
        "{}{}{}{}{}",
        stanza("bb", "", "Conflicts: vv"),
        stanza("versioned", "", "Conflicts: vv (<< 2)"),
        stanza("bare", "", "Provides: vv"),
        stanza("old", "", "Provides: vv (= 1)"),
        stanza("new", "", "Provides: vv (= 3)"),
    );
    let index = index(&text);
    assert_eq!(
        conflicts(install(&index, &["bb", "bare"])),
        ["bb 1.0 states \"Conflicts: vv\", and the resolution selects bare 1.0 too"],
    );
    for provider in ["bare", "new"] {
        install(&index, &["versioned", provider]).expecting(provider);
    }
    assert_eq!(
        conflicts(install(&index, &["versioned", "old"])),
        [
            "versioned 1.0 states \"Conflicts: vv (<< 2)\", and the resolution selects \
                 old 1.0 too"
        ],
    );
}

#[test]
fn an_architecture_qualifier_names_what_apt_names() {
    // In a resolution of one architecture, `:native` and the native
    // architecture name what an unqualified entry names, another
    // architecture names nothing, `all` included, and `:any` names only a
    // package `Multi-Arch: allowed`.
    let text = format!(
        "{}{}{}{}{}{}{}",
        stanza("xx", "", ""),
        stanza("allowed", "", "Multi-Arch: allowed"),
        stanza("native", "", "Conflicts: xx:amd64"),
        stanza("named", "", "Conflicts: xx:native"),
        stanza("foreign", "", "Conflicts: xx:i386"),
        stanza("indep", "", "Conflicts: xx:all"),
        stanza("any", "", "Breaks: xx:any, allowed:any"),
    );
    let index = index(&text);
    for stater in ["native", "named"] {
        assert_eq!(
            conflicts(install(&index, &[stater, "xx"])),
            [format!(
                "{stater} 1.0 states \"Conflicts: xx\", and the resolution selects xx 1.0 too"
            )],
        );
    }
    for stater in ["foreign", "indep", "any"] {
        install(&index, &[stater, "xx"]).expecting(stater);
    }
    assert_eq!(
        conflicts(install(&index, &["any", "allowed"])),
        [
            "any 1.0 states \"Breaks: allowed:any\", and the resolution selects allowed \
                 1.0 too"
        ],
    );
}

#[test]
fn a_clash_no_choice_avoids_is_refused_naming_both_packages() {
    // aa needs both, and bb conflicts with cc. apt fails, naming aa's
    // dependency on cc; the refusal names the entry that is in the way.
    let text = format!(
        "{}{}{}",
        stanza("aa", "bb, cc", ""),
        stanza("bb", "", "Conflicts: cc"),
        stanza("cc", "", ""),
    );
    let resolution = install(&index(&text), &["aa"]);
    assert_eq!(
        conflicts(resolution),
        ["bb 1.0 states \"Conflicts: cc\", and the resolution selects cc 1.0 too"],
    );
}

#[test]
fn a_choice_a_later_selection_clashes_with_is_refused_rather_than_made_again() {
    // aa's `bb | cc` is met before anything selects xx, so bb is taken,
    // and zz's xx then clashes with it. apt 2.8 takes bb and fails on xx the same
    // way; it does not go back on the choice either. Met the other way
    // round, xx is there to avoid.
    let text = format!(
        "{}{}{}{}{}",
        stanza("aa", "bb | cc", ""),
        stanza("bb", "", "Conflicts: xx"),
        stanza("cc", "", ""),
        stanza("xx", "", ""),
        stanza("zz", "xx", ""),
    );
    let index = index(&text);
    assert_eq!(
        conflicts(install(&index, &["aa", "zz"])),
        ["bb 1.0 states \"Conflicts: xx\", and the resolution selects xx 1.0 too"],
    );
    assert_eq!(
        names(&install(&index, &["zz", "aa"]).into_packages()),
        ["aa", "cc", "xx", "zz"],
    );
}

#[test]
fn a_package_a_later_selection_clashes_with_is_unselected_where_apt_unmarks_it() {
    // bb answers mm's `bb | cc` before anything selects xx, which ww needs
    // and nothing else answers, and xx conflicts with bb. apt unmarks bb
    // and what it marked for bb, and answers mm with cc; so does the
    // resolution, for a Breaks as for a Conflicts.
    let packages = |relation: &str, mm: &str| {
        index(&format!(
            "{}{}{}{}{}{}{}",
            stanza("aa", "mm, ww", ""),
            stanza("mm", mm, ""),
            stanza("bb", "dd", ""),
            stanza("dd", "", ""),
            stanza("cc", "", ""),
            stanza("ww", "xx", ""),
            stanza("xx", "", &format!("{relation}: bb")),
        ))
    };
    for relation in ["Conflicts", "Breaks"] {
        let selected = install(&packages(relation, "bb | cc"), &["aa"]).into_packages();
        assert_eq!(
            names(&selected),
            ["aa", "cc", "mm", "ww", "xx"],
            "{relation}"
        );
    }
    // A package the install list names is not unselected, and nor is one
    // nothing else answers: apt fails on both.
    let expected = ["xx 1.0 states \"Conflicts: bb\", and the resolution selects bb 1.0 too"];
    assert_eq!(
        conflicts(install(&packages("Conflicts", "bb | cc"), &["aa", "bb"])),
        expected,
    );
    assert_eq!(
        conflicts(install(&packages("Conflicts", "bb"), &["aa"])),
        expected,
    );
}

/// Builds an assume-installed set from `(name, version, fields)`, each
/// package stating the `Conflicts` and `Breaks` lines `fields` holds.
fn base_clashing(entries: &[(&str, &str, &str)]) -> InstalledSet {
    let mut set = InstalledSet::default();
    for (name, version, fields) in entries {
        set.install(name, Some(version), Vec::new());
        let field = |prefix: &str| {
            fields
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .map(str::to_string)
        };
        let (conflicts, breaks) = (field("Conflicts: "), field("Breaks: "));
        set.clash(
            name,
            crate::provision::debian::index::parse_clashes(
                conflicts.as_deref(),
                breaks.as_deref(),
                "amd64",
            ),
            false,
        );
    }
    set
}

#[test]
fn an_alternative_clashing_with_what_the_base_keeps_is_passed_over() {
    // apt removes an installed package a candidate breaks, where nothing
    // upgrades it, and takes the next alternative only where it may not
    // remove the package, as for an essential one. A layer removes
    // nothing, so cc answers, whichever of bb and xx states the clash.
    for (b, x) in [("Breaks: xx", ""), ("", "Conflicts: bb")] {
        let text = format!(
            "{}{}{}{}",
            stanza("aa", "bb | cc", ""),
            stanza("bb", "", b),
            stanza("cc", "", ""),
            stanza("xx", "", ""),
        );
        let base = base_clashing(&[("xx", "1.0", x)]);
        let selected = resolve_seeded(&index(&text), &[], &["aa".into()], &[], &base)
            .expecting("cc answers aa");
        assert_eq!(names(&selected), ["aa", "cc"], "{b:?} {x:?}");
    }
}

#[test]
fn a_base_package_a_candidate_clashes_with_is_upgraded_where_the_upgrade_does_not() {
    // The archive's xx 2.0 neither breaks bb nor is broken by it, so apt
    // takes bb and upgrades xx, whichever of the two states the clash, and
    // so does the layer.
    for (b, x) in [("Breaks: xx (<< 2.0)", ""), ("", "Breaks: bb")] {
        let text = format!(
            "{}{}{}{}",
            stanza("aa", "bb | cc", ""),
            stanza("bb", "", b),
            stanza("cc", "", ""),
            stanza_at("xx", "2.0", "", ""),
        );
        let base = base_clashing(&[("xx", "1.0", x)]);
        let selected = resolve_seeded(&index(&text), &[], &["aa".into()], &[], &base)
            .expecting("xx is upgraded");
        assert_eq!(
            chosen(&selected),
            [
                ("aa".into(), "1.0".into(), 0),
                ("bb".into(), "1.0".into(), 0),
                ("xx".into(), "2.0".into(), 0),
            ],
            "{b:?} {x:?}",
        );
    }
    // Where bb breaks xx 2.0 as well, the upgrade is no way out: apt would
    // remove xx, and the layer takes cc instead.
    let text = format!(
        "{}{}{}{}",
        stanza("aa", "bb | cc", ""),
        stanza("bb", "", "Breaks: xx (<< 3)"),
        stanza("cc", "", ""),
        stanza_at("xx", "2.0", "", ""),
    );
    let base = base_clashing(&[("xx", "1.0", "")]);
    let selected =
        resolve_seeded(&index(&text), &[], &["aa".into()], &[], &base).expecting("cc answers aa");
    assert_eq!(names(&selected), ["aa", "cc"]);
}

#[test]
fn an_increment_clashing_with_a_base_package_nothing_upgrades_is_refused() {
    // bb is asked for by name, so nothing else answers, and nothing
    // upgrades xx. apt removes xx; a layer removes nothing from its base.
    let text = format!("{}{}", stanza("bb", "", "Breaks: xx"), stanza("xx", "", ""));
    let base = base_clashing(&[("xx", "1.0", "")]);
    let resolution = resolve_seeded(&index(&text), &[], &["bb".into()], &[], &base);
    assert_eq!(
        conflicts(resolution),
        [
            "bb 1.0 states \"Breaks: xx\", and the base layer keeps xx 1.0, which a layer \
                 does not remove"
        ],
    );
    // The same where the base package states it.
    let text = format!("{}{}", stanza("bb", "", ""), stanza("xx", "", ""));
    let base = base_clashing(&[("xx", "1.0", "Conflicts: bb")]);
    let resolution = resolve_seeded(&index(&text), &[], &["bb".into()], &[], &base);
    let refused = resolution.into_conflicts();
    assert_eq!(
        refused[0].to_string(),
        "xx 1.0, which the base layer keeps, states \"Conflicts: bb\", and the resolution \
             selects bb 1.0 too",
    );
    assert!(refused[0].stated_in_base && !refused[0].against_in_base);
}

#[test]
fn a_base_already_holding_a_clash_is_refused() {
    // apt acts on no system whose installed packages clash until it is
    // fixed, and a layer cannot fix its base.
    let text = stanza("zz", "", "");
    let base = base_clashing(&[("xx", "1.0", "Conflicts: yy"), ("yy", "1.0", "")]);
    let resolution = resolve_seeded(&index(&text), &[], &["zz".into()], &[], &base);
    assert_eq!(
        conflicts(resolution),
        [
            "xx 1.0, which the base layer keeps, states \"Conflicts: yy\", and the base \
                 layer keeps yy 1.0 too"
        ],
    );
}

#[test]
fn a_clash_of_a_package_dropped_with_an_unselected_one_refuses_nothing() {
    // bb answers mm before xx, which conflicts with it, is selected, so dd is
    // selected for bb, and dd conflicts with ee, which the install list names.
    // apt 2.8.4 unmarks bb for cc and drops dd with it, and installs the rest.
    let index = index(
        &[
            stanza("aa", "mm, xx", ""),
            stanza("mm", "bb | cc", ""),
            stanza("xx", "", "Conflicts: bb"),
            stanza("bb", "dd", ""),
            stanza("cc", "", ""),
            stanza("dd", "", "Conflicts: ee"),
            stanza("ee", "", ""),
        ]
        .concat(),
    );
    for includes in [["aa", "ee"], ["ee", "aa"]] {
        let packages = install(&index, &includes).expecting("what is left does not clash");
        assert_eq!(names(&packages), ["aa", "cc", "ee", "mm", "xx"]);
    }
}
