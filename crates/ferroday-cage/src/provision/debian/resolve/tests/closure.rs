//! What a closure follows, and what answers a group in it: `Depends` and
//! `Pre-Depends`, the first alternative, a provider already selected and the
//! order apt ranks the others in, an architecture qualifier, and the order of
//! the walk.

use super::*;

#[test]
fn closure_follows_depends_and_pre_depends() {
    let text = format!(
        "{}{}{}",
        stanza("aa", "bb", "Pre-Depends: cc"),
        stanza("bb", "", ""),
        stanza("cc", "", ""),
    );
    let selected = resolve(&index(&text), &["aa".into()], &[], &[]).into_packages();
    assert_eq!(names(&selected), ["aa", "bb", "cc"]);
}

#[test]
fn first_alternative_is_taken() {
    let text = format!(
        "{}{}{}",
        stanza("aa", "xx | yy", ""),
        stanza("xx", "", ""),
        stanza("yy", "", "")
    );
    let selected = resolve(&index(&text), &["aa".into()], &[], &[]).into_packages();
    assert_eq!(names(&selected), ["aa", "xx"]);
}

#[test]
fn virtual_prefers_an_already_selected_provider() {
    // base pre-depends on the virtual `awk`; mawk (a provider) is in the
    // base seed, so the alternative is satisfied without pulling gawk.
    let text = format!(
        "{}{}{}",
        stanza("base", "awk", ""),
        stanza("mawk", "", "Provides: awk\nPriority: required"),
        stanza("gawk", "", "Provides: awk"),
    );
    let index = index(&text);
    let selected = resolve(
        &index,
        &index.base_seed(Priority::Required),
        &["base".into()],
        &[],
    )
    .into_packages();
    assert_eq!(names(&selected), ["base", "mawk"]);
}

#[test]
fn providers_are_tried_in_the_order_apt_ranks_them() {
    // Each pair as apt 2.8.4 answered `apt-get --simulate install aa`,
    // where aa depends on vv and both packages provide it: the first
    // stanza here is the one apt takes.
    let provides = "Provides: vv";
    for (taken, other) in [
        // Essential, then Important or Protected, outrank a later name.
        (
            format!("{provides}\nEssential: yes\nPriority: optional"),
            format!("{provides}\nPriority: required"),
        ),
        (format!("{provides}\nImportant: yes"), provides.to_string()),
        (format!("{provides}\nProtected: yes"), provides.to_string()),
        // The more essential priority outranks a later name; a stanza
        // stating none outranks every one, and one apt does not know
        // ranks with extra.
        (
            format!("{provides}\nPriority: important"),
            format!("{provides}\nPriority: optional"),
        ),
        (
            format!("{provides}\nPriority: standard"),
            format!("{provides}\nPriority: extra"),
        ),
        (
            provides.to_string(),
            format!("{provides}\nPriority: required"),
        ),
        (
            format!("{provides}\nPriority: optional"),
            format!("{provides}\nPriority: weird"),
        ),
    ] {
        let text = format!(
            "{}{}{}",
            stanza("aa", "vv", ""),
            stanza("p1", "", &taken),
            stanza("p2", "", &other),
        );
        let selected = install(&index(&text), &["aa"]).into_packages();
        assert_eq!(names(&selected), ["aa", "p1"], "{taken:?} over {other:?}");
    }
    // Otherwise the provider whose name the index mentions first last.
    // Neither the version provided nor the section decides.
    let text = format!(
        "{}{}{}",
        stanza("aa", "vv", ""),
        stanza("p2", "", "Provides: vv (= 2)\nSection: admin"),
        stanza("p1", "", "Provides: vv (= 1)"),
    );
    let selected = install(&index(&text), &["aa"]).into_packages();
    assert_eq!(names(&selected), ["aa", "p1"]);
    // A stanza before both mentioning each moves that first mention up.
    // It meets its Depends before its Suggests whatever order it writes
    // them in, so p1 is mentioned first here and p2 is taken.
    let zz = fixture::stanza(
        "zz",
        "1.0",
        &fixture::digest_of("zz"),
        "Suggests: p2\nDepends: p1",
    );
    let selected = install(&index(&format!("{zz}{text}")), &["aa"]).into_packages();
    assert_eq!(names(&selected), ["aa", "p2"]);
}

#[test]
fn a_dependency_s_qualifier_is_answered_as_apt_answers_it() {
    // Each as `apt-get --simulate install` answered it for amd64 alone.
    let text = format!(
        "{}{}{}{}{}{}{}{}",
        stanza("plain", "", ""),
        stanza("allowed", "", "Multi-Arch: allowed"),
        stanza("foreign", "", "Multi-Arch: foreign"),
        stanza("pn", "", "Provides: vn"),
        stanza("pa", "", "Provides: va\nMulti-Arch: allowed"),
        stanza("pf", "", "Provides: vf\nMulti-Arch: foreign"),
        stanza("yy", "", ""),
        stanza("aa", "plain:any | yy", ""),
    );
    let index = index(&text);
    let resolves = |dependency: &str| {
        let wanting = crate::provision::debian::index::fixture::stanza(
            "wanting",
            "1.0",
            &fixture::digest_of("wanting"),
            &format!("Depends: {dependency}"),
        );
        let index = Index::parse(&format!("{text}{wanting}"), "amd64");
        let (packages, refusals) = install(&index, &["wanting"]);
        refusals.is_empty().then(|| names(&packages))
    };
    // `:any` is answered by a package `Multi-Arch: allowed`, by its own
    // name or by one it provides, and by no other.
    assert_eq!(
        resolves("allowed:any"),
        Some(vec!["allowed".into(), "wanting".into()])
    );
    assert_eq!(
        resolves("va:any"),
        Some(vec!["pa".into(), "wanting".into()])
    );
    for refused in ["plain:any", "foreign:any", "vn:any", "vf:any"] {
        assert_eq!(resolves(refused), None, "{refused}");
    }
    // The native architecture's name and `:native` are no qualifier; any
    // other architecture names nothing.
    assert_eq!(
        resolves("plain:amd64"),
        Some(vec!["plain".into(), "wanting".into()])
    );
    assert_eq!(
        resolves("plain:native"),
        Some(vec!["plain".into(), "wanting".into()])
    );
    assert_eq!(
        resolves("vn:amd64"),
        Some(vec!["pn".into(), "wanting".into()])
    );
    assert_eq!(resolves("plain:i386"), None);
    // An alternative the qualifier rules out passes to the next.
    let selected = install(&index, &["aa"]).into_packages();
    assert_eq!(names(&selected), ["aa", "yy"]);
    // A base package answers as one in the index does.
    let mut base = InstalledSet::default();
    base.install("plain", Some("1.0"), Vec::new());
    base.install("allowed", Some("1.0"), Vec::new());
    base.clash("allowed", Vec::new(), true);
    let wanting = |dependency: &str| Index::parse(&stanza("wanting", dependency, ""), "amd64");
    resolve_seeded(
        &wanting("allowed:any"),
        &[],
        &["wanting".into()],
        &[],
        &base,
    )
    .expecting("the base's allowed answers allowed:any");
    let refusal =
        resolve_seeded(&wanting("plain:any"), &[], &["wanting".into()], &[], &base).into_refusal();
    assert_eq!(refusal.requirement(), "plain:any");
}

#[test]
fn the_walk_marks_depth_first_in_the_order_apt_does() {
    // xx is two levels below zz, and bb conflicts with it. apt walks zz
    // whole before aa, so xx is there when aa's `bb | cc` is met, and cc
    // answers; a walk taking zz's and aa's groups level by level would
    // meet `bb | cc` first, take bb, and refuse xx after it.
    let shared = format!(
        "{}{}{}{}{}",
        stanza("mm", "xx", ""),
        stanza("bb", "", "Conflicts: xx"),
        stanza("cc", "", ""),
        stanza("xx", "", ""),
        stanza("zz", "mm", ""),
    );
    let index_with = |aa: &str| index(&format!("{shared}{aa}"));
    let walked = install(&index_with(&stanza("aa", "bb | cc", "")), &["zz", "aa"]);
    assert_eq!(
        names(&walked.into_packages()),
        ["aa", "cc", "mm", "xx", "zz"]
    );

    // Within one package: mm, its first group, is walked down to xx
    // before its second is met. A `Pre-Depends` comes before a `Depends`
    // however the stanza orders them.
    for aa in [
        stanza("aa", "mm, bb | cc", ""),
        stanza("aa", "bb | cc", "Pre-Depends: mm"),
    ] {
        let walked = install(&index_with(&aa), &["aa"]);
        assert_eq!(
            names(&walked.into_packages()),
            ["aa", "cc", "mm", "xx"],
            "{aa}"
        );
    }

    // A seed another seed depends on waits for its own turn: aa's zz is
    // already selected, so nothing below it is walked before `bb | cc`.
    // apt takes bb and fails the same way.
    let aa = stanza("aa", "zz, bb | cc", "");
    assert_eq!(
        conflicts(install(&index_with(&aa), &["aa", "zz"])),
        ["bb 1.0 states \"Conflicts: xx\", and the resolution selects xx 1.0 too"],
    );
}

#[test]
fn a_cycle_terminates() {
    let text = format!("{}{}", stanza("aa", "bb", ""), stanza("bb", "aa", ""));
    let selected = resolve(&index(&text), &["aa".into()], &[], &[]).into_packages();
    assert_eq!(names(&selected), ["aa", "bb"]);
}
