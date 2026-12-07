use super::super::index::{Priority, fixture};
use super::super::pin::Pins;
use super::refusal::Conflict;
use super::*;
use crate::provision::debian::pin::{UnheldPin, UnheldReason};

/// What a test reads out of a resolution, so that every test states which
/// of the two outcomes it is about rather than destructuring the pair.
///
/// A resolution now always returns packages *and* refusals, so a test that
/// only looked at the packages would pass while the resolution refused
/// everything it was asked for.
trait Resolution {
    /// The selected packages, asserting the resolution refused nothing.
    fn into_packages(self) -> Vec<Package>;
    /// The same, naming what the test expected in the panic.
    fn expecting(self, what: &str) -> Vec<Package>;
    /// The one refusal a test about a single failure pins.
    fn into_refusal(self) -> Refusal;
    /// Every conflict, asserting the resolution refused no dependency.
    fn into_conflicts(self) -> Vec<Conflict>;
}

impl Resolution for (Vec<Package>, Refusals) {
    fn into_packages(self) -> Vec<Package> {
        self.expecting("the resolution to succeed")
    }

    fn expecting(self, what: &str) -> Vec<Package> {
        let (packages, refusals) = self;
        assert!(
            refusals.is_empty(),
            "expected {what}, and it refused: {}",
            refusals.describe(),
        );
        packages
    }

    fn into_refusal(self) -> Refusal {
        let (packages, refusals) = self;
        let Refusals {
            mut refused,
            conflicts,
        } = refusals;
        match (refused.len(), conflicts.len()) {
            (1, 0) => refused.remove(0),
            (0, 0) => panic!("expected a refusal, resolved {:?}", names(&packages)),
            (count, _) => panic!(
                "expected exactly one refusal, got {count} and {} conflicts: {}",
                conflicts.len(),
                Refusals { refused, conflicts }.describe(),
            ),
        }
    }

    fn into_conflicts(self) -> Vec<Conflict> {
        let (packages, refusals) = self;
        assert!(
            refusals.refused.is_empty(),
            "expected only conflicts, and it refused: {}",
            refusals.describe(),
        );
        assert!(
            !refusals.conflicts.is_empty(),
            "expected a conflict, resolved {:?}",
            names(&packages),
        );
        refusals.conflicts
    }
}

fn index(text: &str) -> Index {
    Index::parse(text, "amd64")
}

fn names(packages: &[Package]) -> Vec<String> {
    packages.iter().map(|p| p.name.clone()).collect()
}

/// A stanza offering `name` at 1.0 with `deps` as its `Depends` and
/// `extra` fields after them.
fn stanza(name: &str, deps: &str, extra: &str) -> String {
    stanza_at(name, "1.0", deps, extra)
}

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

/// Resolves `includes` with nothing seeded besides, as `apt-get install`
/// with them on its command line on a system with nothing installed.
fn install(index: &Index, includes: &[&str]) -> (Vec<Package>, Refusals) {
    let includes: Vec<String> = includes.iter().map(|name| name.to_string()).collect();
    resolve(index, &[], &includes, &[])
}

/// Each conflict a refused resolution reports, as one sentence each.
fn conflicts(resolution: (Vec<Package>, Refusals)) -> Vec<String> {
    resolution
        .into_conflicts()
        .iter()
        .map(ToString::to_string)
        .collect()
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
        let wanting = super::super::index::fixture::stanza(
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
            super::super::index::parse_clashes(conflicts.as_deref(), breaks.as_deref(), "amd64"),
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
fn an_unknown_include_is_an_error() {
    let text = stanza("aa", "", "");
    let err = resolve(&index(&text), &[], &["nonesuch".into()], &[]).into_refusal();
    assert!(matches!(err, Refusal::PackageNotFound { name } if name == "nonesuch"));
}

#[test]
fn a_cycle_terminates() {
    let text = format!("{}{}", stanza("aa", "bb", ""), stanza("bb", "aa", ""));
    let selected = resolve(&index(&text), &["aa".into()], &[], &[]).into_packages();
    assert_eq!(names(&selected), ["aa", "bb"]);
}

#[test]
fn an_exclude_drops_a_seed_package() {
    // A package named in the seed is left out when excluded, and nothing it
    // alone would have pulled comes along either.
    let text = format!("{}{}", stanza("keep", "", ""), stanza("drop", "", ""));
    let selected = resolve(
        &index(&text),
        &["keep".into(), "drop".into()],
        &[],
        &["drop".into()],
    )
    .into_packages();
    assert_eq!(names(&selected), ["keep"]);
}

#[test]
fn an_exclude_selects_the_other_alternative() {
    // `aa` depends on `xx | yy`; excluding `xx` resolves the group to `yy`
    // rather than pulling the excluded first alternative.
    let text = format!(
        "{}{}{}",
        stanza("aa", "xx | yy", ""),
        stanza("xx", "", ""),
        stanza("yy", "", ""),
    );
    let selected = resolve(&index(&text), &["aa".into()], &[], &["xx".into()]).into_packages();
    assert_eq!(names(&selected), ["aa", "yy"]);
}

#[test]
fn an_excluded_hard_dependency_is_refused() {
    // `aa` depends on `xx` with no alternative; excluding `xx` would leave the
    // dependency unmet, so the resolution fails naming both packages.
    let text = format!("{}{}", stanza("aa", "xx", ""), stanza("xx", "", ""));
    let err = resolve(&index(&text), &["aa".into()], &[], &["xx".into()]).into_refusal();
    assert!(matches!(
        err,
        Refusal::ExcludedButRequired { package, required_by }
            if package == "xx" && required_by == "aa"
    ));
}

#[test]
fn an_exclude_defers_to_a_virtual_provider() {
    // `aa` depends on the virtual `awk`, provided by both gawk and mawk.
    // The index mentions gawk last, so it is the default pick; excluding it
    // resolves the group through mawk, proving the exclusion redirected the
    // choice rather than the default coinciding with it.
    let text = format!(
        "{}{}{}",
        stanza("aa", "awk", ""),
        stanza("mawk", "", "Provides: awk"),
        stanza("gawk", "", "Provides: awk"),
    );
    let selected = resolve(&index(&text), &["aa".into()], &[], &["gawk".into()]).into_packages();
    assert_eq!(names(&selected), ["aa", "mawk"]);
}

#[test]
fn an_include_that_is_also_excluded_is_refused() {
    let text = stanza("aa", "", "");
    let err = resolve(&index(&text), &[], &["aa".into()], &["aa".into()]).into_refusal();
    assert!(matches!(
        err,
        Refusal::ExcludedAndIncluded { name } if name == "aa"
    ));
}

/// [`stanza`] at a chosen version, for the cases where the archive's
/// version is what decides the outcome.
fn stanza_at(name: &str, version: &str, deps: &str, extra: &str) -> String {
    let fields = match extra {
        "" => format!("Depends: {deps}"),
        extra => format!("Depends: {deps}\n{extra}"),
    };
    fixture::stanza(name, version, &fixture::digest_of(name), &fields)
}

/// The `Unsatisfiable` rendering of a refused resolve, or a panic naming
/// what came back instead.
fn unsatisfiable(resolution: (Vec<Package>, Refusals)) -> String {
    match resolution.into_refusal() {
        refusal @ Refusal::Unsatisfiable { .. } => refusal.to_string(),
        other => panic!("expected Unsatisfiable, got {other}"),
    }
}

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

/// Builds an assume-installed set from explicit `(name, version)` pairs,
/// for the cases where the base's version is the thing under test.
fn assumed_at(entries: &[(&str, &str)]) -> InstalledSet {
    let mut set = InstalledSet::default();
    for (name, version) in entries {
        set.install(name, Some(version), Vec::new());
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
            super::super::index::parse_relations(depends, "amd64"),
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

#[test]
fn a_dependency_nothing_offers_is_reported_rather_than_dropped() {
    // The libicu76 shape: a package depends on a name no configured archive
    // carries. Installing anyway succeeds under --force-depends and leaves a
    // root whose apt is wedged, so the resolve refuses instead.
    let text = stanza("jellyfin-server", "libicu76", "");
    let rendered = unsatisfiable(resolve(
        &index(&text),
        &[],
        &["jellyfin-server".into()],
        &[],
    ));
    assert!(rendered.contains("jellyfin-server"), "{rendered}");
    assert!(rendered.contains("libicu76"), "{rendered}");
    assert!(
        rendered.contains("no configured archive"),
        "an absent name is distinguished from a wrong version: {rendered}",
    );
}

#[test]
fn a_base_too_old_for_a_constraint_is_reported_with_both_versions() {
    // The libglib2.0-0t64 / libc6 shape, and the one a name-only check
    // cannot catch: the base HAS the package, at a version the constraint
    // rules out. Before versions were enforced this resolved clean and the
    // failure surfaced an hour later as a link error.
    let text = stanza("libglib2.0-0t64", "libc6 (>= 2.43)", "");
    let rendered = unsatisfiable(resolve_seeded(
        &index(&text),
        &[],
        &["libglib2.0-0t64".into()],
        &[],
        &assumed_at(&[("libc6", "2.42-17")]),
    ));
    assert!(rendered.contains("libc6 (>= 2.43)"), "{rendered}");
    assert!(
        rendered.contains("2.42-17"),
        "the error carries what is actually installed: {rendered}",
    );
}

#[test]
fn a_base_new_enough_for_a_constraint_satisfies_it() {
    // The other side of the same test: the constraint is met, so the
    // increment closes over nothing extra and the base answers the group.
    let text = stanza("libglib2.0-0t64", "libc6 (>= 2.43)", "");
    let selected = resolve_seeded(
        &index(&text),
        &[],
        &["libglib2.0-0t64".into()],
        &[],
        &assumed_at(&[("libc6", "2.43-3")]),
    )
    .expecting("the base satisfies the constraint");
    assert_eq!(names(&selected), ["libglib2.0-0t64"]);
}

#[test]
fn the_archives_own_version_must_meet_the_constraint_too() {
    // Enforcement is not only about the base. An archive that carries the
    // name at too old a version does not satisfy a constrained dependency
    // on it either.
    let text = format!(
        "{}{}",
        stanza("app", "libfoo (>= 2.0)", ""),
        stanza_at("libfoo", "1.9", "", "")
    );
    let rendered = unsatisfiable(resolve(&index(&text), &[], &["app".into()], &[]));
    assert!(rendered.contains("libfoo (>= 2.0)"), "{rendered}");
    assert!(
        rendered.contains("1.9 in the archive"),
        "the error says what the archive actually offers: {rendered}",
    );
}

#[test]
fn a_later_alternative_answers_what_the_first_ones_version_cannot() {
    // An `a | b` group where `a` exists but is too old: the group is not
    // failed on the first alternative, since `b` still satisfies it.
    let text = format!(
        "{}{}{}",
        stanza("app", "libfoo (>= 2.0) | libbar", ""),
        stanza_at("libfoo", "1.9", "", ""),
        stanza("libbar", "", "")
    );
    let selected =
        resolve(&index(&text), &[], &["app".into()], &[]).expecting("the alternative resolves");
    assert_eq!(names(&selected), ["app", "libbar"]);
}

#[test]
fn a_bare_provides_does_not_satisfy_a_versioned_dependency() {
    // Policy 7.5: an unversioned Provides has no version to compare, so it
    // answers an unversioned dependency and no versioned one.
    let text = format!(
        "{}{}",
        stanza("app", "libfoo (>= 2.0)", ""),
        stanza("libfoo-impl", "", "Provides: libfoo")
    );
    let rendered = unsatisfiable(resolve(&index(&text), &[], &["app".into()], &[]));
    assert!(rendered.contains("libfoo (>= 2.0)"), "{rendered}");
}

#[test]
fn a_versioned_provides_satisfies_a_constraint_it_meets() {
    // And the converse: `Provides: libfoo (= 2.1)` does answer `>= 2.0`.
    let text = format!(
        "{}{}",
        stanza("app", "libfoo (>= 2.0)", ""),
        stanza("libfoo-impl", "", "Provides: libfoo (= 2.1)")
    );
    let selected =
        resolve(&index(&text), &[], &["app".into()], &[]).expecting("the provider satisfies it");
    assert_eq!(names(&selected), ["app", "libfoo-impl"]);
}

#[test]
fn a_bare_provides_still_satisfies_an_unversioned_dependency() {
    // The common case must not regress: `Depends: awk` is answered by
    // `Provides: awk` exactly as before.
    let text = format!(
        "{}{}",
        stanza("app", "awk", ""),
        stanza("mawk", "", "Provides: awk")
    );
    let selected =
        resolve(&index(&text), &[], &["app".into()], &[]).expecting("the virtual resolves");
    assert_eq!(names(&selected), ["app", "mawk"]);
}

#[test]
fn an_exclusion_is_still_reported_as_an_exclusion() {
    // The new error must not swallow the older, more specific one: a group
    // left unsatisfiable purely by an exclusion still names the exclusion.
    let text = format!(
        "{}{}",
        stanza("app", "libfoo", ""),
        stanza("libfoo", "", "")
    );
    let err = resolve(&index(&text), &[], &["app".into()], &["libfoo".into()]).into_refusal();
    assert!(
        matches!(err, Refusal::ExcludedButRequired { .. }),
        "got {err}",
    );
}

#[test]
fn every_unsatisfiable_group_is_reported_not_only_the_first() {
    // Three packages, each depending on a name no archive carries. Before
    // the walk collected, the first ended it and the caller learned about
    // libicu76 alone -- then fixed it, re-bootstrapped, and learned about
    // the second.
    let text = format!(
        "{}{}{}",
        stanza("first", "libicu76", ""),
        stanza("second", "libfoo77", ""),
        stanza("third", "libbar78", ""),
    );
    let (_, refusals) = resolve(
        &index(&text),
        &[],
        &["first".into(), "second".into(), "third".into()],
        &[],
    );
    assert_eq!(refusals.iter().count(), 3, "{}", refusals.describe());
    let described = refusals.describe();
    for absent in ["libicu76", "libfoo77", "libbar78"] {
        assert!(
            described.contains(absent),
            "{absent} is missing: {described}"
        );
    }
}

#[test]
fn a_single_refusal_still_reads_as_one() {
    // The other side of collecting: one refusal describes as one sentence,
    // with no separator and nothing suggesting a list.
    let text = stanza("first", "libicu76", "");
    let (_, refusals) = resolve(&index(&text), &[], &["first".into()], &[]);
    assert_eq!(refusals.iter().count(), 1);
    assert!(
        !refusals.describe().contains("; "),
        "{}",
        refusals.describe()
    );
}

#[test]
fn a_refused_group_does_not_stop_the_rest_of_the_walk() {
    // The property that makes collecting possible: a group nothing
    // satisfies contributes nothing to the selection, so everything the
    // walk had left to do is still done. `wanted` depends on both an absent
    // name and a present one, and the present one is still selected.
    let text = format!(
        "{}{}",
        stanza("wanted", "libicu76, present", ""),
        stanza("present", "", ""),
    );
    let (packages, refusals) = resolve(&index(&text), &[], &["wanted".into()], &[]);
    assert_eq!(refusals.iter().count(), 1, "{}", refusals.describe());
    assert_eq!(
        names(&packages),
        ["present", "wanted"],
        "the closure past the refusal is still walked",
    );
}

#[test]
fn two_packages_needing_one_absent_name_are_two_refusals() {
    // Not deduplicated, because they are two facts: both packages have to
    // change, and a caller shown one of them would fix half the problem.
    let text = format!(
        "{}{}",
        stanza("first", "libicu76", ""),
        stanza("second", "libicu76", ""),
    );
    let (_, refusals) = resolve(&index(&text), &[], &["first".into(), "second".into()], &[]);
    assert_eq!(refusals.iter().count(), 2, "{}", refusals.describe());
    let asking: Vec<&str> = refusals.iter().map(Refusal::required_by).collect();
    assert_eq!(asking, ["first", "second"]);
}

#[test]
fn a_contradicted_install_list_reports_every_contradiction() {
    // A caller's own mistakes collect the same way a dependency's do: an
    // install list of four names with three mistakes is corrected once.
    let text = format!("{}{}", stanza("real", "", ""), stanza("kept", "", ""));
    let (packages, refusals) = resolve(
        &index(&text),
        &[],
        &[
            "kept".into(),
            "nonesuch".into(),
            "alsomissing".into(),
            "real".into(),
        ],
        &["real".into()],
    );
    assert_eq!(refusals.iter().count(), 3, "{}", refusals.describe());
    assert_eq!(
        names(&packages),
        ["kept"],
        "the names that were fine are still selected",
    );
    let described = refusals.describe();
    for expected in ["nonesuch", "alsomissing", "real"] {
        assert!(described.contains(expected), "{expected}: {described}");
    }
}

#[test]
fn a_relation_an_index_spells_reaches_a_refusal_with_its_control_characters_escaped() {
    // A relation's text is the index's, held to no alphabet: a pool
    // publishes a package's control file as the package wrote it.
    let hostile = crate::failure::hostile::TEXT;
    let refusal = resolve(
        &index(&stanza("app", hostile, "")),
        &[],
        &["app".into()],
        &[],
    )
    .into_refusal();
    crate::failure::hostile::assert_escaped(&refusal.to_string());

    // A version is held to policy's alphabet as the index is read, so a
    // stanza stating one outside it offers nothing, and the evidence a
    // refusal carries names no version of it.
    let text = format!(
        "{}\n{}",
        stanza("app", "lib (= 2)", ""),
        stanza_at("lib", hostile, "", ""),
    );
    let refusal = resolve(&index(&text), &[], &["app".into()], &[]).into_refusal();
    assert!(!refusal.reason().contains("available"), "{refusal}");
    assert!(!refusal.to_string().contains('\u{1b}'), "{refusal}");
}

#[test]
fn a_refusal_names_who_asked_and_what_the_wall_was() {
    // The three parts the progress event carries, pinned here rather than
    // only through the sentence they compose into.
    let text = stanza("jellyfin-server", "libicu76 (>= 76)", "");
    let refusal = resolve(&index(&text), &[], &["jellyfin-server".into()], &[]).into_refusal();
    assert_eq!(refusal.requirement(), "libicu76 (>= 76)");
    assert_eq!(refusal.required_by(), "jellyfin-server");
    assert!(
        refusal.reason().contains("no configured archive"),
        "{}",
        refusal.reason(),
    );
    assert_eq!(
        refusal.to_string(),
        format!(
            "{} requires {:?}, and {}",
            refusal.required_by(),
            refusal.requirement(),
            refusal.reason(),
        ),
        "the sentence is composed from the parts, not written twice",
    );
}

/// An index over trixie (origin 0), its backports (origin 1), and
/// experimental (origin 2), each ranked as its release marks it.
fn ranked(primary: &str, backports: &str, experimental: &str) -> Index {
    ranked_under(primary, backports, experimental, &Pins::none())
}

/// [`ranked`], merged under `pins`.
fn ranked_under(primary: &str, backports: &str, experimental: &str, pins: &Pins) -> Index {
    use super::super::index::Source;
    use super::super::release::ReleasePriority;
    Index::merge(
        [
            Source {
                origin: 0,
                suite: "trixie",
                priority: ReleasePriority::Default,
                text: primary,
            },
            Source {
                origin: 1,
                suite: "trixie-backports",
                priority: ReleasePriority::AutomaticUpgrades,
                text: backports,
            },
            Source {
                origin: 2,
                suite: "experimental",
                priority: ReleasePriority::NotAutomatic,
                text: experimental,
            },
        ],
        "amd64",
        pins,
    )
}

/// The pin holding each `(name, origin)` at the entry `index` offers the
/// name at from that origin, as a plan that resolved it would.
fn pin_of(index: &Index, held: &[(&str, usize)]) -> Pins {
    let packages: Vec<Package> = held
        .iter()
        .map(|(name, origin)| {
            index
                .offers(name)
                .iter()
                .find(|package| package.origin == *origin)
                .expect("the index offers the name from that origin")
                .clone()
        })
        .collect();
    Pins::holding(&packages)
}

/// Each selected package's name, version, and origin.
fn chosen(packages: &[Package]) -> Vec<(String, String, usize)> {
    packages
        .iter()
        .map(|p| (p.name.clone(), p.version.clone(), p.origin))
        .collect()
}

/// An archive where experimental carries a newer `app` that needs a newer
/// `libfoo` than trixie's, a `libc6` trixie's already satisfies, and an
/// unversioned `helper`.
fn experimental_app() -> Index {
    let (primary, experimental) = experimental_app_texts();
    ranked(&primary, "", &experimental)
}

/// The trixie and experimental indexes [`experimental_app`] merges.
fn experimental_app_texts() -> (String, String) {
    (
        format!(
            "{}{}{}{}",
            stanza_at("app", "1.0", "libfoo (>= 1.0)", ""),
            stanza_at("libfoo", "1.0", "", ""),
            stanza_at("libc6", "2.41", "", ""),
            stanza_at("helper", "0.5", "", ""),
        ),
        format!(
            "{}{}{}{}{}",
            stanza_at("app", "2.0", "libfoo (>= 2.0), libc6 (>= 2.30), helper", ""),
            stanza_at("libfoo", "2.0", "", ""),
            stanza_at("libc6", "2.43", "", ""),
            stanza_at("helper", "0.9", "", ""),
            stanza_at("newtool", "1.0", "libfoo (>= 2.0)", ""),
        ),
    )
}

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

/// An index offering an upgrade of `libcore` to 2.0, `app-new` needing it,
/// and whatever `extra` adds.
fn libcore_upgrade(extra: &str) -> Index {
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
    let depends = |text| super::super::index::parse_relations(text, "amd64");

    // The dependency of one the base keeps, which the increment breaks.
    let index = libcore_upgrade(&unselecting);
    let mut base = assumed_at(&[("libcore", "1.0")]);
    base.install("kept", None, depends("libcore (= 1.0)"));
    let refusal =
        resolve_seeded(&index, &[], &["app-new".into(), "aa".into()], &[], &base).into_refusal();
    assert_eq!(refusal.required_by(), "kept", "{refusal}");

    // And one the increment replaces, which a package the base keeps needs at
    // the version that replaces it.
    let index = self::index(&format!(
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
    let hostile = crate::failure::hostile::TEXT;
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
    crate::failure::hostile::assert_escaped(&refusal.to_string());
}

/// The pin a refusal could not hold, or a panic naming what came back.
fn unheld(refusal: Refusal) -> UnheldPin {
    match refusal {
        Refusal::Pinned { unheld, .. } => unheld,
        other => panic!("expected the pin refused, got {other}"),
    }
}

#[test]
fn a_release_named_for_a_pinned_name_answers_with_the_pinned_version_or_refuses() {
    // The pin holds the kernel at trixie's version, and the install list
    // asks for it from backports. Taking backports' would resolve the name
    // around its pin; taking trixie's would ignore the release the entry
    // names. Neither is an answer, so the pin is refused.
    let primary = stanza_at("kernel", "6.12", "", "");
    let backports = stanza_at("kernel", "6.16~bpo", "", "");
    let unpinned = ranked(&primary, &backports, "");
    let entry = "kernel/trixie-backports".to_string();

    let index = ranked_under(
        &primary,
        &backports,
        "",
        &pin_of(&unpinned, &[("kernel", 0)]),
    );
    let refusal = resolve(&index, &[], std::slice::from_ref(&entry), &[]).into_refusal();
    assert_eq!(refusal.requirement(), entry);
    assert_eq!(refusal.required_by(), THE_INSTALL_LIST);
    let held = unheld(refusal);
    assert_eq!(
        (held.package.as_str(), held.version.as_str()),
        ("kernel", "6.12")
    );
    assert_eq!(
        held.reason,
        UnheldReason::Release {
            release: "trixie-backports".to_string(),
            archive: "6.16~bpo".to_string(),
        },
    );

    // A pin taken from the backports version is answered by it.
    let index = ranked_under(
        &primary,
        &backports,
        "",
        &pin_of(&unpinned, &[("kernel", 1)]),
    );
    let selected = resolve(&index, &[], &[entry], &[]).into_packages();
    assert_eq!(chosen(&selected), [("kernel".into(), "6.16~bpo".into(), 1)]);
}

#[test]
fn a_dependency_a_release_switches_is_held_to_the_pin() {
    // `app/experimental` needs libfoo 2.0, which only experimental offers,
    // and the pin holds libfoo at trixie's 1.0. The switch would take
    // experimental's; the pin refuses instead, naming who needed what.
    let pins = pin_of(&experimental_app(), &[("libfoo", 0)]);
    let (primary, experimental) = experimental_app_texts();
    let index = ranked_under(&primary, "", &experimental, &pins);
    let refusal = resolve(&index, &[], &["app/experimental".into()], &[]).into_refusal();
    assert_eq!(refusal.requirement(), "libfoo (>= 2.0)");
    assert_eq!(refusal.required_by(), "app");
    let held = unheld(refusal);
    assert_eq!(
        (held.package.as_str(), held.version.as_str()),
        ("libfoo", "1.0")
    );
    assert_eq!(
        held.reason,
        UnheldReason::Requirement {
            requirement: "libfoo (>= 2.0)".to_string(),
            required_by: "app".to_string(),
        },
    );

    // A pin holding experimental's libfoo is what the switch takes.
    let pins = pin_of(&experimental_app(), &[("libfoo", 2)]);
    let index = ranked_under(&primary, "", &experimental, &pins);
    let selected = resolve(&index, &[], &["app/experimental".into()], &[]).into_packages();
    let libfoo = selected.iter().find(|p| p.name == "libfoo").unwrap();
    assert_eq!((libfoo.version.as_str(), libfoo.origin), ("2.0", 2));
}

#[test]
fn a_layer_upgrades_a_pinned_name_to_its_pinned_version_alone() {
    // The base holds libfoo1 1.0-1, the pin holds trixie's 1.0-2, and a
    // security release of the same rank offers 1.0-2+deb13u1. An increment
    // needing 1.0-2 or newer takes the pinned version, not the newest. One
    // needing more than the pinned version refuses the pin.
    use super::super::index::Source;
    use super::super::release::ReleasePriority;
    let primary = format!(
        "{}{}{}",
        stanza_at("libfoo1", "1.0-2", "", ""),
        stanza_at("app", "1.0", "libfoo1 (>= 1.0-2)", ""),
        stanza_at("fixed", "1.0", "libfoo1 (>= 1.0-2+deb13u1)", ""),
    );
    let security = stanza_at("libfoo1", "1.0-2+deb13u1", "", "");
    let merged = |pins: &Pins| {
        Index::merge(
            [
                Source {
                    origin: 0,
                    suite: "trixie",
                    priority: ReleasePriority::Default,
                    text: primary.as_str(),
                },
                Source {
                    origin: 1,
                    suite: "trixie-security",
                    priority: ReleasePriority::Default,
                    text: security.as_str(),
                },
            ],
            "amd64",
            pins,
        )
    };
    let base = assumed_at(&[("libfoo1", "1.0-1")]);
    let unpinned = merged(&Pins::none());
    let selected = resolve_seeded(&unpinned, &[], &["app".into()], &[], &base).into_packages();
    assert!(
        chosen(&selected).contains(&("libfoo1".into(), "1.0-2+deb13u1".into(), 1)),
        "{:?}",
        chosen(&selected),
    );

    let index = merged(&pin_of(&unpinned, &[("libfoo1", 0)]));
    let selected = resolve_seeded(&index, &[], &["app".into()], &[], &base).into_packages();
    assert_eq!(
        chosen(&selected),
        [
            ("app".into(), "1.0".into(), 0),
            ("libfoo1".into(), "1.0-2".into(), 0)
        ],
    );

    // The base holds the pinned version already, and an increment needs a
    // newer one: the pin holds the name where it is.
    let base = assumed_at(&[("libfoo1", "1.0-2")]);
    let refusal = resolve_seeded(&index, &[], &["fixed".into()], &[], &base).into_refusal();
    assert_eq!(refusal.required_by(), "fixed");
    let held = unheld(refusal);
    assert_eq!(
        (held.package.as_str(), held.version.as_str()),
        ("libfoo1", "1.0-2")
    );
}

#[test]
fn a_candidate_dependency_the_pinned_version_does_not_meet_refuses_the_pin() {
    // No release named and no base: the pinned candidate is simply too old
    // for something selected, where an unpinned resolution takes the newer
    // version another repository offers. The refusal is the pin's, since
    // the pin is what is in the way. Another alternative that answers the
    // group leaves the pin nothing to refuse.
    let primary = format!(
        "{}{}{}",
        stanza_at("libfoo", "1.0", "", ""),
        stanza_at("app", "1.0", "libfoo (>= 2.0)", ""),
        stanza_at("either", "1.0", "libfoo (>= 2.0) | libbar", ""),
    );
    let pool = format!(
        "{}{}",
        stanza_at("libfoo", "2.0", "", ""),
        stanza_at("libbar", "1.0", "", ""),
    );
    let merged = |pins: &Pins| {
        Index::merge(
            super::super::index::sources([(0, primary.as_str()), (1, pool.as_str())]),
            "amd64",
            pins,
        )
    };
    let unpinned = merged(&Pins::none());
    let selected = resolve(&unpinned, &[], &["app".into()], &[]).into_packages();
    assert!(chosen(&selected).contains(&("libfoo".into(), "2.0".into(), 1)));

    let index = merged(&pin_of(&unpinned, &[("libfoo", 0)]));
    let rendered = resolve(&index, &[], &["app".into()], &[])
        .into_refusal()
        .to_string();
    assert_eq!(
        rendered,
        "app requires \"libfoo (>= 2.0)\", and the pin holds libfoo at 1.0",
    );
    let selected = resolve(&index, &[], &["either".into()], &[]).into_packages();
    assert_eq!(names(&selected), ["either", "libbar"]);
}

#[test]
fn the_pins_refusals_are_listed_by_name_beside_the_rest() {
    // A resolution refusing the pin and something else names both as
    // refusals; the pin's are what `unheld` lists, in name order.
    let primary = format!(
        "{}{}{}",
        stanza_at("zlib", "1.0", "", ""),
        stanza_at("alib", "1.0", "", ""),
        stanza_at("app", "1.0", "zlib (>= 2.0), alib (>= 2.0), absent", ""),
    );
    let unpinned = index(&primary);
    let index = Index::merge(
        super::super::index::sources([(0, primary.as_str())]),
        "amd64",
        &pin_of(&unpinned, &[("zlib", 0), ("alib", 0)]),
    );
    let (_, refusals) = resolve(&index, &[], &["app".into()], &[]);
    assert_eq!(refusals.iter().count(), 3, "{}", refusals.describe());
    let unheld: Vec<String> = refusals.unheld().into_iter().map(|u| u.package).collect();
    assert_eq!(unheld, ["alib", "zlib"]);
}

#[test]
fn an_install_list_refusal_names_the_install_list() {
    // A caller's own name has no requiring package, so it names the party
    // Gentoo's resolver names for the same case.
    let refusal = resolve(&index(""), &[], &["nonesuch".into()], &[]).into_refusal();
    assert_eq!(refusal.required_by(), THE_INSTALL_LIST);
    assert_eq!(refusal.requirement(), "nonesuch");
}
