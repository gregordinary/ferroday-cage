//! What a resolution learns from a refusal and chooses by the next time: the
//! atom a slot's build has to answer, and the build another of its version can
//! stand in for.

use super::*;

/// One build of a fixture index: its `CPV`, its build id, which is its build
/// time too, its `USE` and its `RDEPEND`.
type Stanza<'a> = (&'a str, u64, &'a str, &'a str);

/// An index publishing `builds`, every one of which knows every flag any of
/// them carries.
fn publishing(builds: &[Stanza<'_>]) -> Index {
    let known: std::collections::BTreeSet<&str> = builds
        .iter()
        .flat_map(|(_, _, flags, _)| flags.split_ascii_whitespace())
        .collect();
    let known = known.into_iter().collect::<Vec<_>>().join(" ");
    let mut text = String::from("TIMESTAMP: 1\n\n");
    for (cpv, build, flags, rdepend) in builds {
        text.push_str(&format!(
            "BUILD_ID: {build}\nBUILD_TIME: {build}\nCPV: {cpv}\nIUSE: {known}\n\
                 MD5: d41d8cd98f00b204e9800998ecf8427e\nPATH: {cpv}-{build}.gpkg.tar\n\
                 RDEPEND: {rdepend}\nSIZE: 1\nUSE: {flags}\n\n"
        ));
    }
    let index = Index::parse(&text);
    assert_eq!(index.records().len(), builds.len(), "every build is kept");
    index
}

/// A root holding `entries`, each a `CPV` in slot `0` and its `USE`.
fn root_with(entries: &[(&str, &str)]) -> Installed {
    Installed::of(
        entries
            .iter()
            .map(|(cpv, flags)| {
                let (category, package, version) = version::split_cpv(cpv).expect("a fixture CPV");
                (
                    format!("{category}/{package}"),
                    version.to_string(),
                    "0".to_string(),
                    (*flags).to_string(),
                )
            })
            .collect(),
    )
}

/// The builds a resolution chose, as a refusal names them, in name order.
fn builds(resolved: &Resolved) -> Vec<String> {
    let mut builds: Vec<String> = resolved.packages.iter().map(Build::describe).collect();
    builds.sort();
    builds
}

#[test]
fn a_later_atom_decides_the_build_an_earlier_one_left_open() {
    // `dev-vcs/git[keyring]` over a stage3: whatever asks for cairo first is
    // content with any build, the one with the fewest flags is taken, and GTK
    // then needs the one with `X`. One build answers both.
    let index = publishing(&[
        ("x11-libs/cairo-1.18.4", 36, "glib X", ""),
        ("x11-libs/cairo-1.18.4", 37, "glib", ""),
        ("x11-libs/pango-1.58", 1, "", "x11-libs/cairo[glib]"),
        ("gui-libs/gtk-4.22", 1, "", "x11-libs/cairo[glib,X]"),
        ("app-test/app-1", 1, "", "gui-libs/gtk x11-libs/pango"),
    ]);
    for atoms in [
        &["app-test/app"][..],
        &["x11-libs/pango", "gui-libs/gtk"],
        &["gui-libs/gtk", "x11-libs/pango"],
        &["x11-libs/cairo", "x11-libs/cairo[X]"],
    ] {
        let (resolved, refusals) = run_over(&index, &Installed::default(), atoms);
        assert!(refusals.is_empty(), "{atoms:?}: {}", refusals.describe());
        let cairo: Vec<String> = builds(&resolved)
            .into_iter()
            .filter(|build| build.starts_with("x11-libs/cairo"))
            .collect();
        assert_eq!(cairo, ["x11-libs/cairo-1.18.4 build 36"], "{atoms:?}");
    }
    // Where nothing needs the flag, the build with the fewest is still taken.
    let (resolved, _) = run_over(&index, &Installed::default(), &["x11-libs/pango"]);
    assert!(builds(&resolved).contains(&"x11-libs/cairo-1.18.4 build 37".to_string()));
}

#[test]
fn a_later_atom_can_hold_a_slot_to_a_lower_version() {
    let index = publishing(&[
        ("a/lib-1", 1, "", ""),
        ("a/lib-2", 2, "", ""),
        ("a/old-1", 1, "", "<a/lib-2"),
    ]);
    let (resolved, refusals) = run_over(&index, &Installed::default(), &["a/lib", "a/old"]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(builds(&resolved), ["a/lib-1 build 1", "a/old-1 build 1"]);
}

#[test]
fn only_the_atom_that_contradicts_the_others_is_refused() {
    // Three atoms one build answers, and a fourth nothing answers beside them.
    // Each of the first three is met, and the refusal names the fourth alone.
    let index = publishing(&[
        ("a/lib-1", 1, "", ""),
        ("a/lib-1", 2, "one", ""),
        ("a/lib-1", 3, "two", ""),
        ("a/lib-1", 4, "one two", ""),
    ]);
    let (resolved, refusals) = run_over(
        &index,
        &Installed::default(),
        &["a/lib", "a/lib[one]", "a/lib[two]", "a/lib[-one]"],
    );
    assert_eq!(refusals.occupied.len(), 1, "{}", refusals.describe());
    assert_eq!(refusals.occupied[0].atom, "a/lib[-one]");
    assert_eq!(refusals.occupied[0].held, "a/lib-1 build 4");
    assert_eq!(builds(&resolved), ["a/lib-1 build 4"]);
}

#[test]
fn a_group_every_alternative_of_which_collides_is_learned_from() {
    // The first alternative contradicts what the slot is held to already, so
    // it is the second the slot's build has to answer.
    let index = publishing(&[
        ("a/lib-1", 1, "", ""),
        ("a/lib-1", 2, "one", ""),
        ("a/lib-1", 3, "two", ""),
        ("a/user-1", 1, "", "|| ( a/lib[one] a/lib[two] )"),
    ]);
    let (resolved, refusals) = run_over(&index, &Installed::default(), &["a/lib[-one]", "a/user"]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(builds(&resolved), ["a/lib-1 build 3", "a/user-1 build 1"]);
}

#[test]
fn builds_with_as_many_flags_are_chosen_between_by_what_the_root_carries() {
    // The archive builds one version for each Python it supports. The builds
    // carry as many flags as each other, and the one for the root's Python is
    // the one its packages can load, whichever was built last.
    let index = publishing(&[
        ("a/tool-1", 1, "nls python_targets_python3_14", ""),
        ("a/tool-1", 2, "nls python_targets_python3_13", ""),
    ]);
    let held = root_with(&[
        ("dev-python/pip-26", "python_targets_python3_14"),
        ("dev-python/wheel-1", "python_targets_python3_14"),
        // One package carrying the other does not outweigh them.
        ("dev-python/old-1", "python_targets_python3_13"),
    ]);
    let (resolved, refusals) = run_over(&index, &held, &["a/tool"]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(builds(&resolved), ["a/tool-1 build 1"]);
    // A preference and a constraint both come before it.
    let wanted = [atom::parse("a/tool").expect("a fixture atom")];
    let prefer = [Preference::parse("python_targets_python3_13").expect("a preference")];
    let (resolved, _) = resolve(&index, &held, &wanted, &prefer);
    assert_eq!(builds(&resolved), ["a/tool-1 build 2"]);
    let (resolved, _) = run_over(&index, &held, &["a/tool[python_targets_python3_13]"]);
    assert_eq!(builds(&resolved), ["a/tool-1 build 2"]);
    // A root that carries neither leaves it to the build time.
    let (resolved, _) = run_over(&index, &Installed::default(), &["a/tool"]);
    assert_eq!(builds(&resolved), ["a/tool-1 build 2"]);
}

#[test]
fn a_build_whose_requirement_is_refused_gives_way_to_one_of_its_version() {
    // What the build with the fewest flags requires takes a slot the root holds,
    // or is published nowhere. Another build of the version requires neither.
    let held = root_with(&[("dev-python/setuptools-84", "")]);
    for requirement in ["dev-python/setuptools[wheel]", "a/unpublished"] {
        let index = publishing(&[
            ("a/tool-1", 1, "nls", ""),
            ("a/tool-1", 2, "", requirement),
            ("dev-python/setuptools-84", 2, "wheel", ""),
        ]);
        let (resolved, refusals) = run_over(&index, &held, &["a/tool"]);
        assert!(
            refusals.is_empty(),
            "{requirement}: {}",
            refusals.describe()
        );
        assert_eq!(builds(&resolved), ["a/tool-1 build 1"], "{requirement}");
        // Not where the caller's own atom rules that build out.
        let (_, refusals) = run_over(&index, &held, &["a/tool[-nls]"]);
        assert!(!refusals.is_empty(), "{requirement}");
    }
}

#[test]
fn a_contradiction_is_settled_by_the_side_that_has_another_build() {
    // `kde-frameworks/kio`: qtdeclarative's build with the fewest flags requires
    // a qtbase without OpenGL, and the frameworks require one with it. No build
    // of qtbase answers both, and what can change is the build of
    // qtdeclarative, whichever of the two atoms is met first.
    let index = publishing(&[
        ("dev-qt/qtbase-6", 2, "opengl", ""),
        ("dev-qt/qtbase-6", 3, "", ""),
        (
            "dev-qt/qtdeclarative-6",
            1,
            "opengl",
            "dev-qt/qtbase[opengl]",
        ),
        ("dev-qt/qtdeclarative-6", 2, "", "dev-qt/qtbase[-opengl]"),
        ("kde/framework-6", 1, "", "dev-qt/qtbase[opengl]"),
    ]);
    for atoms in [
        ["kde/framework", "dev-qt/qtdeclarative"],
        ["dev-qt/qtdeclarative", "kde/framework"],
    ] {
        let (resolved, refusals) = run_over(&index, &Installed::default(), &atoms);
        assert!(refusals.is_empty(), "{atoms:?}: {}", refusals.describe());
        assert_eq!(
            builds(&resolved),
            [
                "dev-qt/qtbase-6 build 2",
                "dev-qt/qtdeclarative-6 build 1",
                "kde/framework-6 build 1",
            ],
            "{atoms:?}",
        );
    }
}

#[test]
fn a_refusal_no_choice_avoids_names_the_build_the_ranking_took() {
    // A module built for two perls, neither of them the root's. The older build
    // meets the same refusal, so it is not one to try, and what is reported is
    // the newer.
    let index = publishing(&[
        ("dev-lang/perl-5.40", 1, "", ""),
        ("dev-lang/perl-5.42", 1, "", ""),
        ("dev-perl/Heap-1", 1, "", "=dev-lang/perl-5.40"),
        ("dev-perl/Heap-1", 2, "", "=dev-lang/perl-5.42"),
    ]);
    let held = root_with(&[("dev-lang/perl-5.44", "")]);
    let (resolved, refusals) = run_over(&index, &held, &["dev-perl/Heap"]);
    assert_eq!(refusals.occupied.len(), 1, "{}", refusals.describe());
    assert_eq!(refusals.occupied[0].atom, "=dev-lang/perl-5.42");
    assert_eq!(builds(&resolved), ["dev-perl/Heap-1 build 2"]);
}

#[test]
fn a_pass_the_bounds_would_cut_short_leaves_the_one_before_it_standing() {
    // One pass states more than half the atoms a resolution may, so the pass
    // that would settle the collision cannot finish. The collision is what is
    // reported, not a bound a single pass is well within.
    let per_class = (index::MAX_CLASS_BYTES - 16) / "b/z ".len();
    let class = "b/z ".repeat(per_class);
    let links = MAX_DEPENDENCIES / per_class * 2 / 3;
    let names: Vec<String> = (0..links).map(|at| format!("c/p{at}-1")).collect();
    let mut stanzas: Vec<Stanza<'_>> = names
        .iter()
        .map(|cpv| (cpv.as_str(), 1, "", class.trim_end()))
        .collect();
    stanzas.push(("a/lib-1", 1, "one", ""));
    stanzas.push(("a/lib-1", 2, "", ""));
    let index = publishing(&stanzas);
    let held = root(&["b/z-1"]);
    let mut wanted = vec!["a/lib".to_string(), "a/lib[one]".to_string()];
    let (resolved, refusals) = {
        let atoms: Vec<&str> = wanted.iter().map(String::as_str).collect();
        run_over(&index, &held, &atoms)
    };
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(builds(&resolved), ["a/lib-1 build 1"]);

    wanted.extend((0..links).map(|at| format!("c/p{at}")));
    let atoms: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let (_, refusals) = run_over(&index, &held, &atoms);
    assert_eq!(refusals.exceeded, None, "{}", refusals.describe());
    assert_eq!(refusals.occupied.len(), 1, "{}", refusals.describe());
    assert_eq!(refusals.occupied[0].atom, "a/lib[one]");
}

#[test]
fn a_resolution_that_learns_one_atom_a_pass_ends() {
    // A group teaches one atom a pass, so a group of many alternatives none of
    // which can be answered is a pass for each. Every alternative is learned
    // once, and the passes then end with the refusal the first of them met.
    const ALTERNATIVES: usize = 200;
    let flags: Vec<String> = (0..ALTERNATIVES).map(|at| format!("f{at}")).collect();
    let group = flags
        .iter()
        .map(|flag| format!("a/lib[{flag}]"))
        .collect::<Vec<_>>()
        .join(" ");
    let group = format!("|| ( {group} )");
    let mut stanzas: Vec<Stanza<'_>> = flags
        .iter()
        .map(|flag| ("a/lib-1", 1, flag.as_str(), ""))
        .collect();
    for (stanza, build) in stanzas.iter_mut().zip(1..) {
        stanza.1 = build;
    }
    stanzas.push(("a/lib-1", ALTERNATIVES as u64 + 1, "base", ""));
    stanzas.push(("a/user-1", 1, "", &group));
    let index = publishing(&stanzas);
    let empty = Installed::default();
    let wanted: Vec<Atom> = ["a/lib[base]", "a/user"]
        .iter()
        .map(|text| atom::parse(text).expect("a fixture atom"))
        .collect();
    let run = settle(&index, &empty, &wanted, &[]);
    assert_eq!(run.refusals.exceeded, None);
    assert_eq!(run.refusals.count(), 1, "{}", run.refusals.describe());
}

#[test]
fn a_finished_pass_is_not_refused_for_what_learning_from_it_spends() {
    // The pass finishes on its last comparison, and learning from what it
    // refused needs more. It learns nothing and reports the refusal it met.
    let index = publishing(&[
        ("a/tool-1", 1, "nls", ""),
        ("a/tool-1", 2, "", "a/unpublished"),
    ]);
    let empty = Installed::default();
    let wanted = [atom::parse("a/tool").expect("a fixture atom")];
    let over = |compared| {
        let choice = Choice::new(&empty, &[]);
        pass(&index, &empty, &wanted, choice, compared, 0)
    };
    let mut free = over(Comparisons::bounded());
    assert_eq!(free.learn().len(), 1);
    let made = over(Comparisons::bounded()).compared.made;
    let mut spent = over(Comparisons::up_to(made, MAX_COMPARED_BYTES));
    assert_eq!(spent.refusals.exceeded, None);
    assert!(spent.learn().is_empty());
    assert_eq!(spent.refusals.exceeded, None);
    assert_eq!(spent.refusals.unsatisfied.len(), 1);
}
