//! A plan replayed over a root: which of its builds the root already holds, and
//! what the rest are held to there.

use super::*;

/// A package a plan names, as its metadata files describe it.
fn arriving(cpv: &str, build_id: u64, files: &[(&str, &str)]) -> Arriving {
    let (category, package, version) = version::split_cpv(cpv).expect("a fixture CPV");
    let files: HashMap<&str, &[u8]> = files
        .iter()
        .map(|(name, text)| (*name, text.as_bytes()))
        .collect();
    let (package, requires) =
        InstalledPackage::from_metadata(&format!("{category}/{package}"), version, |name| {
            files.get(name).copied()
        })
        .expect("fixture metadata");
    Arriving {
        package,
        build_id,
        requires,
    }
}

#[test]
fn a_replayed_plan_skips_only_the_builds_the_root_holds() {
    let plan = Plan::project("amd64", "x86-64", None, archive().records());
    let build = |name: &str, version: &str, build_id: u64| {
        plan.packages
            .iter()
            .find(|planned| {
                planned.name == name && planned.version == version && planned.build_id == build_id
            })
            .expect("the fixture plan names the build")
    };
    let (zlib, git) = (
        build("sys-libs/zlib", "1.3.2", 1),
        build("dev-vcs/git", "2.54.0", 8),
    );
    let held = |planned: &PlannedPackage, slot: &str, use_flags: &str| {
        (
            planned.name.clone(),
            planned.version.clone(),
            slot.to_string(),
            use_flags.to_string(),
        )
    };
    let named = |planned: &PlannedPackage| {
        format!(
            "{}-{} build {}",
            planned.name, planned.version, planned.build_id
        )
    };
    let skipped = |root: &Installed| -> Vec<String> {
        let missing = missing(root, &plan.packages);
        plan.packages
            .iter()
            .filter(|planned| !missing.contains(planned))
            .map(named)
            .collect()
    };
    // The root holds zlib 1.3.2 and one build of git 2.54.0 exactly as the
    // plan names them, the flags spelled in another order: those two are
    // skipped, and git's other build, with other flags, is not.
    let reordered: String = git.use_flags.split(' ').rev().collect::<Vec<_>>().join(" ");
    let root = Installed::of(vec![
        held(zlib, &zlib.slot, &zlib.use_flags),
        held(git, &git.slot, &reordered),
    ]);
    assert_eq!(skipped(&root), [named(git), named(zlib)]);
    // The version alone is not the build: another sub-slot, other flags,
    // or another container recorded, and nothing is skipped.
    let elsewhere = format!("{}/elsewhere", slot_of(&zlib.slot));
    for root in [
        Installed::of(vec![held(zlib, &elsewhere, &zlib.use_flags)]),
        Installed::of(vec![held(zlib, &zlib.slot, "minizip static-libs")]),
        Installed::of(vec![held(zlib, &zlib.slot, &zlib.use_flags)])
            .merged_from("sys-libs/zlib", "00000000000000000000000000000000"),
    ] {
        assert!(skipped(&root).is_empty());
    }
    // The container the plan names, recorded, is the build.
    let root = Installed::of(vec![held(zlib, &zlib.slot, &zlib.use_flags)])
        .merged_from("sys-libs/zlib", &zlib.md5);
    assert_eq!(skipped(&root), [named(zlib)]);
}

#[test]
fn a_replayed_plan_is_held_to_the_slots_and_blockers_of_the_root_it_lands_in() {
    // A plan resolved against one stage3 and replayed over a newer one: the
    // root holds zlib 1.3.3 in the slot the plan's 1.3.2 would take.
    let root = root(&["sys-libs/zlib-1.3.3", "sys-apps/openrc-0.62"])
        .blocking("sys-apps/openrc", &["!app-editors/vim"]);
    let refusals = admit(
        &root,
        vec![
            arriving("sys-libs/zlib-1.3.2", 1, &[("SLOT", "0/1\n")]),
            arriving(
                "app-misc/tool-1.0",
                2,
                &[
                    ("SLOT", "0\n"),
                    ("RDEPEND", "!sys-apps/openrc >=sys-libs/zlib-1.3\n"),
                ],
            ),
            arriving("app-editors/vim-9.1", 3, &[("SLOT", "0\n")]),
            arriving("app-misc/tool-1.1", 4, &[("SLOT", "0\n")]),
            // A second slot of a package is a second package.
            arriving("app-misc/tool-2.0", 5, &[("SLOT", "2\n")]),
        ],
    );
    assert_eq!(refusals.occupied.len(), 2, "{}", refusals.describe());
    let zlib = &refusals.occupied[0];
    assert_eq!(zlib.held, "sys-libs/zlib-1.3.3");
    assert!(zlib.installed);
    assert_eq!(zlib.second, "sys-libs/zlib-1.3.2 build 1");
    assert_eq!(zlib.atom, "=sys-libs/zlib-1.3.2");
    assert_eq!(&*zlib.required_by, "the plan");
    // An earlier entry of the plan holds a slot as the root does.
    let tool = &refusals.occupied[1];
    assert_eq!(tool.held, "app-misc/tool-1.0 build 2");
    assert!(!tool.installed);

    let mut conflicts: Vec<(String, String, bool)> = refusals
        .conflicts
        .iter()
        .map(|conflict| {
            (
                conflict.stated_by.to_string(),
                conflict.blocks.clone(),
                conflict.stated_in_root,
            )
        })
        .collect();
    conflicts.sort();
    assert_eq!(
        conflicts,
        [
            (
                "app-misc/tool-1.0".to_string(),
                "sys-apps/openrc-0.62".to_string(),
                false,
            ),
            (
                "sys-apps/openrc-0.62".to_string(),
                "app-editors/vim-9.1".to_string(),
                true,
            ),
        ],
    );

    // Over a root that holds none of it, the same plan is admitted.
    let refusals = admit(
        &Installed::default(),
        vec![arriving("sys-libs/zlib-1.3.2", 1, &[("SLOT", "0/1\n")])],
    );
    assert!(refusals.is_empty(), "{}", refusals.describe());
}

#[test]
fn a_replayed_plan_is_held_to_what_its_builds_require_of_the_root() {
    // A plan resolved against a stage3 that shipped `dev-libs/foo`,
    // replayed over one that does not. A resolution would have refused
    // the tool for the missing dependency, so the replay does too, naming
    // it, and only it: zlib is in the newer root, `a/y` answers the group
    // by being in the plan itself, and the post-merge dependency is the
    // plan's own first entry, whatever order the two merge in.
    let root = root(&["sys-libs/zlib-1.3.3"]);
    let plan = || {
        vec![
            arriving("app-misc/later-1.0", 1, &[("SLOT", "0\n")]),
            arriving(
                "app-misc/tool-1.0",
                2,
                &[
                    ("SLOT", "0\n"),
                    (
                        "RDEPEND",
                        ">=sys-libs/zlib-1.3 dev-libs/foo || ( a/x a/y ) !a/z\n",
                    ),
                    ("PDEPEND", "app-misc/later\n"),
                ],
            ),
            arriving("a/y-1", 3, &[("SLOT", "0\n")]),
        ]
    };
    let refusals = admit(&root, plan());
    assert_eq!(refusals.unsatisfied.len(), 1, "{}", refusals.describe());
    let missing = &refusals.unsatisfied[0];
    assert_eq!(missing.atom, "dev-libs/foo");
    assert_eq!(&*missing.required_by, "app-misc/tool-1.0");
    assert!(
            refusals
                .describe()
                .contains("app-misc/tool-1.0 requires dev-libs/foo, and no build in the root or in the plan answers it"),
            "{}",
            refusals.describe(),
        );
    assert!(refusals.conflicts.is_empty() && refusals.occupied.is_empty());

    // The root that still has it admits the same plan, and so does a plan
    // that brings it along.
    let older = Installed::of(
        [("sys-libs/zlib", "1.3.3"), ("dev-libs/foo", "2")]
            .map(|(name, version)| {
                (
                    name.to_string(),
                    version.to_string(),
                    "0".to_string(),
                    String::new(),
                )
            })
            .to_vec(),
    );
    let refusals = admit(&older, plan());
    assert!(refusals.is_empty(), "{}", refusals.describe());
    let mut bringing = plan();
    bringing.push(arriving("dev-libs/foo-2", 4, &[("SLOT", "0\n")]));
    let refusals = admit(&root, bringing);
    assert!(refusals.is_empty(), "{}", refusals.describe());

    // A group none of whose alternatives is there is refused as written.
    let mut without = plan();
    without.pop();
    without.push(arriving("dev-libs/foo-2", 4, &[("SLOT", "0\n")]));
    let refusals = admit(&root, without);
    assert_eq!(refusals.unsatisfied.len(), 1, "{}", refusals.describe());
    assert_eq!(refusals.unsatisfied[0].atom, "a/x or a/y");
}

#[test]
fn a_replayed_plan_holds_a_blocker_in_a_group_as_a_resolution_does() {
    let consumer = || {
        arriving(
            "app-test/consumer-1",
            1,
            &[
                ("SLOT", "0\n"),
                ("RDEPEND", "|| ( !app-test/blocked app-test/fallback )\n"),
            ],
        )
    };
    // The blocked package in the root unmatches the blocker, and nothing
    // answers the fallback.
    let refusals = admit(&root(&["app-test/blocked-1"]), vec![consumer()]);
    assert_eq!(refusals.unsatisfied.len(), 1, "{}", refusals.describe());
    assert_eq!(
        refusals.unsatisfied[0].atom,
        "!app-test/blocked or app-test/fallback"
    );
    // The plan bringing the fallback, or a root without the blocked
    // package, matches the group.
    let refusals = admit(
        &root(&["app-test/blocked-1"]),
        vec![
            consumer(),
            arriving("app-test/fallback-1", 2, &[("SLOT", "0\n")]),
        ],
    );
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert!(admit(&root(&[]), vec![consumer()]).is_empty());

    // A group a package in the root states binds the plan as it binds a
    // resolution.
    let installed = root(&["sys-apps/openrc-0.62"]).guarding(
        "sys-apps/openrc",
        "|| ( !app-test/blocked app-test/fallback )",
    );
    let refusals = admit(
        &installed,
        vec![arriving("app-test/blocked-1", 1, &[("SLOT", "0\n")])],
    );
    assert_eq!(refusals.conflicts.len(), 1, "{}", refusals.describe());
    assert!(refusals.conflicts[0].stated_in_root);

    // A weak block on the arriving build's own version does not count.
    let refusals = admit(
        &root(&[]),
        vec![arriving(
            "app-test/self-block-1",
            1,
            &[("SLOT", "1\n"), ("RDEPEND", "!app-test/self-block\n")],
        )],
    );
    assert!(refusals.is_empty(), "{}", refusals.describe());
}

#[test]
fn a_replayed_plan_held_to_a_root_past_the_comparisons_is_refused_where_it_stands() {
    // The root's database decides how many packages it holds under one
    // name: here four thousand slots of one, none of them the slot a
    // plan's build asks for over a thousand times. Each atom costs every
    // slot, past the bound a resolution is held to.
    const SLOTS: usize = 4_096;
    const ATOMS: usize = MAX_COMPARISONS / SLOTS + 64;
    let root = Installed::of(
        (0..SLOTS)
            .map(|slot| {
                (
                    "a/b".to_string(),
                    "1".to_string(),
                    format!("s{slot}"),
                    String::new(),
                )
            })
            .collect(),
    );
    let rdepend = vec!["a/b:none"; ATOMS].join(" ");
    let plan = vec![arriving(
        "x/y-1",
        1,
        &[("SLOT", "0\n"), ("RDEPEND", rdepend.as_str())],
    )];
    let refusals = admit(&root, plan);
    assert_eq!(refusals.exceeded, Some(Bound::Comparisons));
    // The dependency the bound was reached in is neither answered nor
    // refused, so what is recorded is what was settled before it.
    assert!(
        refusals.unsatisfied.len() < ATOMS,
        "{}",
        refusals.unsatisfied.len()
    );
    assert!(
        refusals.describe().contains("the index or the root"),
        "{}",
        refusals.describe(),
    );
}
