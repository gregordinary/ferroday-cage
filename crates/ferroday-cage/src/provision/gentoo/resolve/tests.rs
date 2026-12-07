use super::refusal::Conflict;
use super::*;
use crate::provision::gentoo::plan::{Plan, PlannedPackage};
use crate::provision::gentoo::{atom, index};

/// The fixture archive every test below resolves against.
///
/// It holds the shapes the design's measurement separates: a package the
/// root already has, a version published as two builds differing in USE, an
/// any-of group, a blocker, and one of each unsatisfiable kind.
const ARCHIVE: &str = "\
TIMESTAMP: 1787145736

BUILD_ID: 5
BUILD_TIME: 100
CPV: dev-vcs/git-2.54.0
IUSE: +curl keyring
MD5: 6a539af72c5577fdce267834d3dfd2f1
PATH: dev-vcs/git/git-2.54.0-5.gpkg.tar
RDEPEND: >=sys-libs/zlib-1.3 || ( app-crypt/gnupg app-crypt/pinentry )
SIZE: 10
USE: amd64 curl

BUILD_ID: 8
BUILD_TIME: 200
CPV: dev-vcs/git-2.54.0
IUSE: +curl keyring
MD5: dadac993dfc5d6e6c0fbefbbb4093e0e
PATH: dev-vcs/git/git-2.54.0-8.gpkg.tar
RDEPEND: >=sys-libs/zlib-1.3 app-crypt/libsecret || ( app-crypt/gnupg app-crypt/pinentry )
SIZE: 10
USE: amd64 curl keyring

BUILD_ID: 1
BUILD_TIME: 50
CPV: sys-libs/zlib-1.3.1
MD5: 3a61f698748c7323c87081584f383b3c
PATH: sys-libs/zlib/zlib-1.3.1-1.gpkg.tar
SIZE: 10
SLOT: 0/1
USE: amd64

BUILD_ID: 1
BUILD_TIME: 60
CPV: sys-libs/zlib-1.3.2
MD5: b3ae71ef373f5aa4405e637a2d263f51
PATH: sys-libs/zlib/zlib-1.3.2-1.gpkg.tar
SIZE: 10
SLOT: 0/1
USE: amd64

BUILD_ID: 1
BUILD_TIME: 70
CPV: app-crypt/libsecret-0.21.7
MD5: 49c242775827cc9cdb5e308933d97d18
PATH: app-crypt/libsecret/libsecret-0.21.7-1.gpkg.tar
RDEPEND: dev-libs/glib:2
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 80
CPV: dev-libs/glib-2.86.0
MD5: 1fea75aab3015c66c56ca3efe50f0b9b
PATH: dev-libs/glib/glib-2.86.0-1.gpkg.tar
SIZE: 10
SLOT: 2
USE: amd64

BUILD_ID: 1
BUILD_TIME: 90
CPV: app-crypt/gnupg-2.4.9
MD5: ed8f7e7c5c4aa5dda85165f0dca871fd
PATH: app-crypt/gnupg/gnupg-2.4.9-1.gpkg.tar
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 95
CPV: www-client/firefox-145.0
MD5: 66dcb7730c8bcf40774639146d39fbf6
PATH: www-client/firefox/firefox-145.0-1.gpkg.tar
RDEPEND: !sys-apps/sysvinit
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 96
CPV: app-editors/vim-9.1
IUSE: +python
MD5: d742bb6b8540666df485536830c8fe25
PATH: app-editors/vim/vim-9.1-1.gpkg.tar
SIZE: 10
SLOT: 0
USE: amd64 python

BUILD_ID: 1
BUILD_TIME: 97
CPV: dev-lang/ruby-3.4.9
MD5: 3a61f698748c7323c87081584f383b3d
PATH: dev-lang/ruby/ruby-3.4.9-1.gpkg.tar
SIZE: 10
SLOT: 3.4
USE: amd64

BUILD_ID: 1
BUILD_TIME: 98
CPV: dev-lang/python-3.11.14
MD5: 4a61f698748c7323c87081584f383b3d
PATH: dev-lang/python/python-3.11.14-1.gpkg.tar
SIZE: 10
SLOT: 3.11
USE: amd64

BUILD_ID: 1
BUILD_TIME: 99
CPV: dev-lang/python-3.12.12
MD5: 5a61f698748c7323c87081584f383b3d
PATH: dev-lang/python/python-3.12.12-1.gpkg.tar
SIZE: 10
SLOT: 3.12
USE: amd64

BUILD_ID: 1
BUILD_TIME: 101
CPV: dev-python/two-slot-1.0
MD5: 6a61f698748c7323c87081584f383b3d
PATH: dev-python/two-slot/two-slot-1.0-1.gpkg.tar
RDEPEND: dev-lang/python:3.11 dev-lang/python:3.12
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 110
CPV: app-test/consumer-1
MD5: 000000000000000000000000b10c0000
PATH: app-test/consumer/consumer-1-1.gpkg.tar
RDEPEND: || ( !app-test/blocked app-test/fallback )
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 111
CPV: app-test/fallback-1
MD5: 000000000000000000000000b10c0001
PATH: app-test/fallback/fallback-1-1.gpkg.tar
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 112
CPV: app-test/blocked-1
MD5: 000000000000000000000000b10c0002
PATH: app-test/blocked/blocked-1-1.gpkg.tar
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 113
CPV: app-test/mixed-1
MD5: 000000000000000000000000b10c0003
PATH: app-test/mixed/mixed-1-1.gpkg.tar
RDEPEND: || ( ( !app-test/blocked app-test/extra ) app-test/fallback )
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 114
CPV: app-test/extra-1
MD5: 000000000000000000000000b10c0004
PATH: app-test/extra/extra-1-1.gpkg.tar
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 115
CPV: app-test/chooser-1
MD5: 000000000000000000000000b10c0005
PATH: app-test/chooser/chooser-1-1.gpkg.tar
RDEPEND: || ( ( !app-test/absent app-test/blocked ) app-test/other )
SIZE: 10
USE: amd64

BUILD_ID: 1
BUILD_TIME: 116
CPV: app-test/self-block-1
MD5: 000000000000000000000000b10c0006
PATH: app-test/self-block/self-block-1-1.gpkg.tar
RDEPEND: !app-test/self-block
SIZE: 10
SLOT: 1
USE: amd64

BUILD_ID: 1
BUILD_TIME: 117
CPV: app-test/strong-self-1
MD5: 000000000000000000000000b10c0007
PATH: app-test/strong-self/strong-self-1-1.gpkg.tar
RDEPEND: !!app-test/strong-self
SIZE: 10
USE: amd64
";

/// The fixture index.
fn archive() -> Index {
    Index::parse(ARCHIVE)
}

/// A root holding `entries`, each `category/name-version` in slot `0`.
fn root(entries: &[&str]) -> Installed {
    Installed::of(
        entries
            .iter()
            .map(|cpv| {
                let (category, package, version) = version::split_cpv(cpv).expect("a fixture CPV");
                (
                    format!("{category}/{package}"),
                    version.to_string(),
                    "0".to_string(),
                    String::new(),
                )
            })
            .collect(),
    )
}

/// Resolves `atoms` against the fixture archive and `installed`.
#[track_caller]
fn run(installed: &Installed, atoms: &[&str], prefer: &[&str]) -> (Resolved, Refusals) {
    let parsed: Vec<Atom> = atoms
        .iter()
        .map(|text| atom::parse(text).expect("a fixture atom"))
        .collect();
    let prefer: Vec<Preference> = prefer
        .iter()
        .map(|text| Preference::parse(text).expect("a fixture preference"))
        .collect();
    resolve(&archive(), installed, &parsed, &prefer)
}

/// The `CPV`s a resolution chose, in install order.
fn installing(resolved: &Resolved) -> Vec<String> {
    resolved.packages.iter().map(Record::cpv).collect()
}

/// The `CPV`s a resolution chose, in name order, for a test that asserts
/// what was chosen and not the order it merges in.
fn chosen(resolved: &Resolved) -> Vec<String> {
    let mut chosen = installing(resolved);
    chosen.sort();
    chosen
}

#[test]
fn an_atom_the_root_already_answers_pulls_nothing() {
    // The whole reason resolution starts from the root: the median closure
    // over the real archive is five packages because everything else is
    // already there.
    let installed = root(&["dev-vcs/git-2.54.0", "sys-libs/zlib-1.3.2"]);
    let (resolved, refusals) = run(&installed, &["dev-vcs/git"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert!(installing(&resolved).is_empty());
}

#[test]
fn a_dependency_the_binhost_does_not_publish_is_answered_by_the_root() {
    // The measured case: the stage3 ships app-crypt/pinentry and the
    // binhost publishes it in no version. A resolver reading only the index
    // would refuse an install the root already satisfies.
    let installed = root(&["app-crypt/pinentry-1.3.2"]);
    let (resolved, refusals) = run(&installed, &["dev-vcs/git"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    // gnupg is not pulled in: the any-of group's other alternative is
    // already satisfied by the root.
    assert_eq!(
        installing(&resolved),
        ["sys-libs/zlib-1.3.2", "dev-vcs/git-2.54.0"],
    );
}

#[test]
fn the_default_rule_takes_the_highest_version_and_then_the_fewest_flags() {
    // Two builds of one version differing in `keyring`: the one without it
    // pulls nothing extra, the one with it pulls libsecret and glib. The
    // measured rule takes the first, and it is what decides whether a
    // resolution stays small.
    let (resolved, refusals) = run(&root(&[]), &["dev-vcs/git"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    let installing = installing(&resolved);
    assert!(installing.contains(&"dev-vcs/git-2.54.0".to_string()));
    assert!(
        !installing
            .iter()
            .any(|cpv| cpv.starts_with("app-crypt/libsecret"))
    );
    // The highest version of a dependency, not the first one published.
    assert!(installing.contains(&"sys-libs/zlib-1.3.2".to_string()));
}

#[test]
fn a_preference_reorders_the_candidates_and_a_constraint_removes_them() {
    // The distinction the API is built around. Both reach the keyring
    // build; only the constraint can fail.
    let preferred = run(&root(&[]), &["dev-vcs/git"], &["keyring"]).0;
    assert!(
        installing(&preferred)
            .iter()
            .any(|cpv| cpv.starts_with("app-crypt/libsecret")),
        "a preference reaches the build the default rule would not choose",
    );
    let constrained = run(&root(&[]), &["dev-vcs/git[keyring]"], &[]).0;
    assert!(
        installing(&constrained)
            .iter()
            .any(|cpv| cpv.starts_with("app-crypt/libsecret")),
    );
    // A constraint no build can meet is unsatisfiable, and says so.
    let refusals = run(&root(&[]), &["dev-vcs/git[bindist]"], &[]).1;
    assert_eq!(refusals.unsatisfied.len(), 1);
    assert!(
        refusals.describe().contains("USE flags"),
        "{}",
        refusals.describe(),
    );
}

#[test]
fn a_preference_never_makes_an_atom_unsatisfiable() {
    // The guarantee stated as a property rather than as a case, and the one
    // test that would catch a preference quietly becoming a filter. Every
    // preference drawn from the flags the fixture archive carries resolves
    // the same atoms as no preference at all.
    let atoms = ["dev-vcs/git", "app-editors/vim", "www-client/firefox"];
    let installed = root(&["sys-apps/sysvinit-3.15"]);
    let baseline = run(&installed, &atoms, &[]).1;
    for flag in ["curl", "keyring", "python", "amd64", "bindist"] {
        for preference in [flag.to_string(), format!("-{flag}")] {
            let refusals = run(&installed, &atoms, &[&preference]).1;
            assert_eq!(
                refusals.unsatisfied.len(),
                baseline.unsatisfied.len(),
                "the preference {preference:?} changed what could be satisfied",
            );
        }
    }
}

#[test]
fn an_any_of_group_takes_its_first_viable_alternative() {
    let (resolved, refusals) = run(&root(&[]), &["dev-vcs/git"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    // gnupg is the first alternative and the archive publishes it;
    // pinentry it does not publish at all.
    assert!(installing(&resolved).contains(&"app-crypt/gnupg-2.4.9".to_string()));
}

#[test]
fn a_blocker_that_matches_is_a_conflict_naming_both_sides() {
    // The measured shape: a desktop package blocking the init system an
    // openrc stage3 ships. Portage refuses the same request for the same
    // reason.
    let installed = root(&["sys-apps/sysvinit-3.15"]);
    let (_, refusals) = run(&installed, &["www-client/firefox"], &[]);
    assert_eq!(refusals.conflicts.len(), 1);
    let conflict = &refusals.conflicts[0];
    assert_eq!(&*conflict.stated_by, "www-client/firefox-145.0");
    assert_eq!(conflict.blocks, "sys-apps/sysvinit-3.15");
    assert!(conflict.installed);
    assert!(
        refusals.describe().contains("removed from the root first"),
        "{}",
        refusals.describe(),
    );
    // With nothing to block, the same request resolves.
    assert!(run(&root(&[]), &["www-client/firefox"], &[]).1.is_empty());
}

#[test]
fn a_blocker_the_root_states_against_a_chosen_build_is_a_conflict() {
    // The other direction: a package already in the root refuses what the
    // resolution would install beside it. Portage refuses the merge, so a
    // resolution that held only its own choices' blockers would install
    // what the root forbids.
    let installed = root(&["sys-apps/openrc-0.62"])
        .blocking("sys-apps/openrc", &["!app-editors/vim", "!<dev-vcs/git-2"]);
    let (_, refusals) = run(&installed, &["app-editors/vim"], &[]);
    assert_eq!(refusals.conflicts.len(), 1, "{}", refusals.describe());
    let conflict = &refusals.conflicts[0];
    assert_eq!(&*conflict.atom, "!app-editors/vim");
    assert_eq!(&*conflict.stated_by, "sys-apps/openrc-0.62");
    assert!(conflict.stated_in_root, "the root states it");
    assert_eq!(conflict.blocks, "app-editors/vim-9.1");
    assert!(!conflict.installed, "what it blocks would be installed");
    assert!(
        refusals
            .describe()
            .contains("sys-apps/openrc-0.62, which the root has, blocks app-editors/vim-9.1"),
        "{}",
        refusals.describe(),
    );

    // A blocker the chosen build does not match is no conflict: git 2.54 is
    // not below 2.
    let (resolved, refusals) = run(&installed, &["dev-vcs/git"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert!(
        resolved
            .packages
            .iter()
            .any(|record| record.name() == "dev-vcs/git")
    );
}

#[test]
fn a_blocker_in_an_any_of_group_is_matched_where_what_it_names_is_not_there() {
    // `|| ( !app-test/blocked app-test/fallback )`: with the blocked
    // package in the root the first alternative is not matched, so the
    // group needs the second.
    let (resolved, refusals) = run(&root(&["app-test/blocked-1"]), &["app-test/consumer"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(
        chosen(&resolved),
        ["app-test/consumer-1", "app-test/fallback-1"]
    );
    // And the group orders its build after the alternative that answers
    // it, as a plain atom does, though the name order would put it first.
    assert_eq!(
        installing(&resolved),
        ["app-test/fallback-1", "app-test/consumer-1"]
    );
    // As it does where a build chosen for something else already answers
    // the alternative.
    let (resolved, refusals) = run(
        &root(&["app-test/blocked-1"]),
        &["app-test/fallback", "app-test/consumer"],
        &[],
    );
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(
        installing(&resolved),
        ["app-test/fallback-1", "app-test/consumer-1"]
    );
    // Without it, the blocker alone matches the group.
    let (resolved, refusals) = run(&root(&[]), &["app-test/consumer"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(chosen(&resolved), ["app-test/consumer-1"]);

    // An alternative mixing a blocker and a requirement takes both or
    // neither: `( !app-test/blocked app-test/extra )`.
    let (resolved, refusals) = run(&root(&[]), &["app-test/mixed"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(chosen(&resolved), ["app-test/extra-1", "app-test/mixed-1"]);
    let (resolved, refusals) = run(&root(&["app-test/blocked-1"]), &["app-test/mixed"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(
        chosen(&resolved),
        ["app-test/fallback-1", "app-test/mixed-1"]
    );
}

#[test]
fn a_group_a_blocker_settles_is_judged_against_the_finished_set() {
    // The blocked package is chosen after the group is met, by the
    // caller's own list. The group waits for the rest of the queue, so it
    // sees the blocked package and takes its fallback.
    let (resolved, refusals) = run(&root(&[]), &["app-test/consumer", "app-test/blocked"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    let installing = installing(&resolved);
    for cpv in [
        "app-test/consumer-1",
        "app-test/blocked-1",
        "app-test/fallback-1",
    ] {
        assert!(installing.contains(&cpv.to_string()), "{installing:?}");
    }

    // Another held-back group installs it after the first was matched by
    // its blocker. Nothing is revisited, so the first group is unmatched
    // in the finished set, and that is refused as a conflict naming the
    // build that unmatched it.
    let (_, refusals) = run(&root(&[]), &["app-test/consumer", "app-test/chooser"], &[]);
    assert_eq!(refusals.conflicts.len(), 1, "{}", refusals.describe());
    let conflict = &refusals.conflicts[0];
    assert_eq!(&*conflict.atom, "!app-test/blocked or app-test/fallback");
    assert_eq!(&*conflict.stated_by, "app-test/consumer-1");
    assert_eq!(conflict.blocks, "app-test/blocked-1");
    assert!(!conflict.installed && !conflict.stated_in_root);
    assert!(
        refusals.describe().contains(
            "app-test/consumer-1 blocks app-test/blocked-1 with !app-test/blocked or \
                 app-test/fallback, and app-test/blocked-1 would be installed by this same \
                 resolution"
        ),
        "{}",
        refusals.describe(),
    );
}

#[test]
fn a_weak_block_on_its_own_version_does_not_count_and_a_strong_one_does() {
    let (resolved, refusals) = run(&root(&[]), &["app-test/self-block"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(installing(&resolved), ["app-test/self-block-1"]);

    let (_, refusals) = run(&root(&[]), &["app-test/strong-self"], &[]);
    assert_eq!(refusals.conflicts.len(), 1, "{}", refusals.describe());
    assert_eq!(refusals.conflicts[0].blocks, "app-test/strong-self-1");

    // Another version of the package is still blocked, here one in the
    // root in a slot the chosen build does not take.
    let (_, refusals) = run(
        &root(&["app-test/self-block-0"]),
        &[">=app-test/self-block-1"],
        &[],
    );
    assert_eq!(refusals.conflicts.len(), 1, "{}", refusals.describe());
    assert_eq!(refusals.conflicts[0].blocks, "app-test/self-block-0");
    assert!(refusals.conflicts[0].installed);
}

#[test]
fn a_group_a_package_in_the_root_states_binds_what_the_resolution_installs() {
    let group = "|| ( !app-test/blocked app-test/fallback )";
    let installed = root(&["sys-apps/openrc-0.62"]).guarding("sys-apps/openrc", group);
    let (_, refusals) = run(&installed, &["app-test/blocked"], &[]);
    assert_eq!(refusals.conflicts.len(), 1, "{}", refusals.describe());
    let conflict = &refusals.conflicts[0];
    assert_eq!(&*conflict.atom, "!app-test/blocked or app-test/fallback");
    assert_eq!(&*conflict.stated_by, "sys-apps/openrc-0.62");
    assert!(conflict.stated_in_root);
    assert_eq!(conflict.blocks, "app-test/blocked-1");

    // Another alternative the root matches keeps the group matched.
    let installed =
        root(&["sys-apps/openrc-0.62", "app-test/fallback-1"]).guarding("sys-apps/openrc", group);
    assert!(run(&installed, &["app-test/blocked"], &[]).1.is_empty());

    // A group the root arrived with unmatched is not this install's doing.
    let installed =
        root(&["sys-apps/openrc-0.62", "app-test/blocked-0"]).guarding("sys-apps/openrc", group);
    let (_, refusals) = run(&installed, &["app-editors/vim"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
}

#[test]
fn each_unsatisfiable_kind_says_which_wall_it_hit() {
    let installed = root(&[]);
    for (atoms, expected) in [
        (["app-misc/jq"], "is published by this binhost at all"),
        ([">=dev-vcs/git-3.0"], "has a version the atom admits"),
        (["dev-lang/ruby:3.3"], "is in the slot the atom names"),
        (["dev-vcs/git[bindist]"], "carries the USE flags"),
    ] {
        let refusals = run(&installed, &atoms, &[]).1;
        assert_eq!(refusals.unsatisfied.len(), 1, "{}", atoms[0]);
        assert!(
            refusals.describe().contains(expected),
            "{}: {}",
            atoms[0],
            refusals.describe(),
        );
    }
}

#[test]
fn a_package_merges_after_what_it_needs_at_run_time() {
    let (resolved, refusals) = run(&root(&[]), &["dev-vcs/git[keyring]"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    let order = installing(&resolved);
    let position = |cpv: &str| {
        order
            .iter()
            .position(|held| held == cpv)
            .unwrap_or_else(|| panic!("{cpv} is installed"))
    };
    assert!(position("sys-libs/zlib-1.3.2") < position("dev-vcs/git-2.54.0"));
    assert!(position("dev-libs/glib-2.86.0") < position("app-crypt/libsecret-0.21.7"));
    assert!(position("app-crypt/libsecret-0.21.7") < position("dev-vcs/git-2.54.0"));
    assert!(resolved.cycles.is_empty());
}

#[test]
fn a_resolution_is_the_same_resolution_twice() {
    // Two builds can share everything the ranking looks at, and a choice
    // made by iteration order would not be reproducible; so would an
    // install order taken from a hash map's walk.
    let installed = root(&["app-crypt/pinentry-1.3.2"]);
    let first = installing(&run(&installed, &["dev-vcs/git", "app-editors/vim"], &[]).0);
    for _ in 0..8 {
        assert_eq!(
            installing(&run(&installed, &["dev-vcs/git", "app-editors/vim"], &[]).0),
            first,
        );
    }
}

#[test]
fn a_runtime_cycle_is_broken_by_a_stable_rule_and_reported() {
    // Gentoo's runtime graph has cycles and portage breaks them too. What
    // matters is that the break is the same one every time.
    let cyclic = "\
TIMESTAMP: 1

BUILD_ID: 1
CPV: dev-lang/perl-5.42
MD5: 1fea75aab3015c66c56ca3efe50f0b9b
PATH: dev-lang/perl/perl-5.42-1.gpkg.tar
RDEPEND: dev-perl/Module-Build
SIZE: 10
USE: amd64

BUILD_ID: 1
CPV: dev-perl/Module-Build-0.42
MD5: ed8f7e7c5c4aa5dda85165f0dca871fd
PATH: dev-perl/Module-Build/Module-Build-0.42-1.gpkg.tar
RDEPEND: dev-lang/perl
SIZE: 10
USE: amd64
";
    let index = Index::parse(cyclic);
    let wanted = [atom::parse("dev-lang/perl").expect("a fixture atom")];
    let installed = Installed::default();
    let (resolved, refusals) = resolve(&index, &installed, &wanted, &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(resolved.cycles.len(), 1);
    assert_eq!(
        resolved
            .packages
            .iter()
            .map(Record::cpv)
            .collect::<Vec<_>>(),
        ["dev-lang/perl-5.42", "dev-perl/Module-Build-0.42"],
    );
}

#[test]
fn two_versions_of_one_package_in_one_slot_are_refused() {
    // The state portage will not create and reports as a conflict when it
    // finds one. Two atoms constraining `sys-libs/zlib` from opposite
    // directions both select, and merging both would lay two images down
    // with the second overwriting the first's shared paths -- into a
    // `/var/db/pkg` that says the root holds two instances of one slot.
    let (resolved, refusals) = run(
        &root(&[]),
        &["<sys-libs/zlib-1.3.2", ">=sys-libs/zlib-1.3.2"],
        &[],
    );
    assert_eq!(refusals.occupied.len(), 1, "{}", refusals.describe());
    let taken = &refusals.occupied[0];
    assert_eq!(taken.name, "sys-libs/zlib");
    assert_eq!(taken.slot, "0");
    assert_eq!(taken.held, "sys-libs/zlib-1.3.1 build 1");
    assert_eq!(taken.second, "sys-libs/zlib-1.3.2 build 1");
    assert!(!taken.installed, "both are builds this resolution chose");
    assert!(
        refusals
            .describe()
            .contains("would occupy slot \"0\" of sys-libs/zlib"),
        "{}",
        refusals.describe(),
    );
    // The refusal is the outcome; what resolved before it is not installed.
    assert!(!refusals.is_empty());
    // The first of the two is still chosen, so the refusal names one pair
    // rather than reporting the same collision from both sides.
    assert_eq!(installing(&resolved), ["sys-libs/zlib-1.3.1"]);
}

#[test]
fn a_same_slot_upgrade_over_the_root_is_refused() {
    // A merge registers its database entry beside what the root already has
    // and unmerges nothing, so installing a second version into an occupied
    // slot leaves two entries with overlapping CONTENTS -- the state the
    // refusal above exists to stop, reached from the root rather than from
    // a second chosen build. The atom is one no installed version answers,
    // which is what makes the collision reachable at all.
    let (resolved, refusals) = run(
        &root(&["sys-libs/zlib-1.3.1"]),
        &[">=sys-libs/zlib-1.3.2"],
        &[],
    );
    assert_eq!(refusals.occupied.len(), 1, "{}", refusals.describe());
    let taken = &refusals.occupied[0];
    assert_eq!(taken.name, "sys-libs/zlib");
    assert_eq!(taken.slot, "0");
    // No build to name: the root records what is installed, not which build
    // of it was published.
    assert_eq!(taken.held, "sys-libs/zlib-1.3.1");
    assert_eq!(taken.second, "sys-libs/zlib-1.3.2 build 1");
    assert!(taken.installed, "the root holds the slot");
    assert!(
        refusals.describe().contains("already takes in the root"),
        "{}",
        refusals.describe(),
    );
    // Nothing is installed: the refusal is the outcome.
    assert!(
        installing(&resolved).is_empty(),
        "{:?}",
        installing(&resolved)
    );
}

#[test]
fn a_version_the_root_already_answers_is_no_collision() {
    // The guard fires only where the atom is genuinely unanswered. An atom
    // the root's own version satisfies is done two steps earlier, so a root
    // holding a package is not by itself a refusal to install alongside.
    let (resolved, refusals) = run(
        &root(&["sys-libs/zlib-1.3.2"]),
        &[">=sys-libs/zlib-1.3.1"],
        &[],
    );
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert!(
        installing(&resolved).is_empty(),
        "{:?}",
        installing(&resolved)
    );
}

#[test]
fn two_slots_of_one_package_both_resolve_and_both_carry_their_edge() {
    // The archive publishes `dev-lang/python` in `3.11` and `3.12` and
    // Gentoo installs them side by side, so a closure holding both is not a
    // conflict -- and the dependent must merge after each of them, which is
    // what an install order keyed by name alone would get wrong for
    // whichever slot lost.
    let (resolved, refusals) = run(&root(&[]), &["dev-python/two-slot"], &[]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    let order = installing(&resolved);
    let position = |cpv: &str| {
        order
            .iter()
            .position(|held| held == cpv)
            .unwrap_or_else(|| panic!("{cpv} is installed: {order:?}"))
    };
    assert!(position("dev-lang/python-3.11.14") < position("dev-python/two-slot-1.0"));
    assert!(position("dev-lang/python-3.12.12") < position("dev-python/two-slot-1.0"));
    assert!(resolved.cycles.is_empty());
}

#[test]
fn an_atom_the_root_holds_and_the_binhost_does_not_publish_names_the_version() {
    // The measured shape, one version further on: the stage3 ships
    // `app-crypt/pinentry` and the binhost publishes it in no version, so
    // an atom asking for more than the root has walls on both at once. The
    // absence alone is not actionable -- what a caller can act on is that
    // the root has it, and at what.
    let installed = root(&["app-crypt/pinentry-1.3.2"]);
    let refusals = run(&installed, &[">=app-crypt/pinentry-1.4"], &[]).1;
    assert_eq!(refusals.unsatisfied.len(), 1);
    let described = refusals.describe();
    assert!(
        described.contains("app-crypt/pinentry, which the root has at 1.3.2"),
        "{described}",
    );
    assert!(
        described.contains("is published by this binhost at all"),
        "{described}"
    );
}

/// An index publishing `a/p000001` to `a/p{count}`, each depending on the
/// next, and the last on `closing` where a cycle is wanted.
fn chain(count: usize, closing: Option<usize>) -> Index {
    let mut text = String::from("TIMESTAMP: 1\n\n");
    for at in 1..=count {
        let next = if at < count { Some(at + 1) } else { closing };
        let rdepend = next.map_or(String::new(), |next| format!("RDEPEND: a/p{next:06}\n"));
        text.push_str(&format!(
            "BUILD_ID: 1\nCPV: a/p{at:06}-1\nMD5: d41d8cd98f00b204e9800998ecf8427e\n\
                 PATH: a/p{at:06}/p{at:06}-1-1.gpkg.tar\n{rdepend}SIZE: 1\nUSE: amd64\n\n"
        ));
    }
    Index::parse(&text)
}

#[test]
fn a_slot_the_index_states_reaches_a_refusal_with_its_control_characters_escaped() {
    // Nothing signs the index, and a slot is held to a length rather than
    // to an alphabet, so the slot a collision names is the mirror's string.
    let slot = crate::failure::hostile::TEXT;
    let index = Index::parse(&format!(
        "TIMESTAMP: 1\n\n\
             BUILD_ID: 1\nCPV: a/b-1\nMD5: d41d8cd98f00b204e9800998ecf8427e\n\
             PATH: a/b/b-1-1.gpkg.tar\nSIZE: 1\nSLOT: {slot}\n\n\
             BUILD_ID: 1\nCPV: a/b-2\nMD5: d41d8cd98f00b204e9800998ecf8427e\n\
             PATH: a/b/b-2-1.gpkg.tar\nSIZE: 1\nSLOT: {slot}\n\n"
    ));
    assert_eq!(index.records().len(), 2, "both builds are kept");
    let (_, refusals) = run_over(&index, &Installed::default(), &["<a/b-2", ">=a/b-2"]);
    assert_eq!(refusals.occupied.len(), 1, "{}", refusals.describe());
    crate::failure::hostile::assert_escaped(&refusals.describe());
}

/// Resolves `atoms` against `index` over an empty root.
#[track_caller]
fn run_over(index: &Index, installed: &Installed, atoms: &[&str]) -> (Resolved, Refusals) {
    let parsed: Vec<Atom> = atoms
        .iter()
        .map(|text| atom::parse(text).expect("a fixture atom"))
        .collect();
    resolve(index, installed, &parsed, &[])
}

#[test]
fn a_long_chain_closed_by_a_two_member_loop_reports_the_loop_and_nothing_else() {
    // `a/p0001 -> ... -> a/pN`, with `a/pN` depending back on the package
    // before it. Only those two depend on each other. A sort that reported
    // everything still waiting whenever it was stuck reported every package
    // left, once per package, which over an unsigned index is memory
    // growing with the square of the closure.
    const COUNT: usize = 10_000;
    let (resolved, refusals) = run_over(
        &chain(COUNT, Some(COUNT - 1)),
        &Installed::default(),
        &["a/p000001"],
    );
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(
        resolved.cycles,
        [vec![
            format!("a/p{:06}-1", COUNT - 1),
            format!("a/p{COUNT:06}-1"),
        ]],
    );
    // Every package merges once, and after the package it needs, but for
    // the one edge the loop forced the order to break.
    let order = installing(&resolved);
    assert_eq!(order.len(), COUNT);
    let position: HashMap<&str, usize> = order
        .iter()
        .enumerate()
        .map(|(at, cpv)| (cpv.as_str(), at))
        .collect();
    for at in 1..COUNT {
        let dependent = format!("a/p{at:06}-1");
        let needed = format!("a/p{:06}-1", at + 1);
        if at + 1 == COUNT {
            // The loop's own edge is the one broken: the first of its two
            // members in name order goes first.
            assert!(position[dependent.as_str()] < position[needed.as_str()]);
        } else {
            assert!(
                position[needed.as_str()] < position[dependent.as_str()],
                "{dependent} merged before {needed}",
            );
        }
    }
}

#[test]
fn a_package_that_needs_a_cycle_merges_after_it_rather_than_being_broken_into_it() {
    // `a/p000001` needs the loop and is not part of it. It is first in
    // name order, so a rule that took the first package left whenever
    // nothing was ready would merge it ahead of what it needs.
    let (resolved, refusals) = run_over(&chain(3, Some(2)), &Installed::default(), &["a/p000001"]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(
        installing(&resolved),
        ["a/p000002-1", "a/p000001-1", "a/p000003-1"],
    );
    assert_eq!(resolved.cycles, [vec!["a/p000002-1", "a/p000003-1"]]);
}

#[test]
fn a_chain_deeper_than_any_stack_is_ordered_without_recursing_down_it() {
    // The components are found by a walk whose depth is the chain's
    // length. Recursing down it would overflow the stack, which aborts the
    // process, so the walk keeps a stack of its own.
    const COUNT: usize = 1_000_000;
    let needs: Vec<Vec<usize>> = (0..COUNT)
        .map(|at| {
            if at + 1 < COUNT {
                vec![at + 1]
            } else {
                vec![0]
            }
        })
        .collect();
    let component = components(&needs);
    assert!(component.iter().all(|&of| of == component[0]), "one cycle");
    let chain: Vec<Vec<usize>> = (0..COUNT)
        .map(|at| {
            if at + 1 < COUNT {
                vec![at + 1]
            } else {
                Vec::new()
            }
        })
        .collect();
    let component = components(&chain);
    // Completed from the far end of the chain back.
    assert_eq!(component[COUNT - 1], 0);
    assert_eq!(component[0], COUNT - 1);
}

#[test]
fn a_closure_past_the_bound_is_refused_where_it_stands() {
    let (resolved, refusals) = run_over(
        &chain(MAX_CLOSURE + 1, None),
        &Installed::default(),
        &["a/p000001"],
    );
    assert_eq!(refusals.exceeded, Some(Bound::Closure));
    assert!(!refusals.is_empty());
    assert!(
        refusals
            .describe()
            .contains(&format!("grew past {MAX_CLOSURE} builds")),
        "{}",
        refusals.describe(),
    );
    assert_eq!(resolved.packages.len(), MAX_CLOSURE);
    // One short of it resolves.
    let (_, refusals) = run_over(
        &chain(MAX_CLOSURE, None),
        &Installed::default(),
        &["a/p000001"],
    );
    assert!(refusals.is_empty(), "{}", refusals.describe());
}

/// An index publishing `builds` builds of `b/q`, one per slot, and a chain
/// of `links` packages from `a/p000001`, each depending on the next and on
/// whatever `depends(link)` names.
fn crowded(builds: usize, links: usize, depends: impl Fn(usize) -> String) -> Index {
    let mut text = String::from("TIMESTAMP: 1\n\n");
    for slot in 0..builds {
        text.push_str(&format!(
            "BUILD_ID: {slot}\nCPV: b/q-1\nMD5: d41d8cd98f00b204e9800998ecf8427e\n\
                 PATH: b/q/q-1-{slot}.gpkg.tar\nSIZE: 1\nSLOT: {slot}\n\n"
        ));
    }
    for link in 1..=links {
        let next = if link < links {
            format!("a/p{:06} ", link + 1)
        } else {
            String::new()
        };
        text.push_str(&format!(
            "BUILD_ID: 1\nCPV: a/p{link:06}-1\nMD5: d41d8cd98f00b204e9800998ecf8427e\n\
                 PATH: a/p{link:06}/p{link:06}-1-1.gpkg.tar\nRDEPEND: {next}{}\nSIZE: 1\n\n",
            depends(link),
        ));
    }
    Index::parse(&text)
}

#[test]
fn an_atom_is_held_against_the_index_once_however_often_it_is_asked() {
    // Every package of the chain asks for a version of `b/q` none of its
    // builds is. Asked afresh, each would cost every build of the name, once
    // to choose and once more to say why nothing was chosen; an atom's offer
    // depends only on the index and the preferences, so it is worked out
    // once and the refusals repeat it.
    const BUILDS: usize = 1_000;
    const LINKS: usize = 64;
    let index = crowded(BUILDS, LINKS, |_| ">=b/q-2".to_string());
    let wanted = [atom::parse("a/p000001").expect("a fixture atom")];
    let empty = Installed::default();
    let run = settle(&index, &empty, &wanted, &[]);
    assert_eq!(run.refusals.exceeded, None);
    assert_eq!(run.refusals.unsatisfied.len(), LINKS);
    assert!(
        run.refusals.unsatisfied[0]
            .reason
            .contains("has a version the atom admits"),
        "{}",
        run.refusals.describe(),
    );
    // The name's builds once, and each link's one build twice: held to the
    // link's atom, and ranked as the only build of its version.
    assert_eq!(run.compared.made, BUILDS + 2 * LINKS);
}

#[test]
fn a_resolution_past_its_comparisons_is_refused_where_it_stands() {
    // Distinct atoms on one name, each in a slot none of the name's builds
    // is in. Nothing is chosen for any of them, so the closure bounds none
    // of it, and every one costs every build of the name: 8,388,608
    // comparisons, were the resolution allowed to finish.
    const BUILDS: usize = 4_096;
    const LINKS: usize = 64;
    let index = crowded(BUILDS, LINKS, |link| {
        (0..32)
            .map(|at| format!("b/q:x{link}-{at}"))
            .collect::<Vec<_>>()
            .join(" ")
    });
    let wanted = [atom::parse("a/p000001").expect("a fixture atom")];
    let empty = Installed::default();
    let before = thread_ticks();
    let run = settle(&index, &empty, &wanted, &[]);
    let spent = thread_ticks() - before;
    assert!(spent < MATCHING_TICKS, "{spent} ticks");
    assert_eq!(run.refusals.exceeded, Some(Bound::Comparisons));
    assert!(
        run.refusals
            .describe()
            .contains(&format!("more than {MAX_COMPARISONS} candidate builds")),
        "{}",
        run.refusals.describe(),
    );
    // It stops at the comparison past the bound, which is charged and not
    // made, having refused only the atoms it finished.
    assert_eq!(run.compared.made, MAX_COMPARISONS + 1);
    assert!(run.refusals.unsatisfied.len() <= MAX_COMPARISONS / BUILDS);
}

#[test]
fn a_resolution_past_its_refusals_stops_where_it_stands() {
    // Two shapes an index can give a refusal count. Unmet atoms grow with
    // what the chosen builds state. Conflicts grow with the product of the
    // blockers stated and the builds chosen under the name they block: one
    // build stating `!b/q` a hundred times, over 256 slots of `b/q`, is
    // 25,600 of them from 1.3 KB of `RDEPEND`.
    const SLOTS: usize = 256;
    let unmet_per_class = (index::MAX_CLASS_BYTES - 16) / "b/u00000 ".len();
    let unmet_links = MAX_REFUSALS / unmet_per_class + 2;
    let shapes = [
        (
            "unmet",
            crowded(0, unmet_links, |link| {
                (0..unmet_per_class)
                    .map(|at| format!("b/u{:05}", link * unmet_per_class + at))
                    .collect::<Vec<_>>()
                    .join(" ")
            }),
        ),
        (
            "conflicting",
            crowded(SLOTS, 2, |link| match link {
                1 => (0..SLOTS)
                    .map(|slot| format!("b/q:{slot}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                _ => "!b/q ".repeat(100).trim_end().to_string(),
            }),
        ),
    ];
    let wanted = [atom::parse("a/p000001").expect("a fixture atom")];
    let empty = Installed::default();
    for (shape, index) in shapes {
        let run = settle(&index, &empty, &wanted, &[]);
        let refusals = &run.refusals;
        assert_eq!(refusals.exceeded, Some(Bound::Refusals), "{shape}");
        let recorded =
            refusals.unsatisfied.len() + refusals.conflicts.len() + refusals.occupied.len();
        assert_eq!(recorded, MAX_REFUSALS, "{shape}");
        assert!(
            refusals
                .describe()
                .contains(&format!("stopped after {MAX_REFUSALS} refusals")),
            "{shape}",
        );
        // Who asked is shared by every refusal of what one build states,
        // rather than copied into each.
        let askers: Vec<&Rc<str>> = refusals
            .unsatisfied
            .iter()
            .map(|unmet| &unmet.wanted_by)
            .chain(
                refusals
                    .conflicts
                    .iter()
                    .map(|conflict| &conflict.stated_by),
            )
            .collect();
        let first = askers.first().expect("a refusal");
        let shared = askers
            .iter()
            .filter(|asker| Rc::ptr_eq(asker, first))
            .count();
        assert!(shared > 1, "{shape}");
        assert!(
            askers
                .iter()
                .all(|asker| Rc::ptr_eq(asker, first) || **asker != **first),
            "{shape}: one asker copied",
        );
    }
}

/// The thread's own processor time, in clock ticks.
fn thread_ticks() -> u64 {
    ferroday_cage_testkit::process::thread_ticks(rustix::thread::gettid().as_raw_nonzero().get())
}

#[test]
fn a_comparison_an_index_makes_expensive_is_charged_what_it_reads() {
    // Two shapes that make each comparison read as much as a record and an
    // atom may state. In the first, every build of `b/q` carries flag lists
    // at their bound, and every link of the chain holds it to an atom of 64
    // USE dependencies none of the builds knows, each answered by its `(+)`
    // default: every one scans both lists whole, 2 MiB a comparison, and
    // the chain asks 4,096 times. In the second, 800 distinct atoms with
    // versions as long as a `CPV` allows are each held to 4,096 builds with
    // versions as long, every comparison parsing both again. Unbounded,
    // the first reads 8 GiB and the second 3 GiB.
    let flags = |prefix: &str| {
        let one = format!("{prefix}0000 ");
        (0..index::MAX_FLAGS_BYTES / one.len())
            .map(|at| format!("{prefix}{at:04}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let (enabled, known) = (flags("u"), flags("i"));
    let mut flagged = String::from("TIMESTAMP: 1\n\n");
    for slot in 0..4 {
        flagged.push_str(&format!(
            "BUILD_ID: {slot}\nCPV: b/q-1\nIUSE: {known}\n\
                 MD5: d41d8cd98f00b204e9800998ecf8427e\nPATH: b/q/q-1-{slot}.gpkg.tar\n\
                 SIZE: 1\nSLOT: {slot}\nUSE: {enabled}\n\n"
        ));
    }
    chain_text(&mut flagged, 4_096, |link| {
        let deps = (0..64)
            .map(|at| format!("x{link}d{at}(+)"))
            .collect::<Vec<_>>()
            .join(",");
        format!("b/q[{deps}]")
    });
    let long = format!("1{}", ".1".repeat(250));
    let mut versioned = String::from("TIMESTAMP: 1\n\n");
    for build in 0..4_096 {
        versioned.push_str(&format!(
            "BUILD_ID: {build}\nCPV: b/v-{long}\nMD5: d41d8cd98f00b204e9800998ecf8427e\n\
                 PATH: b/v/v-{build}.gpkg.tar\nSIZE: 1\n\n"
        ));
    }
    chain_text(&mut versioned, 8, |link| {
        (0..100)
            .map(|at| format!(">=b/v-{}.{}", &long[..long.len() - 2], link * 100 + at))
            .collect::<Vec<_>>()
            .join(" ")
    });

    let wanted = [atom::parse("a/p000001").expect("a fixture atom")];
    let empty = Installed::default();
    for (shape, text) in [("flagged", flagged), ("versioned", versioned)] {
        let index = Index::parse(&text);
        drop(text);
        assert_eq!(
            index.skipped(),
            0,
            "{shape}: every stanza is within its bounds"
        );
        let before = thread_ticks();
        let run = settle(&index, &empty, &wanted, &[]);
        let spent = thread_ticks() - before;
        assert_eq!(run.refusals.exceeded, Some(Bound::ComparedBytes), "{shape}");
        assert!(
            run.refusals
                .describe()
                .contains(&format!("more than {MAX_COMPARED_BYTES} bytes")),
            "{shape}",
        );
        // Charged before it is made, so what was read is within the bound
        // but for the one comparison refused, which is not made.
        let refused = run.compared.read - MAX_COMPARED_BYTES.min(run.compared.read);
        assert!(
            refused <= 2 * 1024 * 1024,
            "{shape}: {refused} past the bound"
        );
        assert!(spent < MATCHING_TICKS, "{shape}: {spent} ticks");
    }
}

/// The most processor time, in clock ticks, a test of a comparison bound
/// lets one resolution spend.
///
/// A tick is a hundredth of a second wherever this runs, so this is thirty
/// seconds. An unoptimized build reaches a bound in well under that, and
/// reading what the hostile shapes publish without one takes minutes.
const MATCHING_TICKS: u64 = 3_000;

/// Appends a chain of `links` packages from `a/p000001` to `text`, each
/// depending on the next and on whatever `depends(link)` names.
fn chain_text(text: &mut String, links: usize, depends: impl Fn(usize) -> String) {
    for link in 1..=links {
        let next = if link < links {
            format!("a/p{:06} ", link + 1)
        } else {
            String::new()
        };
        text.push_str(&format!(
            "BUILD_ID: 1\nCPV: a/p{link:06}-1\nMD5: d41d8cd98f00b204e9800998ecf8427e\n\
                 PATH: a/p{link:06}/p{link:06}-1-1.gpkg.tar\nRDEPEND: {next}{}\nSIZE: 1\n\n",
            depends(link),
        ));
    }
}

#[test]
fn a_closure_stating_more_atoms_than_the_bound_is_refused_where_it_stands() {
    // Each package of the chain states as many atoms as a class may hold,
    // every one answered by the root, so nothing is refused and nothing
    // else is chosen: only the count of what the builds state grows.
    let per_class = (index::MAX_CLASS_BYTES - 16) / "b/z ".len();
    let links = MAX_DEPENDENCIES / per_class + 2;
    let index = crowded(0, links, |_| {
        "b/z ".repeat(per_class).trim_end().to_string()
    });
    let installed = root(&["b/z-1"]);
    let wanted = [atom::parse("a/p000001").expect("a fixture atom")];
    let run = settle(&index, &installed, &wanted, &[]);
    assert_eq!(run.refusals.exceeded, Some(Bound::Dependencies));
    assert!(run.refusals.unsatisfied.is_empty());
    assert!(run.chosen.all.len() < links);
    assert!(run.stated > MAX_DEPENDENCIES);
    assert!(
        run.refusals
            .describe()
            .contains(&format!("more than {MAX_DEPENDENCIES} dependency atoms")),
        "{}",
        run.refusals.describe(),
    );
}

/// The archive `virtual/zlib` resolves against: zlib built without the
/// flag the virtual asks for, and the zlib-ng pair that answers together.
const ZLIB_VIRTUAL: &str = "\
TIMESTAMP: 1

BUILD_ID: 1
CPV: virtual/zlib-1.3.1
MD5: 1fea75aab3015c66c56ca3efe50f0b9b
PATH: virtual/zlib/zlib-1.3.1-1.gpkg.tar
RDEPEND: || ( >=sys-libs/zlib-1.3.1[minizip] ( sys-libs/zlib-ng[compat] sys-libs/minizip-ng[compat] ) )
SIZE: 10
USE: amd64

BUILD_ID: 1
CPV: sys-libs/zlib-1.3.1
IUSE: minizip
MD5: 2fea75aab3015c66c56ca3efe50f0b9b
PATH: sys-libs/zlib/zlib-1.3.1-1.gpkg.tar
SIZE: 10
USE: amd64

BUILD_ID: 1
CPV: sys-libs/zlib-ng-2.2.5
IUSE: compat
MD5: 3fea75aab3015c66c56ca3efe50f0b9b
PATH: sys-libs/zlib-ng/zlib-ng-2.2.5-1.gpkg.tar
SIZE: 10
USE: amd64 compat

BUILD_ID: 1
CPV: sys-libs/minizip-ng-4.0.10
IUSE: compat
MD5: 4fea75aab3015c66c56ca3efe50f0b9b
PATH: sys-libs/minizip-ng/minizip-ng-4.0.10-1.gpkg.tar
SIZE: 10
USE: amd64 compat
";

#[test]
fn an_alternative_of_several_atoms_is_taken_whole_or_not_at_all() {
    // The shape the live index publishes for `virtual/zlib`. Read as three
    // alternatives, zlib-ng alone would satisfy the group and minizip-ng
    // would never be installed; it is one alternative, both together.
    let index = Index::parse(ZLIB_VIRTUAL);
    let (resolved, refusals) = run_over(&index, &Installed::default(), &["virtual/zlib"]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    let mut installed = installing(&resolved);
    installed.sort();
    assert_eq!(
        installed,
        [
            "sys-libs/minizip-ng-4.0.10",
            "sys-libs/zlib-ng-2.2.5",
            "virtual/zlib-1.3.1",
        ],
    );

    // A root that already has zlib-ng has half of the alternative, which is
    // not the alternative: minizip-ng is still installed.
    let root = Installed::of(vec![(
        "sys-libs/zlib-ng".to_string(),
        "2.2.5".to_string(),
        "0".to_string(),
        "amd64 compat".to_string(),
    )]);
    let (resolved, refusals) = run_over(&index, &root, &["virtual/zlib"]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(
        installing(&resolved),
        ["sys-libs/minizip-ng-4.0.10", "virtual/zlib-1.3.1"],
    );

    // With nothing to answer it, the refusal names the alternatives as the
    // group states them.
    let bare = Index::parse(
        &ZLIB_VIRTUAL[..ZLIB_VIRTUAL
            .find("\nBUILD_ID: 1\nCPV: sys-libs/zlib-1.3.1")
            .unwrap()],
    );
    let (_, refusals) = run_over(&bare, &Installed::default(), &["virtual/zlib"]);
    assert_eq!(refusals.unsatisfied.len(), 1, "{}", refusals.describe());
    assert_eq!(
        refusals.unsatisfied[0].atom,
        ">=sys-libs/zlib-1.3.1[minizip] or (sys-libs/zlib-ng[compat] and \
             sys-libs/minizip-ng[compat])",
    );
}

#[test]
fn an_alternative_that_would_take_an_occupied_slot_gives_way_to_the_next() {
    // `|| ( >=sys-libs/zlib-1.3.2 app-crypt/gnupg )` over a root holding
    // zlib 1.3.1: the first alternative's build would be a second zlib in
    // slot 0, and the group offers another.
    let index = Index::parse(&format!(
        "{ARCHIVE}\nBUILD_ID: 1\nCPV: app-misc/either-1.0\n\
             MD5: 7a61f698748c7323c87081584f383b3d\nPATH: app-misc/either/either-1.0-1.gpkg.tar\n\
             RDEPEND: || ( >=sys-libs/zlib-1.3.2 app-crypt/gnupg )\nSIZE: 10\nUSE: amd64\n",
    ));
    let root = root(&["sys-libs/zlib-1.3.1"]);
    let (resolved, refusals) = run_over(&index, &root, &["app-misc/either"]);
    assert!(refusals.is_empty(), "{}", refusals.describe());
    assert_eq!(
        installing(&resolved),
        ["app-crypt/gnupg-2.4.9", "app-misc/either-1.0"],
    );

    // Where no alternative is left, the collision is the refusal, naming
    // the whole group.
    let index = Index::parse(&format!(
        "{ARCHIVE}\nBUILD_ID: 1\nCPV: app-misc/either-1.0\n\
             MD5: 7a61f698748c7323c87081584f383b3d\nPATH: app-misc/either/either-1.0-1.gpkg.tar\n\
             RDEPEND: || ( >=sys-libs/zlib-1.3.2 app-misc/jq )\nSIZE: 10\nUSE: amd64\n",
    ));
    let (_, refusals) = run_over(&index, &root, &["app-misc/either"]);
    assert_eq!(refusals.occupied.len(), 1, "{}", refusals.describe());
    assert_eq!(
        refusals.occupied[0].atom,
        ">=sys-libs/zlib-1.3.2 or app-misc/jq"
    );
    assert!(refusals.occupied[0].installed);
    assert!(refusals.unsatisfied.is_empty(), "{}", refusals.describe());
}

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
fn the_refusals_one_resolution_records_name_a_bounded_amount_of_text() {
    // An index can make one blocker of the longest atom a class holds
    // match thousands of builds, each a conflict naming the atom again.
    let atom: Rc<str> = Rc::from("!app-test/foo[".to_string() + &"f".repeat(60_000) + "]");
    let stated_by: Rc<str> = Rc::from("app-test/hub-1");
    let mut refusals = Refusals::default();
    let mut recorded = 0;
    while refusals.has_room() {
        refusals.record_conflict(Conflict {
            atom: Rc::clone(&atom),
            stated_by: Rc::clone(&stated_by),
            stated_in_root: false,
            blocks: format!("app-test/foo-{recorded}"),
            installed: false,
        });
        recorded += 1;
        assert!(recorded <= MAX_REFUSALS, "the text bound never stopped it");
    }
    assert_eq!(refusals.exceeded, Some(Bound::RefusalText));
    assert!(
        refusals.conflicts.len() < 100,
        "{}",
        refusals.conflicts.len()
    );
    let described = refusals.describe();
    assert!(
        described.len() <= MAX_REFUSAL_TEXT + 1024,
        "{}",
        described.len()
    );
    assert!(described.starts_with("the resolution stopped once the refusals"));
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
    assert_eq!(&*zlib.wanted_by, "the plan");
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
    assert_eq!(&*missing.wanted_by, "app-misc/tool-1.0");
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

#[test]
fn a_preference_that_does_not_name_a_flag_is_refused() {
    assert!(Preference::parse("keyring").is_ok());
    assert!(Preference::parse("-X").is_ok());
    for text in ["", "-", "a b", "a/b", "a,b"] {
        assert!(Preference::parse(text).is_err(), "{text:?} was accepted");
    }
}
