//! Blockers: one a chosen build states, one the root states, one inside an
//! any-of group, and a weak one against the version that states it.

use super::*;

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
