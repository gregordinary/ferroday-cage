//! Slots: the one build each holds, whether the resolution chose it or the root
//! has it.

use super::*;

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
fn a_slot_the_index_states_reaches_a_refusal_with_its_control_characters_escaped() {
    // Nothing signs the index, and a slot is held to a length rather than
    // to an alphabet, so the slot a collision names is the mirror's string.
    let slot = ferroday_cage_testkit::hostile::TEXT;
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
    ferroday_cage_testkit::hostile::assert_escaped(&refusals.describe());
}
