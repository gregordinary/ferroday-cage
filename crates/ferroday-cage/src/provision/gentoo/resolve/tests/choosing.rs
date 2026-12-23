//! Which builds answer an atom: what the root already answers, the default rule
//! and a caller's preference, the alternatives of an any-of group, and the
//! refusal of an atom nothing answers.

use super::*;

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
    // The root holds app-crypt/pinentry and this index publishes it in no
    // version, as a stage3 ships dev-lang/python-exec and the archive
    // publishes none. A resolver reading only the index would refuse an
    // install the root already satisfies.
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
    // gnupg is the first alternative and this index publishes it; pinentry
    // it does not publish at all.
    assert!(installing(&resolved).contains(&"app-crypt/gnupg-2.4.9".to_string()));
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
fn an_atom_the_root_holds_and_the_binhost_does_not_publish_names_the_version() {
    // The same shape, one version further on: the root holds
    // `app-crypt/pinentry` and this index publishes it in no version, so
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

#[test]
fn a_preference_that_does_not_name_a_flag_is_refused() {
    assert!(Preference::parse("keyring").is_ok());
    assert!(Preference::parse("-X").is_ok());
    for text in ["", "-", "a b", "a/b", "a,b"] {
        assert!(Preference::parse(text).is_err(), "{text:?} was accepted");
    }
}

#[test]
fn two_spellings_of_one_version_are_builds_of_one_version() {
    // `1.0` and `1.0-r0` order as equal, so whichever the archive lists, the
    // builds under both are ranked together and the preference decides.
    let build = |cpv: &str, at: u32, flags: &str| {
        format!(
            "BUILD_ID: {at}\nBUILD_TIME: {at}\nCPV: app-test/tool-{cpv}\nIUSE: wanted\n\
             MD5: d41d8cd98f00b204e9800998ecf8427e\nPATH: app-test/tool/tool-{cpv}-{at}.gpkg.tar\n\
             SIZE: 1\nUSE: amd64 {flags}\n\n",
        )
    };
    let wanted = [Preference::parse("wanted").expect("a flag")];
    let atom = [atom::parse("app-test/tool").expect("an atom")];
    for (preferred, other) in [("1.0", "1.0-r0"), ("1.0-r0", "1.0")] {
        let builds = [build(preferred, 1, "wanted"), build(other, 2, "")];
        for [first, second] in [[0, 1], [1, 0]] {
            let index = Index::parse(&format!(
                "TIMESTAMP: 1\n\n{}{}",
                builds[first], builds[second],
            ));
            let (resolved, refusals) = resolve(&index, &root(&[]), &atom, &wanted);
            assert!(refusals.is_empty());
            assert_eq!(
                installing(&resolved),
                [format!("app-test/tool-{preferred}")],
            );
        }
    }
}
