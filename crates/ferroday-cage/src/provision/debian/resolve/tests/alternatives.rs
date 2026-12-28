//! An alternative that cannot be installed: passed over for the next, up the
//! chain of packages that need it, and refused where nothing is left.
//!
//! Each expectation is what apt 2.8.4 answers for the same index, measured as
//! the conflict tests' are.

use super::*;

/// Resolves `includes` with `excludes` left out, as `apt-get install` with
/// each of those written `name-`.
fn install_without(
    index: &Index,
    includes: &[&str],
    excludes: &[&str],
) -> (Vec<Package>, Refusals) {
    let owned = |names: &[&str]| -> Vec<String> { names.iter().map(|n| n.to_string()).collect() };
    resolve(index, &[], &owned(includes), &owned(excludes))
}

#[test]
fn an_alternative_whose_own_dependency_has_no_answer_is_passed_over() {
    let text = format!(
        "{}{}{}{}",
        stanza("pp", "aa | bb", ""),
        stanza("aa", "missing", ""),
        stanza("bb", "", ""),
        stanza("qq", "cc | bb", ""),
    );
    let text = format!("{text}{}{}", stanza("cc", "dd", ""), stanza("dd", "", ""));
    let index = index(&text);
    assert_eq!(
        names(&install(&index, &["pp"]).into_packages()),
        ["bb", "pp"]
    );
    // An exclusion takes an answer away as an absent package does.
    assert_eq!(
        names(&install_without(&index, &["qq"], &["dd"]).into_packages()),
        ["bb", "qq"],
    );
    assert_eq!(
        names(&install(&index, &["qq"]).into_packages()),
        ["cc", "dd", "qq"],
    );
}

#[test]
fn a_chain_with_no_answer_is_passed_over_as_far_up_as_one_is_left() {
    // `cc` fails for `aa`, whose only answer it was, and `pp` has another.
    // What `aa` selected on the way, `ee`, goes with it.
    let text = format!(
        "{}{}{}{}{}{}",
        stanza("pp", "aa | bb", ""),
        stanza("aa", "ee, cc", ""),
        stanza("ee", "", ""),
        stanza("cc", "dd", ""),
        stanza("dd", "missing", ""),
        stanza("bb", "", ""),
    );
    assert_eq!(
        names(&install(&index(&text), &["pp"]).into_packages()),
        ["bb", "pp"],
    );
}

#[test]
fn a_provider_that_cannot_be_installed_is_passed_over_for_the_next() {
    // `p1`, which the index mentions last, is the provider taken first. `p2`
    // was selected for it on the way, and is taken in its own turn.
    let text = format!(
        "{}{}{}",
        stanza("pp", "vv", ""),
        stanza("p2", "", "Provides: vv"),
        stanza("p1", "p2, dd", "Provides: vv"),
    );
    let text = format!("{text}{}", stanza("dd", "missing", ""));
    assert_eq!(
        names(&install(&index(&text), &["pp"]).into_packages()),
        ["p2", "pp"],
    );
}

#[test]
fn an_alternative_that_needs_a_package_the_selection_keeps_out_is_passed_over() {
    // `aa` clashes with nothing itself. The `xx` it needs conflicts with
    // `zz`, which the install list names, whichever of the two says so.
    for (x, z) in [("Conflicts: zz", ""), ("", "Breaks: xx")] {
        let text = format!(
            "{}{}{}{}{}",
            stanza("pp", "aa | bb", ""),
            stanza("aa", "xx", ""),
            stanza("bb", "", ""),
            stanza("xx", "", x),
            stanza("zz", "", z),
        );
        assert_eq!(
            names(&install(&index(&text), &["zz", "pp"]).into_packages()),
            ["bb", "pp", "zz"],
            "{x:?} {z:?}",
        );
    }
}

#[test]
fn a_group_with_no_alternative_left_is_refused_by_its_first() {
    // The refusal is the one `aa` met rather than that `pp` has no answer,
    // and `qq`, which another alternative answers, is refused nothing.
    let text = format!(
        "{}{}{}{}{}{}",
        stanza("pp", "aa | bb", ""),
        stanza("aa", "missing", ""),
        stanza("bb", "absent", ""),
        stanza("qq", "dd | cc", ""),
        stanza("dd", "gone", ""),
        stanza("cc", "", ""),
    );
    assert_eq!(
        unsatisfiable(install(&index(&text), &["pp", "qq"])),
        "aa requires \"missing\", and no configured archive offers it and no base layer \
         supplies it",
    );
}

#[test]
fn an_upgrade_that_cannot_be_installed_is_passed_over() {
    // The archive's `kept` 2.0 answers `pp` before `bb` does, and needs what
    // nothing offers. The base keeps the version it has.
    let text = format!(
        "{}{}{}",
        stanza("pp", "kept (>= 2.0) | bb", ""),
        stanza_at("kept", "2.0", "missing", ""),
        stanza("bb", "", ""),
    );
    let base = assumed_at(&[("kept", "1.0")]);
    let selected =
        resolve_seeded(&index(&text), &[], &["pp".into()], &[], &base).expecting("bb answers pp");
    assert_eq!(names(&selected), ["bb", "pp"]);
}

#[test]
fn nested_alternatives_are_each_tried_once() {
    // Every `aN` and `bN` needs either of the next two, and the last two need
    // what nothing offers: a search of every combination would try 2^400 of
    // them. Both ways out are held to a time a search of them would not meet.
    const DEPTH: usize = 400;
    let mut text = stanza("pp", "a0 | b0 | cc", "") + &stanza("cc", "", "");
    for at in 0..DEPTH {
        let next = match at + 1 {
            DEPTH => "missing".to_string(),
            next => format!("a{next} | b{next}"),
        };
        text += &stanza(&format!("a{at}"), &next, "");
        text += &stanza(&format!("b{at}"), &next, "");
    }
    let started = std::time::Instant::now();
    let selected = install(&index(&text), &["pp"]).into_packages();
    assert_eq!(names(&selected), ["cc", "pp"]);
    let (_, refusals) = install_without(&index(&text), &["pp"], &["cc"]);
    assert!(!refusals.is_empty());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(60),
        "{:?}",
        started.elapsed(),
    );
}
