//! What a resolution's refusals report: every group nothing satisfies, each
//! once, with who asked and what stood in the way, and the walk carried on past
//! each.

use super::*;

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
fn a_relation_an_index_spells_reaches_a_refusal_with_its_control_characters_escaped() {
    // A relation's text is the index's, held to no alphabet: a pool
    // publishes a package's control file as the package wrote it.
    let hostile = ferroday_cage_testkit::hostile::TEXT;
    let refusal = resolve(
        &index(&stanza("app", hostile, "")),
        &[],
        &["app".into()],
        &[],
    )
    .into_refusal();
    ferroday_cage_testkit::hostile::assert_escaped(&refusal.to_string());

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
