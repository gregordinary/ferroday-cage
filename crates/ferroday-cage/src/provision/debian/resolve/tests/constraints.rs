//! A dependency's version constraint, held to what the archive offers, to what
//! a base supplies and to the version a `Provides` states.

use super::*;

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
fn a_dependency_and_a_provides_are_read_as_apt_reads_them() {
    // Measured against apt 2.8.4: `bb (2.0)` is `bb (= 2.0)`, which `bb` 1.0
    // does not meet, and `Provides: vv (>= 1)` provides nothing, so it does not
    // answer `Depends: vv`.
    let operatorless = format!(
        "{}{}",
        stanza("aa", "bb (2.0)", ""),
        stanza_at("bb", "1.0", "", "")
    );
    let rendered = unsatisfiable(resolve(&index(&operatorless), &[], &["aa".into()], &[]));
    assert!(rendered.contains("bb (= 2.0)"), "{rendered}");
    let met = format!(
        "{}{}",
        stanza("aa", "bb (2.0)", ""),
        stanza_at("bb", "2.0", "", "")
    );
    let selected = resolve(&index(&met), &[], &["aa".into()], &[]).expecting("bb 2.0 meets it");
    assert_eq!(names(&selected), ["aa", "bb"]);

    let unequal = format!(
        "{}{}",
        stanza("aa", "vv", ""),
        stanza("pp", "", "Provides: vv (>= 1)")
    );
    let rendered = unsatisfiable(resolve(&index(&unequal), &[], &["aa".into()], &[]));
    assert!(rendered.contains("vv"), "{rendered}");
}
