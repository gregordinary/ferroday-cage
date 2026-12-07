//! What the install list names and excludes: a name nothing offers, an
//! exclusion of a seed, of an alternative and of a hard dependency, a name both
//! included and excluded, and the party a refusal of an entry names.

use super::*;

#[test]
fn an_unknown_include_is_an_error() {
    let text = stanza("aa", "", "");
    let err = resolve(&index(&text), &[], &["nonesuch".into()], &[]).into_refusal();
    assert!(matches!(err, Refusal::PackageNotFound { name } if name == "nonesuch"));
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
fn an_install_list_refusal_names_the_install_list() {
    // A caller's own name has no requiring package, so it names the party
    // Gentoo's resolver names for the same case.
    let refusal = resolve(&index(""), &[], &["nonesuch".into()], &[]).into_refusal();
    assert_eq!(refusal.required_by(), THE_INSTALL_LIST);
    assert_eq!(refusal.requirement(), "nonesuch");
}
