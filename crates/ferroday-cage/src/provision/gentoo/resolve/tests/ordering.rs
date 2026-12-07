//! The order builds merge in: each after what it needs at run time, and the
//! cycles the order breaks and reports.

use super::*;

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
