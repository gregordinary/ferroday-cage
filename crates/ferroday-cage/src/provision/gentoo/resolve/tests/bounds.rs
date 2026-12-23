//! What an index can make a resolution spend: the bounds on its closure, its
//! atoms, its comparisons and what they read, and its refusals and the text
//! they name.

use super::*;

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
    // The name's builds once, and each link's one build three times: held to the
    // link's atom, ranked as the only build of its version, and read once the
    // pass is finished for another build that could stand in for it.
    assert_eq!(run.compared.made, BUILDS + 3 * LINKS);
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
            .map(|unmet| &unmet.required_by)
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
