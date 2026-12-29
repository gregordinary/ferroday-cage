//! A resolution under a pin: a pinned name answers at its pinned version by
//! every route, and what the pinned version cannot answer refuses the pin.

use super::*;

/// The pin holding each `(name, origin)` at the entry `index` offers the
/// name at from that origin, as a plan that resolved it would.
fn pin_of(index: &Index<'_>, held: &[(&str, usize)]) -> Pins {
    let packages: Vec<Package> = held
        .iter()
        .map(|(name, origin)| {
            let offer = index
                .offers(name)
                .iter()
                .find(|offer| offer.origin == *origin)
                .expect("the index offers the name from that origin");
            index.package(offer).clone()
        })
        .collect();
    Pins::holding(&packages)
}

/// The pin a refusal could not hold, or a panic naming what came back.
fn unheld(refusal: Refusal) -> UnheldPin {
    match refusal {
        Refusal::Pinned { unheld, .. } => unheld,
        other => panic!("expected the pin refused, got {other}"),
    }
}

#[test]
fn a_release_named_for_a_pinned_name_answers_with_the_pinned_version_or_refuses() {
    // The pin holds the kernel at trixie's version, and the install list
    // asks for it from backports. Taking backports' would resolve the name
    // around its pin; taking trixie's would ignore the release the entry
    // names. Neither is an answer, so the pin is refused.
    let primary = stanza_at("kernel", "6.12", "", "");
    let backports = stanza_at("kernel", "6.16~bpo", "", "");
    let unpinned = ranked(&primary, &backports, "");
    let entry = "kernel/trixie-backports".to_string();

    let index = ranked_under(
        &primary,
        &backports,
        "",
        &pin_of(&unpinned, &[("kernel", 0)]),
    );
    let refusal = resolve(&index, &[], std::slice::from_ref(&entry), &[]).into_refusal();
    assert_eq!(refusal.requirement(), entry);
    assert_eq!(refusal.required_by(), THE_INSTALL_LIST);
    let held = unheld(refusal);
    assert_eq!(
        (held.package.as_str(), held.version.as_str()),
        ("kernel", "6.12")
    );
    assert_eq!(
        held.reason,
        UnheldReason::Release {
            release: "trixie-backports".to_string(),
            archive: "6.16~bpo".to_string(),
        },
    );

    // A pin taken from the backports version is answered by it.
    let index = ranked_under(
        &primary,
        &backports,
        "",
        &pin_of(&unpinned, &[("kernel", 1)]),
    );
    let selected = resolve(&index, &[], &[entry], &[]).into_packages();
    assert_eq!(chosen(&selected), [("kernel".into(), "6.16~bpo".into(), 1)]);
}

#[test]
fn a_dependency_a_release_switches_is_held_to_the_pin() {
    // `app/experimental` needs libfoo 2.0, which only experimental offers,
    // and the pin holds libfoo at trixie's 1.0. The switch would take
    // experimental's; the pin refuses instead, naming who needed what.
    let pins = pin_of(&experimental_app(), &[("libfoo", 0)]);
    let (primary, experimental) = experimental_app_texts();
    let index = ranked_under(&primary, "", &experimental, &pins);
    let refusal = resolve(&index, &[], &["app/experimental".into()], &[]).into_refusal();
    assert_eq!(refusal.requirement(), "libfoo (>= 2.0)");
    assert_eq!(refusal.required_by(), "app");
    let held = unheld(refusal);
    assert_eq!(
        (held.package.as_str(), held.version.as_str()),
        ("libfoo", "1.0")
    );
    assert_eq!(
        held.reason,
        UnheldReason::Requirement {
            requirement: "libfoo (>= 2.0)".to_string(),
            required_by: "app".to_string(),
        },
    );

    // A pin holding experimental's libfoo is what the switch takes.
    let pins = pin_of(&experimental_app(), &[("libfoo", 2)]);
    let index = ranked_under(&primary, "", &experimental, &pins);
    let selected = resolve(&index, &[], &["app/experimental".into()], &[]).into_packages();
    let libfoo = selected.iter().find(|p| p.name == "libfoo").unwrap();
    assert_eq!((libfoo.version.as_str(), libfoo.origin), ("2.0", 2));
}

#[test]
fn a_layer_upgrades_a_pinned_name_to_its_pinned_version_alone() {
    // The base holds libfoo1 1.0-1, the pin holds trixie's 1.0-2, and a
    // security release of the same rank offers 1.0-2+deb13u1. An increment
    // needing 1.0-2 or newer takes the pinned version, not the newest. One
    // needing more than the pinned version refuses the pin.
    use crate::provision::debian::index::Source;
    use crate::provision::debian::release::ReleasePriority;
    let primary = format!(
        "{}{}{}",
        stanza_at("libfoo1", "1.0-2", "", ""),
        stanza_at("app", "1.0", "libfoo1 (>= 1.0-2)", ""),
        stanza_at("fixed", "1.0", "libfoo1 (>= 1.0-2+deb13u1)", ""),
    );
    let security = stanza_at("libfoo1", "1.0-2+deb13u1", "", "");
    let merged = |pins: &Pins| {
        Index::merge(
            [
                Source {
                    origin: 0,
                    suite: "trixie",
                    priority: ReleasePriority::Default,
                    text: primary.as_str(),
                },
                Source {
                    origin: 1,
                    suite: "trixie-security",
                    priority: ReleasePriority::Default,
                    text: security.as_str(),
                },
            ],
            "amd64",
            pins,
        )
    };
    let base = assumed_at(&[("libfoo1", "1.0-1")]);
    let unpinned = merged(&Pins::none());
    let selected = resolve_seeded(&unpinned, &[], &["app".into()], &[], &base).into_packages();
    assert!(
        chosen(&selected).contains(&("libfoo1".into(), "1.0-2+deb13u1".into(), 1)),
        "{:?}",
        chosen(&selected),
    );

    let index = merged(&pin_of(&unpinned, &[("libfoo1", 0)]));
    let selected = resolve_seeded(&index, &[], &["app".into()], &[], &base).into_packages();
    assert_eq!(
        chosen(&selected),
        [
            ("app".into(), "1.0".into(), 0),
            ("libfoo1".into(), "1.0-2".into(), 0)
        ],
    );

    // The base holds the pinned version already, and an increment needs a
    // newer one: the pin holds the name where it is.
    let base = assumed_at(&[("libfoo1", "1.0-2")]);
    let refusal = resolve_seeded(&index, &[], &["fixed".into()], &[], &base).into_refusal();
    assert_eq!(refusal.required_by(), "fixed");
    let held = unheld(refusal);
    assert_eq!(
        (held.package.as_str(), held.version.as_str()),
        ("libfoo1", "1.0-2")
    );
}

#[test]
fn a_candidate_dependency_the_pinned_version_does_not_meet_refuses_the_pin() {
    // No release named and no base: the pinned candidate is simply too old
    // for something selected, where an unpinned resolution takes the newer
    // version another repository offers. The refusal is the pin's, since
    // the pin is what is in the way. Another alternative that answers the
    // group leaves the pin nothing to refuse.
    let primary = format!(
        "{}{}{}",
        stanza_at("libfoo", "1.0", "", ""),
        stanza_at("app", "1.0", "libfoo (>= 2.0)", ""),
        stanza_at("either", "1.0", "libfoo (>= 2.0) | libbar", ""),
    );
    let pool = format!(
        "{}{}",
        stanza_at("libfoo", "2.0", "", ""),
        stanza_at("libbar", "1.0", "", ""),
    );
    let merged = |pins: &Pins| {
        Index::merge(
            crate::provision::debian::index::sources([(0, primary.as_str()), (1, pool.as_str())]),
            "amd64",
            pins,
        )
    };
    let unpinned = merged(&Pins::none());
    let selected = resolve(&unpinned, &[], &["app".into()], &[]).into_packages();
    assert!(chosen(&selected).contains(&("libfoo".into(), "2.0".into(), 1)));

    let index = merged(&pin_of(&unpinned, &[("libfoo", 0)]));
    let rendered = resolve(&index, &[], &["app".into()], &[])
        .into_refusal()
        .to_string();
    assert_eq!(
        rendered,
        "app requires \"libfoo (>= 2.0)\", and the pin holds libfoo at 1.0",
    );
    let selected = resolve(&index, &[], &["either".into()], &[]).into_packages();
    assert_eq!(names(&selected), ["either", "libbar"]);
}

#[test]
fn the_pins_refusals_are_listed_by_name_beside_the_rest() {
    // A resolution refusing the pin and something else names both as
    // refusals; the pin's are what `unheld` lists, in name order.
    let primary = format!(
        "{}{}{}",
        stanza_at("zlib", "1.0", "", ""),
        stanza_at("alib", "1.0", "", ""),
        stanza_at("app", "1.0", "zlib (>= 2.0), alib (>= 2.0), absent", ""),
    );
    let unpinned = index(&primary);
    let index = Index::merge(
        crate::provision::debian::index::sources([(0, primary.as_str())]),
        "amd64",
        &pin_of(&unpinned, &[("zlib", 0), ("alib", 0)]),
    );
    let (_, refusals) = resolve(&index, &[], &["app".into()], &[]);
    assert_eq!(refusals.iter().count(), 3, "{}", refusals.describe());
    let unheld: Vec<String> = refusals.unheld().into_iter().map(|u| u.package).collect();
    assert_eq!(unheld, ["alib", "zlib"]);
}
