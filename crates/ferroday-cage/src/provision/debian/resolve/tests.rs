mod clashes;
mod closure;
mod constraints;
mod install_list;
mod layered;
mod refusals;
mod releases;

use super::super::index::{Priority, fixture};
use super::super::pin::Pins;
use super::refusal::Conflict;
use super::*;
use crate::provision::debian::pin::{UnheldPin, UnheldReason};

/// What a test reads out of a resolution, so that every test states which
/// of the two outcomes it is about rather than destructuring the pair.
///
/// A resolution now always returns packages *and* refusals, so a test that
/// only looked at the packages would pass while the resolution refused
/// everything it was asked for.
trait Resolution {
    /// The selected packages, asserting the resolution refused nothing.
    fn into_packages(self) -> Vec<Package>;
    /// The same, naming what the test expected in the panic.
    fn expecting(self, what: &str) -> Vec<Package>;
    /// The one refusal a test about a single failure pins.
    fn into_refusal(self) -> Refusal;
    /// Every conflict, asserting the resolution refused no dependency.
    fn into_conflicts(self) -> Vec<Conflict>;
}

impl Resolution for (Vec<Package>, Refusals) {
    fn into_packages(self) -> Vec<Package> {
        self.expecting("the resolution to succeed")
    }

    fn expecting(self, what: &str) -> Vec<Package> {
        let (packages, refusals) = self;
        assert!(
            refusals.is_empty(),
            "expected {what}, and it refused: {}",
            refusals.describe(),
        );
        packages
    }

    fn into_refusal(self) -> Refusal {
        let (packages, refusals) = self;
        let Refusals {
            mut refused,
            conflicts,
        } = refusals;
        match (refused.len(), conflicts.len()) {
            (1, 0) => refused.remove(0),
            (0, 0) => panic!("expected a refusal, resolved {:?}", names(&packages)),
            (count, _) => panic!(
                "expected exactly one refusal, got {count} and {} conflicts: {}",
                conflicts.len(),
                Refusals { refused, conflicts }.describe(),
            ),
        }
    }

    fn into_conflicts(self) -> Vec<Conflict> {
        let (packages, refusals) = self;
        assert!(
            refusals.refused.is_empty(),
            "expected only conflicts, and it refused: {}",
            refusals.describe(),
        );
        assert!(
            !refusals.conflicts.is_empty(),
            "expected a conflict, resolved {:?}",
            names(&packages),
        );
        refusals.conflicts
    }
}

fn index(text: &str) -> Index {
    Index::parse(text, "amd64")
}

fn names(packages: &[Package]) -> Vec<String> {
    packages.iter().map(|p| p.name.clone()).collect()
}

/// A stanza offering `name` at 1.0 with `deps` as its `Depends` and
/// `extra` fields after them.
fn stanza(name: &str, deps: &str, extra: &str) -> String {
    stanza_at(name, "1.0", deps, extra)
}

/// Resolves `includes` with nothing seeded besides, as `apt-get install`
/// with them on its command line on a system with nothing installed.
fn install(index: &Index, includes: &[&str]) -> (Vec<Package>, Refusals) {
    let includes: Vec<String> = includes.iter().map(|name| name.to_string()).collect();
    resolve(index, &[], &includes, &[])
}

/// Each conflict a refused resolution reports, as one sentence each.
fn conflicts(resolution: (Vec<Package>, Refusals)) -> Vec<String> {
    resolution
        .into_conflicts()
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// [`stanza`] at a chosen version, for the cases where the archive's
/// version is what decides the outcome.
fn stanza_at(name: &str, version: &str, deps: &str, extra: &str) -> String {
    let fields = match extra {
        "" => format!("Depends: {deps}"),
        extra => format!("Depends: {deps}\n{extra}"),
    };
    fixture::stanza(name, version, &fixture::digest_of(name), &fields)
}

/// The `Unsatisfiable` rendering of a refused resolve, or a panic naming
/// what came back instead.
fn unsatisfiable(resolution: (Vec<Package>, Refusals)) -> String {
    match resolution.into_refusal() {
        refusal @ Refusal::Unsatisfiable { .. } => refusal.to_string(),
        other => panic!("expected Unsatisfiable, got {other}"),
    }
}

/// Builds an assume-installed set from explicit `(name, version)` pairs,
/// for the cases where the base's version is the thing under test.
fn assumed_at(entries: &[(&str, &str)]) -> InstalledSet {
    let mut set = InstalledSet::default();
    for (name, version) in entries {
        set.install(name, Some(version), Vec::new());
    }
    set
}

/// An index over trixie (origin 0), its backports (origin 1), and
/// experimental (origin 2), each ranked as its release marks it.
fn ranked(primary: &str, backports: &str, experimental: &str) -> Index {
    ranked_under(primary, backports, experimental, &Pins::none())
}

/// [`ranked`], merged under `pins`.
fn ranked_under(primary: &str, backports: &str, experimental: &str, pins: &Pins) -> Index {
    use super::super::index::Source;
    use super::super::release::ReleasePriority;
    Index::merge(
        [
            Source {
                origin: 0,
                suite: "trixie",
                priority: ReleasePriority::Default,
                text: primary,
            },
            Source {
                origin: 1,
                suite: "trixie-backports",
                priority: ReleasePriority::AutomaticUpgrades,
                text: backports,
            },
            Source {
                origin: 2,
                suite: "experimental",
                priority: ReleasePriority::NotAutomatic,
                text: experimental,
            },
        ],
        "amd64",
        pins,
    )
}

/// The pin holding each `(name, origin)` at the entry `index` offers the
/// name at from that origin, as a plan that resolved it would.
fn pin_of(index: &Index, held: &[(&str, usize)]) -> Pins {
    let packages: Vec<Package> = held
        .iter()
        .map(|(name, origin)| {
            index
                .offers(name)
                .iter()
                .find(|package| package.origin == *origin)
                .expect("the index offers the name from that origin")
                .clone()
        })
        .collect();
    Pins::holding(&packages)
}

/// Each selected package's name, version, and origin.
fn chosen(packages: &[Package]) -> Vec<(String, String, usize)> {
    packages
        .iter()
        .map(|p| (p.name.clone(), p.version.clone(), p.origin))
        .collect()
}

/// An archive where experimental carries a newer `app` that needs a newer
/// `libfoo` than trixie's, a `libc6` trixie's already satisfies, and an
/// unversioned `helper`.
fn experimental_app() -> Index {
    let (primary, experimental) = experimental_app_texts();
    ranked(&primary, "", &experimental)
}

/// The trixie and experimental indexes [`experimental_app`] merges.
fn experimental_app_texts() -> (String, String) {
    (
        format!(
            "{}{}{}{}",
            stanza_at("app", "1.0", "libfoo (>= 1.0)", ""),
            stanza_at("libfoo", "1.0", "", ""),
            stanza_at("libc6", "2.41", "", ""),
            stanza_at("helper", "0.5", "", ""),
        ),
        format!(
            "{}{}{}{}{}",
            stanza_at("app", "2.0", "libfoo (>= 2.0), libc6 (>= 2.30), helper", ""),
            stanza_at("libfoo", "2.0", "", ""),
            stanza_at("libc6", "2.43", "", ""),
            stanza_at("helper", "0.9", "", ""),
            stanza_at("newtool", "1.0", "libfoo (>= 2.0)", ""),
        ),
    )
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
    use super::super::index::Source;
    use super::super::release::ReleasePriority;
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
            super::super::index::sources([(0, primary.as_str()), (1, pool.as_str())]),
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
        super::super::index::sources([(0, primary.as_str())]),
        "amd64",
        &pin_of(&unpinned, &[("zlib", 0), ("alib", 0)]),
    );
    let (_, refusals) = resolve(&index, &[], &["app".into()], &[]);
    assert_eq!(refusals.iter().count(), 3, "{}", refusals.describe());
    let unheld: Vec<String> = refusals.unheld().into_iter().map(|u| u.package).collect();
    assert_eq!(unheld, ["alib", "zlib"]);
}
