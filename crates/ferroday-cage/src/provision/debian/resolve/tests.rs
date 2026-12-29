mod alternatives;
mod clashes;
mod closure;
mod constraints;
mod install_list;
mod layered;
mod pins;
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

/// An index over `text`, which a test most often writes in the call.
fn index(text: &str) -> Index<'static> {
    Index::parse(fixture::kept(text), "amd64")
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
fn install(index: &Index<'_>, includes: &[&str]) -> (Vec<Package>, Refusals) {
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
fn ranked(primary: &str, backports: &str, experimental: &str) -> Index<'static> {
    ranked_under(primary, backports, experimental, &Pins::none())
}

/// [`ranked`], merged under `pins`.
fn ranked_under(primary: &str, backports: &str, experimental: &str, pins: &Pins) -> Index<'static> {
    use super::super::index::Source;
    use super::super::release::ReleasePriority;
    Index::merge(
        [
            Source {
                origin: 0,
                suite: "trixie",
                priority: ReleasePriority::Default,
                text: fixture::kept(primary),
            },
            Source {
                origin: 1,
                suite: "trixie-backports",
                priority: ReleasePriority::AutomaticUpgrades,
                text: fixture::kept(backports),
            },
            Source {
                origin: 2,
                suite: "experimental",
                priority: ReleasePriority::NotAutomatic,
                text: fixture::kept(experimental),
            },
        ],
        "amd64",
        pins,
    )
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
fn experimental_app() -> Index<'static> {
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
