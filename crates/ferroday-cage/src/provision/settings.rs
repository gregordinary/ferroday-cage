//! What a builder checks of its settings that every layer resolving a plan checks
//! the same way: the architecture a build is for, the date it is stamped with,
//! and the settings a plan already decides.
//!
//! Each answer is a reason a builder wraps in its own configuration failure,
//! so the rule and its wording are stated once and each layer still says whose
//! configuration was refused.

use std::collections::HashMap;

use super::coordinate::{self, Nesting};

/// The architecture a build is for: the one the caller `named`, else the one
/// the plan or the pin it was given `stated`, else the `host`'s.
///
/// A plan states which architecture it is for, so a builder that names none
/// adopts it: refusing a plan the caller never contradicted, over a default the
/// caller never chose, would be a confusing rejection. A pin states one for the
/// same reason and is adopted the same way. It has to be the same rule for
/// every layer, because it is what decides whether a plan's architecture check
/// ever fires for a caller who simply did not say.
///
/// The architecture is a path segment of every index URL, so it is held to
/// [`coordinate::check`] as a single segment.
///
/// # Errors
///
/// Returns the reason the architecture settled on is not a coordinate.
pub(crate) fn settle_architecture(
    named: Option<&str>,
    stated: Option<&str>,
    host: impl FnOnce() -> String,
) -> Result<String, String> {
    let architecture = match (named, stated) {
        (Some(named), _) => named.to_string(),
        (None, Some(stated)) => stated.to_string(),
        (None, None) => host(),
    };
    coordinate::check(
        "the bootstrap's architecture",
        &architecture,
        Nesting::Single,
    )?;
    Ok(architecture)
}

/// Refuses a negative `SOURCE_DATE_EPOCH`.
///
/// The variable counts seconds since 1970, and the tools that read it date
/// from the clock instead when it is negative, as `/etc/shadow`, which counts
/// days since 1970, cannot record one. A build that was asked for a
/// reproducible date and quietly took the clock's is refused at `build` rather
/// than found out by comparing two roots.
///
/// # Errors
///
/// Returns the reason a negative `epoch` is refused.
pub(crate) fn check_source_date_epoch(epoch: Option<i64>) -> Result<(), String> {
    match epoch {
        Some(epoch) if epoch < 0 => Err(format!(
            "the source date epoch {epoch} is negative, and the tools that read \
             SOURCE_DATE_EPOCH date from the clock instead, as /etc/shadow records days since \
             1970"
        )),
        _ => Ok(()),
    }
}

/// Refuses a selection beside a plan, which already names every package to
/// install.
///
/// # Errors
///
/// Returns the reason an `include` or an `exclude` is refused.
pub(crate) fn plan_with_selection(includes: &[String], excludes: &[String]) -> Result<(), String> {
    if !includes.is_empty() {
        return Err(
            "a plan already names every package to install, so include() has nothing \
                    to add; drop one of the two"
                .to_string(),
        );
    }
    if !excludes.is_empty() {
        return Err(
            "a plan already names every package to install, so exclude() has nothing \
                    to remove; drop one of the two"
                .to_string(),
        );
    }
    Ok(())
}

/// Refuses a plan and a pin given together. A pin holds a resolution to versions,
/// and a build given a plan resolves nothing.
///
/// # Errors
///
/// Returns the reason, where both are.
pub(crate) fn pin_with_plan(pin_given: bool, plan_given: bool) -> Result<(), String> {
    if !(pin_given && plan_given) {
        return Ok(());
    }
    Err(
        "plan() installs a resolved plan instead of resolving, so there is no resolution for \
         pin() to hold to versions; drop one of the two"
            .to_string(),
    )
}

/// Refuses a plan or a pin, which `given` says it is, resolved for another
/// architecture than the configured one.
///
/// The `stated` value is quoted, since a document is a file the caller may have
/// taken from elsewhere; the configured one has passed [`coordinate::check`].
///
/// # Errors
///
/// Returns the reason the two differ.
pub(crate) fn same_architecture(given: &str, stated: &str, configured: &str) -> Result<(), String> {
    if stated == configured {
        return Ok(());
    }
    Err(format!(
        "the {given} resolves architecture {stated:?} but the bootstrap is configured for \
         {configured}"
    ))
}

/// Refuses a plan naming one package twice, each entry's name and version as
/// `stated` reads them.
///
/// Installed twice, a package would be laid down twice, recorded twice and its
/// scripts run twice, in a root that holds one package of each name.
///
/// # Errors
///
/// Returns the reason, naming the two versions the entries state.
pub(crate) fn plan_names_once<P>(
    packages: &[P],
    stated: impl Fn(&P) -> (&str, &str),
) -> Result<(), String> {
    match named_twice(packages, stated) {
        None => Ok(()),
        Some((name, first, again)) => Err(format!(
            "the plan names the package {name} twice, at {first} and at {again}, and a root holds \
             one package of each name"
        )),
    }
}

/// Refuses a pin naming one package twice, as [`plan_names_once`] refuses a plan
/// that does.
///
/// A pin is keyed by name, so two entries for one name state two versions to hold
/// it at, and there is no answer to which governs.
///
/// # Errors
///
/// Returns the reason, naming the two versions the entries state.
pub(crate) fn pin_names_once<P>(
    packages: &[P],
    stated: impl Fn(&P) -> (&str, &str),
) -> Result<(), String> {
    match named_twice(packages, stated) {
        None => Ok(()),
        Some((name, first, again)) => Err(format!(
            "the pin names the package {name} twice, at {first} and at {again}, so there is no \
             version to hold it at"
        )),
    }
}

/// The first package `packages` names twice, and the version each of its two
/// entries states, or `None` where every name appears once.
///
/// Two entries for one name are a plan with no single reading, whether or not
/// they agree. A plan a layer resolved cannot contain one; a hand-written
/// document or an edited plan can.
fn named_twice<P>(
    packages: &[P],
    stated: impl Fn(&P) -> (&str, &str),
) -> Option<(&str, &str, &str)> {
    let mut seen: HashMap<&str, &str> = HashMap::with_capacity(packages.len());
    packages.iter().find_map(|package| {
        let (name, version) = stated(package);
        seen.insert(name, version)
            .map(|first| (name, first, version))
    })
}
