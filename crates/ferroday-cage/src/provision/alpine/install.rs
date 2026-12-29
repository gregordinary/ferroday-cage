//! An Alpine run. [`preflight`] holds what must be true before anything is
//! downloaded, and [`install`] is the one body a bootstrap and a layered build
//! share: it resolves or reads the plan, acquires its packages, lays them down
//! in the order apk installs them, and configures them.

use crate::provision::extract::overlay::TreeOverlay;
use std::collections::{HashMap, HashSet};
use std::path::Path;

use ferrata::record::Record;

use super::super::error::ProvisionError;
use super::super::identity::Ownership;
use super::super::layer::Rooting;
use super::super::rooted::Rooted;
use super::super::{PackageCache, PlanKind};
use super::arch::{host_architecture, preflight_foreign};
use super::archive::{Acquired, acquire};
use super::base::Base;
use super::error::AlpineError;
use super::event::{AlpineEvent, AlpineObserver};
use super::plan::Plan;
use super::unpack::lay_down;
use super::{Alpine, DIALECT, bootstrap, installed, resolve};

/// The suffix a run-owned package cache takes on the tree it is building.
const APK_CACHE: &str = ".fcage-apks";

/// What must hold before anything is downloaded.
///
/// An unavailable identity map, an unrunnable architecture, or a host that
/// cannot install the network filter the scripts' sandboxes carry is a
/// configuration problem, and each is cheaper to report now than after a
/// closure has been fetched. None applies to an extract-only run, which
/// executes nothing, so such a run reaches none of this.
///
/// A caller-supplied plan is not checked here: it is checked by
/// `validate_plan` at `build()`, where the configuration is frozen and where
/// the refusal reaches a caller who never provisions at all.
///
/// Answers the ownership the run's sandboxes and its carried-up directories
/// take; see [`sandbox_preflight`](crate::provision::preflight::sandbox_preflight).
pub(super) fn preflight(alpine: &Alpine) -> Result<Ownership, AlpineError> {
    if alpine.extract_only {
        return Ok(Ownership::new(
            &alpine.identity_map,
            alpine.id_mapper.as_ref(),
        ));
    }
    preflight_foreign(&host_architecture(), &alpine.architecture)?;
    crate::provision::preflight::sandbox_preflight(&alpine.identity_map, alpine.id_mapper.as_ref())
        .map_err(AlpineError::config)
}

/// The whole bootstrap: preflight, then install into the staging tree.
pub(super) fn bootstrap_release(
    alpine: &mut Alpine,
    staging: &Path,
    observer: &mut dyn AlpineObserver,
) -> Result<(), ProvisionError> {
    alpine.refuse_plan_of_another_kind(PlanKind::WholeRoot)?;
    let ownership = preflight(alpine).map_err(ProvisionError::from)?;
    install(alpine, staging, None, &ownership, observer)
}

/// Resolve or read the plan, fetch and verify every package, lay the closure
/// down, and configure it.
///
/// `into` is the tree being written — a whole root for a bootstrap, the overlay
/// upper for a layered build — and `base` is the provisioned root beneath it
/// where there is one. `ownership` is what [`preflight`] answered: what a
/// directory the host side carries up from the base is re-owned through, and the
/// map the install scripts run under. One body serves both so that a layered build differs from
/// a bootstrap in what it resolves against and where its scripts are rooted, and
/// in nothing else.
pub(super) fn install(
    alpine: &mut Alpine,
    into: &Path,
    base: Option<&Base>,
    ownership: &Ownership,
    observer: &mut dyn AlpineObserver,
) -> Result<(), ProvisionError> {
    let Resolution {
        plan,
        order: resolved_order,
    } = resolution(alpine, base, observer).map_err(ProvisionError::from)?;

    // An increment with nothing in it takes every step below over no package.
    // It downloads nothing and runs nothing, and what a caller reads back from
    // the merged view — the state, the pre-configure overlay, the mode of the
    // root itself — does not depend on whether the base happened to carry
    // everything that was asked for.
    let (world, sources) = recorded(alpine, base);
    let beneath = base
        .map(|base| {
            Rooted::open(base.path()).map_err(AlpineError::at("opening the base", base.path()))
        })
        .transpose()
        .map_err(ProvisionError::from)?;
    let state = bootstrap::State {
        world: &world,
        architecture: &alpine.architecture,
        sources: &sources,
        repositories: &alpine.repositories,
        beneath: beneath.as_ref(),
        ownership,
    };

    // The cache disposes of itself when this frame ends, on the failure paths
    // below as on the success path.
    let cache = PackageCache::beside(into, alpine.cache_dir.as_deref(), APK_CACHE)?;
    let mut acquired = acquire(
        &mut *alpine.fetcher,
        &plan,
        &alpine.repositories,
        &alpine.architecture,
        &cache,
        observer,
    )?;

    let order = match &resolved_order {
        Some(names) => resolved_order_of(&acquired, names),
        None => install_order(&acquired).map_err(ProvisionError::from)?,
    };
    let carried = base.map(Base::carried).unwrap_or_default();
    let (mut database, subjects) = lay_down(
        into,
        base.map(|base| (base.path(), ownership.clone())),
        carried,
        &mut acquired,
        &alpine.architecture,
        &order,
        observer,
    )?;

    // After every package's files are down, so this overwrites what they
    // shipped, and before any script runs, so a script reads what was injected.
    if let Some(overlay) = &alpine.overlay {
        TreeOverlay::new(into, overlay)
            .over(base.map(|base| (base.path(), ownership)))
            .run()?;
    }

    if alpine.extract_only {
        // Registration is a file format here rather than a program's output, so
        // an extract-only root still knows what it holds.
        return bootstrap::register(into, &database, &state).map_err(ProvisionError::from);
    }
    // A base's own trigger-watching packages fire for the directories this
    // install created, which is what `apk` does: a trigger belongs to the root
    // rather than to the transaction. Their scripts are read out of the base's
    // archive once, and each subject borrows its own.
    let archived = match base {
        Some(base) => base.trigger_scripts().map_err(ProvisionError::from)?,
        None => Vec::new(),
    };
    let watching = match base {
        Some(base) => base
            .trigger_subjects(&archived)
            .map_err(ProvisionError::from)?,
        None => Vec::new(),
    };
    bootstrap::configure(
        bootstrap::Site {
            staging: into,
            rooting: Rooting::over(base.map(Base::path)),
            identity_map: ownership.map(),
            id_mapper: ownership.mapper(),
            source_date_epoch: alpine.source_date_epoch,
        },
        &mut database,
        &subjects,
        &watching,
        &state,
        observer,
    )
    .map_err(ProvisionError::from)
}

/// The world and the repository lines the finished root records: a base's own,
/// where there is one, with this run's added to them.
fn recorded(alpine: &Alpine, base: Option<&Base>) -> (Vec<Vec<u8>>, Vec<String>) {
    // The state the finished root carries. The base's own is carried forward
    // rather than replaced: these files shadow the base's copies through the
    // overlay, so each has to describe the merged root.
    //
    // A plan names every package rather than the seeds a resolution closed over,
    // and `plan()` forbids `include()` — so the configured world is empty and
    // the plan's own names are what the root wants. Written as world, they pin
    // the closure for a later `apk`: an empty file says nothing is wanted, which
    // is what `apk fix` acts on.
    let wanted: Vec<Vec<u8>> = match &alpine.plan {
        Some(plan) => plan
            .packages
            .iter()
            .map(|p| p.name.clone().into_bytes())
            .collect(),
        None => alpine
            .world
            .iter()
            .map(|name| name.clone().into_bytes())
            .collect(),
    };
    let world = joined(base.map_or(&[], Base::world), wanted);
    let sources = joined(
        base.map_or(&[], Base::repositories),
        alpine
            .repositories
            .iter()
            .flat_map(crate::provision::alpine::Repository::sources),
    );
    (world, sources)
}

/// The resolution a call works from: the plan the builder was given, or the
/// configured packages resolved over `base`, a layered build's base layer.
///
/// A plan set with [`AlpineBuilder::plan`] *is* the resolution: no index is
/// fetched, which is the whole of what installing from one saves, and resolving
/// here would ask for an answer no configuration has both of, since a plan takes
/// the place of the packages a resolution is asked for. It is reported through
/// the [`Resolved`](AlpineEvent::Resolved) event as it stands rather than
/// re-projected, so an observer sees the same event either way. Beside a base
/// it is held to what the base carries ([`refuse_carried`]).
///
/// One function for every call that resolves, the read halves and the
/// installs, whole-root and layered, so the plan a caller previews and the
/// plan a call installs come from one code path and cannot drift apart.
///
/// [`AlpineBuilder::plan`]: crate::provision::alpine::AlpineBuilder::plan
pub(super) fn resolution(
    alpine: &mut Alpine,
    base: Option<&Base>,
    observer: &mut dyn AlpineObserver,
) -> Result<Resolution, AlpineError> {
    let resolution = match &alpine.plan {
        Some(plan) => Resolution {
            plan: plan.clone(),
            order: None,
        },
        None => alpine.resolve_over(base, observer)?,
    };
    observer.progress(AlpineEvent::Resolved {
        plan: &resolution.plan,
    });
    if let Some(base) = base {
        refuse_carried(&resolution.plan, base)?;
    }
    Ok(resolution)
}

/// Refuses an increment that names a package the base already carries.
///
/// The resolver reports this as the upgrade it is, with the dependency that
/// forced it; a plan reaches here without having been resolved against this
/// base at all, so the check is made against the plan rather than only inside
/// the resolution.
fn refuse_carried(plan: &Plan, base: &Base) -> Result<(), AlpineError> {
    let carried: HashSet<&[u8]> = base
        .records()
        .map(|record| record.name().as_bytes())
        .collect();
    let doubled: Vec<&str> = plan
        .packages
        .iter()
        .map(|package| package.name.as_str())
        .filter(|name| carried.contains(name.as_bytes()))
        .collect();
    if doubled.is_empty() {
        return Ok(());
    }
    Err(AlpineError::config(format!(
        "the increment would install {}, which the base layer already carries; an increment \
         installs over a base rather than replacing part of it",
        doubled.join(", "),
    )))
}

/// A base layer's lines and this run's, in that order and without a repeat.
///
/// The base's order is kept because `apk` reads `/etc/apk/repositories` top to
/// bottom, and a line the base already records is not written twice.
fn joined<T: Clone + PartialEq>(carried: &[T], mine: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut all = carried.to_vec();
    for one in mine {
        if !all.contains(&one) {
            all.push(one);
        }
    }
    all
}

/// What a call installs: the plan, and the order apk installs its packages in.
pub(super) struct Resolution {
    /// The packages to install, in name order, and what they were resolved
    /// against.
    pub(super) plan: Plan,
    /// The same packages' names, in the order apk installs them, which is the
    /// order they are laid down and configured in. `None` for a plan the
    /// builder was given, whose packages are ordered once they are in hand
    /// ([`install_order`]).
    pub(super) order: Option<Vec<String>>,
}

/// The acquired packages' positions in the order a resolution installs them in.
///
/// A resolution names each package once and acquires each package it names, so
/// every name finds the one package acquired for it.
fn resolved_order_of(acquired: &[Acquired], order: &[String]) -> Vec<usize> {
    let at: HashMap<&str, usize> = acquired
        .iter()
        .enumerate()
        .map(|(at, held)| (held.planned.name.as_str(), at))
        .collect();
    order
        .iter()
        .filter_map(|name| at.get(name.as_str()).copied())
        .collect()
}

/// The order a plan's packages are laid down and configured in, where no
/// resolution ordered them: the order `apk add` installs them in for their
/// names, every package a plan names being acquired, which is the world the
/// finished root records.
///
/// The order is apk's ([`ferrata::resolve::order`]): every package after what
/// it depends on, cycles broken where apk breaks them, and a package an
/// `install_if` condition brings in after the packages the condition names.
/// The last matters where the package's entries are owned by an account the
/// other's pre-install creates: `dbus-daemon-launch-helper` needs nothing of
/// `dbus`, and is owned by the `messagebus` group `dbus`'s pre-install adds.
///
/// A plan installs without reading an index, so each package is ordered as the
/// record its own `.PKGINFO` describes, the one the installed database records.
/// The original resolution's request is not recorded, so the order can differ
/// from the one a bootstrap that resolved the same plan installs in.
fn install_order(acquired: &[Acquired]) -> Result<Vec<usize>, AlpineError> {
    let mut records = Vec::with_capacity(acquired.len());
    for held in acquired {
        let fields = installed::fields(
            &held.package.info,
            &held.planned.architecture,
            held.size,
            &held.package.control_identity,
        );
        let record = Record::from_fields(DIALECT, fields).map_err(|err| {
            AlpineError::container(
                held.path.display().to_string(),
                format!("its fields do not read: {err}"),
            )
        })?;
        records.push(record);
    }
    let request = resolve::request_of(acquired.iter().map(|held| held.planned.name.as_str()))
        .map_err(AlpineError::config)?;
    Ok(ferrata::resolve::order(&records, &request))
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::IdentityMap;
    use crate::provision::alpine::archive::fixture::{acquired_from, container_of};

    #[test]
    fn a_package_its_install_if_brought_in_is_installed_after_the_condition() {
        // apk adds an `install_if` package to a transaction only once what the
        // condition names is in it. The launch helper needs nothing of `dbus`,
        // and its group is the one `dbus`'s pre-install creates, so ordered by
        // its dependencies alone it would be given its owner before the group
        // exists.
        let scratch = Scratch::new("alpine-install-if-order");
        let empty = ferroday_cage_testkit::tar::Tar::new().finish();
        let acquired = [
            acquired_from(
                &scratch,
                &container_of(
                    "pkgname = dbus-daemon-launch-helper\npkgver = 1-r0\narch = x86_64\n\
                     size = 1\ninstall_if = dbus=1-r0\n",
                    &empty,
                ),
            ),
            acquired_from(
                &scratch,
                &container_of(
                    "pkgname = dbus\npkgver = 1-r0\narch = x86_64\nsize = 1\n",
                    &empty,
                ),
            ),
        ];
        let names: Vec<&str> = install_order(&acquired)
            .expect("the packages read as records")
            .into_iter()
            .map(|at| acquired[at].package.info.name.as_str())
            .collect();
        assert_eq!(names, ["dbus", "dbus-daemon-launch-helper"]);
    }

    #[test]
    fn the_preflight_asks_the_callers_delegate_for_a_range_map() {
        // A map only a site-specific delegate can establish is one the bundled
        // chain cannot, so the refusal that stops a bootstrap before any
        // download has to come from the delegate the caller supplied.
        use crate::idmap::testing::{Asked, Scripted};

        let delegate = Scripted::refusing("the caller's delegate refuses");
        let alpine = Alpine::builder("v3.23")
            .architecture(host_architecture())
            .identity_map(IdentityMap::Subordinate)
            .id_mapper(delegate.clone())
            .build()
            .expect("the bootstrap configures");
        let err = preflight(&alpine).expect_err("the delegate refuses the map");
        assert!(
            matches!(&err, AlpineError::Config { reason, .. } if reason.contains("the caller's delegate refuses")),
            "{err}",
        );
        assert_eq!(delegate.asked(), [Asked::Resolve(IdentityMap::Subordinate)]);
    }
}
