//! An Alpine run. [`preflight`] holds what must be true before anything is
//! downloaded, and [`install`] is the one body a bootstrap and a layered build
//! share: it resolves or reads the plan, acquires its packages, lays them down
//! in the order apk installs them, and configures them.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use ferrata::record::Record;

use super::super::PackageCache;
use super::super::error::ProvisionError;
use super::super::identity::Ownership;
use super::super::layer::Rooting;
use super::super::rooted::Rooted;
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
pub(super) fn preflight(alpine: &Alpine) -> Result<(), AlpineError> {
    if alpine.extract_only {
        return Ok(());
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
    crate::provision::preflight::whole_root_preflight(
        alpine.base_layer.is_some(),
        "provision::ensure",
        "Alpine::stage_layer",
    )
    .map_err(|reason| ProvisionError::from(AlpineError::config(reason)))?;
    preflight(alpine).map_err(ProvisionError::from)?;
    install(alpine, staging, None, observer)
}

/// Resolve or read the plan, fetch and verify every package, lay the closure
/// down, and configure it.
///
/// `into` is the tree being written — a whole root for a bootstrap, the overlay
/// upper for a layered build — and `base` is the provisioned root beneath it
/// where there is one. One body serves both so that a layered build differs from
/// a bootstrap in what it resolves against and where its scripts are rooted, and
/// in nothing else.
pub(super) fn install(
    alpine: &mut Alpine,
    into: &Path,
    base: Option<&Base>,
    observer: &mut dyn AlpineObserver,
) -> Result<(), ProvisionError> {
    // A plan is the resolution: no index is fetched, which is the whole of what
    // installing from one saves. It is reported as it stands rather than
    // re-projected, so an observer sees the same event either way. A resolution
    // also says the order apk installs its packages in; a plan is ordered once
    // its packages are in hand.
    let (plan, resolved_order) = match alpine.plan.clone() {
        Some(plan) => (plan, None),
        None => {
            let resolved = alpine
                .resolve_over(base, observer)
                .map_err(ProvisionError::from)?;
            (resolved.plan, Some(resolved.order))
        }
    };
    observer.progress(AlpineEvent::Resolved { plan: &plan });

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
    // What a directory the host side carries up from the base is re-owned
    // through: the map the install scripts run under.
    let ownership = Ownership::new(&alpine.identity_map, alpine.id_mapper.as_ref());
    let state = bootstrap::State {
        world: &world,
        architecture: &alpine.architecture,
        sources: &sources,
        repositories: &alpine.repositories,
        beneath: beneath.as_ref(),
        ownership: &ownership,
    };

    if let Some(base) = base {
        refuse_carried(&plan, base).map_err(ProvisionError::from)?;
    }

    // The cache disposes of itself when this frame ends, on the failure paths
    // below as on the success path.
    let cache = PackageCache::beside(into, alpine.cache_dir.as_deref(), APK_CACHE)?;
    let acquired = acquire(
        &mut *alpine.fetcher,
        &plan,
        &alpine.repositories,
        &alpine.architecture,
        cache.path(),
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
        &acquired,
        &alpine.architecture,
        &order,
        observer,
    )?;

    // After every package's files are down, so this overwrites what they
    // shipped, and before any script runs, so a script reads what was injected.
    if let Some(overlay) = &alpine.overlay {
        crate::provision::extract::overlay_tree(
            into,
            overlay,
            base.map(|base| (base.path(), &ownership)),
        )?;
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
            identity_map: &alpine.identity_map,
            id_mapper: alpine.id_mapper.as_ref(),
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
    // Sorted as `apk` writes it, so the merged root's file is one list rather
    // than the base's followed by the increment's.
    let mut world = joined(base.map_or(&[], Base::world), wanted);
    world.sort();
    let sources = joined(
        base.map_or(&[], Base::repositories),
        alpine
            .repositories
            .iter()
            .flat_map(crate::provision::alpine::Repository::sources),
    );
    (world, sources)
}

/// Refuses an increment that names a package the base already carries.
///
/// The resolver reports this as the upgrade it is, with the dependency that
/// forced it; a plan reaches here without having been resolved against this
/// base at all, so the check is made against the plan rather than only inside
/// the resolution.
pub(super) fn refuse_carried(plan: &Plan, base: &Base) -> Result<(), AlpineError> {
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

/// A resolution: the plan it projects to, and the order apk installs its
/// packages in.
pub(super) struct Resolved {
    /// The packages to install, in name order, and what they were resolved
    /// against.
    pub(super) plan: Plan,
    /// The same packages' names, in the order apk installs them, which is the
    /// order they are laid down and configured in.
    pub(super) order: Vec<String>,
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
    use std::sync::Arc;

    use super::*;
    use crate::provision::alpine::archive::fixture::{acquired_from, container_of};
    use crate::scratch::Scratch;
    use crate::{IdMapper, IdentityMap};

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
        #[derive(Debug, Clone, Default)]
        struct Refusing {
            asked: Arc<std::sync::Mutex<usize>>,
        }
        impl IdMapper for Refusing {
            fn resolve(
                &self,
                _request: &IdentityMap,
            ) -> Result<crate::ResolvedMap, crate::IdMapError> {
                *self.asked.lock().unwrap() += 1;
                Err(crate::IdMapError::unsatisfiable(
                    "the caller's delegate refuses",
                ))
            }
            fn apply(&self, _pid: u32, _map: &crate::ResolvedMap) -> Result<(), crate::IdMapError> {
                unreachable!("a refused map is never applied")
            }
        }

        let delegate = Refusing::default();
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
        assert_eq!(*delegate.asked.lock().unwrap(), 1);
    }
}
