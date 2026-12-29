//! A Debian run. [`preflight`] holds what must be true before anything is
//! fetched; [`resolution`] is what every call works from, the builder's plan or
//! a resolution, which the read calls answer with too; and [`install`] is the
//! one body a bootstrap and a layered build share: it acquires the packages,
//! extracts them into the tree, and configures them.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use super::super::error::ProvisionError;
use super::super::extract::{Extraction, Placement};
use super::super::identity::Ownership;
use super::super::rooted::Rooted;
use super::super::stated::{Stated, StatedOwner, StatedOwners};
use super::super::{PackageCache, PlanKind, cache};
use super::archive::{Wanted, acquire_debs, fetch_archives, private_copy, verify_deb};
use super::base::{Base, InstalledSet};
use super::bootstrap::{Installable, StatOverride};
use super::error::DebianError;
use super::event::{DebianEvent, DebianObserver};
use super::index::Package;
use super::plan::Plan;
use super::{DEB_CACHE, Debian, arch, bootstrap, deb, resolve};

/// The mode a bootstrapped rootfs's own root directory takes.
///
/// The mode `base-files` ships `/` as, applied to the tree being assembled
/// rather than read off whichever package was extracted last; see
/// [`extract_packages`].
const ROOTFS_ROOT_MODE: u32 = 0o755;

/// The checks a call that runs the target's binaries makes before anything is
/// fetched, the same fail-early posture for a whole root and an increment: the
/// host must be able to run the target's binaries, and the identity map must
/// be establishable. An extract-only call runs nothing and makes neither.
///
/// Answers the ownership the call's sandboxes run under; see
/// [`sandbox_preflight`](crate::provision::preflight::sandbox_preflight).
pub(super) fn preflight(debian: &Debian) -> Result<Ownership, ProvisionError> {
    if debian.extract_only {
        return Ok(Ownership::new(
            &debian.identity_map,
            debian.id_mapper.as_ref(),
        ));
    }
    arch::preflight_foreign(&arch::host_architecture(), &debian.architecture)
        .map_err(ProvisionError::from)?;
    crate::provision::preflight::sandbox_preflight(&debian.identity_map, debian.id_mapper.as_ref())
        .map_err(|reason| ProvisionError::from(DebianError::config(reason)))
}

/// Resolve or take the plan, acquire every package, lay the packages down, and
/// configure them.
///
/// `into` is the tree being written, a whole root for a bootstrap or the
/// overlay upper for a layered build, and `base` is the configured root beneath
/// it where there is one. `ownership` is what [`preflight`] answered. One body
/// serves both, so a layered build differs from
/// a bootstrap in what it resolves against and where its waves are rooted, and
/// in nothing else.
///
/// An increment with nothing in it, every package asked for already in the
/// base or a plan that names none, takes every step over no package, and its
/// configure runs no dpkg wave. The pre-configure overlay is still the
/// caller's configuration of the build root, the root keeps the mode a rootfs
/// root has, and what a run does not keep is cleared: whether the packages
/// asked for were already in the base is no reason for the root to differ.
pub(super) fn install(
    debian: &mut Debian,
    into: &Path,
    base: Option<&Base>,
    ownership: &Ownership,
    observer: &mut dyn DebianObserver,
) -> Result<(), ProvisionError> {
    let packages = resolution(debian, base.map(Base::installed), observer)
        .map_err(ProvisionError::from)?
        .wanted();
    // Exhaustive, with no `..`: a field added to the provisioner stops this
    // compiling until someone decides whether an install reads it.
    let Debian {
        architecture,
        repositories,
        extract_only,
        cache_dir,
        overlay,
        source_date_epoch,
        fetcher,
        // What `ownership` was made of.
        identity_map: _,
        id_mapper: _,
        // Read by the resolution above rather than here.
        plan: _,
        base_priority: _,
        includes: _,
        excludes: _,
        pin: _,
        // The suite names the release a resolution checks against, which
        // the repository at index zero already carries.
        suite: _,
    } = debian;
    let (cache_dir, overlay) = (cache_dir.as_deref(), overlay.as_deref());
    let (extract_only, source_date_epoch) = (*extract_only, *source_date_epoch);

    // The cache, the caller's shared one or a sibling of the tree, disposes of
    // itself when this frame ends, on the failure paths below as on the
    // success path, and so does a private copy taken from it.
    let archives = PackageCache::beside(into, cache_dir, DEB_CACHE)?;
    let installables = acquire_debs(
        fetcher.as_mut(),
        repositories,
        &packages,
        &archives,
        observer,
    )?;
    let private = private_copy(into, cache_dir, &installables)?;
    let installing = private.as_ref().unwrap_or(&archives).path();
    let LaidDown {
        statoverride,
        stated,
    } = extract_packages(
        into,
        base.map(|base| (base.path(), ownership.clone())),
        architecture,
        &installables,
        installing,
        observer,
    )?;
    if extract_only {
        return Ok(());
    }

    let env = maintainer_env(source_date_epoch);
    let wave = bootstrap::Configure {
        archives_host: installing,
        installables: &installables,
        statoverride: &statoverride,
        stated: &stated,
        identity_map: ownership.map(),
        id_mapper: ownership.mapper(),
        env: &env,
        source_date_epoch,
    };
    bootstrap::configure(
        into,
        base.map(Base::path),
        &wave,
        repositories,
        overlay,
        observer,
    )
    .map_err(ProvisionError::from)?;
    // The read-only archives bind left an empty mount point in the tree.
    // Removed as the empty directory it is: anything else at the name is not
    // the launch's to take.
    let _ = std::fs::remove_dir(into.join(bootstrap::ARCHIVES.trim_start_matches('/')));
    Ok(())
}

/// What a call installs: the plan the builder was given, or a resolution.
pub(super) enum Resolution {
    /// The plan set with [`DebianBuilder::plan`], installed verbatim.
    ///
    /// [`DebianBuilder::plan`]: crate::provision::debian::DebianBuilder::plan
    Given(Plan),
    /// The packages a resolution selected, and the plan they project to.
    Resolved {
        /// The selected packages, each with every digest its index records.
        packages: Vec<Package>,
        /// The plan they project to.
        plan: Plan,
    },
}

impl Resolution {
    /// The plan: the one given, or the one the resolution projects to.
    pub(super) fn into_plan(self) -> Plan {
        match self {
            Resolution::Given(plan) => plan,
            Resolution::Resolved { plan, .. } => plan,
        }
    }

    /// The packages to acquire. An install takes its packages from the
    /// resolution, and the archive state goes to the
    /// [`Resolved`](DebianEvent::Resolved) event and no further.
    fn wanted(&self) -> Vec<Wanted> {
        match self {
            Resolution::Given(plan) => plan.packages.iter().map(Wanted::from_planned).collect(),
            Resolution::Resolved { packages, .. } => {
                packages.iter().map(Wanted::from_package).collect()
            }
        }
    }
}

/// The resolution a call works from: the plan the builder was given, or the
/// configured packages resolved over `base`, a layered build's base layer.
///
/// A plan set with [`DebianBuilder::plan`] *is* the resolution: an install
/// fetches no release and no index, which is the whole of what installing from
/// one saves, and installs it verbatim; beside a base it is the increment.
/// Resolving afresh would answer with a different closure from the one the
/// same value installs, and the plan is recommended as a build-cache key,
/// where a key that does not describe what is built is worse than none. It is
/// reported as the resolved manifest, as it stands rather than re-projected,
/// so an observer sees the same event either way.
///
/// One function for every call that resolves, the read halves and the
/// installs, whole-root and layered, so the plan a caller previews and the
/// plan a call installs come from one code path and cannot drift apart.
///
/// [`DebianBuilder::plan`]: crate::provision::debian::DebianBuilder::plan
pub(super) fn resolution(
    debian: &mut Debian,
    base: Option<&InstalledSet>,
    observer: &mut dyn DebianObserver,
) -> Result<Resolution, DebianError> {
    if let Some(plan) = &debian.plan {
        observer.progress(DebianEvent::Resolved { plan });
        return Ok(Resolution::Given(plan.clone()));
    }
    let (packages, plan) = resolve_over(debian, base, observer)?;
    Ok(Resolution::Resolved { packages, plan })
}

/// Fetches and verifies every repository's release and index, merges the
/// indexes, and resolves the install closure over `base` where there is one,
/// downloading nothing; reports the plan the closure projects to through the
/// [`Resolved`](DebianEvent::Resolved) event, and returns it with the packages.
///
/// Each repository's release is verified against that repository's own keyring
/// and bound to its own suite; freshness is enforced on each release unless its
/// repository trusts unsigned, waives it, or the release came from one of its
/// snapshot backstops. The per-component indexes are tagged with their
/// repository's index and merged, each name ranked across the union as
/// [`Index::merge`] ranks it, so the resolved set draws each package from the
/// repository that ships its winning version.
///
/// A whole root is seeded with the base system, from the primary's index
/// alone, and with `apt`. An increment has no such seed: `base`, the base
/// layer's configured set and the virtuals it provides, supplies both and is
/// treated as satisfied, so only the delta the base does not already carry is
/// selected, and the root base and delta make together is held to every
/// dependency it carries, as [`resolve::resolve_seeded`] describes.
///
/// The plan names the primary repository's suite, the one the caller
/// requested; it always exists, as the builder seeds element zero with the
/// primary.
///
/// [`Index::merge`]: crate::provision::debian::index::Index::merge
fn resolve_over(
    debian: &mut Debian,
    base: Option<&InstalledSet>,
    observer: &mut dyn DebianObserver,
) -> Result<(Vec<Package>, Plan), DebianError> {
    let archives = fetch_archives(
        debian.fetcher.as_mut(),
        &debian.repositories,
        &debian.architecture,
        debian.cache_dir.as_deref(),
        observer,
    )?;
    let index = archives.merged(&debian.architecture, &debian.pin, observer)?;

    observer.progress(DebianEvent::Resolving);
    let (packages, refusals) = match base {
        None => {
            let mut seed = index.base_seed(debian.base_priority);
            seed.push("apt".to_string());
            resolve::resolve(&index, &seed, &debian.includes, &debian.excludes)
        }
        Some(installed) => {
            resolve::resolve_seeded(&index, &[], &debian.includes, &debian.excludes, installed)
        }
    };
    report_refusals(refusals, observer)?;

    let suite = debian
        .repositories
        .first()
        .map_or("", |repository| repository.suite.as_str());
    let plan = Plan::project(
        PlanKind::over(base.is_some()),
        suite,
        &debian.architecture,
        &packages,
        &archives.states,
    );
    observer.progress(DebianEvent::Resolved { plan: &plan });
    Ok((packages, plan))
}

/// Reports every refusal a resolution collected, then fails with all of them
/// named. A resolution that refused nothing returns `Ok` and reports nothing.
///
/// The two halves are both the point. The events let a caller watching progress
/// see each refusal as its own item, which is what a list a user has to correct
/// wants to be; the error carries the same set as one sentence, for the caller
/// who only ever sees the failure. Neither is a summary of the other.
///
/// A resolution that refused the pin fails with [`DebianError::Pin`] instead,
/// naming every package the pin could not be held to, as a pin the archives
/// cannot supply fails before the resolution starts. Every refusal, the pin's
/// and the rest, is still reported as an event.
fn report_refusals(
    refusals: resolve::Refusals,
    observer: &mut dyn DebianObserver,
) -> Result<(), DebianError> {
    if refusals.is_empty() {
        return Ok(());
    }
    for refusal in refusals.iter() {
        observer.progress(DebianEvent::Unsatisfiable {
            requirement: refusal.requirement(),
            required_by: refusal.required_by(),
            reason: &refusal.reason(),
        });
    }
    for conflict in refusals.conflicts() {
        observer.progress(DebianEvent::Conflict {
            relation: &conflict.relation,
            stated_by: &conflict.stated_by,
            stated_in_base: conflict.stated_in_base,
            against: &conflict.against,
            against_in_base: conflict.against_in_base,
        });
    }
    let unheld = refusals.unheld();
    if !unheld.is_empty() {
        return Err(DebianError::Pin { unheld });
    }
    Err(DebianError::Resolve {
        reason: refusals.describe(),
    })
}

/// What the configuration is told of the files [`extract_packages`] laid down.
struct LaidDown {
    /// One record per path a package ships with an owner other than root, which
    /// the single-identity map cannot express.
    statoverride: StatOverride,
    /// The same entries, and the owner each is given under a range map.
    stated: Vec<Stated>,
}

/// Lays every package's files into `staging`, returning what the configuration
/// is told of those a package ships with an owner other than root
/// ([`LaidDown`]). A whole root gets the merged-usr farm first and an empty
/// dpkg database last.
///
/// The statoverride is not written here: dpkg rejects one naming `root` until
/// `base-passwd` has created `/etc/passwd`, so configuration writes it after
/// the base-passwd wave. An extract-only rootfs, which never configures, does
/// not carry it.
///
/// An increment is extracted into an overlay upper, where the base's own dpkg
/// database, seen through the overlay, is left untouched, so no empty database
/// is written over it. `over` is that base, and the base decides the layout:
/// every entry is placed through it
/// ([`Extraction::over`]), so a package shipping a legacy top-level path lands
/// in `usr` exactly where the base's merged-usr links send it, and no farm is
/// laid into the upper. A farm there would shadow whatever the base holds at
/// those names, a base that keeps `/bin` a directory included. The base comes
/// with the identity map the upper is owned through, which a directory the
/// extraction carries up from it is given the base's ownership through.
fn extract_packages(
    staging: &Path,
    over: Option<(&Path, Ownership)>,
    architecture: &str,
    installables: &[Installable],
    archives_host: &Path,
    observer: &mut dyn DebianObserver,
) -> Result<LaidDown, ProvisionError> {
    let whole = over.is_none();
    if whole {
        create_merged_usr(staging, architecture)?;
    }
    let (over, ownership) = over.unzip();

    // Every `.deb` ships a `./` entry, so the tree being assembled would
    // otherwise take the mode and modification time of whichever package
    // happened to be extracted last. A rootfs root is `0755`, the mode
    // `base-files` itself ships, and stating it keeps the published directory
    // independent of both the package set and the caller's umask.
    let mut extraction = Extraction::new(staging)?
        .root_mode(ROOTFS_ROOT_MODE)
        .over(over)?
        .owned_through(ownership.unwrap_or_default());
    let beneath = over
        .map(|base| Rooted::open(base).map_err(ProvisionError::at("opening the base", base)))
        .transpose()?;
    let mut statoverride = StatOverride::default();
    let mut stated = StatedOwners::new();
    // A statoverride record is one newline-terminated line; a path component
    // carrying an embedded newline would split into a second, forged record
    // (a setuid grant on an unrelated path, say). A conforming .deb never
    // ships such a path, and the signed digest chain keeps a mirror from
    // forging one, so this is defense in depth for an unreachable case: reject
    // rather than emit a line the framing cannot be trusted to contain.
    let mut malformed: Option<(&str, Vec<Vec<u8>>)> = None;
    for installable in installables {
        // A package boundary again. A whole root's staging tree is removed when
        // this returns an error, and an increment's upper, which its caller may
        // keep, has its directories settled as the extraction is dropped.
        if observer.cancelled() {
            return Err(ProvisionError::Cancelled);
        }
        observer.progress(DebianEvent::Extracting {
            package: &installable.name,
        });
        let filename = installable
            .deb_path
            .rsplit('/')
            .next()
            .expect("the deb path has a file name");
        let path = archives_host.join(filename);
        let mut file = cache::open_own_entry(&path)
            .map_err(ProvisionError::at("reading the package", &path))?;
        // Verified against the digest the package was acquired under, unless it
        // is the very file the download was verified as, in a directory only
        // this run writes: a copy out of the caller's cache has not been
        // verified itself (see `private_copy`). The file read here is the one
        // every dpkg wave reads later, so this is also the check that covers
        // dpkg's read.
        //
        // Streamed, and the extraction that follows streams too, so installing a
        // kernel package costs the memory of installing a shell script — the
        // property the download and `Pool::publish` both keep, held to here as
        // well. `extract_deb` rewinds before it seeks to the data member, so the
        // digest pass leaving the file at its end costs nothing.
        let checked = installable.checked.as_ref();
        if !checked.is_some_and(|checked| checked.is(&file)) {
            verify_deb(
                &mut file,
                &path,
                &path.display().to_string(),
                &installable.digests,
            )
            .map_err(ProvisionError::from)?;
        }
        deb::extract_deb(
            &path,
            &mut file,
            &mut extraction,
            &mut |entry, components| {
                let owner = StatedOwner::of(entry);
                let owned = owner.is_some();
                stated.record(components.join(&b'/'), owner, ());
                if owned {
                    if components
                        .iter()
                        .any(|component| component.contains(&b'\n'))
                    {
                        malformed.get_or_insert_with(|| (&installable.name, components.to_vec()));
                        return Ok(Placement::Write);
                    }
                    statoverride.record(entry.mode(), absolute_path(components));
                }
                // A `.deb`'s files are dpkg's to arbitrate, so every entry is
                // written but one: what the base holds beneath `/etc`, which may
                // be a conffile something has changed since. Laid here it would
                // hide the base's file from dpkg, which keeps a changed conffile
                // and lays any other file itself in the unpack wave.
                let held = match &beneath {
                    Some(base) if components.first().is_some_and(|top| top == b"etc") => {
                        holds_file(base, components)?
                    }
                    _ => false,
                };
                Ok(match held {
                    true => Placement::Skip,
                    false => Placement::Write,
                })
            },
            &mut || observer.cancelled(),
        )?;
    }
    if let Some((package, components)) = malformed {
        return Err(ProvisionError::from(DebianError::MalformedEntry {
            package: package.to_string(),
            path: absolute_path(&components),
        }));
    }
    // Asked before the directories are given their modes, one of which may deny
    // its owner the way to what is in it.
    let tree = Rooted::open(staging)
        .map(Rooted::building)
        .map_err(ProvisionError::at("opening the tree", staging))?;
    let stated = stated
        .laid(&tree, beneath.as_ref())
        .map_err(DebianError::from)
        .map_err(ProvisionError::from)?
        .into_iter()
        .map(|(entry, ())| entry)
        .collect();
    extraction.finalize()?;
    if whole {
        init_dpkg_database(staging)?;
    }
    Ok(LaidDown {
        statoverride,
        stated,
    })
}

/// Whether a layered build's `base` holds anything but a directory at the path
/// `components` spell.
fn holds_file(base: &Rooted, components: &[Vec<u8>]) -> Result<bool, ProvisionError> {
    let path = components.join(&b'/');
    let path = Path::new(OsStr::from_bytes(&path));
    let held = base
        .stat(path)
        .map_err(ProvisionError::at("inspecting", base.path(path)))?;
    Ok(held.is_some_and(|stat| !stat.is_directory()))
}

/// Creates the merged-usr symlink farm for `architecture` in `staging`.
fn create_merged_usr(staging: &Path, architecture: &str) -> Result<(), ProvisionError> {
    for dir in arch::merged_usr_dirs(architecture) {
        let target = staging.join("usr").join(dir);
        std::fs::create_dir_all(&target).map_err(ProvisionError::at("creating", &target))?;
        let link = staging.join(dir);
        if !arch::exists(&link) {
            std::os::unix::fs::symlink(format!("usr/{dir}"), &link)
                .map_err(ProvisionError::at("linking", &link))?;
        }
    }
    Ok(())
}

/// Initializes the dpkg database: empty `status` and `available`, and the
/// working directories dpkg expects.
///
/// It runs after every package's files are laid down, so a package is free to
/// have shipped any of these paths, a symbolic link out of the tree among
/// them. Every step therefore goes through [`Rooted`]:
/// a link resolves inside the tree, as it does for dpkg reading it from inside
/// the sandbox, and a name already taken is left as the package laid it.
fn init_dpkg_database(staging: &Path) -> Result<(), ProvisionError> {
    let tree = Rooted::open(staging)
        .map(Rooted::building)
        .map_err(ProvisionError::at("opening the tree", staging))?;
    for dir in ["var/lib/dpkg/info", "var/lib/dpkg/updates"] {
        tree.create_dir_all(dir)
            .map_err(ProvisionError::at("creating", tree.path(dir)))?;
    }
    for file in ["var/lib/dpkg/status", "var/lib/dpkg/available"] {
        let taken = tree
            .exists(file)
            .map_err(ProvisionError::at("inspecting", tree.path(file)))?;
        if !taken {
            tree.write(file, b"")
                .map_err(ProvisionError::at("writing", tree.path(file)))?;
        }
    }
    Ok(())
}

/// The maintainer-script environment: non-interactive, deterministic locale
/// and timezone, and the caller's `SOURCE_DATE_EPOCH` where one was set.
fn maintainer_env(source_date_epoch: Option<i64>) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = [
        ("DEBIAN_FRONTEND", "noninteractive"),
        ("DEBCONF_NONINTERACTIVE_SEEN", "true"),
        ("LC_ALL", "C.UTF-8"),
        ("TZ", "UTC"),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_string(), value.to_string()))
    .collect();
    if let Some(epoch) = source_date_epoch {
        env.push(("SOURCE_DATE_EPOCH".to_string(), epoch.to_string()));
    }
    env
}

/// Joins path components into an absolute path for a statoverride line.
///
/// Components are lossily decoded as UTF-8. Debian policy requires package
/// paths to be UTF-8, so a conforming archive round-trips exactly; a
/// non-UTF-8 path would be mangled here, which dpkg then rejects at
/// configuration rather than mis-applying an override.
fn absolute_path(components: &[Vec<u8>]) -> String {
    let mut path = String::from("/");
    for (i, component) in components.iter().enumerate() {
        if i > 0 {
            path.push('/');
        }
        path.push_str(&String::from_utf8_lossy(component));
    }
    path
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::provision::debian::archive::fixture::{data_tar, deb_of, installables};
    use crate::provision::debian::{Debian, Silent};

    #[test]
    fn a_source_date_epoch_reaches_the_maintainer_scripts_only_when_set() {
        let named = |env: &[(String, String)]| {
            env.iter()
                .find(|(name, _)| name == "SOURCE_DATE_EPOCH")
                .map(|(_, value)| value.clone())
        };
        assert_eq!(named(&maintainer_env(None)), None);
        assert_eq!(
            named(&maintainer_env(Some(1_700_000_000))).as_deref(),
            Some("1700000000"),
        );

        let debian = Debian::builder("trixie")
            .source_date_epoch(1_700_000_000)
            .build()
            .expect("the builder validates");
        assert_eq!(debian.source_date_epoch, Some(1_700_000_000));
    }

    #[test]
    fn two_packages_shipping_one_owned_path_derive_one_statoverride_record() {
        // dpkg treats two records for one path as an unrecoverable fatal error,
        // and a closure reaches that honestly: a package that `Replaces` files
        // of another without conflicting with it ships a path the other ships
        // too, and both are selected, and tar permits one data.tar to list a
        // path twice besides. Both shapes are here, and both have to collapse.
        let dir = Scratch::new("statoverride-duplicate");
        let archives = dir.join("archives");
        let staging = dir.join("staging");
        std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

        let first = deb_of(&data_tar(&[("./usr/sbin/helper", 0o2755, 0, 42)]));
        let second = deb_of(&data_tar(&[
            // The same path a second package already shipped, at another mode.
            ("./usr/sbin/helper", 0o4755, 0, 42),
            // And a path this one lists twice within its own data member.
            ("./usr/bin/tool", 0o2755, 0, 42),
            ("./usr/bin/tool", 0o755, 0, 42),
        ]));
        let install = installables(&archives, &[("first", first), ("second", second)]);

        let laid = extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent)
            .expect("both packages extract");

        // One record per path, each carrying the mode of the file that survived
        // — the last entry to describe it, which is the extraction's own rule.
        assert_eq!(
            laid.statoverride.render(),
            "root root 755 /usr/bin/tool\nroot root 4755 /usr/sbin/helper\n",
        );
    }

    #[test]
    fn a_directory_its_owner_cannot_search_holds_what_the_packages_ship_in_it() {
        // One extraction serves every package, so none is refused by the mode
        // another gave a directory, and what was laid down there is read before
        // the directories have their modes.
        let dir = Scratch::new("closed-directory");
        let archives = dir.join("archives");
        let staging = dir.join("staging");
        std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
        let shipping = |file: &str| {
            deb_of(&data_tar(&[
                ("./srv/closed/", 0o400, 0, 0),
                (file, 0o644, 5, 5),
            ]))
        };
        let install = installables(
            &archives,
            &[
                ("first", shipping("./srv/closed/one")),
                ("second", shipping("./srv/closed/two")),
            ],
        );
        extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent)
            .expect("both packages extract");
        let closed = staging.join("srv/closed");
        assert_eq!(ferroday_cage_testkit::scratch::mode_of(&closed), 0o400);
        assert_eq!(
            ferroday_cage_testkit::scratch::entries(&closed),
            ["one", "two"],
        );
    }

    #[test]
    fn a_package_is_verified_unless_it_is_the_file_the_run_verified() {
        let dir = Scratch::new("deb-checked");
        let archives = dir.join("archives");
        let deb = deb_of(&data_tar(&[("./usr/bin/tool", 0o755, 0, 0)]));
        let mut install = installables(&archives, &[("tool", deb.clone())]);
        let path = archives.join(install[0].deb_path.rsplit('/').next().unwrap());
        // A package that would not verify again.
        install[0].digests =
            crate::provision::debian::digests::Digests::new(Some("0".repeat(64)), None).unwrap();
        let extracted = |install: &[Installable], root: &str| {
            let staging = dir.join(root);
            std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
            extract_packages(&staging, None, "amd64", install, &archives, &mut Silent)
                .map(|_| staging.join("usr/bin/tool").is_file())
        };

        extracted(&install, "caller").expect_err("one with no record of its check is verified");

        let open = || std::fs::File::open(&path).expect("the package opens");
        install[0].checked = Some(cache::Checked::of(&open()));
        assert!(extracted(&install, "own").expect("the file verified is extracted"));

        cache::seed(&path, [&deb[..], b"\n"].concat());
        extracted(&install, "written").expect_err("a file written since is verified");
    }

    #[test]
    fn the_database_is_laid_beneath_directories_a_package_closed() {
        for (closed, mode) in [
            ("var/lib", 0o555),
            ("var/lib", 0o000),
            ("var/lib/dpkg", 0o555),
            ("var/lib/dpkg", 0o000),
        ] {
            let dir = Scratch::new("closed-database");
            let archives = dir.join("archives");
            let staging = dir.join("staging");
            std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
            let shipped = deb_of(&data_tar(&[
                (&format!("./{closed}/"), mode, 0, 0),
                // One the database keeps as its package laid it.
                ("./var/lib/dpkg/available", 0o600, 0, 0),
            ]));
            let install = installables(&archives, &[("shipper", shipped)]);
            extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent)
                .unwrap_or_else(|err| {
                    panic!("{closed} at {mode:o}: {}", crate::ErrorChain::new(&err))
                });
            let closed = staging.join(closed);
            assert_eq!(ferroday_cage_testkit::scratch::mode_of(&closed), mode);
            std::fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
            assert_eq!(
                ferroday_cage_testkit::scratch::entries(&staging.join("var/lib/dpkg")),
                ["available", "info", "status", "updates"],
            );
            assert_eq!(
                ferroday_cage_testkit::scratch::mode_of(staging.join("var/lib/dpkg/available")),
                0o600,
            );
        }
    }

    #[test]
    fn an_unrepresentable_path_is_refused_naming_its_package_with_its_control_characters_escaped() {
        // The path is the package's own spelling, and the newline that makes
        // it unrepresentable in a statoverride record is a control character
        // the refusal would otherwise write to the terminal raw, beside
        // whatever else the path carries.
        let hostile = ferroday_cage_testkit::hostile::TEXT;
        let dir = Scratch::new("malformed-entry");
        let archives = dir.join("archives");
        let staging = dir.join("staging");
        std::fs::create_dir_all(&staging).expect("the staging tree is creatable");
        let path = format!("./usr/sbin/{hostile}\nhelper");
        let shipped = deb_of(&data_tar(&[(path.as_str(), 0o4755, 0, 42)]));
        let install = installables(&archives, &[("shipper", shipped)]);

        let Err(ProvisionError::Other { source }) =
            extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent)
        else {
            panic!("the path is refused");
        };
        let refused = source
            .downcast_ref::<DebianError>()
            .expect("the refusal is the layer's own");
        assert!(
            matches!(refused, DebianError::MalformedEntry { package, .. } if package == "shipper"),
            "{refused:?}",
        );
        ferroday_cage_testkit::hostile::assert_escaped(
            &crate::ErrorChain::new(refused).to_string(),
        );
    }

    #[test]
    fn an_increment_takes_its_layout_from_the_base_it_is_staged_over() {
        // A whole root is given the merged-usr farm; an increment is not, since
        // its base already decides what `/bin` is. Over a merged-usr base the
        // package's `bin/` entry goes through the base's link, carried up into
        // the upper. Over a base that keeps `/bin` a directory, it merges with
        // that directory, where a farm in the upper would have hidden it behind
        // a link.
        let dir = Scratch::new("layered-layout");
        let archives = dir.join("archives");
        let tool = deb_of(&data_tar(&[("./bin/tool", 0o755, 0, 0)]));
        let install = installables(&archives, &[("tool", tool)]);

        let merged = dir.join("merged-base");
        std::fs::create_dir_all(merged.join("usr/bin")).expect("the base is laid out");
        std::os::unix::fs::symlink("usr/bin", merged.join("bin")).expect("a link");
        let upper = dir.join("upper-merged");
        std::fs::create_dir_all(&upper).expect("the upper is creatable");
        extract_packages(
            &upper,
            Some((&merged, Ownership::default())),
            "amd64",
            &install,
            &archives,
            &mut Silent,
        )
        .expect("the increment extracts");
        assert!(upper.join("usr/bin/tool").is_file());
        assert_eq!(
            std::fs::read_link(upper.join("bin")).expect("the base's link is carried up"),
            Path::new("usr/bin"),
        );
        assert!(
            std::fs::symlink_metadata(upper.join("lib")).is_err(),
            "no farm is laid into the upper",
        );

        let split = dir.join("split-base");
        std::fs::create_dir_all(split.join("bin")).expect("the base is laid out");
        std::fs::create_dir_all(split.join("usr/bin")).expect("the base is laid out");
        let upper = dir.join("upper-split");
        std::fs::create_dir_all(&upper).expect("the upper is creatable");
        extract_packages(
            &upper,
            Some((&split, Ownership::default())),
            "amd64",
            &install,
            &archives,
            &mut Silent,
        )
        .expect("the increment extracts");
        assert!(
            std::fs::symlink_metadata(upper.join("bin"))
                .expect("the upper holds the directory")
                .is_dir(),
            "a directory that merges with the base's own",
        );
        assert!(upper.join("bin/tool").is_file());
        assert!(!upper.join("usr/bin/tool").exists());
    }

    #[test]
    fn an_increment_leaves_what_the_base_holds_beneath_etc_to_dpkg() {
        // An increment can upgrade a package of the base's whose conffile the
        // base's overlay, or an administrator, has changed. dpkg keeps it, where
        // it finds it: the package's copy laid into the upper would be the one
        // it found.
        let dir = Scratch::new("layered-conffile");
        let archives = dir.join("archives");
        let tool = deb_of(&data_tar(&[
            ("./etc/", 0o755, 0, 0),
            ("./etc/tool.conf", 0o644, 0, 0),
            ("./etc/new.conf", 0o644, 0, 0),
            ("./usr/bin/tool", 0o755, 0, 0),
        ]));
        let install = installables(&archives, &[("tool", tool)]);
        let base = dir.join("base");
        for path in ["etc/tool.conf", "usr/bin/tool"] {
            let path = base.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"changed\n").unwrap();
        }
        let upper = dir.join("upper");
        std::fs::create_dir_all(&upper).expect("the upper is creatable");
        extract_packages(
            &upper,
            Some((&base, Ownership::default())),
            "amd64",
            &install,
            &archives,
            &mut Silent,
        )
        .expect("the increment extracts");
        assert!(!upper.join("etc/tool.conf").exists(), "the base's shows");
        assert!(upper.join("etc/new.conf").is_file());
        assert!(upper.join("usr/bin/tool").is_file());
    }

    #[test]
    fn the_rootfs_root_takes_the_bootstrap_s_mode_and_not_a_package_s() {
        // Every `.deb` ships a `./` entry, so a tree assembled from several
        // would otherwise take the mode of whichever was extracted last — an
        // arbitrary choice among packages that describe their own contents and
        // say nothing about the tree being assembled from them. A package
        // shipping `./` as 0700 would leave a rootfs the caller has to chmod
        // before anything can traverse it.
        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::new("rootfs-root-mode");
        let archives = dir.join("archives");
        let staging = dir.join("staging");
        std::fs::create_dir_all(&staging).expect("the staging tree is creatable");

        let closed = deb_of(&data_tar(&[
            ("./", 0o700, 0, 0),
            ("./usr/bin/x", 0o755, 0, 0),
        ]));
        let install = installables(&archives, &[("closed", closed)]);
        extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent)
            .expect("the package extracts");

        let mode = std::fs::metadata(&staging).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, ROOTFS_ROOT_MODE, "the package chose the root's mode");
    }

    #[test]
    fn a_package_cannot_redirect_the_dpkg_database_out_of_the_tree() {
        // The database is initialized after every package's files are down, so
        // a package is free to have shipped its paths, a link out of the tree
        // among them. Both shapes: the status file itself, and the directory
        // the database lives in.
        let dir = Scratch::new("dpkg-database-links");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let target = outside.join("created-by-the-bootstrap");

        let mut status = ferroday_cage_testkit::tar::Tar::new();
        status
            .dir("./var/", 0o755)
            .dir("./var/lib/", 0o755)
            .dir("./var/lib/dpkg/", 0o755)
            .symlink("./var/lib/dpkg/status", target.to_str().unwrap());
        let mut database = ferroday_cage_testkit::tar::Tar::new();
        database
            .dir("./var/", 0o755)
            .dir("./var/lib/", 0o755)
            .symlink("./var/lib/dpkg", outside.to_str().unwrap());

        let stage = |tag: &str, data: &[u8]| {
            let archives = dir.join(format!("{tag}-archives"));
            let staging = dir.join(format!("{tag}-staging"));
            std::fs::create_dir_all(&staging).unwrap();
            let install = installables(&archives, &[("hostile", deb_of(data))]);
            let outcome =
                extract_packages(&staging, None, "amd64", &install, &archives, &mut Silent);
            assert!(
                ferroday_cage_testkit::scratch::entries(&outside).is_empty(),
                "{tag}: the bootstrap wrote outside the tree: {:?}",
                ferroday_cage_testkit::scratch::entries(&outside),
            );
            (staging, outcome)
        };

        // A name the package took is left as the package laid it: the link
        // resolves inside the tree, which is what it means to dpkg reading it
        // from inside the sandbox, and nothing is written through it.
        let (staging, outcome) = stage("status", &status.finish());
        outcome.expect("the tree is staged");
        assert!(
            std::fs::symlink_metadata(staging.join("var/lib/dpkg/status"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(staging.join("var/lib/dpkg/available").is_file());

        // A database directory that resolves, inside the tree, to nothing is a
        // tree dpkg could not use either, and the staging fails rather than
        // creating the directory anywhere else.
        let (_, outcome) = stage("database", &database.finish());
        assert!(outcome.is_err(), "the dangling database is refused");
    }
}
