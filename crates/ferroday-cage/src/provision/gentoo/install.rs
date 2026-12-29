//! Installing binary packages into a root: the binhost's index read under its
//! ceiling, the caller's atoms resolved against it and the root, or a plan
//! replayed, and each package fetched into the cache, held to the plan's record
//! of it, and merged.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::ops::RangeInclusive;
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use super::super::error::ProvisionError;
use super::super::fetch::no_mirror;
use super::super::rooted::Rooted;
use super::super::{
    Fetch, Fetched, PackageCache, cache, compress, fetch_first, mirror_url, walk_mirrors,
};
use super::error::GentooError;
use super::event::GentooEvent;
use super::installed::{self, Installed, InstalledPackage};
use super::plan::{Plan, PlannedPackage};
use super::{Gentoo, GentooObserver, NO_BINHOST, gpkg, index, resolve, stop_if_cancelled, vdb};

/// The ceiling on a binary-package index, which declares no size of its own.
///
/// The largest binhost's index decompresses to 21 MB, `amd64`'s `x86-64` when
/// this was measured, and this is three times that, room for the archive to
/// grow. It applies to the plain and the compressed form alike -- for the
/// compressed one, to the decompressed stream too, since that is what a
/// decompression bomb inflates. An index past it is refused rather than read
/// as far as the ceiling.
///
/// Nothing signs the index, so this is also what bounds the memory an index
/// can make a run spend before any signature is consulted. Reading one holds
/// its text and the records parsed out of it, and a record holds its own
/// text and a few words, so that is a small multiple of this however a mirror
/// lays the text out. A resolution against it holds the builds it chooses, the
/// atoms they state and the refusals it meets, each held to a bound of the
/// resolver's own, and the text the refusals name is held to one too, since one
/// blocker matching many builds is named again in each refusal it makes.
const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;

/// The suffix of the cache binary packages are downloaded into when the caller
/// named no directory of their own.
const PACKAGE_CACHE: &str = ".fcage-binpkgs";

/// The metadata file in which a package states the phase functions its ebuild
/// defines, space-separated without their `pkg_` or `src_` prefix.
const DEFINED_PHASES_FILE: &str = "DEFINED_PHASES";

/// The ceiling on one binary package, over and above the size the index
/// published for it.
///
/// The index's own `SIZE` bounds the download, and for an understated one that
/// is enough: a body past it is refused as it arrives, so the fetch fails
/// closed. An *overstated* one only
/// relaxes the bound, because a transport caps at the smaller of the declared
/// size and its own ceiling — so an index declaring `SIZE:
/// 18446744073709551615` for each of a hundred packages buys whatever the
/// transport's ceiling is, a hundred times over, before anything is verified.
///
/// Nothing signs the index, ever, which puts the binary-package path
/// permanently where a build-id pin puts the stage3 path: holding a number no
/// signature stands behind. `MAX_STAGE3_BYTES` is that path's answer and this
/// is this one's.
///
/// The value is this layer's judgement rather than a measurement of the
/// archive. What it has to be is smaller than the transport's own ceiling —
/// the bundled client's is 2 GiB, and a bound above it would never bind — and
/// larger than any package the archive publishes. A stage3 is a whole base
/// system at 796 MB, and this is above that, so a single package reaching it
/// would be a bound to raise rather than a package to refuse.
const MAX_PACKAGE_BYTES: u64 = 1024 * 1024 * 1024;

impl Gentoo {
    /// The resolution, with somewhere to report to.
    ///
    /// Shared by [`resolve_packages`](Self::resolve_packages) and the install
    /// wave, so the answer a caller previews and the answer a run installs come
    /// from one code path -- and, since both reach it with an observer, say the
    /// same things about how they got there. A preview taken through
    /// [`Gentoo::observe`] sees every [`GentooEvent::Conflict`],
    /// [`GentooEvent::DependencyCycle`] and [`GentooEvent::Occupied`] the
    /// resolution met, which is the half a preview is for.
    pub(super) fn resolve_install(
        &mut self,
        installed: &Installed,
        observer: &mut dyn GentooObserver,
    ) -> Result<Plan, GentooError> {
        observer.progress(GentooEvent::Database {
            packages: installed.len(),
            skipped: installed.skipped(),
        });
        // A plan is a caller saying what to install, so there is nothing to
        // resolve and no index to fetch. What the root already holds as the
        // build the plan names is not installed again, as a resolution would
        // not install it; the rest is held to the root once the containers say
        // what they are, which only the install wave reads.
        if let Some(plan) = &self.plan {
            let mut replay = plan.clone();
            replay.packages = resolve::missing(installed, &plan.packages);
            observer.progress(GentooEvent::Resolved { plan: &replay });
            return Ok(replay);
        }
        let Some(binhost) = self.binhost.clone() else {
            return Err(GentooError::config(NO_BINHOST));
        };
        if self.install.is_empty() {
            return Err(GentooError::config(
                "no package was asked for; call GentooBuilder::install with an atom such as \
                 \"dev-vcs/git\"",
            ));
        }
        let index = self.read_index(observer)?;
        observer.progress(GentooEvent::Index {
            builds: index.records().len(),
            skipped: index.skipped(),
            generated: index.preamble().generated,
        });
        observer.progress(GentooEvent::Resolving);
        let (resolved, refusals) =
            resolve::resolve(&index, installed, &self.install, &self.prefer_use);
        for cycle in &resolved.cycles {
            observer.progress(GentooEvent::DependencyCycle { packages: cycle });
        }
        if !refusals.is_empty() {
            return Err(refused(&refusals, observer));
        }
        let plan = Plan::project(
            &self.architecture,
            &binhost,
            index.preamble().generated,
            &resolved.packages,
        );
        observer.progress(GentooEvent::Resolved { plan: &plan });
        Ok(plan)
    }

    /// Fetches and parses the binary-package index.
    pub(super) fn read_index(
        &mut self,
        observer: &mut dyn GentooObserver,
    ) -> Result<index::Index, GentooError> {
        let Some(binhost) = self.binhost.clone() else {
            return Err(GentooError::config(NO_BINHOST));
        };
        let directory = index::directory(&self.architecture, &binhost);
        // The compressed form first and the plain one behind it, each walked
        // across every mirror: a mirror that publishes only the plain form is a
        // mirror to fall back to rather than one to give up on. This is the
        // walk rule one level up from the mirrors, which is why it is the same
        // call.
        walk_mirrors(
            &index::NAMES,
            |name| {
                let Fetched { url, body, .. } = fetch_first(
                    &mut self.fetcher,
                    &self.mirrors,
                    &format!("{directory}/{name}"),
                    MAX_INDEX_BYTES,
                    observer,
                    || GentooError::Cancelled,
                )?;
                read_index_body(&url, body, MAX_INDEX_BYTES)
            },
            || GentooError::Fetch(no_mirror(&directory)),
        )
    }
}

/// Reads a fetched index body into a parsed index, refusing one that
/// decompresses to more than `limit` bytes.
///
/// The compression is selected from the bytes rather than from the file name,
/// so the plain form and the compressed one go through one path — and a mirror
/// serving one under the other's name is read for what it is rather than for
/// what it is called. Only gzip and plain text are read, because that is all
/// the archive publishes this document as, on every architecture. Nothing signs
/// the index, so a body in another format is refused before its decoder runs
/// rather than handed to one this document never needs.
///
/// The decompressed stream is bounded as well as the fetch: the fetch's ceiling
/// bounds what arrived, and this one bounds what that inflates to, which is the
/// only place a decompression bomb could spend anything. A stream past the
/// ceiling is refused rather than cut at it. A cut index parses perfectly as a
/// smaller archive, and its own package count cannot be relied on to notice,
/// since the count is optional and the mirror's to write.
///
/// What arrived is let go once it is decompressed, and the text once it is
/// parsed, so what reading an index holds at once is its text and the records
/// parsed out of it.
fn read_index_body(url: &str, served: Vec<u8>, limit: u64) -> Result<index::Index, GentooError> {
    let refused = match compress::Codec::of(&served) {
        compress::Codec::Gzip | compress::Codec::Plain => None,
        compress::Codec::Xz => Some("xz"),
        compress::Codec::Zstd => Some("zstd"),
    };
    if let Some(codec) = refused {
        return Err(GentooError::index(
            url,
            format!(
                "is compressed with {codec}, and the archive publishes the index only as gzip or \
                 as plain text"
            ),
        ));
    }
    let bytes = compress::inflate(&served, limit).map_err(|refused| match refused {
        compress::Inflate::Undecodable(err) => GentooError::Index {
            subject: url.to_string(),
            reason: "does not decompress".to_string(),
            source: Some(err),
        },
        compress::Inflate::Overlong => GentooError::index(
            url,
            format!("holds more than the {limit} bytes this layer reads of an index"),
        ),
    })?;
    drop(served);
    // Lossy rather than strict: the index is fifteen thousand stanzas of which
    // this layer reads a dozen fields, and one package's description holding a
    // byte sequence that is not UTF-8 is not a reason to refuse the archive.
    // Every field this layer acts on is held to its own grammar afterwards.
    let text = String::from_utf8(bytes)
        .unwrap_or_else(|invalid| String::from_utf8_lossy(invalid.as_bytes()).into_owned());
    let parsed = index::Index::parse(&text);
    drop(text);
    if parsed.records().is_empty() {
        return Err(GentooError::index(
            url,
            "names no package this layer can act on",
        ));
    }
    // The index's own count against what arrived. Not a security property --
    // the count is in the same unsigned document as the stanzas, so a mirror
    // composing one composes both -- but a plain-text index cut short otherwise
    // parses perfectly and resolves against a silently smaller archive, and
    // this is the only thing that would notice.
    let read = (parsed.records().len() + parsed.skipped()) as u64;
    if let Some(declared) = parsed.preamble().declared
        && read < declared
    {
        return Err(GentooError::index(
            url,
            format!("states that it holds {declared} packages and carries {read}"),
        ));
    }
    Ok(parsed)
}

impl Gentoo {
    /// Installs the configured atoms into `root`, merging each package and
    /// registering its database entry.
    ///
    /// `over` is the base an increment is staged over, where this is a layered
    /// build: resolution then describes the merged view rather than the upper
    /// alone, because that is what a package manager inside the finished
    /// sandbox sees.
    ///
    /// Cancellation is consulted between packages, between batches of
    /// downloads, and while a package the batch did not deliver is downloaded.
    /// A wave installing a hundred packages is the longest thing this layer
    /// does, and a check that ran only around it would answer a caller who
    /// asked to stop once all of it had arrived.
    pub(super) fn install_wave(
        &mut self,
        root: &Path,
        over: Option<&Path>,
        observer: &mut dyn GentooObserver,
    ) -> Result<(), ProvisionError> {
        let installed = match over {
            Some(base) => installed::merged(base, root)?,
            None => installed::installed(root)?,
        };
        let plan = self.resolve_install(&installed, observer)?;
        // The resolution is one document and the downloads are not, so a caller
        // who cancelled during it is not committed to them by having asked what
        // would be installed.
        stop_if_cancelled(observer)?;
        if plan.packages.is_empty() {
            return Ok(());
        }

        let cache = PackageCache::beside(root, self.cache_dir.as_deref(), PACKAGE_CACHE)?;
        let directory = index::directory(&self.architecture, &plan.binhost);
        // A layered build's database entries are written into the upper over
        // the base, so a directory one creates never hides a link the base
        // holds.
        let below = over
            .map(|base| Rooted::open(base).map_err(GentooError::at("opening the base", base)))
            .transpose()?;
        let rooted = Rooted::open(root)
            .and_then(|rooted| rooted.over(below.as_ref()))
            .map(Rooted::building)
            .map_err(GentooError::at("opening the root", root))?;
        let ordinals = wave_ordinals(root, over, &rooted, below.as_ref(), &installed, &plan)?;
        // What every package merged here must be built for: the targets the
        // root's own packages were built for. A root whose database states none
        // takes the first package's, which is what its database states once
        // that package is registered.
        let mut targets = installed.targets();
        let cached = self.cache_pass(&cache, &directory, &plan, &targets, observer)?;

        // A replayed plan was resolved against another root -- normally an
        // older stage3 -- so its builds are held to this one before any is
        // merged, with the checks a resolution holds its own choices to. Each
        // build is judged by what its verified metadata says it is, the
        // database entry its merge would write, which the read has already held
        // the plan's own record to. A root that states no target takes the
        // first build's here rather than at its merge, so a plan naming two
        // targets is refused before anything is merged.
        if self.plan.is_some() {
            let arriving =
                self.arriving(&cache, &directory, &plan, &cached, &mut targets, observer)?;
            let refusals = resolve::admit(&installed, arriving);
            if !refusals.is_empty() {
                return Err(refused(&refusals, observer).into());
            }
        }

        for ((planned, cached), ordinal) in plan.packages.iter().zip(&cached).zip(ordinals) {
            stop_if_cancelled(observer)?;
            let dir = entry_dir(&cache, &cached.path)?;
            let entry = package_entry(cached, dir.as_fd(), planned);
            let package = self.package(&directory, planned, entry, &targets, observer)?;
            let cached = cached.path.as_path();
            observer.progress(GentooEvent::Merging {
                package: &planned.name,
                version: &planned.version,
            });
            let replaced = vdb::merge(
                root,
                over,
                &rooted,
                cached,
                &package,
                planned,
                ordinal,
                &mut || observer.cancelled(),
            )?;
            if !replaced.is_empty() {
                observer.progress(GentooEvent::Replaced {
                    package: &planned.name,
                    version: &planned.version,
                    paths: &replaced,
                });
            }
            let defined = package
                .metadata_files()
                .find(|(name, _)| *name == DEFINED_PHASES_FILE)
                .map_or(&[][..], |(_, bytes)| bytes);
            let phases = merge_phases_defined(defined);
            if !phases.is_empty() {
                observer.progress(GentooEvent::PhasesNotRun {
                    package: &planned.name,
                    version: &planned.version,
                    phases: &phases,
                });
            }
            if targets.is_empty() {
                targets.insert(package.chost().to_string());
            }
        }
        Ok(())
    }

    /// Where in `cache` each container of `plan` is, in the plan's order, with
    /// those the cache does not hold yet fetched several at a time from the
    /// first mirror. Each is held to `targets` as it arrives.
    fn cache_pass(
        &mut self,
        cache: &PackageCache,
        directory: &str,
        plan: &Plan,
        targets: &BTreeSet<String>,
        observer: &mut dyn GentooObserver,
    ) -> Result<Vec<Cached>, ProvisionError> {
        // The cache pass, before anything is fetched: the paths a merge will
        // read, and which of them are not there yet.
        //
        // This flow is the layer's own rather than `cache::acquire`'s, which
        // checks each entry before announcing and fetching what is missing.
        // Here the check is the merge's: a container is held to the targets
        // the root's packages were built for, which the wave settles as it
        // goes, so it is verified as it is merged, and one that does not
        // verify there is fetched again. Each entry's directory is
        // resolved without following a link and held for the one use made of
        // it, and the entry is downloaded into it and read from it, refusing a
        // link at the entry itself. Held for the wave instead, they would be a
        // descriptor per package, and a desktop's closure is past the soft limit
        // of 1024 open files a process commonly starts with. So the chain is
        // resolved again for the next use, and a link put on it meanwhile is
        // refused there.
        let cached: Vec<Cached> = plan
            .packages
            .iter()
            .map(|planned| Cached {
                path: cache_entry(cache.path(), directory, planned),
                checked: cache.checked(),
            })
            .collect();
        let mut missing: Vec<(&PlannedPackage, &Cached)> = Vec::new();
        for (planned, cached) in plan.packages.iter().zip(&cached) {
            let dir = entry_dir(cache, &cached.path)?;
            let held = cached.path.file_name().is_some_and(|name| {
                rustix::fs::statat(&dir, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).is_ok()
            });
            if !held {
                missing.push((planned, cached));
            }
        }
        // Each package the cache does not hold, by its position among them, as
        // the other layers announce theirs: a position among every planned
        // package would count the ones cached as fetched.
        for (position, (planned, _)) in missing.iter().enumerate() {
            observer.progress(GentooEvent::Downloading {
                package: &planned.name,
                index: position + 1,
                total: missing.len(),
            });
        }

        // Fetched several at a time first, each from the first mirror, which is
        // the one the walk would ask first too; what does not arrive the merge
        // fetches, and a container the check refuses ends the run, as the
        // walk would once it fetched it again. A container the batch publishes has passed
        // the check a merge holds it to, and the merge reads it again, checking
        // it whole unless the cache is the run's own, through a descriptor of
        // its own, which is what keeps the batch's descriptors to
        // one batch's worth, its entries' directories among them.
        if let Some(mirror) = self.mirrors.first() {
            let keyring = &self.keyring;
            for batch in missing.chunks(cache::BATCH) {
                let dirs = batch
                    .iter()
                    .map(|(_, cached)| entry_dir(cache, &cached.path))
                    .collect::<Result<Vec<OwnedFd>, ProvisionError>>()?;
                let jobs: Vec<cache::Job<'_>> = batch
                    .iter()
                    .zip(&dirs)
                    .map(|((planned, cached), dir)| cache::Job {
                        url: mirror_url(mirror, &format!("{directory}/{}", planned.path)),
                        entry: package_entry(cached, dir.as_fd(), planned),
                    })
                    .collect();
                cache::prefetch(self.fetcher.as_mut(), &jobs, observer, |job, file| {
                    let (planned, cached) = batch[job];
                    gpkg::Package::read(file, &cached.path, planned, targets, keyring).map(drop)
                })
                .map_err(|failure| failure.into_provision(ProvisionError::from))?;
            }
        }
        Ok(cached)
    }

    /// What each build a replayed `plan` names would be once merged, read from
    /// its verified container at `cached`, for [`resolve::admit`] to hold
    /// against the root before anything is merged. A root that states no
    /// target takes the first build's into `targets`.
    fn arriving(
        &mut self,
        cache: &PackageCache,
        directory: &str,
        plan: &Plan,
        cached: &[Cached],
        targets: &mut BTreeSet<String>,
        observer: &mut dyn GentooObserver,
    ) -> Result<Vec<resolve::Arriving>, ProvisionError> {
        let mut arriving = Vec::with_capacity(plan.packages.len());
        for (planned, cached) in plan.packages.iter().zip(cached) {
            stop_if_cancelled(observer)?;
            let dir = entry_dir(cache, &cached.path)?;
            let entry = package_entry(cached, dir.as_fd(), planned);
            let package = self.package(directory, planned, entry, targets, observer)?;
            if targets.is_empty() {
                targets.insert(package.chost().to_string());
            }
            let files: BTreeMap<&str, &[u8]> = package.metadata_files().collect();
            let (described, requires) =
                InstalledPackage::from_metadata(&planned.name, &planned.version, |name| {
                    files.get(name).copied()
                })
                .map_err(|reason| GentooError::Container {
                    subject: cached.path.display().to_string(),
                    reason,
                })?;
            arriving.push(resolve::Arriving {
                package: described,
                build_id: planned.build_id,
                requires,
            });
        }
        Ok(arriving)
    }

    /// The verified container `planned` names: the one the cache holds at
    /// `entry`, or the one the mirrors publish under `directory`, downloaded
    /// into the cache there. It is held to `targets`, the `CHOST`s the root's
    /// own packages were built for. One the run checked as it arrived in a cache
    /// of its own is read again without being digested again.
    fn package(
        &mut self,
        directory: &str,
        planned: &PlannedPackage,
        entry: cache::Entry<'_>,
        targets: &BTreeSet<String>,
        observer: &mut dyn GentooObserver,
    ) -> Result<gpkg::Package, ProvisionError> {
        let keyring = &self.keyring;
        let cached = entry.path;
        cached_or_fetched(
            self.fetcher.as_mut(),
            &self.mirrors,
            &format!("{directory}/{}", planned.path),
            entry,
            observer,
            |file, _| match entry.is_checked(&file) {
                true => gpkg::Package::read_again(file, cached, planned, targets),
                false => gpkg::Package::read(file, cached, planned, targets, keyring),
            },
        )
    }
}

/// The ordinals an install wave stamps, one for each package of `plan`,
/// continuing the merge counter of `root`, and of the base it is staged `over`
/// where there is one. `plan` holds at least one package.
fn wave_ordinals(
    root: &Path,
    over: Option<&Path>,
    rooted: &Rooted,
    below: Option<&Rooted>,
    installed: &Installed,
    plan: &Plan,
) -> Result<RangeInclusive<u64>, ProvisionError> {
    // The merge ordinal continues the root's own sequence, and for a
    // layered build that sequence is the base's: an increment that started
    // again at one would give two packages the same ordinal, and the
    // database could no longer say which was merged first. Portage
    // continues from the greater of its counter file and every ordinal its
    // database records, so a counter file removed or rolled back does not
    // reissue one, and so does this.
    let mut counter = vdb::counter_of(root, rooted)?;
    if let (Some(base), Some(below)) = (over, below) {
        counter = counter.max(vdb::counter_of(base, below)?);
    }
    counter = counter.max(installed.last_counter());
    // Every ordinal the wave stamps, settled before anything is merged. The
    // counter is read out of a root this crate does not own, so it can
    // stand anywhere, and a wave that ran out of ordinals part way would
    // leave a root holding half of what was asked for.
    let Some(last) = counter.checked_add(plan.packages.len() as u64) else {
        return Err(GentooError::database(
            root,
            format!(
                "its merge counter stands at {counter}, and {} more merges would carry it \
                 past the largest value it can hold",
                plan.packages.len(),
            ),
        )
        .into());
    };
    // `last` is `counter` plus a non-empty plan's length, so the first
    // ordinal does not overflow either.
    Ok(counter + 1..=last)
}

/// Where the cache holds one package of a wave, and what the run checked there.
struct Cached {
    /// The container's path.
    path: PathBuf,
    /// The container checked as it arrived, where the cache is the run's own.
    checked: Option<cache::Checked>,
}

/// The cache entry a binary package fills, bounded by the length the index
/// published for it *and* by [`MAX_PACKAGE_BYTES`].
///
/// Both, because the index's number can be wrong in both directions and only
/// one of them fails closed. Understated, the body runs past it and the
/// download is refused as a transport failure, before anything is digested.
/// Overstated, it merely relaxes the bound — a
/// transport caps at the smaller of the declared size and its own ceiling — so
/// a hostile or damaged index buys whatever that ceiling is, once per package.
/// Nothing signs the index, so this layer keeps a ceiling of its own and the
/// smaller of the two wins.
fn package_entry<'a>(
    cached: &'a Cached,
    dir: std::os::fd::BorrowedFd<'a>,
    planned: &PlannedPackage,
) -> cache::Entry<'a> {
    cache::Entry {
        path: &cached.path,
        dir: Some(dir),
        size: Some(planned.size.min(MAX_PACKAGE_BYTES)),
        checked: cached.checked.as_ref(),
    }
}

/// The directory the cache entry at `path` is in, created where it is missing
/// and held as its chain was resolved, without following a link
/// ([`cache::create_within`]).
fn entry_dir(cache: &PackageCache, path: &Path) -> Result<OwnedFd, ProvisionError> {
    cache::create_within(cache.path(), crate::path::parent_of(path))
}

/// Where the cache under `cache` holds the container `planned` names, which
/// `directory` publishes.
///
/// At the path the archive publishes it under, binhost directory included:
/// `releases/<arch>/binpackages/<generation>/<binhost>/<category>/<name>/<file>`.
/// The binhost-relative path alone is not an identity. Two binhosts of one
/// architecture publish builds of a package under one relative path, every
/// `Manifest` is signed by the same key, and a build id is a small counter each
/// binhost keeps for itself. So `x86-64` and `x86-64-v3` publish distinct
/// containers that pass the signature, identity and target checks under each
/// other's name. Only the MD5 and build time a plan records tell them apart,
/// and a cache keyed by that name alone would hold one binhost's build where
/// the other's is asked for, refusing and fetching it again at every switch.
///
/// `planned.path` came out of an index or a plan document and passed
/// `coordinate::check` either way, and `directory` is composed of coordinates
/// checked at build time, so the result names something under the cache and
/// nothing else.
fn cache_entry(cache: &Path, directory: &str, planned: &PlannedPackage) -> PathBuf {
    cache.join(directory).join(&planned.path)
}

/// What the cache holds at `entry`, verified; or, where it holds nothing that
/// verifies, what the mirror walk fetches into it, verified before it is
/// published there.
///
/// The one rule both of this layer's caches keep. A cache entry is bytes on a
/// disk this crate does not own, so it is verified on the read rather than
/// trusted for having been verified once, except in a cache the run made for
/// itself, where `verify` may ask whether it is still the file the run checked
/// ([`cache::Checked`]). One that does not verify is not the
/// archive's file, or not the one asked for: a body a crash cut short,
/// something put there by hand, or a build another record names. It is a
/// download waiting to happen rather than a refusal, so the mirror walk fetches
/// the entry again, through [`cache::download`] and the same `verify`, and
/// publishes what verifies by renaming it over the entry. The entry is left
/// where nothing verifies: what is refused for one record may be another's
/// valid build. A fresh download that does not verify is a refusal, and is
/// never published.
///
/// `suffix` is the entry's path below a mirror. `verify` reads the file from its
/// start and hands back what the caller goes on with, the descriptor it read
/// through among it, so what is extracted or merged is what was verified.
pub(super) fn cached_or_fetched<T>(
    fetcher: &mut dyn Fetch,
    mirrors: &[String],
    suffix: &str,
    entry: cache::Entry<'_>,
    observer: &mut dyn GentooObserver,
    mut verify: impl FnMut(File, &mut dyn GentooObserver) -> Result<T, GentooError>,
) -> Result<T, ProvisionError> {
    // Anything at the name that is not a regular file, a link or a pipe, is not
    // the archive's file either, and the download publishes over it by renaming.
    if let Ok(file) = entry.open_own() {
        // Verifying is a long read of a complete file in a cache that outlives
        // the run, so stopping ahead of it costs nothing.
        stop_if_cancelled(observer)?;
        if let Ok(verified) = verify(file, observer) {
            return Ok(verified);
        }
    }
    cache::download(
        fetcher,
        mirrors,
        |mirror| mirror_url(mirror, suffix),
        entry,
        observer,
        |file, _, observer| verify(file, observer),
        || no_mirror(suffix),
    )
    .map_err(|failure| failure.into_provision(ProvisionError::from))
}

/// The phase functions portage runs as it merges a binary package, without
/// their `pkg_` prefix, in the order it runs them, which a merge here does not.
const MERGE_PHASES: [&str; 3] = ["setup", "preinst", "postinst"];

/// The phases among [`MERGE_PHASES`] that a package's `DEFINED_PHASES`
/// metadata file names.
fn merge_phases_defined(defined: &[u8]) -> Vec<&'static str> {
    let named: Vec<&[u8]> = defined
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty())
        .collect();
    MERGE_PHASES
        .into_iter()
        .filter(|phase| named.contains(&phase.as_bytes()))
        .collect()
}

/// Reports every refusal a resolution or a replayed plan met, each as its own
/// event, and returns the failure they come to.
///
/// Every one rather than the first, so a caller fixing an install list or a
/// plan sees the whole of what stands in the way.
fn refused(refusals: &resolve::Refusals, observer: &mut dyn GentooObserver) -> GentooError {
    for unmet in &refusals.unsatisfied {
        observer.progress(GentooEvent::Unsatisfiable {
            atom: &unmet.atom,
            required_by: &unmet.required_by,
            reason: &unmet.reason,
        });
    }
    for conflict in &refusals.conflicts {
        observer.progress(GentooEvent::Conflict {
            atom: &conflict.atom,
            stated_by: &conflict.stated_by,
            stated_in_root: conflict.stated_in_root,
            blocks: &conflict.blocks,
            installed: conflict.installed,
        });
    }
    for taken in &refusals.occupied {
        observer.progress(GentooEvent::Occupied {
            package: &taken.name,
            slot: &taken.slot,
            held: &taken.held,
            second: &taken.second,
            installed: taken.installed,
            atom: &taken.atom,
            required_by: &taken.required_by,
        });
    }
    GentooError::Resolve {
        reason: refusals.describe(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::ErrorChain;
    use crate::provision::fetch::fixture::{Canned, Unreachable};
    use crate::provision::gentoo::event::GentooObserver;
    use crate::provision::gentoo::fixture::{
        ARCH, BINHOST, binhost_url, container, gzipped, index_body, installing, plan_from,
        provisioner, registered, supplied_root, supply,
    };
    use crate::provision::gentoo::md5;
    use crate::provision::gentoo::vdb::DB_DIR;
    use crate::provision::gentoo::{DEFAULT_MIRROR, Silent};
    use crate::provision::openpgp::fixture;

    /// A planned package weighing `size`, otherwise minimal.
    fn weighing(size: u64) -> PlannedPackage {
        let stanza = format!(
            "BUILD_ID: 1\nCPV: sys-libs/zlib-1.3.1\n\
             MD5: d41d8cd98f00b204e9800998ecf8427e\n\
             PATH: sys-libs/zlib/zlib-1.3.1-1.gpkg.tar\nSIZE: {size}\n"
        );
        let index = index::Index::parse(&format!("TIMESTAMP: 1\n\n{stanza}"));
        Plan::project("amd64", "amd64", None, index.records())
            .packages
            .pop()
            .expect("the fixture publishes one build")
    }

    #[test]
    fn a_planned_total_saturates_rather_than_overflowing() {
        // `SIZE` is a mirror's own number, read as a u64 and bounded by nothing
        // else. Two packages at the largest one overflow the sum, which panics
        // a debug build.
        let planned = |packages: Vec<PlannedPackage>| {
            let mut plan = Plan::project("amd64", "amd64", None, &[]);
            plan.packages = packages;
            plan.size()
        };
        assert_eq!(planned(vec![weighing(2), weighing(3)]), 5);
        assert_eq!(
            planned(vec![weighing(u64::MAX), weighing(u64::MAX)]),
            u64::MAX,
        );
        assert_eq!(planned(Vec::new()), 0);
    }

    #[test]
    fn an_index_past_the_ceiling_is_refused_rather_than_cut_at_it() {
        // Cut at the ceiling, an index parses perfectly as a smaller archive,
        // and this one states no count of its own to notice with: the count is
        // optional, and the mirror's to write. Both forms are held to it, the
        // compressed one after it inflates.
        let body = index_body().replace("PACKAGES: 1\n", "");
        let ceiling = body.len() as u64;
        for served in [body.as_bytes().to_vec(), gzipped(&body)] {
            let url = binhost_url("Packages");
            let read = read_index_body(&url, served.clone(), ceiling)
                .expect("an index of exactly the ceiling reads");
            assert_eq!(read.records().len(), 2);
            let err = read_index_body(&url, served, ceiling - 1)
                .expect_err("an index past the ceiling is refused");
            assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
            assert!(err.to_string().contains("holds more than"), "{err}");
        }
    }

    #[test]
    fn an_index_in_a_compression_the_archive_never_publishes_is_refused_unread() {
        // gzip and plain text are what the archive serves this document as. A
        // body in another format is refused on its magic, before its decoder
        // runs, so the decoders the index never needs are never handed one a
        // mirror composed.
        let xz = [&[0xFD, b'7', b'z', b'X', b'Z', 0x00][..], b"not a stream"].concat();
        let zstd = [&[0x28, 0xB5, 0x2F, 0xFD][..], b"not a frame"].concat();
        let skippable = [&[0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0][..], b"x"].concat();
        for (body, codec) in [(xz, "xz"), (zstd, "zstd"), (skippable, "zstd")] {
            let err = read_index_body(&binhost_url("Packages.gz"), body, MAX_INDEX_BYTES)
                .expect_err("the compression is refused");
            assert!(matches!(err, GentooError::Index { .. }), "{err:?}");
            assert!(
                err.to_string()
                    .contains(&format!("is compressed with {codec}")),
                "{err}",
            );
        }
    }

    /// Names the role this test binary plays when it runs itself as the child
    /// process of [`a_wave_larger_than_the_open_file_limit_installs`], and the
    /// directory the child works in.
    const NOFILE_LIMITED: &str = "FERRODAY_CAGE_TEST_GENTOO_NOFILE";

    /// The soft open-file limit the child process runs under: past what one batch
    /// of downloads holds, and below the closure.
    const NOFILE_LIMIT: u64 = 128;

    /// How many packages the child's closure holds, each cached in a directory of
    /// its own: well past [`NOFILE_LIMIT`], so a descriptor held per package fails
    /// it.
    const NOFILE_CLOSURE: usize = 160;

    /// A wave of more packages than the process may hold files open installs, from
    /// a cold cache and from a warm one.
    ///
    /// The limit is process-wide, so the test runs this test binary as a child
    /// process under it, which plays [`wave_past_the_limit_installs`].
    #[test]
    fn a_wave_larger_than_the_open_file_limit_installs() {
        if let Some(dir) = std::env::var_os(NOFILE_LIMITED) {
            let limit = rustix::process::Rlimit {
                current: Some(NOFILE_LIMIT),
                maximum: rustix::process::getrlimit(rustix::process::Resource::Nofile).maximum,
            };
            rustix::process::setrlimit(rustix::process::Resource::Nofile, limit)
                .expect("the open-file limit lowers");
            wave_past_the_limit_installs(Path::new(&dir));
            std::fs::write(Path::new(&dir).join("done"), b"").expect("the marker is written");
            return;
        }

        let dir = Scratch::for_test("gentoo", "nofile");
        let child = ferroday_cage_testkit::process::run_bounded(
            ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                a_wave_larger_than_the_open_file_limit_installs
            ))
            .env(NOFILE_LIMITED, dir.path()),
            std::time::Duration::from_secs(120),
        );
        assert!(
            child.status.success(),
            "the child process failed: {}\n{}{}",
            child.status,
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr),
        );
        // A child that matched no test would succeed having asserted nothing.
        assert!(dir.join("done").is_file(), "the child ran the test");
    }

    /// The child's half of the open-file test, in a cache and two roots under
    /// `dir`.
    fn wave_past_the_limit_installs(dir: &Path) {
        let scratch = Scratch::for_test("gentoo", "nofile-containers");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let mut plan = Plan::parse_document(&format!(
            "Format: ferroday-cage-gentoo-plan 2\nArchitecture: {ARCH}\nBinhost: {BINHOST}\n",
        ))
        .expect("a fixture plan");
        let mut served = HashMap::new();
        for at in 0..NOFILE_CLOSURE {
            let name = format!("closure{at:04}");
            let written = scratch.join("package.gpkg.tar");
            gpkg::fixture::Built {
                prefix: format!("{name}-1-1"),
                metadata: gpkg::fixture::metadata_named("app-misc", &format!("{name}-1"), "1"),
                ..gpkg::fixture::Built::ordinary()
            }
            .write(&written, &key);
            let mut planned =
                gpkg::fixture::planned_for(&format!("app-misc/{name}-1"), 1, &written);
            planned.path = format!("app-misc/{name}/{name}-1-1.gpkg.tar");
            planned.size = 1_048_576;
            served.insert(
                format!(
                    "{DEFAULT_MIRROR}/{}/{}",
                    index::directory(ARCH, BINHOST),
                    planned.path,
                ),
                std::fs::read(&written).expect("the container is written"),
            );
            plan.packages.push(planned);
        }

        let cache = dir.join("cache");
        for (root, served) in [("cold", served), ("warm", HashMap::new())] {
            let mut gentoo = provisioner(&key, Box::new(Canned::new(served)));
            gentoo.plan = Some(plan.clone());
            gentoo.cache_dir = Some(cache.clone());
            let root = dir.join(root);
            std::fs::create_dir_all(&root).expect("the root is created");
            supply(&root);
            gentoo
                .install_wave(&root, None, &mut Silent)
                .unwrap_or_else(|err| panic!("the wave installs: {}", ErrorChain::new(&err)));
            for at in [0, NOFILE_CLOSURE - 1] {
                let entry = root.join(format!("{DB_DIR}/app-misc/closure{at:04}-1"));
                assert!(entry.is_dir(), "{}", entry.display());
            }
        }
    }

    #[test]
    fn two_binhosts_sharing_a_cache_never_serve_each_others_builds() {
        // Both binhosts publish `sys-libs/zlib-1.3.2` build 1 under one
        // relative path, and both containers pass every check under either
        // name: one key signs every Manifest, and the identity inside says
        // nothing about the binhost. The second build here ships a named pipe
        // the first does not, which is what tells the two apart in a root.
        let scratch = Scratch::for_test("gentoo", "binhost-cache");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let cache = scratch.join("cache");
        let ordinary = container(&key, gpkg::fixture::Built::ordinary());
        let other = container(
            &key,
            gpkg::fixture::Built {
                fifo: true,
                ..gpkg::fixture::Built::ordinary()
            },
        );

        let first = supplied_root(&scratch, "x86-64");
        installing(&key, "x86-64", ordinary, &cache)
            .install_wave(&first, None, &mut Silent)
            .expect("the first binhost's build installs");
        let second = supplied_root(&scratch, "x86-64-v3");
        installing(&key, "x86-64-v3", other, &cache)
            .install_wave(&second, None, &mut Silent)
            .expect("the second binhost's build installs");

        assert!(!first.join("usr/lib/zlib.pipe").exists());
        assert!(
            second.join("usr/lib/zlib.pipe").exists(),
            "the second root holds its own binhost's build",
        );
        for binhost in ["x86-64", "x86-64-v3"] {
            assert!(
                cache
                    .join(index::directory(ARCH, binhost))
                    .join("sys-libs/zlib/zlib-1.3.2-1.gpkg.tar")
                    .is_file(),
                "the cache holds {binhost}'s build under its own directory",
            );
        }
    }

    /// A root under `scratch` whose database holds one package, built for
    /// `chost`.
    fn root_built_for(scratch: &Scratch, name: &str, chost: &str) -> PathBuf {
        let root = supplied_root(scratch, name);
        let entry = root.join(DB_DIR).join("sys-apps/baselayout-2.17");
        std::fs::create_dir_all(&entry).expect("the entry is created");
        std::fs::write(entry.join("SLOT"), "0\n").expect("written");
        std::fs::write(entry.join("CHOST"), format!("{chost}\n")).expect("written");
        root
    }

    #[test]
    fn a_package_built_for_another_target_than_the_root_is_never_merged() {
        // One key signs every architecture's containers, so a mirror answering
        // with another architecture's genuine build passes every signature
        // check. The root's own database says what it runs.
        let scratch = Scratch::for_test("gentoo", "foreign-target");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let built = container(&key, gpkg::fixture::Built::ordinary());
        let cache = scratch.join("cache");

        let arm = root_built_for(&scratch, "arm", "aarch64-unknown-linux-gnu");
        let mut gentoo = installing(&key, BINHOST, built.clone(), &cache);
        let err = gentoo
            .install_wave(&arm, None, &mut Silent)
            .expect_err("a build for another target is refused");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("not one this root can run"),
            "{err}",
        );
        assert!(
            !arm.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
        // Refused as it arrived, so the cache never held it either.
        let plan = gentoo
            .plan
            .clone()
            .expect("the provisioner installs a plan");
        assert!(!cache_entry(&cache, &index::directory(ARCH, BINHOST), &plan.packages[0]).exists());

        let amd = root_built_for(&scratch, "amd", gpkg::fixture::CHOST);
        installing(&key, BINHOST, built, &cache)
            .install_wave(&amd, None, &mut Silent)
            .expect("a build for the root's own target merges");
        assert_eq!(
            std::fs::read_to_string(amd.join(DB_DIR).join("sys-libs/zlib-1.3.2/CHOST"))
                .expect("the entry records the target"),
            format!("{}\n", gpkg::fixture::CHOST),
        );
    }

    #[test]
    fn a_root_that_states_no_target_takes_the_first_packages() {
        // The first package's target is the root's once it is read, and every
        // package after it is held to that. A replayed plan reads them all
        // before merging any, so a plan naming two targets merges nothing.
        let scratch = Scratch::for_test("gentoo", "first-target");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let first = container(&key, gpkg::fixture::Built::ordinary());
        let second = container(
            &key,
            gpkg::fixture::Built {
                metadata: gpkg::fixture::metadata_with(&[(
                    "CHOST",
                    Some("aarch64-unknown-linux-gnu"),
                )]),
                ..gpkg::fixture::Built::ordinary()
            },
        );
        let mut plan = plan_from(BINHOST, &first);
        let mut other = plan.packages[0].clone();
        other.path = "sys-libs/zlib/zlib-1.3.2-1.arm.gpkg.tar".to_string();
        other.md5 = md5::hex_of(&second);
        plan.packages.push(other);
        let served = HashMap::from([
            (binhost_url(&plan.packages[0].path), first),
            (binhost_url(&plan.packages[1].path), second),
        ]);
        let mut gentoo = provisioner(&key, Box::new(Canned::new(served)));
        gentoo.plan = Some(plan);
        gentoo.cache_dir = Some(scratch.join("cache"));

        let root = supplied_root(&scratch, "root");
        let err = gentoo
            .install_wave(&root, None, &mut Silent)
            .expect_err("a second target in one root is refused");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("not one this root can run"),
            "{err}",
        );
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
    }

    #[test]
    fn a_cached_package_that_does_not_verify_is_downloaded_again() {
        // The walk asks whether a cache entry verifies, not whether it exists:
        // an entry that does not is a download waiting to happen, and the run
        // that meets it fetches the archive's own and installs that.
        let scratch = Scratch::for_test("gentoo", "package-cache-hit");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let cache = scratch.join("cache");
        let mut gentoo = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &cache,
        );
        let plan = gentoo
            .plan
            .clone()
            .expect("the provisioner installs a plan");
        let entry = cache_entry(&cache, &index::directory(ARCH, BINHOST), &plan.packages[0]);
        std::fs::create_dir_all(entry.parent().expect("a parent")).unwrap();
        cache::seed(&entry, b"a container cut short");

        let root = supplied_root(&scratch, "root");
        gentoo
            .install_wave(&root, None, &mut Silent)
            .expect("the planted entry is replaced from the archive");
        assert!(root.join("usr/lib/libz.so.1.3.2").is_file());
        assert!(
            root.join("var/db/pkg/sys-libs/zlib-1.3.2/CONTENTS")
                .is_file()
        );
    }

    #[test]
    fn a_cached_build_the_record_does_not_describe_is_left_in_the_cache() {
        // The entry is a valid build, and the plan's record describes another
        // at its path. The download that follows is refused for the same
        // reason, and the entry is left as it was: what one record refuses may
        // be the build another names.
        let scratch = Scratch::for_test("gentoo", "package-cache-kept");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let cache = scratch.join("cache");
        let served = container(&key, gpkg::fixture::Built::ordinary());
        let mut gentoo = installing(&key, BINHOST, served.clone(), &cache);
        let plan = gentoo
            .plan
            .as_mut()
            .expect("the provisioner installs a plan");
        let entry = cache_entry(&cache, &index::directory(ARCH, BINHOST), &plan.packages[0]);
        std::fs::create_dir_all(entry.parent().expect("a parent")).unwrap();
        cache::seed(&entry, &served);
        plan.packages[0].slot = "9".to_string();

        let root = supplied_root(&scratch, "root");
        let err = gentoo
            .install_wave(&root, None, &mut Silent)
            .expect_err("the record describes another build");
        assert!(
            ErrorChain::new(&err).to_string().contains("the slot"),
            "{err}"
        );
        assert_eq!(
            std::fs::read(&entry).unwrap(),
            served,
            "the cached build is kept"
        );
    }

    #[test]
    fn a_merge_counter_with_no_ordinals_left_is_refused_before_anything_merges() {
        // The counter is read out of a root this crate does not own. At its
        // largest value there is no next ordinal to stamp, and the wave refuses
        // whole rather than merging some packages and wrapping on the next.
        let scratch = Scratch::for_test("gentoo", "counter-exhausted");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let built = container(&key, gpkg::fixture::Built::ordinary());
        let counter_at = |root: &Path, value: u64| {
            std::fs::create_dir_all(root.join("var/cache/edb")).unwrap();
            std::fs::write(root.join("var/cache/edb/counter"), value.to_string()).unwrap();
        };

        let full = supplied_root(&scratch, "full");
        counter_at(&full, u64::MAX);
        let err = installing(&key, BINHOST, built.clone(), &scratch.join("cache"))
            .install_wave(&full, None, &mut Silent)
            .expect_err("no ordinal is left");
        assert!(
            ErrorChain::new(&err).to_string().contains("merge counter"),
            "{err}"
        );
        assert!(
            !full.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );

        // One ordinal left is one merge, stamped with the last value there is.
        let last = supplied_root(&scratch, "last");
        counter_at(&last, u64::MAX - 1);
        installing(&key, BINHOST, built, &scratch.join("cache"))
            .install_wave(&last, None, &mut Silent)
            .expect("one ordinal is left");
        assert_eq!(
            std::fs::read_to_string(last.join("var/db/pkg/sys-libs/zlib-1.3.2/COUNTER")).unwrap(),
            u64::MAX.to_string(),
        );
    }

    #[test]
    fn a_plan_replayed_over_a_newer_version_in_its_slot_is_refused_before_anything_merges() {
        // The plan was resolved against a stage3 holding no zlib and is
        // replayed over one that ships 1.3.3 in slot 0. Merged, 1.3.2 would
        // overwrite 1.3.3's files and register beside it: two instances of one
        // slot, which a resolution refuses.
        let scratch = Scratch::for_test("gentoo", "replay-occupied");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        registered(&root, "sys-libs", "zlib-1.3.3", "0/1", &[]);

        let mut occupied = Vec::new();
        let err = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut |event: GentooEvent<'_>| {
            if let GentooEvent::Occupied {
                held,
                second,
                installed,
                atom,
                required_by,
                ..
            } = event
            {
                occupied.push(format!("{held} {second} {installed} {atom} {required_by}"));
            }
        })
        .expect_err("the slot is the root's");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("would occupy slot \"0\""),
            "{err}",
        );
        assert_eq!(
            occupied,
            ["sys-libs/zlib-1.3.3 sys-libs/zlib-1.3.2 build 1 true =sys-libs/zlib-1.3.2 the plan"],
        );
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
        assert!(!root.join("var/db/pkg/sys-libs/zlib-1.3.2").exists());

        // A blocker the root states against what the plan names refuses it
        // the same way.
        let root = supplied_root(&scratch, "blocking");
        registered(
            &root,
            "sys-apps",
            "openrc-0.62",
            "0",
            &[("RDEPEND", "!<sys-libs/zlib-2\n")],
        );
        let err = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut Silent)
        .expect_err("the root blocks it");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("which the root has, blocks"),
            "{err}",
        );
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
    }

    #[test]
    fn a_plan_replayed_over_a_root_without_what_it_requires_is_refused_before_anything_merges() {
        // The plan was resolved against a stage3 that had glibc, and is
        // replayed over a root that has only xz-utils. A resolution would not
        // have chosen zlib without its runtime dependency, and the replay
        // refuses it the same way, naming what is missing.
        let scratch = Scratch::for_test("gentoo", "replay-unmet");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = scratch.join("root");
        registered(&root, "app-arch", "xz-utils-5.8.1", "0", &[]);

        let mut unmet = Vec::new();
        let err = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut |event: GentooEvent<'_>| {
            if let GentooEvent::Unsatisfiable {
                atom, required_by, ..
            } = event
            {
                unmet.push(format!("{required_by} {atom}"));
            }
        })
        .expect_err("glibc is missing");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("no build in the root or in the plan answers it"),
            "{err}",
        );
        assert_eq!(unmet, ["sys-libs/zlib-1.3.2 >=sys-libs/glibc-2.40"]);
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
        assert!(!root.join("var/db/pkg/sys-libs/zlib-1.3.2").exists());
    }

    #[test]
    fn a_plan_replayed_over_a_root_that_has_its_package_installs_nothing() {
        // What the root holds as the very build the plan names is done, as an
        // atom the root answers is done: nothing is fetched or merged.
        let scratch = Scratch::for_test("gentoo", "replay-installed");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        registered(
            &root,
            "sys-libs",
            "zlib-1.3.2",
            "0/1",
            &[("USE", "minizip amd64\n")],
        );
        let mut gentoo = provisioner(&key, Box::new(Unreachable::default()));
        // No container is read, so the digest the plan records is never asked.
        gentoo.plan = Some(plan_from(BINHOST, &[]));
        gentoo.cache_dir = Some(scratch.join("cache"));

        gentoo
            .install_wave(&root, None, &mut Silent)
            .expect("there is nothing to install");
        assert!(!root.join("usr/lib/libz.so.1.3.2").exists());
        let preview = gentoo
            .resolve_packages(&root)
            .expect("the preview reads the root");
        assert!(preview.packages.is_empty(), "{:?}", preview.packages);
    }

    #[test]
    fn a_plan_replayed_over_another_build_of_its_version_is_refused() {
        // The root holds zlib 1.3.2 in the plan's slot, built without the
        // `minizip` the plan's build has: the version alone is not the build,
        // so the replay refuses it as occupied rather than report the plan
        // installed over a build it does not record.
        let scratch = Scratch::for_test("gentoo", "replay-other-build");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        registered(
            &root,
            "sys-libs",
            "zlib-1.3.2",
            "0/1",
            &[("USE", "amd64\n")],
        );
        let err = installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut Silent)
        .expect_err("the slot holds another build");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("would occupy slot \"0\""),
            "{err}",
        );
        assert!(
            !root.join("usr/lib/libz.so.1.3.2").exists(),
            "nothing merged"
        );
    }

    #[test]
    fn the_phases_a_merge_leaves_unrun_are_read_from_the_package() {
        assert_eq!(
            merge_phases_defined(b"compile configure install postinst preinst setup\n"),
            ["setup", "preinst", "postinst"],
        );
        assert_eq!(merge_phases_defined(b"postinst"), ["postinst"]);
        // Phases a binary install does not run, and words that only contain
        // one, name nothing.
        assert!(merge_phases_defined(b"compile install prepare postinstall").is_empty());
        assert!(merge_phases_defined(b"").is_empty());
    }

    #[test]
    fn a_merged_package_reports_the_phases_it_defines_and_did_not_run() {
        struct Phases(Vec<(String, Vec<String>)>);
        impl GentooObserver for Phases {
            fn progress(&mut self, event: GentooEvent<'_>) {
                if let GentooEvent::PhasesNotRun {
                    package, phases, ..
                } = event
                {
                    let phases = phases.iter().map(ToString::to_string).collect();
                    self.0.push((package.to_string(), phases));
                }
            }
        }
        let scratch = Scratch::for_test("gentoo", "phases-not-run");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        let built = gpkg::fixture::Built {
            metadata: gpkg::fixture::metadata_with(&[(
                "DEFINED_PHASES",
                Some("compile install postinst setup\n"),
            )]),
            ..gpkg::fixture::Built::ordinary()
        };
        let mut phases = Phases(Vec::new());
        installing(
            &key,
            BINHOST,
            container(&key, built),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut phases)
        .expect("the package installs");
        assert_eq!(
            phases.0,
            [(
                "sys-libs/zlib".to_string(),
                vec!["setup".to_string(), "postinst".to_string()]
            )]
        );
    }

    #[test]
    fn a_merge_continues_from_the_greatest_ordinal_the_database_records() {
        // A counter file that was removed or rolled back would otherwise hand
        // out an ordinal an entry already carries. Portage takes the greater
        // of the file and every entry's own.
        let scratch = Scratch::for_test("gentoo", "counter-entries");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let root = supplied_root(&scratch, "root");
        std::fs::create_dir_all(root.join("var/cache/edb")).unwrap();
        std::fs::write(root.join("var/cache/edb/counter"), "5").unwrap();
        registered(&root, "app-misc", "other-1.0", "0", &[("COUNTER", "391")]);

        installing(
            &key,
            BINHOST,
            container(&key, gpkg::fixture::Built::ordinary()),
            &scratch.join("cache"),
        )
        .install_wave(&root, None, &mut Silent)
        .expect("the package installs");
        assert_eq!(
            std::fs::read_to_string(root.join("var/db/pkg/sys-libs/zlib-1.3.2/COUNTER")).unwrap(),
            "392",
        );
        assert_eq!(
            std::fs::read_to_string(root.join("var/cache/edb/counter")).unwrap(),
            "392",
        );
    }

    /// The container of `app-misc/{name}-1`, build 1, built for `chost` and
    /// signed by `key`, and the plan entry that names it.
    fn named(
        key: &pgp::composed::SignedSecretKey,
        scratch: &Scratch,
        name: &str,
        chost: &str,
    ) -> (PlannedPackage, Vec<u8>) {
        let written = scratch.join(format!("{name}.gpkg.tar"));
        gpkg::fixture::Built {
            prefix: format!("{name}-1-1"),
            metadata: gpkg::fixture::metadata_with(&[
                ("CATEGORY", Some("app-misc")),
                ("PF", Some(&format!("{name}-1"))),
                ("CHOST", Some(chost)),
            ]),
            ..gpkg::fixture::Built::ordinary()
        }
        .write(&written, key);
        let mut planned = gpkg::fixture::planned_for(&format!("app-misc/{name}-1"), 1, &written);
        planned.path = format!("app-misc/{name}/{name}-1-1.gpkg.tar");
        planned.size = 1_048_576;
        (
            planned,
            std::fs::read(&written).expect("the container is written"),
        )
    }

    /// What a transport was handed: one request, or a batch of them.
    #[derive(Debug, PartialEq)]
    enum Handed {
        One(String),
        Batch(Vec<String>),
    }

    /// A transport serving what `served` serves that records, in `handed`,
    /// each request it is handed and whether it came in a batch.
    struct Batches {
        served: Canned,
        handed: std::sync::Arc<std::sync::Mutex<Vec<Handed>>>,
    }

    impl Fetch for Batches {
        fn fetch(
            &mut self,
            request: &crate::provision::FetchRequest<'_>,
            sink: &mut dyn std::io::Write,
        ) -> Result<(), crate::provision::FetchError> {
            let url = request.url().to_string();
            self.handed.lock().unwrap().push(Handed::One(url));
            self.served.fetch(request, sink)
        }

        fn fetch_all(
            &mut self,
            jobs: &mut [crate::provision::FetchJob<'_>],
        ) -> Vec<Result<(), crate::provision::FetchError>> {
            let urls = jobs
                .iter_mut()
                .map(|job| job.parts().0.url().to_string())
                .collect();
            self.handed.lock().unwrap().push(Handed::Batch(urls));
            self.served.fetch_all(jobs)
        }
    }

    #[test]
    fn a_wave_downloads_what_the_cache_lacks_as_one_batch_and_nothing_it_holds() {
        // The containers the cache lacks are asked for together before any
        // is read, which is what lets a transport download them side by side.
        // One the cache holds is read from it rather than downloaded again.
        let scratch = Scratch::for_test("gentoo", "wave-batch");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let cache = scratch.join("cache");
        let directory = index::directory(ARCH, BINHOST);
        let mut plan = Plan::parse_document(&format!(
            "Format: ferroday-cage-gentoo-plan 2\nArchitecture: {ARCH}\nBinhost: {BINHOST}\n",
        ))
        .expect("a fixture plan");
        let mut served = HashMap::new();
        for name in ["held", "first", "second"] {
            let (planned, bytes) = named(&key, &scratch, name, gpkg::fixture::CHOST);
            if name == "held" {
                let entry = cache_entry(&cache, &directory, &planned);
                std::fs::create_dir_all(entry.parent().expect("a parent")).unwrap();
                cache::seed(&entry, &bytes);
            }
            served.insert(binhost_url(&planned.path), bytes);
            plan.packages.push(planned);
        }
        let handed = std::sync::Arc::default();
        let mut gentoo = provisioner(
            &key,
            Box::new(Batches {
                served: Canned::new(served),
                handed: std::sync::Arc::clone(&handed),
            }),
        );
        gentoo.plan = Some(plan);
        gentoo.cache_dir = Some(cache);

        let root = supplied_root(&scratch, "root");
        gentoo
            .install_wave(&root, None, &mut Silent)
            .unwrap_or_else(|err| panic!("the wave installs: {}", ErrorChain::new(&err)));
        for name in ["held", "first", "second"] {
            assert!(root.join(format!("{DB_DIR}/app-misc/{name}-1")).is_dir());
        }
        assert_eq!(
            *handed.lock().unwrap(),
            [Handed::Batch(vec![
                binhost_url("app-misc/first/first-1-1.gpkg.tar"),
                binhost_url("app-misc/second/second-1-1.gpkg.tar"),
            ])],
        );
    }

    /// A wave reports its resolution as the other layers report theirs: that
    /// it is resolving, the plan it resolved, and each package the cache lacks
    /// as it is downloaded, by its position among those.
    #[test]
    fn a_wave_reports_its_resolution_and_each_download() {
        let scratch = Scratch::for_test("gentoo", "wave-events");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let cache = scratch.join("cache");
        let directory = index::directory(ARCH, BINHOST);
        let mut index = String::from("TIMESTAMP: 1787145736\nPACKAGES: 3\n");
        let mut served = HashMap::new();
        let mut size = 0;
        for name in ["held", "first", "second"] {
            let (planned, bytes) = named(&key, &scratch, name, gpkg::fixture::CHOST);
            if name == "held" {
                let entry = cache_entry(&cache, &directory, &planned);
                std::fs::create_dir_all(entry.parent().expect("a parent")).unwrap();
                cache::seed(&entry, &bytes);
            }
            index.push_str(&format!(
                "\nBUILD_ID: 1\nBUILD_TIME: {}\nCPV: app-misc/{name}-1\nMD5: {}\nPATH: {}\n\
                 RDEPEND: {}\nSIZE: {}\nSLOT: {}\nUSE: {}\n",
                planned.build_time,
                planned.md5,
                planned.path,
                planned.rdepend,
                planned.size,
                planned.slot,
                planned.use_flags,
            ));
            size += planned.size;
            served.insert(binhost_url(&planned.path), bytes);
        }
        served.insert(binhost_url("Packages"), index.into_bytes());
        let mut gentoo = provisioner(&key, Box::new(Canned::new(served)));
        gentoo.binhost = Some(BINHOST.to_string());
        gentoo.install = ["app-misc/held", "app-misc/first", "app-misc/second"]
            .into_iter()
            .map(|atom| super::super::atom::parse(atom).expect("a fixture atom"))
            .collect();
        gentoo.cache_dir = Some(cache);

        let root = supplied_root(&scratch, "root");
        let mut seen: Vec<String> = Vec::new();
        let mut downloads: Vec<String> = Vec::new();
        gentoo
            .install_wave(&root, None, &mut |event: GentooEvent<'_>| match event {
                GentooEvent::Resolving => seen.push("resolving".to_string()),
                GentooEvent::Resolved { plan } => {
                    seen.push(format!("resolved {} {}", plan.packages.len(), plan.size()));
                }
                GentooEvent::Downloading {
                    package,
                    index,
                    total,
                } => {
                    seen.push(format!("downloading {index}/{total}"));
                    downloads.push(package.to_string());
                }
                _ => {}
            })
            .unwrap_or_else(|err| panic!("the wave installs: {}", ErrorChain::new(&err)));
        assert_eq!(
            seen,
            [
                "resolving".to_string(),
                format!("resolved 3 {size}"),
                "downloading 1/2".to_string(),
                "downloading 2/2".to_string(),
            ],
        );
        downloads.sort();
        assert_eq!(downloads, ["app-misc/first", "app-misc/second"]);
    }

    #[test]
    fn a_merge_over_a_file_the_root_held_names_the_paths_it_replaced() {
        // Another package's library is in the root, and the package ships it
        // too. The merge replaces it and says so; a merge into a root that
        // held nothing there says nothing.
        let scratch = Scratch::for_test("gentoo", "wave-replaced");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let built = container(&key, gpkg::fixture::Built::ordinary());
        let held = supplied_root(&scratch, "held");
        std::fs::create_dir_all(held.join("usr/lib")).unwrap();
        std::fs::write(held.join("usr/lib/libz.so.1.3.2"), b"another's").unwrap();
        let clean = supplied_root(&scratch, "clean");

        for (root, expected) in [
            (
                &held,
                vec![(
                    "sys-libs/zlib".to_string(),
                    vec!["usr/lib/libz.so.1.3.2".to_string()],
                )],
            ),
            (&clean, Vec::new()),
        ] {
            let mut replaced: Vec<(String, Vec<String>)> = Vec::new();
            installing(&key, BINHOST, built.clone(), &scratch.join("cache"))
                .install_wave(root, None, &mut |event: GentooEvent<'_>| {
                    if let GentooEvent::Replaced { package, paths, .. } = event {
                        replaced.push((package.to_string(), paths.to_vec()));
                    }
                })
                .expect("the package installs");
            assert_eq!(replaced, expected, "{}", root.display());
        }
    }

    #[test]
    fn a_resolved_wave_into_a_root_that_states_no_target_takes_the_first_packages() {
        // A resolution reads no container before the merge, so the first
        // package merged settles the root's target, and the next is held to
        // it as it is merged. Which of the two comes first is the
        // resolution's order; either way one merges and the other is refused.
        let scratch = Scratch::for_test("gentoo", "resolved-first-target");
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let mut index = String::from("TIMESTAMP: 1787145736\nPACKAGES: 2\n");
        let mut served = HashMap::new();
        for (name, chost) in [
            ("native", gpkg::fixture::CHOST),
            ("foreign", "aarch64-unknown-linux-gnu"),
        ] {
            let (planned, bytes) = named(&key, &scratch, name, chost);
            index.push_str(&format!(
                "\nBUILD_ID: 1\nBUILD_TIME: {}\nCPV: app-misc/{name}-1\nMD5: {}\nPATH: {}\n\
                 RDEPEND: {}\nSIZE: {}\nSLOT: {}\nUSE: {}\n",
                planned.build_time,
                planned.md5,
                planned.path,
                planned.rdepend,
                planned.size,
                planned.slot,
                planned.use_flags,
            ));
            served.insert(binhost_url(&planned.path), bytes);
        }
        served.insert(binhost_url("Packages"), index.into_bytes());
        let mut gentoo = provisioner(&key, Box::new(Canned::new(served)));
        gentoo.binhost = Some(BINHOST.to_string());
        gentoo.install = ["app-misc/native", "app-misc/foreign"]
            .into_iter()
            .map(|atom| super::super::atom::parse(atom).expect("a fixture atom"))
            .collect();
        gentoo.cache_dir = Some(scratch.join("cache"));

        let root = supplied_root(&scratch, "root");
        let err = gentoo
            .install_wave(&root, None, &mut Silent)
            .expect_err("a second target in one root is refused");
        assert!(
            ErrorChain::new(&err)
                .to_string()
                .contains("not one this root can run"),
            "{err}",
        );
        let merged = ["native", "foreign"]
            .into_iter()
            .filter(|name| root.join(format!("{DB_DIR}/app-misc/{name}-1")).is_dir())
            .count();
        assert_eq!(merged, 1, "the first merges and the second is refused");
    }
}
