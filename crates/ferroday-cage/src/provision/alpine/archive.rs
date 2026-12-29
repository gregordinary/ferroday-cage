//! What the layer reads from a repository and holds to its chain. An index is
//! fetched from the first mirror that serves it, verified against the
//! repository's keys and parsed ([`read_index`]). A package is fetched into the
//! cache and held there to the plan entry it answers ([`acquire`],
//! [`read_acquired`]), which is the whole of what authenticates it.

use std::fs::File;
use std::path::{Path, PathBuf};

use ferrata::record::Record;

use super::super::digest::{Algorithm, Digest};
use super::super::document::on_one_line;
use super::super::error::ProvisionError;
use super::super::{Fetch, Fetched, PackageCache, cache, fetch_first, mirror_url};
use super::error::AlpineError;
use super::event::{AlpineEvent, AlpineObserver};
#[cfg(test)]
use super::fixtures;
use super::plan::{Plan, PlannedPackage, ResolvedIndex};
use super::repository::Repository;
use super::{apk, index, release};

/// The ceiling on an index as it arrives, compressed.
///
/// Nothing in an apk repository declares an index's size — there is no signed
/// release above it to record one — so this is the layer's own number rather
/// than an archive's, stated through
/// [`FetchRequest::sized`](super::super::FetchRequest::sized) as every bound on
/// a fetch is. Alpine's largest published index is `edge/community/x86_64` at
/// around 2.5 MB, so this is generous by a factor of twenty-five and still the
/// reason a hostile mirror cannot stream forever.
const MAX_INDEX_FETCH: u64 = 64 * 1024 * 1024;

/// The ceiling on an index's records, decompressed.
///
/// The bound the fetch ceiling above cannot give: gzip is a compression format,
/// so 2.5 MB on the wire can be gigabytes in hand. Alpine's largest index
/// decompresses to around 11 MB today.
const MAX_INDEX_RECORDS: u64 = 128 * 1024 * 1024;

/// The ceiling on a package's control segment, decompressed and compressed
/// alike.
///
/// `.PKGINFO` and a handful of shell scripts: the largest across the
/// `alpine-base` closure is 11 KB, from a kilobyte and a half on the wire. The
/// bound is here because gzip is a compression format and this segment is read
/// before anything about the package has been authenticated.
pub(super) const MAX_CONTROL_SEGMENT: u64 = 16 * 1024 * 1024;

/// One slot of the index walk: which repository publishes it, and what it
/// publishes there.
pub(super) struct IndexSlot<'a> {
    /// Which of the configured repositories serves it, as an index into them.
    origin: usize,
    /// The release, as that repository requested it.
    pub(super) release: &'a str,
    /// The component published there, or `None` for a repository that publishes
    /// none — the `<release>/<architecture>` layout.
    pub(super) component: Option<&'a str>,
}

/// The index slots a configuration publishes, in the order they are read.
///
/// The slots are the walk [`Alpine::read_indexes`] makes — every repository, and
/// within it every component it publishes — so slot *i* of a plan is the one
/// described at *i* here. The correspondence is positional, which is what
/// `validate_plan` holds a caller-supplied plan to and what lets a package
/// reach the mirror list it is fetched over.
///
/// [`Alpine::read_indexes`]: crate::provision::alpine::Alpine::read_indexes
pub(super) fn index_slots<'a>(
    repositories: &'a [Repository],
    architecture: &str,
) -> Vec<IndexSlot<'a>> {
    let mut slots = Vec::new();
    for (origin, repository) in repositories.iter().enumerate() {
        for (component, _) in repository.indexes(architecture) {
            slots.push(IndexSlot {
                origin,
                release: repository.release(),
                component,
            });
        }
    }
    slots
}

/// Fetches, verifies and parses one repository index.
///
/// `path` is mirror-relative, and the index comes from the first mirror that
/// serves it ([`fetch_first`]). A mirror that serves something that does not
/// verify is fatal rather than a reason to try the next, since what it served
/// was answered for by the URL that was asked for.
pub(super) fn read_index(
    fetcher: &mut dyn Fetch,
    repository: &Repository,
    component: Option<&str>,
    path: &str,
    architecture: &str,
    observer: &mut dyn AlpineObserver,
) -> Result<(Vec<Record>, ResolvedIndex), AlpineError> {
    let Fetched { mirror, url, body } = fetch_first(
        fetcher,
        &repository.mirrors,
        path,
        MAX_INDEX_FETCH,
        observer,
        || AlpineError::Cancelled,
    )?;
    let (records, signed_by, description) = parse_index(&url, &body, repository, architecture)?;
    Ok((
        records,
        ResolvedIndex {
            mirror: mirror.to_string(),
            release: repository.release().to_string(),
            component: component.map(str::to_string),
            // Over the container as it arrived, signature segment included, so
            // the value names the exact bytes whose signature was checked.
            sha256: Digest::of(Algorithm::Sha256, &body),
            signed_by,
            description,
            // A record built from a live resolution has no document behind it,
            // so there is nothing to carry. Qualified: this module's own
            // `Carried` is the installed database's, a different question with
            // the same name.
            carried: crate::provision::document::Carried::new(),
        },
    ))
}

/// Verifies an index container, holds it to the release and the architecture
/// it was fetched as, and reads the records it carries.
///
/// `url` names where it came from, for the errors.
fn parse_index(
    url: &str,
    bytes: &[u8],
    repository: &Repository,
    architecture: &str,
) -> Result<(Vec<Record>, String, Option<String>), AlpineError> {
    let mut segments = apk::Segments::new(bytes);
    // An index is the trust root: nothing above it vouches for it, so its own
    // signature is what is verified, against this repository's keys and no
    // other's.
    let metadata = apk::read_metadata(
        url,
        &mut segments,
        apk::Anchor::Signature(&repository.keys),
        MAX_INDEX_RECORDS,
    )?;
    // Nothing in an index follows its records, and a trailing segment is
    // covered by no digest the format defines, so it is a refusal rather than a
    // curiosity.
    if !segments
        .at_end()
        .map_err(|err| AlpineError::unreadable(url, "its end is unreadable", err))?
    {
        return Err(AlpineError::container(
            url,
            "a segment follows its records, which nothing signed accounts for",
        ));
    }
    let records = metadata
        .member("APKINDEX")
        .ok_or_else(|| AlpineError::index(url, "its signed segment carries no APKINDEX member"))?;
    // Whatever the repository chose to write there: Alpine writes `git
    // describe` of the tree the index was built from, postmarketOS a timestamp,
    // and the format defines neither. Alpine's is what binds the index to the
    // release it was fetched as, since one key signs many releases; the record
    // keeps what was written, on one line.
    let description = metadata
        .member("DESCRIPTION")
        .and_then(|member| description_of(&member.data));
    release::check(
        url,
        repository.release(),
        &metadata.signed_by,
        description.as_deref(),
    )?;
    let records = index::parse(url, &records.data)?;
    if let Some(reason) = index::foreign_to(&records, architecture) {
        return Err(AlpineError::index(url, reason));
    }
    Ok((records, metadata.signed_by, description))
}

/// An index's `DESCRIPTION` member as a plan records it, or `None` where it
/// holds nothing but whitespace.
///
/// Written on one line, as [`on_one_line`] writes it: a member of several lines
/// would otherwise resolve and then make the plan impossible to write. `apk` prints the member as it stands where it reports an index it
/// read, and records it nowhere in the root, so this is the only record of it
/// there is. No index Alpine or postmarketOS publishes describes itself in
/// more than one line; a repository of the caller's own may.
fn description_of(member: &[u8]) -> Option<String> {
    on_one_line(&String::from_utf8_lossy(member))
}

/// One package the cache holds as the plan names it, waiting to be laid down.
///
/// What [`read_acquired`] found, without the descriptor it read: [`lay_down`]
/// opens the entry again and, unless it is the file checked here in a cache of
/// the run's own, checks it again before it extracts anything from it. A
/// descriptor held per package from the cache pass to the extraction
/// would hold a closure's worth at once, and a closure of a thousand packages,
/// which a postmarketOS image reaches, is past the soft limit of 1024 open files
/// a process commonly starts with.
///
/// [`lay_down`]: crate::provision::alpine::unpack::lay_down
#[derive(Debug)]
pub(super) struct Acquired {
    /// The plan entry it answers, which is where its name, version and
    /// architecture are checked against what arrived.
    pub(super) planned: PlannedPackage,
    /// What the container says about itself, and where its file tree begins.
    pub(super) package: apk::Package,
    /// The package's entry in the cache, which the extraction opens again and
    /// the errors name.
    pub(super) path: PathBuf,
    /// The size the record states as `S:`: the index's, which the plan
    /// records, or the file's length where the index stated none.
    ///
    /// The index's rather than the file's because the two can differ for the
    /// one package. The signature segment is covered by no digest, so a mirror
    /// can serve another signature over the same control and data segments,
    /// and the package still answers the plan. Recording the index's, a root
    /// built twice from one plan records one size whichever mirror served it.
    pub(super) size: u64,
    /// The file the cache pass checked, where the cache is the run's own, which
    /// the extraction lays down without checking it again.
    pub(super) checked: Option<cache::Checked>,
}

/// Fetches every package the plan names into the cache and verifies it there.
///
/// A cached entry is used only when it reads back as the package the plan names.
/// That is a stronger check than a Debian pool's, and it has to be: an apk index
/// publishes no digest of the whole file. What identifies a package is the
/// control identity the index recorded, and the `datahash` the control segment
/// states, which binds its file tree — both of which this reads anyway. Its own
/// signature says nothing more ([`apk::Anchor`]).
///
/// The cache pass, the batch and the walk are [`cache::acquire`]'s. A download
/// is held to the same read ([`read_acquired`]) before it is published, so the
/// cache never holds a package that was not checked.
///
/// Each package is fetched over the mirrors of the repository that serves the
/// index it came from, walked in configured order, so a package that has rotated
/// off a live mirror is served by that repository's backstop. The plan's own
/// record of which mirror served the index is provenance rather than a fetch
/// instruction; it is the configuration that says where to fetch from.
pub(super) fn acquire(
    fetcher: &mut dyn Fetch,
    plan: &Plan,
    repositories: &[Repository],
    architecture: &str,
    cache: &PackageCache,
    observer: &mut dyn AlpineObserver,
) -> Result<Vec<Acquired>, ProvisionError> {
    // Positional, and `validate_plan` has already held the plan to it, so a slot
    // a package names is one this resolves.
    let slots = index_slots(repositories, architecture);

    // Where each package is: the index it was resolved from, the mirrors of
    // the repository that publishes it, and its cache entry.
    let mut sources: Vec<(&ResolvedIndex, &[String], PathBuf)> =
        Vec::with_capacity(plan.packages.len());
    for planned in &plan.packages {
        let index = plan.indexes.get(planned.index).ok_or_else(|| {
            ProvisionError::from(AlpineError::config(format!(
                "the plan attributes {} to index {}, and records {}",
                planned.name,
                planned.index,
                plan.indexes.len(),
            )))
        })?;
        let mirrors = slots
            .get(planned.index)
            .map(|slot| repositories[slot.origin].mirrors.as_slice())
            .ok_or_else(|| {
                ProvisionError::from(AlpineError::config(format!(
                    "the plan attributes {} to index {}, and the configured repositories \
                         publish {}",
                    planned.name,
                    planned.index,
                    slots.len(),
                )))
            })?;
        let name = planned.cache_name().ok_or_else(|| {
            ProvisionError::from(AlpineError::config(format!(
                "the plan states {:?} with the control identity {:?}, which names no cache \
                     entry",
                planned.name, planned.control_identity,
            )))
        })?;
        sources.push((index, mirrors, cache.path().join(name)));
    }

    let checks: Vec<Option<cache::Checked>> =
        plan.packages.iter().map(|_| cache.checked()).collect();
    // Each held to the index's `S:`, a length a verified source declared; an
    // index that states none leaves the download bounded by the fetcher's own
    // ceiling, which is weaker rather than wrong.
    let wanted: Vec<cache::Package<'_>> = plan
        .packages
        .iter()
        .zip(&sources)
        .zip(&checks)
        .map(|((planned, (_, mirrors, path)), checked)| cache::Package {
            name: &planned.name,
            entry: cache::Entry {
                path,
                dir: None,
                size: planned.size,
                checked: checked.as_ref(),
            },
            mirrors,
        })
        .collect();
    let mut acquired = cache::acquire(
        fetcher,
        &wanted,
        observer,
        |observer, package, index, total| {
            observer.progress(AlpineEvent::Downloading {
                package,
                index,
                total,
            });
        },
        |at, mirror| {
            mirror_url(
                &sources[at].0.directory_under(mirror),
                &format!("{architecture}/{}", plan.packages[at].file_name()),
            )
        },
        |at, file, _| {
            read_acquired(file, &sources[at].2, &plan.packages[at], architecture)
                .map(|(held, _)| held)
        },
    )
    .map_err(|failure| failure.into_provision(ProvisionError::from))?;
    for (package, checked) in acquired.iter_mut().zip(checks) {
        package.checked = checked;
    }
    Ok(acquired)
}

/// Reads a cached `.apk` and holds it to the plan entry it answers.
///
/// This is the index-to-package binding, and it is the whole of what
/// authenticates a package: the control identity is recomputed over the bytes
/// that arrived and compared to the one the plan records — which came out of a
/// verified index, or out of a plan a caller kept — and the package's own name,
/// version and architecture are compared to the plan's.
///
/// `file` is the package, read from its start, and `path` its entry in the
/// cache, for the errors. The descriptor is handed back beside what it read, at
/// the end of the file, for a caller that goes on to extract the file tree:
/// [`lay_down`] extracts through the descriptor this checked, because a cache
/// directory is the caller's and written for concurrent writers, so another
/// open of the name is another file, which this check says nothing about.
///
/// The binding is what a signature alone cannot do. A signature says that *some*
/// package was signed; without the binding a mirror answers a request for
/// `musl-1.2.5-r23` with a validly signed `musl-1.2.5-r0` and nothing notices.
/// The package's own signature, meanwhile, adds nothing the identity has not
/// already fixed, and [`apk::Anchor`] records why it is read rather than
/// verified.
///
/// [`lay_down`]: crate::provision::alpine::unpack::lay_down
pub(super) fn read_acquired(
    mut file: File,
    path: &Path,
    planned: &PlannedPackage,
    architecture: &str,
) -> Result<(Acquired, File), AlpineError> {
    let subject = planned.file_name();
    let size = match planned.size {
        Some(size) => size,
        None => file
            .metadata()
            .map_err(AlpineError::at("measuring a package", path))?
            .len(),
    };
    // The identity is compared before anything in the package is parsed:
    // until it holds, every byte is whoever served the file's.
    let package = apk::read_package(
        &subject,
        &mut apk::Segments::new(&mut file),
        &planned.control_identity,
        MAX_CONTROL_SEGMENT,
    )?;

    // The identity above already fixes the control segment's bytes, so these
    // cannot disagree with it unless the plan itself does. They are checked
    // because a plan is a document a caller may have edited, and a plan whose
    // fields contradict the package it names should be refused rather than
    // silently overruled by the digest.
    let stated = |what: &str, want: &str, got: &str| {
        AlpineError::config(format!(
            "the plan names {} at {what} {want:?}, and the package it identifies states \
                 {got:?}",
            planned.name,
        ))
    };
    if package.info.name != planned.name {
        return Err(stated("package", &planned.name, &package.info.name));
    }
    if package.info.version != planned.version {
        return Err(stated("version", &planned.version, &package.info.version));
    }
    if !package.info.is_noarch() && package.info.architecture != architecture {
        return Err(stated(
            "architecture",
            architecture,
            &package.info.architecture,
        ));
    }

    let acquired = Acquired {
        planned: planned.clone(),
        package,
        path: path.to_path_buf(),
        size,
        checked: None,
    };
    Ok((acquired, file))
}

/// Packages as the cache pass holds them, for the tests of what reads one and of
/// what lays one down.
#[cfg(test)]
pub(super) mod fixture {
    use std::fs::File;
    use std::path::Path;

    use super::{Acquired, MAX_CONTROL_SEGMENT, read_acquired};
    use crate::provision::alpine::apk;
    use crate::provision::alpine::plan::PlannedPackage;
    use crate::provision::cache;

    /// A plan entry for a committed package, read out of the package itself.
    ///
    /// The identity is recomputed rather than written down so the plan is one
    /// the binding accepts; what the test is about is the record, and a
    /// hand-typed digest would only ever prove that it was typed correctly.
    pub(in crate::provision::alpine) fn planned_from(
        container: &[u8],
        architecture: &str,
    ) -> PlannedPackage {
        let identity =
            apk::identity_of(container, MAX_CONTROL_SEGMENT).expect("the fixture has an identity");
        let read = apk::read_package(
            "the fixture",
            &mut apk::Segments::new(container),
            &identity,
            MAX_CONTROL_SEGMENT,
        )
        .expect("the fixture reads");
        PlannedPackage {
            name: read.info.name.clone(),
            version: read.info.version.clone(),
            architecture: architecture.to_string(),
            control_identity: read.control_identity,
            size: Some(container.len() as u64),
            installed_size: read.info.installed_size,
            origin: read.info.origin.clone(),
            index: 0,
            carried: crate::provision::document::Carried::new(),
        }
    }

    /// Adds a regular file at `path` to `tree`, a package's data segment, with
    /// the checksum record apk writes for it and refuses a file without.
    pub(in crate::provision::alpine) fn checked_file<'t>(
        tree: &'t mut ferroday_cage_testkit::tar::Tar,
        path: &str,
        mode: u32,
        contents: &[u8],
    ) -> &'t mut ferroday_cage_testkit::tar::Tar {
        let record = ferroday_cage_testkit::tar::pax_record(
            b"APK-TOOLS.checksum.SHA1",
            crate::provision::digest::hex(&crate::provision::alpine::sign::sha1(contents)),
        );
        tree.pax(&record).file(path, mode, contents)
    }

    /// An apk container of a package stating `pkginfo`, whose file tree is
    /// `tree`: a signature segment no anchor holds, the control segment, and
    /// the data segment the control segment's `datahash` binds.
    pub(in crate::provision::alpine) fn container_of(pkginfo: &str, tree: &[u8]) -> Vec<u8> {
        container_with(pkginfo, &[], tree)
    }

    /// [`container_of`] a package whose control segment also carries `scripts`,
    /// each a member's name and its body, in the order given.
    pub(in crate::provision::alpine) fn container_with(
        pkginfo: &str,
        scripts: &[(&str, &[u8])],
        tree: &[u8],
    ) -> Vec<u8> {
        use ferroday_cage_testkit::compress::gzip;
        let data = gzip(tree);
        let pkginfo = format!(
            "{pkginfo}datahash = {}\n",
            crate::provision::digest::Algorithm::Sha256.hex_of(&data),
        );
        let mut control = ferroday_cage_testkit::tar::Tar::new();
        control.file(".PKGINFO", 0o644, pkginfo.as_bytes());
        for (name, body) in scripts {
            control.file(name, 0o755, body);
        }
        let control = gzip(&control.finish());
        let signature = gzip(
            &ferroday_cage_testkit::tar::Tar::new()
                .file(".SIGN.RSA.nobody.rsa.pub", 0o644, &[0; 512])
                .finish(),
        );
        [signature, control, data].concat()
    }

    /// `container`, acquired through the cache entry `cache` holds for it.
    pub(in crate::provision::alpine) fn acquired_from(cache: &Path, container: &[u8]) -> Acquired {
        let planned = planned_from(container, "x86_64");
        let path = cache.join(planned.file_name());
        cache::seed(&path, container);
        acquired_at(&path, &planned)
    }

    /// The x86_64 package at `path`, read as the cache pass reads it, without
    /// the descriptor it was read through.
    pub(in crate::provision::alpine) fn acquired_at(
        path: &Path,
        planned: &PlannedPackage,
    ) -> Acquired {
        let (acquired, _) = read_acquired(
            File::open(path).expect("the package opens"),
            path,
            planned,
            "x86_64",
        )
        .expect("the package answers the plan entry");
        acquired
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::fixture::{acquired_at, container_of, planned_from};
    use super::*;
    use crate::provision::alpine::Alpine;
    use crate::provision::alpine::fixtures::{provisioner, publish_index};
    use crate::provision::alpine::keyring::KeySet;

    #[test]
    fn an_index_description_is_recorded_on_one_line() {
        // A repository of the caller's own may describe an index in several
        // lines, which a plan document's field cannot carry; the resolution
        // records it on one rather than becoming a plan no document can hold.
        assert_eq!(
            description_of(b"v3.23.5-111-g2a2e55ba802\n").as_deref(),
            Some("v3.23.5-111-g2a2e55ba802"),
        );
        let several = description_of(b"  built by\r\n\n  the caller\tat noon \n")
            .expect("the member describes something");
        assert_eq!(several, "built by the caller at noon");
        assert_eq!(description_of(b" \n\t "), None);

        let mut plan = provisioner(&["busybox"])
            .build()
            .expect("the bootstrap configures")
            .resolve()
            .expect("busybox resolves");
        plan.indexes[0].description = Some(several.clone());
        let document = plan.to_document().expect("the plan is writable");
        assert_eq!(
            Plan::parse_document(&document)
                .expect("the document reads back")
                .indexes[0]
                .description
                .as_deref(),
            Some(several.as_str()),
        );
    }

    #[test]
    fn an_overlay_package_is_bound_to_the_index_that_resolved_it() {
        // The chain closed over two archives, from bytes each of them published:
        // the postmarketOS index verifies against postmarketOS's key, the plan
        // records the `C:` that index carries, and the package the mirror serves
        // is accepted because it recomputes to that identity. Nothing here
        // consults the package's own signature, which is made by a builder key
        // no anchor holds.
        let scratch = Scratch::new("alpine-overlay-binding");
        let alpine_mirror = scratch.join("alpine");
        let overlay_mirror = scratch.join("pmos");
        publish_index(&alpine_mirror, "v3.23/main/x86_64", fixtures::INDEX);
        publish_index(
            &overlay_mirror,
            "v26.06/x86_64",
            fixtures::POSTMARKETOS_INDEX,
        );

        let overlay = Repository::builder("v26.06")
            .mirror(crate::provision::file_url(&overlay_mirror).expect("the path is nameable"))
            .keys(KeySet::postmarketos())
            .build()
            .expect("the repository validates");
        let plan = Alpine::builder("v3.23")
            .architecture("x86_64")
            .mirror(crate::provision::file_url(&alpine_mirror).expect("the path is nameable"))
            .repository(overlay)
            .include(["postmarketos-baselayout"])
            .build()
            .expect("the bootstrap configures")
            .resolve()
            .expect("the closure resolves");

        let planned = plan
            .packages
            .iter()
            .find(|package| package.name == "postmarketos-baselayout")
            .expect("it was asked for");
        let path = scratch.join(planned.file_name());
        cache::seed(&path, fixtures::POSTMARKETOS_BASELAYOUT);
        let (held, _) = read_acquired(
            File::open(&path).expect("the package opens"),
            &path,
            planned,
            "x86_64",
        )
        .expect("the served package is the one the index named");
        assert_eq!(held.package.info.name, "postmarketos-baselayout");

        // And the binding is doing real work: the same file refused where the
        // plan names another version of it.
        let mut moved = planned.clone();
        moved.version = "61-r0".to_string();
        let err = read_acquired(
            File::open(&path).expect("the package opens"),
            &path,
            &moved,
            "x86_64",
        )
        .expect_err("the mirror served a package the plan did not name");
        assert!(matches!(err, AlpineError::Config { .. }), "{err}");
    }

    #[test]
    fn the_recorded_size_is_the_index_s_and_not_the_file_s() {
        // The signature segment is covered by no digest, so a package served
        // with a longer signature still answers the plan; what the database
        // records is the size the index stated, whichever file was served.
        let scratch = Scratch::new("alpine-recorded-size");
        let empty = ferroday_cage_testkit::tar::Tar::new().finish();
        let container = container_of(
            "pkgname = tool\npkgver = 1-r0\narch = x86_64\nsize = 1\n",
            &empty,
        );
        let mut planned = planned_from(&container, "x86_64");
        let path = scratch.join(planned.file_name());
        cache::seed(&path, &container);

        planned.size = Some(container.len() as u64 + 632);
        assert_eq!(
            acquired_at(&path, &planned).size,
            container.len() as u64 + 632
        );

        // Where the index stated none, the file's own length is what there is.
        planned.size = None;
        assert_eq!(acquired_at(&path, &planned).size, container.len() as u64);
    }

    #[test]
    fn a_package_that_is_not_the_one_the_plan_names_is_refused() {
        // The index-to-package binding, which a per-package signature cannot
        // stand in for: this package is validly signed by a key the repository
        // publishes, and it is still not the one that was asked for.
        let scratch = Scratch::new("alpine-binding");
        let path = scratch.join("musl-1.2.5-r23.apk");
        cache::seed(&path, fixtures::MUSL);

        let mut planned = planned_from(fixtures::ALPINE_BASELAYOUT, "x86_64");
        planned.name = "musl".to_string();
        planned.version = "1.2.5-r23".to_string();
        let err = read_acquired(
            File::open(&path).expect("the package opens"),
            &path,
            &planned,
            "x86_64",
        )
        .expect_err("the served package is not the one the plan identified");
        assert!(matches!(err, AlpineError::Digest { .. }), "{err}");

        // And a plan whose own fields contradict the package it identifies.
        let mut planned = planned_from(fixtures::MUSL, "x86_64");
        planned.name = "not-musl".to_string();
        let err = read_acquired(
            File::open(&path).expect("the package opens"),
            &path,
            &planned,
            "x86_64",
        )
        .expect_err("the plan names a package the container does not");
        assert!(
            matches!(&err, AlpineError::Config { reason } if reason.contains("not-musl")),
            "{err}",
        );
    }

    #[test]
    fn a_package_is_held_to_its_identity_before_its_control_segment_is_read() {
        // A control segment that is no tar, and a signature segment that holds
        // no signature: either is refused when read, so a refusal of the
        // identity says neither was read before the package was bound.
        use ferroday_cage_testkit::compress::gzip;
        let scratch = Scratch::new("alpine-identity-first");
        let path = scratch.join("musl-1.2.5-r23.apk");
        let container = [
            gzip(b"not a tar"),
            gzip(b"no members here either"),
            gzip(b"the tree"),
        ]
        .concat();
        cache::seed(&path, &container);

        let mut planned = planned_from(fixtures::MUSL, "x86_64");
        planned.size = Some(container.len() as u64);
        let err = read_acquired(
            File::open(&path).expect("the package opens"),
            &path,
            &planned,
            "x86_64",
        )
        .expect_err("the served package is not the one the plan identified");
        assert!(matches!(err, AlpineError::Digest { .. }), "{err}");
    }

    #[test]
    fn a_package_from_an_unpublished_architecture_is_refused() {
        let scratch = Scratch::new("alpine-architecture");
        let path = scratch.join("musl-1.2.5-r23.apk");
        cache::seed(&path, fixtures::MUSL);
        let planned = planned_from(fixtures::MUSL, "aarch64");
        let err = read_acquired(
            File::open(&path).expect("the package opens"),
            &path,
            &planned,
            "aarch64",
        )
        .expect_err("an x86_64 package is not an aarch64 one");
        assert!(
            matches!(&err, AlpineError::Config { reason } if reason.contains("architecture")),
            "{err}",
        );
    }
}
