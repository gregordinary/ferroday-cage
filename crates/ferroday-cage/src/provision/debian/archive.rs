//! What the layer fetches and holds to the chain. Each repository's release
//! is fetched from the first mirror that serves it and verified against the
//! repository's keyring, its indexes against the release's digests, and the
//! indexes merged into one ([`merged_index`]). Each package is fetched into the
//! cache and held there to every digest its index records ([`acquire_debs`]),
//! and copied out of a cache the caller named before it is installed
//! ([`private_copy`]).

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use super::super::document::Carried;
use super::super::error::ProvisionError;
use super::super::fetch::fetch_bounded;
use super::super::staging::Staged;
use super::super::{
    Failover, Fetch, FetchError, Fetched, PackageCache, cache, fetch_first, mirror_url,
    walk_mirrors,
};
use super::bootstrap::Installable;
use super::digests::Digests;
use super::error::DebianError;
use super::event::{DebianEvent, DebianObserver};
use super::index::{Index, Package};
use super::pin::Pins;
use super::plan::{PlannedPackage, ResolvedArchive};
use super::release::{Release, ReleasePriority};
use super::repository::Repository;
use super::{DEB_CACHE, bootstrap, index, release};
use crate::provision::digest::{Algorithm, Digest};
use crate::provision::openpgp::MAX_SIGNED_DOCUMENT_BYTES;

/// Fetches and verifies every repository's release and index and merges them
/// into one package set, downloading no package.
///
/// The fetch-and-merge half of a resolution, `install::resolve_over`'s, so a
/// whole root and an increment draw from an identically built and verified
/// index. Each repository's release is verified against its own keyring and
/// bound to its own suite; the per-component indexes are tagged with their
/// repository's index and the rank its release marks itself with, and merged
/// into one ranked set.
///
/// Where the caller keeps a package cache, `cache_dir`, a release held to
/// freshness is also held to the newest the cache records its mirror serving
/// for the suite ([`release::Newest`]), and recorded there where it is newer.
/// A snapshot backstop's release is held to the series the cache records for
/// any mirror of the repository, and to no date.
pub(super) fn merged_index(
    fetcher: &mut dyn Fetch,
    repositories: &[Repository],
    architecture: &str,
    pins: &Pins,
    cache_dir: Option<&Path>,
    observer: &mut dyn DebianObserver,
) -> Result<(Index, Vec<ResolvedArchive>), DebianError> {
    // Each repository contributes one text block per component, tagged with the
    // repository's index so the merged index knows where each package came from,
    // and with how its release ranks its versions.
    let mut index_inputs: Vec<(usize, ReleasePriority, String)> = Vec::new();
    // The archive state, in repository order, so a package's origin tag indexes
    // straight into it.
    let mut archives: Vec<ResolvedArchive> = Vec::new();
    for (origin, repository) in repositories.iter().enumerate() {
        let (release, served) = fetch_release(fetcher, repository, observer)?;
        release
            .check(
                &repository.suite,
                architecture,
                &repository.components,
                repository.require_fresh(&served.mirror),
            )
            .and_then(|()| match release::snapshot_taken(&served.mirror) {
                Some(taken) => release.check_snapshot(taken),
                None => Ok(()),
            })
            .map_err(|reason| DebianError::Release {
                subject: served.url.clone(),
                reason,
            })?;
        if let Some(cache) = cache_dir
            && repository.holds_series()
        {
            let newest = release::Newest::of(cache, &served.mirror, &repository.suite)
                .among(&repository.mirrors);
            if repository.require_fresh(&served.mirror) {
                newest.hold(&release, &served.url)?;
            } else {
                newest.hold_series(&release, &served.url)?;
            }
        }
        let text = fetch_index(
            fetcher,
            repository,
            architecture,
            &release,
            &served,
            observer,
        )?;
        let Served {
            mirror,
            sha256,
            signed_by,
            signing_key,
            ..
        } = served;
        archives.push(ResolvedArchive {
            mirror,
            suite: repository.suite.clone(),
            components: repository.components.clone(),
            release_sha256: sha256,
            date: release.date().map(str::to_string),
            valid_until: release.valid_until().map(str::to_string),
            signed_by,
            signing_key,
            // A record built from a live resolution has no document behind it,
            // so there is nothing to carry.
            carried: Carried::new(),
        });
        index_inputs.push((origin, release.priority(), text));
    }

    let index = Index::merge(
        index_inputs
            .iter()
            .map(|(origin, priority, text)| index::Source {
                origin: *origin,
                suite: &repositories[*origin].suite,
                priority: *priority,
                text,
            }),
        architecture,
        pins,
    );
    observer.progress(DebianEvent::Index {
        packages: index.package_count(),
        skipped: index.skipped(),
    });
    // Before the closure is computed, so a pin the archives have moved past
    // refuses the resolution rather than being quietly resolved around.
    pins.check(&index)?;
    Ok((index, archives))
}

/// Fetches and verifies a repository's release, returning its parsed form.
///
/// The fetch walks the repository's mirror list in order, advancing past a URL
/// that reports the release missing or fails at the transport. On the signed
/// path the archive signature is verified against the repository's keyring,
/// and held to be unexpired where [`Repository::require_fresh`] holds the
/// mirror that served it to freshness.
///
/// A release file is the trust root, so nothing signed declares its length. It
/// is fetched under [`MAX_SIGNED_DOCUMENT_BYTES`], the ceiling every layer holds
/// an unsized signed document to and the most that verifying one reads. The
/// unsigned `Release` a trusted local mirror serves is held to the same
/// ceiling: it is the same document without its armor.
fn fetch_release(
    fetcher: &mut dyn Fetch,
    repository: &Repository,
    observer: &mut dyn DebianObserver,
) -> Result<(Release, Served), DebianError> {
    let (body, served) = match repository.keyring() {
        None => {
            let Fetched {
                mirror,
                url,
                body: bytes,
            } = fetch_release_document(fetcher, repository, "Release", observer)?;
            let mirror = mirror.to_string();
            let sha256 = Digest::of(Algorithm::Sha256, &bytes);
            let Ok(body) = String::from_utf8(bytes) else {
                return Err(DebianError::Release {
                    subject: url,
                    reason: "it is not UTF-8".to_string(),
                });
            };
            // Nothing verified it, so no key is named. An empty list is the
            // record of that, and is not the same as an omitted repository.
            (
                body,
                Served {
                    url,
                    mirror,
                    sha256,
                    signed_by: Vec::new(),
                    signing_key: Vec::new(),
                },
            )
        }
        Some(keyring) => {
            let Fetched {
                mirror,
                url,
                body: bytes,
            } = fetch_release_document(fetcher, repository, "InRelease", observer)?;
            let mirror = mirror.to_string();
            let sha256 = Digest::of(Algorithm::Sha256, &bytes);
            // The keyring parsed when the repository was built; a refusal is
            // reported against the release it was to verify.
            let verified = keyring
                .verify(&bytes, repository.require_fresh(&mirror))
                .map_err(|err| DebianError::Signature {
                    subject: url.clone(),
                    reason: err.to_string(),
                })?;
            (
                verified.body,
                Served {
                    url,
                    mirror,
                    sha256,
                    signed_by: vec![verified.certificate],
                    signing_key: vec![verified.signing_key],
                },
            )
        }
    };
    let release = Release::parse(&body).map_err(|reason| DebianError::Release {
        subject: served.url.clone(),
        reason,
    })?;
    Ok((release, served))
}

/// How a repository's release was obtained: where it came from, and which key
/// verified it.
///
/// The facts a [`ResolvedArchive`] and a failure report need that the release
/// body does not itself carry.
struct Served {
    /// The URL the release was fetched from, which every failure reading it
    /// names as its subject.
    url: String,
    /// The mirror that served the release.
    ///
    /// The first mirror the release's indexes are asked of, since they are
    /// held to what this release records; see [`served_first`]. It is not where
    /// the packages go to: a bootstrap walks the mirrors its repositories are
    /// configured with, so this records the choice that was made rather than
    /// deciding a later one. It reaches a caller as
    /// [`ResolvedArchive::mirror`].
    mirror: String,
    /// The SHA-256 of the release file as the mirror served it: the
    /// `InRelease`, signature and all, or the `Release` of a repository trusted
    /// unsigned. It reaches a caller as [`ResolvedArchive::release_sha256`].
    sha256: Digest,
    /// The verifying certificate's primary-key fingerprint, or empty for a
    /// trusted-unsigned repository.
    signed_by: Vec<String>,
    /// The fingerprint of the component key within that certificate which made
    /// the signature, or empty for a trusted-unsigned repository.
    signing_key: Vec<String>,
}

/// Fetches, verifies, and decompresses a repository's package indexes for every
/// component, returning the concatenated text ready to merge.
///
/// A component has an index for each of the release's
/// [`index_architectures`](Release::index_architectures): the root's own, and
/// `binary-all` where the repository keeps its `Architecture: all` packages
/// there. The release may list either without the other, as apt 2.8.4 accepts,
/// and one listing neither for a component is refused.
///
/// Components are joined with a blank line between them, because that is what
/// separates one deb822 paragraph from the next. An index ends with the final
/// field of its last stanza rather than with a blank line — the archive's own
/// files and this crate's [`Pool`] alike — so joining them end to end would fold
/// the first stanza of each component into the last stanza of the one before it,
/// and every package that stanza named would be lost from the index without any
/// digest check noticing: each component verified against the release
/// individually, and only their concatenation was wrong.
///
/// A component whose index holds no stanzas contributes nothing and is skipped,
/// so an empty component — a pool created before the build that fills it — does
/// not introduce a stray paragraph break.
///
/// `served` is where `release` came from: its URL, which a release that lists
/// no index for a component is reported against, and the mirror that served
/// it, which every component's walk asks first.
///
/// [`Pool`]: crate::provision::debian::pool::Pool
fn fetch_index(
    fetcher: &mut dyn Fetch,
    repository: &Repository,
    architecture: &str,
    release: &Release,
    served: &Served,
    observer: &mut dyn DebianObserver,
) -> Result<String, DebianError> {
    let mut merged = String::new();
    for component in &repository.components {
        let mut listed = false;
        for architecture in release.index_architectures(architecture) {
            let path = format!("{component}/binary-{architecture}");
            let Some(text) =
                fetch_component_index(fetcher, repository, &path, release, served, observer)?
            else {
                continue;
            };
            listed = true;
            append_component(&mut merged, &text);
        }
        if !listed {
            return Err(DebianError::Release {
                subject: served.url.clone(),
                reason: format!("it lists no index for component {component} on {architecture}"),
            });
        }
    }
    Ok(merged)
}

/// Appends one component's index to the merged text, separated from what is
/// already there by the blank line that ends a deb822 paragraph.
///
/// Each index is normalized to end with exactly one newline before the next is
/// joined on, so the result is well-formed whether a component's file ends with
/// its last field, with a blank line, or with several. An index holding no
/// stanzas is skipped rather than contributing an empty paragraph.
fn append_component(merged: &mut String, text: &str) {
    if text.trim().is_empty() {
        return;
    }
    if !merged.is_empty() {
        merged.push('\n');
    }
    merged.push_str(text.trim_end_matches('\n'));
    merged.push('\n');
}

/// Fetches one index of a component, the one in the directory `path` of the
/// suite (`main/binary-amd64`), walking the repository's mirror list from the
/// mirror that served the release. `None` where the release lists no index
/// there.
///
/// The candidate compressions the release lists a digest for are determined
/// once, from the release; the mirror walk then tries them in order on each
/// mirror, advancing to the next mirror when one reports the index missing. A
/// fetched index is verified against the release digest and decompressed.
///
/// The walk starts at the mirror that served the release and goes on through
/// the rest in the order they are configured; see [`served_first`] for why.
/// Bytes that are [not the index](is_another_index) are fatal from that first
/// mirror, since they are other than the ones its own release records. From
/// another mirror they say only that the mirror is at another state of the
/// archive, so the walk goes on, and where no mirror answers, the first such
/// answer is what is reported.
///
/// Every length the release states for the component is held to
/// [`MAX_INDEX_BYTES`], and a release stating more is refused before anything
/// is asked for.
///
/// Where the release declares `Acquire-By-Hash`, each compression is asked for
/// by its digest first and by its name second, the order apt queues the two
/// in. A partial mirror or a caching proxy may carry the named index and not
/// the by-hash copies, and it serves the index all the same. The name is asked
/// only when the digest path failed to serve: bytes that arrived and are not the
/// index end that mirror's part of the walk there.
///
/// `served` is where `release` came from, as [`fetch_index`] takes it.
fn fetch_component_index(
    fetcher: &mut dyn Fetch,
    repository: &Repository,
    path: &str,
    release: &Release,
    served: &Served,
    observer: &mut dyn DebianObserver,
) -> Result<Option<String>, DebianError> {
    // Prefer the smallest available index; every candidate is verified against
    // the release digest, so the choice is trust-neutral. Which compressions
    // exist is a property of the release, the same across every mirror. The
    // release states each index's length beside its digest, and that length
    // travels with the fetch as its ceiling: it is free, and it bounds what a
    // mirror can spend before the digest check runs.
    let candidates: Vec<(String, u64, &Digests)> = ["Packages.xz", "Packages.gz", "Packages"]
        .iter()
        .filter_map(|suffix| {
            let rel = format!("{path}/{suffix}");
            release
                .digest(&rel)
                .map(|(size, digests)| (rel, size, digests))
        })
        .collect();
    if candidates.is_empty() {
        return Ok(None);
    }
    // Each length is the release's own statement, and an index is held in
    // memory, so every one the release makes is held to the layer's ceiling
    // before it bounds anything.
    if let Some((rel, size, _)) = candidates
        .iter()
        .find(|(_, size, _)| *size > MAX_INDEX_BYTES)
    {
        return Err(DebianError::Release {
            subject: served.url.clone(),
            reason: format!(
                "it states {size} bytes for {rel}, more than the {MAX_INDEX_BYTES} this layer \
                 reads of an index"
            ),
        });
    }
    // The release states the uncompressed index's length too, whether or not a
    // mirror serves that file, and it bounds the decompression the way the
    // compressed length bounds the fetch: a few megabytes of xz may expand into
    // gigabytes, and the digest says nothing about what they expand into.
    let expanded = release
        .digest(&format!("{path}/Packages"))
        .map_or(MAX_INDEX_BYTES, |(size, _)| size);

    let suite = &repository.suite;
    // What an exhausted walk reports, as `fetch_first` reports one: the
    // resource below the mirror rather than a URL on any one of them.
    let unserved = format!("dists/{suite}/{path}/Packages");
    // Three walks, each inside the next: the locations of one encoding (its
    // by-hash path, then its name), the encodings within one mirror, and the
    // mirrors. A walk that ends without an answer has failed over as surely as
    // a fetch that answered nothing, so its last failure is what advances the
    // walk around it -- and every `exhausted` closure is unreachable, a
    // location list never being empty, the empty candidate list having been
    // refused above, and a repository with no mirror at construction.
    let not_served = || DebianError::Fetch(FetchError::not_found(&unserved));
    // The first answer that is another index, from a mirror other than the
    // release's own.
    let mut another = None;
    let fetched = walk_mirrors(
        &served_first(&repository.mirrors, &served.mirror),
        |mirror| {
            // A mirror boundary: nothing is half-read, so stopping here costs
            // nothing, and a resolve stops between one mirror and the next
            // rather than only once the whole list has answered.
            if observer.cancelled() {
                return Err(DebianError::Cancelled);
            }
            let answered = walk_mirrors(
                &candidates,
                |(rel, size, digests)| {
                    let mut locations = Vec::with_capacity(2);
                    // Under the strongest digest the release records, as apt
                    // asks: an archive recording SHA-512 alone publishes its
                    // `by-hash` copies under that algorithm alone.
                    if release.acquire_by_hash() {
                        let (algorithm, digest) = digests.strongest();
                        locations.push(mirror_url(
                            mirror,
                            &format!("dists/{suite}/{path}/by-hash/{algorithm}/{}", digest.hex()),
                        ));
                    }
                    locations.push(mirror_url(mirror, &format!("dists/{suite}/{rel}")));
                    walk_mirrors(
                        &locations,
                        |url| {
                            observer.progress(DebianEvent::Fetching { url });
                            let bytes = fetch_bounded(fetcher, url, *size)?;
                            verify_digest(url, &bytes, digests)?;
                            decompress_index(url, &bytes, expanded)
                        },
                        not_served,
                    )
                },
                not_served,
            );
            match answered {
                Err(err) if *mirror != served.mirror && is_another_index(&err) => {
                    another.get_or_insert(err);
                    Err(not_served())
                }
                answered => answered,
            }
        },
        not_served,
    );
    match (fetched, another) {
        (Err(unserved), Some(another)) if unserved.is_failover() => Err(another),
        (fetched, _) => fetched.map(Some),
    }
}

/// Whether `err` says a mirror answered for an index with bytes that are not the
/// index: ones whose digest differs, or more of them than the release states,
/// which the fetch refuses before there is a digest to take.
fn is_another_index(err: &DebianError) -> bool {
    match err {
        DebianError::Digest { .. } => true,
        DebianError::Fetch(err) => err.is_wrong_body(),
        _ => false,
    }
}

/// The mirrors an index walk asks, in order: `served`, the mirror that served
/// the release the index is held to, then the rest of `mirrors` as configured.
///
/// The release records the digest every index is held to, and the mirrors of
/// one repository need not publish the same state at one moment: a snapshot
/// backstop publishes the state of its date, and a live mirror today's. A walk
/// from the first mirror would ask the live mirror for the index of a release
/// the snapshot served, and the live mirror's index, published under the same
/// name, is not the one that release records. Asked first, the mirror that
/// served the release is the one mirror whose wrong answer is evidence of more
/// than that.
fn served_first<'m>(mirrors: &'m [String], served: &'m str) -> Vec<&'m str> {
    std::iter::once(served)
        .chain(
            mirrors
                .iter()
                .map(String::as_str)
                .filter(|mirror| *mirror != served),
        )
        .collect()
}

/// Fetches the release document `name` of `repository`'s suite from the first
/// of its mirrors that serves it, held to [`MAX_SIGNED_DOCUMENT_BYTES`].
fn fetch_release_document<'r>(
    fetcher: &mut dyn Fetch,
    repository: &'r Repository,
    name: &str,
    observer: &mut dyn DebianObserver,
) -> Result<Fetched<'r>, DebianError> {
    fetch_first(
        fetcher,
        &repository.mirrors,
        &format!("dists/{}/{name}", repository.suite),
        MAX_SIGNED_DOCUMENT_BYTES,
        observer,
        || DebianError::Cancelled,
    )
}

/// Downloads (or reuses from cache) and verifies every selected package.
///
/// Each package's bytes are fetched from its own repository's mirrors — the
/// repository the merged index retained its winning version from — walking that
/// mirror list on a missing or failed URL, so a version that has rotated off a
/// live pool is served by the repository's snapshot backstop.
///
/// The cache pass, the batch and the walk are [`cache::acquire`]'s, with
/// [`verify_deb`] as the check: a cached entry is the package only where its
/// digests match, and a download is published only once they have, so the
/// cache never holds a `.deb` that was not checked.
pub(super) fn acquire_debs(
    fetcher: &mut dyn Fetch,
    repositories: &[Repository],
    packages: &[Wanted],
    archives: &PackageCache,
    observer: &mut dyn DebianObserver,
) -> Result<Vec<Installable>, ProvisionError> {
    let entries: Vec<PathBuf> = packages
        .iter()
        .map(|package| archives.path().join(cache_name(&package.digests)))
        .collect();
    let checks: Vec<Option<cache::Checked>> = packages.iter().map(|_| archives.checked()).collect();
    let wanted: Vec<cache::Package<'_>> = packages
        .iter()
        .zip(&entries)
        .zip(&checks)
        .map(|((package, path), checked)| cache::Package {
            name: &package.name,
            entry: cache::Entry {
                path,
                dir: None,
                size: package.size,
                checked: checked.as_ref(),
            },
            mirrors: &repositories[package.origin].mirrors,
        })
        .collect();
    cache::acquire(
        fetcher,
        &wanted,
        observer,
        |observer, package, index, total| {
            observer.progress(DebianEvent::Downloading {
                package,
                index,
                total,
            });
        },
        |at, mirror| mirror_url(mirror, &packages[at].filename),
        |at, mut file, subject| verify_deb(&mut file, &entries[at], subject, &packages[at].digests),
    )
    .map_err(|failure| failure.into_provision(ProvisionError::from))?;

    Ok(packages
        .iter()
        .zip(checks)
        .map(|(package, checked)| Installable {
            name: package.name.clone(),
            deb_path: format!("{}/{}", bootstrap::ARCHIVES, cache_name(&package.digests)),
            digests: package.digests.clone(),
            checked,
        })
        .collect())
}

/// The name a package with `digests` is cached under: its SHA-256 where the
/// archive records one, so an entry an earlier run cached keeps its name, and
/// otherwise its SHA-512, whose width keeps the two apart.
fn cache_name(digests: &Digests) -> String {
    format!("{}.deb", digests.planned().hex())
}

/// Holds a `.deb` to every digest its index recorded, reading `file` once from
/// its start.
///
/// The one check a package is held to, whichever produced the file: a cache
/// hit, a download before it is published, and the copy a run installs from
/// where it took one from a caller's cache.
/// It streams the digests, so validating a cached kernel package costs the
/// memory of validating a shell script.
/// `entry` is where the package is or is about to be, for a read that fails;
/// `subject` names the bytes in a refusal, the URL they were fetched from or the
/// path they were read at.
pub(super) fn verify_deb(
    file: &mut File,
    entry: &Path,
    subject: &str,
    digests: &Digests,
) -> Result<(), DebianError> {
    digests
        .check_stream(file)
        .map_err(DebianError::at("reading the package", entry))?
        .map_err(|mismatch| DebianError::Digest {
            subject: subject.to_string(),
            expected: mismatch.expected.clone(),
            actual: mismatch.actual,
        })
}

/// Copies the packages a run installs out of a cache the caller named, into a
/// directory only this run writes, returning that directory; `None` where the
/// packages were downloaded into such a directory in the first place.
///
/// The host verifies each package as it extracts it, and `dpkg` reads the same
/// `.deb` again minutes later, by path, through a read-only bind. A cache the
/// caller named outlives the run and may be shared, with other runs and with
/// other writers, so a package replaced there between the two reads would be
/// installed unverified. The copy closes that gap: the extraction verifies the
/// copy, and every `dpkg` wave reads the copy, which nothing else can replace.
///
/// The directory is the one a run without a cache of its own downloads into,
/// beside the tree being built, and it goes with the run however the run ends.
/// A caller who named that very directory as their cache is the one case left
/// alone: it is theirs to keep, and the run treats it as its own already. That
/// is asked of the directory, whatever path names it, since a copy into the
/// caller's cache under another spelling would remove the cache with the copy.
pub(super) fn private_copy(
    tree: &Path,
    cache_dir: Option<&Path>,
    installables: &[Installable],
) -> Result<Option<PackageCache>, ProvisionError> {
    let Some(cache_dir) = cache_dir else {
        return Ok(None);
    };
    if PackageCache::is_derived(tree, DEB_CACHE, cache_dir) {
        return Ok(None);
    }
    let private = PackageCache::beside(tree, None, DEB_CACHE)?;
    for installable in installables {
        let name = cache_name(&installable.digests);
        let from = cache_dir.join(&name);
        copy_package(&from, &private.path().join(&name))
            .map_err(ProvisionError::at("copying a package to install", &from))?;
    }
    Ok(Some(private))
}

/// Copies one package to `to`, through a [`Staged`] file beside it, so a copy
/// left over from an earlier run is replaced rather than trusted.
fn copy_package(from: &Path, to: &Path) -> io::Result<()> {
    let mut source = cache::open_entry(from)?;
    let (staged, mut copy) = Staged::beside(to)?;
    io::copy(&mut source, &mut copy)?;
    drop(copy);
    staged.publish()
}

/// One `.deb` to acquire: what the download needs and nothing else.
///
/// The two sources of an install set project onto this — a fresh resolution's
/// [`Package`], and a [`Plan`]'s [`PlannedPackage`] — so the download,
/// the digest check, and the cache reuse are one path whichever produced it.
///
/// [`Plan`]: crate::provision::debian::plan::Plan
pub(super) struct Wanted {
    /// The package name, for the progress report and the dpkg install order.
    name: String,
    /// The archive-recorded digests, which name the cache entry and are the
    /// check the download is held to.
    digests: Digests,
    /// The pool path, relative to the mirror root.
    filename: String,
    /// The archive-recorded length of the `.deb`, which bounds what the
    /// download may spend. `None` where nothing states it.
    size: Option<u64>,
    /// Which repository serves it, as an index into the configured list.
    origin: usize,
}

impl Wanted {
    /// Projects a freshly resolved package.
    pub(super) fn from_package(package: &Package) -> Wanted {
        Wanted {
            name: package.name.clone(),
            digests: package.digests.clone(),
            filename: package.filename.clone(),
            size: package.size,
            origin: package.origin,
        }
    }

    /// Projects a package a plan names.
    ///
    /// The plan's archive index is the repository index, which is what
    /// [`validate_plan`] holds the configuration to.
    ///
    /// Installing from a plan fetches no index, so the length that bounds the
    /// download is the one the plan recorded from the index it was resolved
    /// against. A plan that recorded none leaves the download bounded by the
    /// fetcher's own ceiling, and verified against the plan's digest exactly as
    /// any other is.
    ///
    /// [`validate_plan`]: crate::provision::debian::builder::validate_plan
    pub(super) fn from_planned(package: &PlannedPackage) -> Wanted {
        Wanted {
            name: package.name.clone(),
            digests: Digests::from(package.digest.clone()),
            filename: package.filename.clone(),
            size: package.size,
            origin: package.archive,
        }
    }
}

/// Verifies bytes against every digest the release records for them, naming
/// the URL they were fetched from on a mismatch.
fn verify_digest(url: &str, bytes: &[u8], digests: &Digests) -> Result<(), DebianError> {
    digests
        .check_bytes(bytes)
        .map_err(|mismatch| DebianError::Digest {
            subject: url.to_string(),
            expected: mismatch.expected.clone(),
            actual: mismatch.actual,
        })
}

/// The most of one index this layer reads, compressed or expanded: the bound on
/// an index whose release states no uncompressed length for it, and the most a
/// release may state.
///
/// The Debian archive states a length for every index, and so does [`Pool`]; a
/// third-party archive need not. A length is signed where the release is, and
/// is whatever the repository wrote where the repository is trusted unsigned,
/// and a signer's mistake is as large as anyone else's. So a stated length
/// bounds an index within this ceiling rather than in place of it, and a
/// release stating more is refused ([`DebianError::Release`]) rather than its
/// index read as far as the ceiling, which would parse as a smaller archive. A
/// merged unstable index is under a hundred megabytes of text, so this leaves
/// room for any real archive while keeping a few megabytes of compressed input
/// from expanding without bound.
///
/// A [`Pool`] publish holds the index it merges into to the same bound, since
/// that index is read before any release has recorded a length for it.
///
/// [`Pool`]: crate::provision::debian::pool::Pool
pub(super) const MAX_INDEX_BYTES: u64 = 256 * 1024 * 1024;

/// Decompresses a fetched index into text, refusing one that expands past
/// `limit` bytes rather than reading a truncated prefix of it.
///
/// `limit` is the uncompressed length the release states, or
/// [`MAX_INDEX_BYTES`] where it states none. Every failure is the index's,
/// named by the URL it was fetched from: the bytes are already in memory and
/// verified, so nothing here is a host I/O operation. A stream the decoder
/// refuses carries the decoder's own failure as the error's source; one that
/// decodes past `limit` has no cause beyond the length.
///
/// A byte that is not UTF-8 is read as the replacement character rather than
/// refused, as apt reads past one: a repository whose maintainer's name is in
/// another encoding offers its packages all the same. Every field this layer
/// acts on is held to an ASCII alphabet afterwards, so a stanza with such a byte
/// in one of those is left out as any malformed one is.
fn decompress_index(url: &str, bytes: &[u8], limit: u64) -> Result<String, DebianError> {
    let unusable = |reason: &str, source: Option<io::Error>| DebianError::Index {
        subject: url.to_string(),
        reason: reason.to_string(),
        source,
    };
    let text =
        crate::provision::compress::inflate(bytes, limit).map_err(|refused| match refused {
            crate::provision::compress::Inflate::Undecodable(err) => {
                unusable("it does not decompress", Some(err))
            }
            crate::provision::compress::Inflate::Overlong => unusable(
                &format!("it expands past the {limit} bytes it may expand to"),
                None,
            ),
        })?;
    Ok(String::from_utf8(text)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned()))
}

/// Packages as an acquisition leaves them, for the tests of what reads one and
/// of what installs one.
#[cfg(test)]
pub(super) mod fixture {
    use std::path::Path;

    use crate::provision::cache;
    use crate::provision::debian::bootstrap;
    use crate::provision::debian::bootstrap::Installable;
    use crate::provision::debian::digests::Digests;
    use crate::provision::digest::Algorithm;

    /// An uncompressed tar of `(path, mode, uid, gid)` entries: the shape of a
    /// `.deb`'s `data.tar`. A path ending in `/` is a directory, which is how
    /// the oldest writers marked one and how the parser reads it — so the
    /// entries are written as regular files and the trailing slash is what the
    /// reader keys on.
    pub(in crate::provision::debian) fn data_tar(entries: &[(&str, u32, u32, u32)]) -> Vec<u8> {
        let mut tar = ferroday_cage_testkit::tar::Tar::new();
        for (path, mode, uid, gid) in entries {
            tar.file_owned(path, *mode, *uid, *gid, b"");
        }
        tar.finish()
    }

    /// A `.deb` around a `data.tar`, with the members that precede it: an empty
    /// control member, since extraction never reads one.
    pub(in crate::provision::debian) fn deb_of(data: &[u8]) -> Vec<u8> {
        ferroday_cage_testkit::deb::deb(data)
    }

    /// Writes each `.deb` into `archives` under its digest, as the download
    /// does, and returns the install set naming them.
    pub(in crate::provision::debian) fn installables(
        archives: &Path,
        debs: &[(&str, Vec<u8>)],
    ) -> Vec<Installable> {
        std::fs::create_dir_all(archives).expect("the archive directory is creatable");
        debs.iter()
            .map(|(name, bytes)| {
                let sha256 = Algorithm::Sha256.hex_of(bytes);
                cache::seed(&archives.join(format!("{sha256}.deb")), bytes);
                Installable {
                    name: (*name).to_string(),
                    deb_path: format!("{}/{sha256}.deb", bootstrap::ARCHIVES),
                    digests: Digests::new(Some(sha256), None).unwrap(),
                    checked: None,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::fixture::{data_tar, deb_of, installables};
    use super::*;
    use crate::provision::debian::keyring::EMBEDDED_KEYRING;
    use crate::provision::debian::{Debian, Silent};
    use crate::provision::fetch::fixture::{Canned, Uniform};

    /// One package to acquire, and what the mirror will answer for it.
    fn wanted(name: &str, body: &[u8]) -> Wanted {
        Wanted {
            name: name.to_string(),
            digests: Digests::new(Some(Algorithm::Sha256.hex_of(body)), None).unwrap(),
            filename: format!("pool/{name}.deb"),
            size: Some(body.len() as u64),
            origin: 0,
        }
    }

    /// Acquires `packages` against a transport answering `bodies`, and reports
    /// every URL it was asked for.
    fn acquire(
        packages: &[Wanted],
        bodies: &[(String, Vec<u8>)],
        archives: &Path,
    ) -> (Result<Vec<Installable>, ProvisionError>, Vec<String>) {
        let repositories = vec![
            Repository::builder("trixie")
                // Acquisition takes a repository only for its mirror list, and
                // never reads its release; the scheme is what lets the builder
                // accept an unsigned one.
                .mirror("https://mirror.example/debian")
                .trust_unsigned(true)
                .build()
                .expect("the repository builds"),
        ];
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut fetcher = Canned::recording(bodies.iter().cloned().collect(), &asked);
        let archives = PackageCache::beside(archives, Some(archives), DEB_CACHE).unwrap();
        let outcome = acquire_debs(
            &mut fetcher,
            &repositories,
            packages,
            &archives,
            &mut Silent,
        );
        let urls = asked.lock().expect("the record is not poisoned").clone();
        (outcome, urls)
    }

    #[test]
    fn a_package_the_batch_delivered_is_not_asked_for_again() {
        // The batch is an optimization over the walk, not a replacement for it,
        // so the two must not both fetch the same package: the walk asks only
        // for what is not in the cache when it runs.
        let scratch = Scratch::new("acquire-batched");
        let one = b"the first package".to_vec();
        let two = b"the second package".to_vec();
        let packages = vec![wanted("one", &one), wanted("two", &two)];
        let bodies = vec![
            (
                "https://mirror.example/debian/pool/one.deb".to_string(),
                one,
            ),
            (
                "https://mirror.example/debian/pool/two.deb".to_string(),
                two,
            ),
        ];

        let (installables, asked) = acquire(&packages, &bodies, scratch.as_ref());
        let installables = installables.expect("both packages arrive");
        assert_eq!(installables.len(), 2);
        assert_eq!(asked.len(), 2, "each package was fetched once: {asked:?}");
        for package in &packages {
            assert!(
                scratch.join(cache_name(&package.digests)).is_file(),
                "{} should be in the cache",
                package.name,
            );
        }
    }

    #[test]
    fn a_package_the_batch_could_not_deliver_falls_to_the_walk() {
        // Nothing about the batch decides that a package is present. A job that
        // does not arrive leaves the cache without it, and the walk behind --
        // which has every mirror rather than the first -- fetches it as though
        // the batch had not run.
        let scratch = Scratch::new("acquire-batch-miss");
        let one = b"the first package".to_vec();
        let two = b"the second package".to_vec();
        let packages = vec![wanted("one", &one), wanted("two", &two)];
        // The transport answers `one` and knows nothing of `two`, so the batch
        // delivers one of the two and the walk asks again for the other.
        let bodies = vec![(
            "https://mirror.example/debian/pool/one.deb".to_string(),
            one.clone(),
        )];

        let (outcome, asked) = acquire(&packages, &bodies, scratch.as_ref());
        assert!(outcome.is_err(), "no mirror serves the second package");
        assert_eq!(
            asked.iter().filter(|url| url.ends_with("/two.deb")).count(),
            2,
            "the batch asked once and the walk asked again: {asked:?}",
        );
        assert!(scratch.join(cache_name(&packages[0].digests)).is_file());
    }

    #[test]
    fn a_package_is_cached_under_its_sha256_where_there_is_one_and_held_to_every_digest() {
        let body = b"the package the index named".to_vec();
        let sha256 = Algorithm::Sha256.hex_of(&body);
        let sha512 = Algorithm::Sha512.hex_of(&body);
        let served = vec![(
            "https://mirror.example/debian/pool/one.deb".to_string(),
            body.clone(),
        )];
        let with = |sha256: Option<String>, sha512: Option<String>| Wanted {
            digests: Digests::new(sha256, sha512).unwrap(),
            ..wanted("one", &body)
        };

        // A SHA-512 alone names the entry, and a SHA-256 does where there is
        // one, so an entry an earlier run cached keeps its name.
        for (package, stem) in [
            (with(None, Some(sha512.clone())), &sha512),
            (with(Some(sha256.clone()), Some(sha512.clone())), &sha256),
        ] {
            let scratch = Scratch::new("acquire-digests");
            let (outcome, _) = acquire(std::slice::from_ref(&package), &served, scratch.as_ref());
            outcome.expect("the bytes are the package");
            assert!(scratch.join(format!("{stem}.deb")).is_file());
        }

        // Either digest differing refuses the bytes, and nothing is published.
        for package in [
            with(Some(sha256.clone()), Some("0".repeat(128))),
            with(Some("0".repeat(64)), Some(sha512.clone())),
        ] {
            let scratch = Scratch::new("acquire-digests-wrong");
            let (outcome, _) = acquire(std::slice::from_ref(&package), &served, scratch.as_ref());
            assert!(outcome.is_err(), "one digest differs");
            assert!(!scratch.join(cache_name(&package.digests)).is_file());
        }
    }

    #[test]
    fn bytes_the_batch_could_not_verify_are_not_published() {
        // The rename is what decides a package is in the cache, and it happens
        // only over bytes whose digest matched. A mirror that serves the wrong
        // body through the batch therefore leaves nothing behind, and the run
        // ends there: the walk would ask the same mirror first and refuse the
        // same body.
        let scratch = Scratch::new("acquire-batch-wrong");
        let package = wanted("one", b"the package the index named");
        let bodies = vec![(
            "https://mirror.example/debian/pool/one.deb".to_string(),
            b"something else entirely".to_vec(),
        )];

        let (outcome, asked) = acquire(std::slice::from_ref(&package), &bodies, scratch.as_ref());
        assert!(outcome.is_err(), "the bytes are not the package");
        assert!(
            !scratch.join(cache_name(&package.digests)).is_file(),
            "nothing unverified reaches the cache",
        );
        // Nothing is left staged either.
        let leftovers: Vec<_> = std::fs::read_dir(scratch.as_ref())
            .expect("the cache directory is readable")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert!(leftovers.is_empty(), "left behind: {leftovers:?}");
        assert_eq!(asked.len(), 1, "the batch asked, and the walk did not");
    }

    #[test]
    fn a_corrupt_cache_entry_the_batch_misses_is_fetched_from_another_mirror() {
        // An entry left short by a crash is a download waiting to happen, and
        // the walk behind the batch is what has every mirror. Asked only whether
        // the entry exists, the walk would skip it, never ask the backstop, and
        // leave every later run to fail extracting the same corrupt file.
        let scratch = Scratch::new("acquire-corrupt-entry");
        let body = b"the real package".to_vec();
        let package = wanted("one", &body);
        let dest = scratch.join(cache_name(&package.digests));
        std::fs::write(&dest, b"short").expect("the corrupt entry is writable");
        let repositories = vec![
            Repository::builder("trixie")
                .mirror("https://live.example/debian")
                .mirror_fallback("https://snapshot.example/debian")
                .trust_unsigned(true)
                .build()
                .expect("the repository builds"),
        ];
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        // The live mirror has rotated the version out, so the batch, which asks
        // the first mirror only, does not deliver it.
        let mut fetcher = Canned::recording(
            [(
                "https://snapshot.example/debian/pool/one.deb".to_string(),
                body.clone(),
            )]
            .into_iter()
            .collect(),
            &asked,
        );

        acquire_debs(
            &mut fetcher,
            &repositories,
            std::slice::from_ref(&package),
            &PackageCache::beside(&scratch, Some(&scratch), DEB_CACHE).unwrap(),
            &mut Silent,
        )
        .expect("the backstop serves the package");

        assert_eq!(
            std::fs::read(&dest).unwrap(),
            body,
            "the entry was replaced"
        );
        let asked = asked.lock().unwrap().clone();
        assert_eq!(
            asked,
            [
                "https://live.example/debian/pool/one.deb",
                "https://live.example/debian/pool/one.deb",
                "https://snapshot.example/debian/pool/one.deb",
            ],
            "the batch, then the walk over every mirror",
        );
    }

    #[test]
    fn a_download_is_announced_over_what_is_being_downloaded() {
        // The event fires for a cache miss and only for one, so counting the
        // plan's packages would report a fetch of one package out of two as
        // reaching two of two. `index` of `total` counts the downloads.
        let scratch = Scratch::new("acquire-download-count");
        let one = b"the first package".to_vec();
        let two = b"the second package".to_vec();
        let packages = vec![wanted("one", &one), wanted("two", &two)];
        // The first is cached already, the everyday state of a second run.
        cache::seed(&scratch.join(cache_name(&packages[0].digests)), &one);
        let repositories = vec![
            Repository::builder("trixie")
                .mirror("https://mirror.example/debian")
                .trust_unsigned(true)
                .build()
                .expect("the repository builds"),
        ];
        let mut fetcher = Canned::new(
            [(
                "https://mirror.example/debian/pool/two.deb".to_string(),
                two,
            )]
            .into_iter()
            .collect(),
        );

        let mut announced: Vec<(String, usize, usize)> = Vec::new();
        let mut sink = |event: DebianEvent<'_>| {
            if let DebianEvent::Downloading {
                package,
                index,
                total,
            } = event
            {
                announced.push((package.to_string(), index, total));
            }
        };
        acquire_debs(
            &mut fetcher,
            &repositories,
            &packages,
            &PackageCache::beside(&scratch, Some(&scratch), DEB_CACHE).unwrap(),
            &mut sink,
        )
        .expect("both packages are acquired");
        assert_eq!(announced, [("two".to_string(), 1, 1)]);
    }

    #[test]
    fn an_index_that_expands_past_its_stated_length_is_refused() {
        // The release states the uncompressed index's length, and that bounds
        // the decompression the way the compressed length bounds the fetch: a
        // few megabytes of xz may expand into gigabytes the digest says nothing
        // about. Refused, not truncated, so no prefix of it is ever parsed.
        let text = b"Package: p\nVersion: 1\n".repeat(64);
        let compressed = ferroday_cage_testkit::compress::gzip(&text);
        let url = "https://mirror.example/debian/dists/trixie/main/binary-amd64/Packages.gz";

        let err = decompress_index(url, &compressed, text.len() as u64 - 1)
            .expect_err("an index longer than stated is refused");
        // Nothing failed beneath the length, so there is no cause to carry.
        assert!(
            matches!(&err, DebianError::Index { subject, reason, source: None }
                if subject == url && reason.contains("expands past")),
            "{err}",
        );
        assert_eq!(
            decompress_index(url, &compressed, text.len() as u64)
                .unwrap()
                .as_bytes(),
            &text[..],
        );
    }

    #[test]
    fn a_byte_of_another_encoding_costs_no_package() {
        // A maintainer's name in Latin-1, which apt 2.8.4 reads past.
        let text = b"Package: one\nMaintainer: J\xf6rg\n\nPackage: two\n";
        let read = decompress_index("https://mirror.example/Packages", text, MAX_INDEX_BYTES)
            .expect("the index reads");
        let named: Vec<_> = crate::provision::document::parse(&read)
            .filter_map(|stanza| stanza.get("Package"))
            .collect();
        assert_eq!(named, ["one", "two"]);
    }

    #[test]
    fn a_stream_the_decoder_refuses_is_not_reported_as_too_long() {
        // A corrupt stream and an over-long one are different faults with
        // different remedies, so they read differently, and the decoder's own
        // refusal is the cause rather than a string folded into the reason.
        let text = b"Package: p\nVersion: 1\n".repeat(64);
        let mut corrupt = ferroday_cage_testkit::compress::gzip(&text);
        // Past the ten-byte header, inside the deflate stream.
        for byte in &mut corrupt[12..20] {
            *byte ^= 0xff;
        }
        let url = "https://mirror.example/debian/dists/trixie/main/binary-amd64/Packages.gz";

        let err = decompress_index(url, &corrupt, MAX_INDEX_BYTES)
            .expect_err("a corrupt stream is refused");
        match &err {
            DebianError::Index {
                reason,
                source: Some(_),
                ..
            } => assert!(!reason.contains("expands past"), "{err}"),
            other => panic!("expected the decoder's refusal as the cause, got {other:?}"),
        }
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn a_release_stating_more_than_the_index_ceiling_is_refused_before_a_fetch() {
        // Whatever a release states bounds an index read into memory, so a length
        // past the ceiling is refused rather than honoured, whichever of the
        // component's files it is stated for. The mirror serves no index at all:
        // asking it for one would be a fetch failure.
        let small = "1234";
        let over = (MAX_INDEX_BYTES + 1).to_string();
        for (packages, compressed) in [(over.as_str(), small), (small, over.as_str())] {
            let digest = Algorithm::Sha256.hex_of(b"");
            let release = format!(
                "Suite: trixie\nArchitectures: amd64\nComponents: main\nSHA256:\n \
             {digest} {compressed} main/binary-amd64/Packages.xz\n \
             {digest} {packages} main/binary-amd64/Packages\n",
            );
            let fetcher = Canned::new(
                [(
                    "https://mirror.example/debian/dists/trixie/Release".to_string(),
                    release.into_bytes(),
                )]
                .into_iter()
                .collect(),
            );
            let err = Debian::builder("trixie")
                .architecture("amd64")
                .mirror("https://mirror.example/debian")
                .trust_unsigned(true)
                .fetcher(fetcher)
                .build()
                .expect("the builder validates")
                .available()
                .expect_err("a release stating an index past the ceiling is refused");
            assert!(
                matches!(&err, DebianError::Release { reason, .. } if reason.contains(&over)),
                "{err:?}",
            );
        }
    }

    #[test]
    fn a_verified_release_reports_the_mirror_the_digest_and_the_signing_key() {
        // The three facts a plan's archive record carries that the release body
        // does not itself state, checked against a real Debian release signed by
        // the embedded keyring. The hermetic repository fixtures are unsigned,
        // so this is where the signed branch's wiring is proven.
        const INRELEASE: &[u8] =
            include_bytes!("../../../tests/fixtures/debian-archive/forky-InRelease");
        // The repository builder takes a keyring by path, so the embedded one
        // goes to a file the test owns.
        let scratch = Scratch::new("release-provenance");
        let keyring_path = scratch.join("archive-keyring.gpg");
        std::fs::write(&keyring_path, EMBEDDED_KEYRING).expect("the keyring is writable");

        let repository = Repository::builder("forky")
            .mirror("https://deb.example/debian")
            .keyring(&keyring_path)
            // The fixture is a real release with a real expiry, long past.
            .allow_stale_release(true)
            .build()
            .expect("the repository validates");

        let (release, served) =
            fetch_release(&mut Uniform::new(INRELEASE), &repository, &mut Silent)
                .expect("the embedded keyring verifies a real Debian release");

        assert_eq!(served.mirror, "https://deb.example/debian");
        assert_eq!(served.signed_by.len(), 1, "{:?}", served.signed_by);
        assert_eq!(served.signed_by[0].len(), 40, "{:?}", served.signed_by);

        // The digest is of the file the mirror served, signature included, so
        // `sha256sum` over the InRelease gives it.
        assert_eq!(served.sha256.hex(), Algorithm::Sha256.hex_of(INRELEASE));

        assert_eq!(release.date(), Some("Tue, 21 Jul 2026 14:11:47 UTC"));
        assert_eq!(release.valid_until(), Some("Tue, 28 Jul 2026 14:11:47 UTC"));
    }

    /// A repository's answers, by URL: at each mirror, the release of trixie
    /// stating `fields` and listing `listed`, and the files served there.
    fn archive(
        fields: &str,
        listed: &[(&str, &str)],
        served: &[(&str, &str, &str)],
    ) -> Vec<(String, Vec<u8>)> {
        let mut release = format!("Suite: trixie\n{fields}Components: main\nSHA256:\n");
        for (path, text) in listed {
            let digest = Algorithm::Sha256.hex_of(text.as_bytes());
            release.push_str(&format!(" {digest} {} {path}\n", text.len()));
        }
        let mut bodies = vec![(
            "https://live.example/debian/dists/trixie/Release".to_string(),
            release.into_bytes(),
        )];
        for (mirror, path, text) in served {
            bodies.push((
                format!("https://{mirror}.example/debian/dists/trixie/{path}"),
                text.as_bytes().to_vec(),
            ));
        }
        bodies
    }

    /// Which of the names these tests publish a resolution over `bodies` offers,
    /// from a live mirror with two backstops.
    fn offered(bodies: Vec<(String, Vec<u8>)>) -> Result<Vec<&'static str>, DebianError> {
        let available = Debian::builder("trixie")
            .architecture("amd64")
            .mirror("https://live.example/debian")
            .mirror_fallback("https://second.example/debian")
            .mirror_fallback("https://third.example/debian")
            .trust_unsigned(true)
            .fetcher(Canned::new(bodies.into_iter().collect()))
            .build()
            .expect("the builder validates")
            .available()?;
        Ok(["native", "shared", "wanted", "other"]
            .into_iter()
            .filter(|name| available.contains(name))
            .collect())
    }

    /// An index of one package.
    fn index_of(name: &str, architecture: &str) -> String {
        format!(
            "Package: {name}\nVersion: 1.0\nArchitecture: {architecture}\n\
             Filename: pool/{name}.deb\nSize: 1\nSHA256: {}\n",
            "0".repeat(64),
        )
    }

    #[test]
    fn packages_published_in_binary_all_alone_are_found() {
        // What apt 2.8.4 offers from the same three releases.
        let native = index_of("native", "amd64");
        let shared = index_of("shared", "all");
        let (own, all) = ("main/binary-amd64/Packages", "main/binary-all/Packages");
        let both = [(own, native.as_str()), (all, shared.as_str())];
        let serve = [
            ("live", own, native.as_str()),
            ("live", all, shared.as_str()),
        ];

        let names = offered(archive("Architectures: amd64 all\n", &both, &serve));
        assert_eq!(names.expect("both are read"), ["native", "shared"]);
        let names = offered(archive("Architectures: all\n", &both[1..], &serve[1..]));
        assert_eq!(names.expect("binary-all is enough"), ["shared"]);
        // Debian's own archive, whose architectures' indexes hold both kinds.
        let names = offered(archive(
            "Architectures: amd64 all\nNo-Support-for-Architecture-all: Packages\n",
            &both,
            &serve,
        ));
        assert_eq!(names.expect("the one index is read"), ["native"]);
        // A component with neither index is refused, as one with none is.
        let err = offered(archive("Architectures: amd64 all\n", &[], &[]))
            .expect_err("the release lists no index");
        assert!(
            matches!(&err, DebianError::Release { reason, .. } if reason.contains("component main")),
            "{err}",
        );
    }

    #[test]
    fn an_index_of_another_archive_state_is_passed_over_and_the_release_s_is_not() {
        // The mirror that served the release cannot serve the index. The next
        // is at another state of the archive, whose index of the same name is
        // not the one the release records, and the one after it is at the same
        // state.
        let (path, wanted, other) = (
            "main/binary-amd64/Packages",
            index_of("wanted", "amd64"),
            index_of("other", "amd64"),
        );
        // Another state's index is as often the longer of the two, which the
        // fetch refuses at the length the release states.
        let longer = format!("{other}\n{wanted}");
        assert!(other.len() <= wanted.len() && wanted.len() < longer.len());
        let listed = [(path, wanted.as_str())];
        let fields = "Architectures: amd64\n";
        let serve = |served: &[(&str, &str, &str)]| offered(archive(fields, &listed, served));
        let names = serve(&[("second", path, &other), ("third", path, &wanted)]);
        assert_eq!(names.expect("the third mirror answers"), ["wanted"]);
        let names = serve(&[("second", path, &longer), ("third", path, &wanted)]);
        assert_eq!(names.expect("the third mirror answers"), ["wanted"]);

        // Where none of them has the index the release records, the mismatch is
        // the report, rather than that the last mirror had none.
        let err = serve(&[("second", path, &other)]).expect_err("no mirror has it");
        assert!(
            matches!(&err, DebianError::Digest { subject, .. } if subject.contains("second.example")),
            "{err}",
        );
        let too_long = |err: &DebianError, mirror: &str| match err {
            DebianError::Fetch(err) => err.is_wrong_body() && err.to_string().contains(mirror),
            _ => false,
        };
        let err = serve(&[("second", path, &longer)]).expect_err("no mirror has it");
        assert!(too_long(&err, "second.example"), "{err:?}");
        // The release's own mirror is held to its release.
        let err = serve(&[("live", path, &other), ("second", path, &wanted)])
            .expect_err("the mirror contradicts its own release");
        assert!(
            matches!(&err, DebianError::Digest { subject, .. } if subject.contains("live.example")),
            "{err}",
        );
        let err = serve(&[("live", path, &longer), ("second", path, &wanted)])
            .expect_err("the mirror contradicts its own release");
        assert!(too_long(&err, "live.example"), "{err:?}");
    }

    #[test]
    fn components_join_with_a_paragraph_break_between_them() {
        // An index ends with the last field of its last stanza, not with a
        // blank line, so joining two components end to end would fold the
        // second's first stanza into the first's last one. Nothing downstream
        // would report it: each component verifies against the release on its
        // own, and only the concatenation is wrong, so the packages that stanza
        // named simply stop existing.
        let mut merged = String::new();
        append_component(&mut merged, "Package: a\nVersion: 1\n");
        append_component(&mut merged, "Package: b\nVersion: 2\n");
        assert_eq!(merged, "Package: a\nVersion: 1\n\nPackage: b\nVersion: 2\n");
        let names: Vec<_> = crate::provision::document::parse(&merged)
            .filter_map(|stanza| stanza.get("Package"))
            .collect();
        assert_eq!(names, ["a", "b"], "a component's stanza was absorbed");

        // The join is the same however a component's own file terminates, so a
        // producer that does end its index with a blank line -- or with several
        // -- does not open a gap in the merged text.
        let mut spaced = String::new();
        append_component(&mut spaced, "Package: a\nVersion: 1\n\n\n");
        append_component(&mut spaced, "Package: b\nVersion: 2");
        assert_eq!(spaced, merged);

        // An empty component contributes nothing, and does not leave a stray
        // paragraph break behind: a pool declared before the build that fills
        // it is published empty, and is a component like any other.
        let mut with_empty = String::new();
        append_component(&mut with_empty, "");
        append_component(&mut with_empty, "Package: a\nVersion: 1\n");
        append_component(&mut with_empty, "   \n");
        assert_eq!(with_empty, "Package: a\nVersion: 1\n");
    }

    #[test]
    fn packages_from_a_callers_cache_are_installed_from_a_private_copy() {
        // dpkg reads each package again minutes after the extraction verified
        // it, by path. From a cache that outlives the run and may be shared,
        // that read is of a file anything with access to the cache can
        // replace, so both read a copy only this run writes.
        let dir = Scratch::new("debian-private-copy");
        let cache = dir.join("cache");
        let tree = dir.join("tree");
        let install = installables(&cache, &[("one", deb_of(&data_tar(&[])))]);
        let name = cache_name(&install[0].digests);

        let private = private_copy(&tree, Some(&cache), &install)
            .expect("the packages are copied")
            .expect("a caller's cache is copied from");
        assert_eq!(private.path(), PackageCache::derived(&tree, DEB_CACHE));
        assert_eq!(
            std::fs::read(private.path().join(&name)).unwrap(),
            std::fs::read(cache.join(&name)).unwrap(),
        );
        // A different file, rather than another name for the same one.
        use std::os::unix::fs::MetadataExt;
        assert_ne!(
            std::fs::metadata(private.path().join(&name)).unwrap().ino(),
            std::fs::metadata(cache.join(&name)).unwrap().ino(),
        );
        let copied = private.path().to_path_buf();
        drop(private);
        assert!(!copied.exists(), "the copy goes with the run");
        assert!(cache.join(&name).is_file(), "the caller's cache stays");

        // Without a cache of the caller's, the run downloaded into its own
        // directory already, and nothing is copied.
        assert!(private_copy(&tree, None, &install).unwrap().is_none());
        // Nor when the caller named that very directory, which stays theirs.
        // The download has created it by the time the copy is asked about.
        let own = PackageCache::derived(&tree, DEB_CACHE);
        let in_own = installables(&own, &[("one", deb_of(&data_tar(&[])))]);
        assert!(private_copy(&tree, Some(&own), &in_own).unwrap().is_none());
        // The same directory spelled another way is the same directory: taken
        // for a copy of the run's own, it would go with the run, and the
        // caller's cache with it.
        std::os::unix::fs::symlink(".", dir.join("via")).expect("the link is creatable");
        let aliased = dir.join(format!("via/tree{DEB_CACHE}"));
        assert_ne!(aliased, own, "the spellings differ");
        assert!(
            private_copy(&tree, Some(&aliased), &in_own)
                .unwrap()
                .is_none()
        );
        assert!(own.join(&name).is_file(), "the caller's cache stays");
    }
}
