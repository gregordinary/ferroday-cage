//! Resolving a stage3: the variants an architecture publishes ([`Variants`]),
//! the build a variant resolves to ([`Stage3`]), and the signed documents that
//! vouch for it, the pointer and a build's digest document, each read under a
//! ceiling and verified against the keyring before anything it says is acted
//! on.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::super::clock::{MAX_FUTURE_SECONDS, not_valid_yet};
use super::super::coordinate::{self, Nesting};
use super::super::digest::Digest;
use super::super::rooted::Rooted;
use super::super::{Failover, Fetched, fetch_first, now_epoch};
use super::error::GentooError;
use super::pointer::Pointer;
use super::{Gentoo, GentooObserver, digests, pointer};

/// The ceiling on a pointer document, which declares no size of its own.
///
/// Tighter than [`MAX_SIGNED_DOCUMENT_BYTES`], the ceiling every signed
/// document is held to, which is sized for the largest release file any
/// archive serves. The pointer is one line per stage3 variant of one
/// architecture, 2.3 KB for amd64's, so this is about thirty times what it
/// holds and still a sixteenth of what the shared ceiling would let a mirror
/// make the layer buffer and verify.
///
/// [`MAX_SIGNED_DOCUMENT_BYTES`]: crate::provision::openpgp::MAX_SIGNED_DOCUMENT_BYTES
const MAX_POINTER_BYTES: u64 = 64 * 1024;

/// The ceiling on a digest document, which declares no size of its own.
///
/// Tighter than [`MAX_SIGNED_DOCUMENT_BYTES`] for the reason
/// [`MAX_POINTER_BYTES`] is: a digest document lists one build's few files,
/// about 1.4 KB for an amd64 stage3.
///
/// [`MAX_SIGNED_DOCUMENT_BYTES`]: crate::provision::openpgp::MAX_SIGNED_DOCUMENT_BYTES
const MAX_DIGESTS_BYTES: u64 = 64 * 1024;

/// The ceiling on a stage3 tarball where nothing declares its size.
///
/// A fetch is normally bounded by the exact size the signed enumeration
/// recorded. One path has no such number: a build id pin, which skips the
/// enumeration -- and, with it, a [`Stage3`] carried over from a pinned
/// resolution, which is that same answer again. The largest stage3 published
/// today is 796 MB, so this is far above anything real and far below a bound
/// that means nothing.
///
/// It is this layer's own ceiling rather than the effective one. A transport
/// applies whatever bound it has of its own, and the bundled client's is half
/// this, so a default build stops a pinned download at 2 GiB. Both are far above
/// any published stage3; where they differ, the smaller wins, as a ceiling
/// should.
const MAX_STAGE3_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// The stage3 a resolution chose: which build, and the digest its bytes are
/// held to.
///
/// This layer's answer to the other userlands' plan, and deliberately a record
/// rather than a document format. A single tarball does not need a versioned
/// serialization, and one would outlive what it describes: the archive keeps
/// about five weeks of builds and publishes no snapshot service, so a document
/// naming a build id would routinely name a build that is gone. A caller who
/// wants to provision the same root again records the
/// [`build_id`](Self::build_id) and [`variant`](Self::variant) however they
/// already record configuration, and
/// [`GentooBuilder::build_id`] takes them back; within one process,
/// [`GentooBuilder::stage3`] carries the whole answer over.
///
/// [`GentooBuilder::build_id`]: crate::provision::gentoo::builder::GentooBuilder::build_id
/// [`GentooBuilder::stage3`]: crate::provision::gentoo::builder::GentooBuilder::stage3
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage3 {
    /// The architecture it was resolved for, whose tree [`path`](Self::path)
    /// is under. Kept so a builder for another refuses the record rather than
    /// fetching this one's tarball for it.
    pub(super) architecture: String,
    pub(super) build_id: String,
    pub(super) variant: String,
    pub(super) path: String,
    pub(super) size: u64,
    sha512: Digest,
    certificate: String,
}

impl Stage3 {
    /// The build directory the tarball sits in, such as `20260810T204554Z`.
    pub fn build_id(&self) -> &str {
        &self.build_id
    }

    /// The variant, as the pointer document spells it.
    pub fn variant(&self) -> &str {
        &self.variant
    }

    /// The tarball's path under the architecture's `autobuilds/` tree.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The most bytes the tarball may weigh, and what the download is bounded
    /// by.
    ///
    /// A mirror that answers with more than this is not serving the resource
    /// that was asked for, and the digest that would catch the substitution runs
    /// only after the bytes have been spent.
    ///
    /// Where the resolution read the signed enumeration, this is the exact
    /// length it recorded. Where it acted on a
    /// [`build_id`](crate::provision::gentoo::builder::GentooBuilder::build_id)
    /// pin it is a fixed ceiling instead, several times the largest stage3
    /// Gentoo publishes: a pin names the build directly, and nothing Gentoo
    /// signs states the length of a tarball inside one. So this is a bound in
    /// both cases and a size in one, and a caller showing a download's size or
    /// preallocating for it wants the resolution they got it from to be an
    /// unpinned one.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The SHA-512 the signed digest document records for the tarball, which
    /// the download is held to.
    pub fn sha512(&self) -> &Digest {
        &self.sha512
    }

    /// The tarball's file name, which is what the digest document names it by
    /// and what the cache holds it under.
    pub(super) fn file_name(&self) -> &str {
        file_name_of(&self.path)
    }

    /// The fingerprint of the certificate that vouched for the digest document,
    /// uppercase hex.
    ///
    /// The stable identity of the key the chain rests on: it names a keyring
    /// entry, it is what a policy pinning the archive would pin, and it does not
    /// move when the certificate rotates its signing subkey.
    pub fn certificate(&self) -> &str {
        &self.certificate
    }
}

/// The file name at the end of an archive-relative path.
///
/// The tarball is named by its file name in two places that have to agree: the
/// digest document records it that way, and the cache holds it under it.
fn file_name_of(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The stage3 variants an architecture publishes.
///
/// Produced by [`Gentoo::variants`], and read out of the signed pointer
/// document, so this is what Gentoo publishes now rather than what this crate
/// was compiled knowing. It is a snapshot: the archive regenerates the document
/// on a schedule, so a build id reported here is the one that was current when
/// it was read.
pub struct Variants {
    pub(super) published: Option<i64>,
    pub(super) entries: Vec<pointer::Entry>,
}

impl fmt::Debug for Variants {
    /// Renders how many variants were read and when the document was
    /// regenerated, rather than the whole enumeration: an architecture can
    /// publish forty of them, and the counts are what a reader of a rendering
    /// can act on.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Variants")
            .field("variants", &self.entries.len())
            .field("published", &self.published)
            .finish()
    }
}

impl Variants {
    /// Every variant the architecture publishes, as the document spells them,
    /// in the order it lists them.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.variant.as_str())
    }

    /// Whether `variant` is one of them, matched exactly.
    pub fn contains(&self, variant: &str) -> bool {
        self.entries.iter().any(|entry| entry.variant == variant)
    }

    /// The build `variant` currently points at, such as `20260810T204554Z`.
    ///
    /// Not one build id for the architecture: a sub-architecture is built on its
    /// own cadence, so one document routinely points different variants at
    /// different builds.
    pub fn build_id(&self, variant: &str) -> Option<&str> {
        self.entry(variant).map(|entry| entry.build_id.as_str())
    }

    /// The size in bytes of the tarball `variant` currently points at.
    pub fn size(&self, variant: &str) -> Option<u64> {
        self.entry(variant).map(|entry| entry.size)
    }

    /// The epoch the pointer states it was regenerated at, or `None` where it
    /// states none.
    ///
    /// Gentoo's only published measure of how current the enumeration is. It
    /// measures the document rather than the builds it names, being rebuilt on a
    /// schedule whether or not anything new landed.
    pub fn published(&self) -> Option<i64> {
        self.published
    }

    /// The entry for `variant`.
    fn entry(&self, variant: &str) -> Option<&pointer::Entry> {
        self.entries.iter().find(|entry| entry.variant == variant)
    }
}

impl Gentoo {
    /// The resolution, with somewhere to report to.
    ///
    /// Shared by [`resolve`](Self::resolve) and the bootstrap, so the answer a
    /// caller previews and the answer a bootstrap installs come from one code
    /// path and cannot drift apart.
    pub(super) fn resolve_reporting(
        &mut self,
        observer: &mut dyn GentooObserver,
    ) -> Result<Resolution, GentooError> {
        if let Some(stage3) = &self.stage3 {
            return Ok(Resolution {
                stage3: stage3.clone(),
                fetched: None,
            });
        }
        let Some(variant) = self.variant.clone() else {
            return Err(GentooError::config(
                "no variant was named; call GentooBuilder::variant with one of the names \
                 Gentoo::variants reports, such as \"amd64-openrc\"",
            ));
        };
        // A pinned build id is the caller saying which build they want, so the
        // enumeration -- which only ever reports the current one -- has no say.
        // The tarball's name is composed rather than read from a document, and
        // it is the one shape the archive publishes; it is checked on the way
        // out for the same reason every other segment is.
        let (build_id, path, size) = match &self.build_id {
            Some(build_id) => {
                let file = format!("stage3-{variant}-{build_id}.tar.xz");
                let path = format!("{build_id}/{file}");
                coordinate::check("the pinned stage3 path", &path, Nesting::Nested)
                    .map_err(GentooError::config)?;
                (build_id.clone(), path, MAX_STAGE3_BYTES)
            }
            None => {
                let pointer = self.read_pointer(observer)?;
                let Some(entry) = pointer.entry(&variant) else {
                    return Err(GentooError::config(format!(
                        "the architecture {} publishes no stage3 variant {variant:?}; it offers {}",
                        self.architecture,
                        pointer.variants().join(", "),
                    )));
                };
                (entry.build_id.clone(), entry.path.clone(), entry.size)
            }
        };

        let digested = self.read_digests(&path, observer)?;
        Ok(Resolution {
            stage3: Stage3 {
                architecture: self.architecture.clone(),
                build_id,
                variant,
                path,
                size,
                sha512: digested.sha512,
                certificate: digested.certificate,
            },
            fetched: digested.fetched,
        })
    }

    /// Reads the digest document beside the build at `path`, and the SHA-512 it
    /// records for the tarball.
    ///
    /// From the copy a provision kept in the
    /// [`cache_dir`](crate::provision::gentoo::builder::GentooBuilder::cache_dir)
    /// where there is one that verifies, and otherwise from the archive. The
    /// copy is the document Gentoo signed, and it is verified on every read as
    /// a fetched one is: against the keyring, at the current time. So it is
    /// accepted while the key that signed it is in force, and no longer.
    ///
    /// That is what lets a pinned build resolve after the archive has dropped
    /// it. A copy that does not verify is passed over for the archive's own.
    /// Where no mirror serves one either, the copy's refusal is the one
    /// reported, since that is why the build no longer resolves.
    fn read_digests(
        &mut self,
        path: &str,
        observer: &mut dyn GentooObserver,
    ) -> Result<Digested, GentooError> {
        let file = file_name_of(path);
        let mut passed_over = None;
        if let Some(dir) = self.cache_dir.as_deref() {
            let entry = kept_digests(dir, file);
            // A cache not made yet keeps no document, as one without it does.
            let kept = Rooted::open(dir).map_or(Ok(None), |cache| {
                cache.read_if_present(entry.strip_prefix(dir).unwrap_or(&entry), MAX_DIGESTS_BYTES)
            });
            match kept {
                Ok(Some(bytes)) => match self.read_kept_digests(&bytes, &entry, file) {
                    Ok(digested) => return Ok(digested),
                    Err(err) => passed_over = Some(err),
                },
                Ok(None) => {}
                Err(err) => {
                    passed_over = Some(GentooError::at(
                        "reading the digest document kept at",
                        &entry,
                    )(err));
                }
            }
        }
        let suffix = self.url(&format!("{path}.DIGESTS"));
        let served = match self.read_signed(&suffix, MAX_DIGESTS_BYTES, observer) {
            Ok(served) => served,
            Err(err) => {
                return Err(match passed_over {
                    Some(kept) if err.is_failover() => kept,
                    _ => err,
                });
            }
        };
        Ok(Digested {
            sha512: digests::sha512_of(&served.url, &served.body, file)?,
            certificate: served.certificate,
            fetched: Some(served.document),
        })
    }

    /// Verifies the digest document kept at `entry` and reads the SHA-512 it
    /// records for the tarball `file`.
    fn read_kept_digests(
        &self,
        bytes: &[u8],
        entry: &Path,
        file: &str,
    ) -> Result<Digested, GentooError> {
        let subject = entry.display().to_string();
        let verified = self
            .keyring
            .verify(bytes, true)
            .map_err(|err| GentooError::signature(&subject, err))?;
        Ok(Digested {
            sha512: digests::sha512_of(&subject, &verified.body, file)?,
            certificate: verified.certificate,
            fetched: None,
        })
    }

    /// Fetches the pointer document, verifies it, and holds it to the age bound.
    pub(super) fn read_pointer(
        &mut self,
        observer: &mut dyn GentooObserver,
    ) -> Result<Pointer, GentooError> {
        let suffix = self.url("latest-stage3.txt");
        let served = self.read_signed(&suffix, MAX_POINTER_BYTES, observer)?;
        let pointer = Pointer::parse(&served.url, &served.body)?;
        self.check_fresh(&served.url, &pointer, now_epoch())?;
        Ok(pointer)
    }

    /// Refuses the pointer read from `url` where it is dated more than
    /// [`MAX_FUTURE_SECONDS`] after `now`, or is older than the configured bound
    /// then. `now` is the system clock's time where it has one ([`now_epoch`]).
    ///
    /// The date ahead of the clock is refused whether or not the age is bounded,
    /// as the Debian layer refuses a release's. Such a pointer has no age to
    /// hold to a bound, so one accepted would pass the bound until its date.
    ///
    /// A pointer stating no timestamp is refused on the same terms rather than
    /// waved through: it is the only bound the layer has, so reading its absence
    /// as permission would let whoever serves the document disable the check by
    /// deleting a line. That is the reasoning the signature checks apply to a
    /// missing creation time, arrived at from the same direction.
    ///
    /// So is one whose age a clock before the epoch cannot judge, as the Debian
    /// layer refuses a release it cannot date. A deadline that clock evaluates
    /// decides nothing, and a bound that decides nothing is no bound.
    fn check_fresh(
        &self,
        url: &str,
        pointer: &Pointer,
        now: Option<i64>,
    ) -> Result<(), GentooError> {
        if let (Some(published), Some(now)) = (pointer.published(), now)
            && not_valid_yet(published, now)
        {
            return Err(GentooError::document(
                url,
                format!(
                    "was regenerated at {published}, more than {MAX_FUTURE_SECONDS} seconds after \
                     the system clock's {now}, so it is not valid yet",
                ),
            ));
        }
        let Some(limit) = self.max_pointer_age else {
            return Ok(());
        };
        let stale = |age| GentooError::Stale {
            published: pointer.published(),
            age,
            limit,
        };
        let Some(published) = pointer.published() else {
            return Err(stale(None));
        };
        let Some(now) = now else {
            return Err(stale(None));
        };
        let age = Duration::from_secs(now.saturating_sub(published).max(0) as u64);
        if age > limit {
            return Err(stale(Some(age)));
        }
        Ok(())
    }

    /// Fetches a cleartext-signed document from the first mirror that serves
    /// it ([`fetch_first`]) and verifies it.
    ///
    /// A mirror that serves something that does not verify is fatal rather than
    /// a reason to try the next: what it served was answered for by the URL
    /// that was asked for, and the answer to a refused signature is never to
    /// ask somewhere else.
    fn read_signed(
        &mut self,
        suffix: &str,
        limit: u64,
        observer: &mut dyn GentooObserver,
    ) -> Result<Served, GentooError> {
        let Fetched { url, body, .. } = fetch_first(
            &mut self.fetcher,
            &self.mirrors,
            suffix,
            limit,
            observer,
            || GentooError::Cancelled,
        )?;
        let verified = self
            .keyring
            .verify(&body, true)
            .map_err(|err| GentooError::signature(&url, err))?;
        Ok(Served {
            url,
            body: verified.body,
            certificate: verified.certificate,
            document: body,
        })
    }

    /// The mirror-relative path of something in this architecture's autobuilds
    /// tree.
    pub(super) fn url(&self, suffix: &str) -> String {
        format!("releases/{}/autobuilds/{suffix}", self.architecture)
    }
}

/// A verified document, and the URL that served it.
///
/// The URL is the whole one, mirror included, rather than the archive-relative
/// path the walk was asked for: it is what tells a caller reading a refusal
/// which mirror answered, and a walk over several of them is exactly when that
/// matters.
struct Served {
    /// The URL the document arrived from.
    url: String,
    /// The cleartext the signature covers.
    body: String,
    /// The verifying certificate's primary-key fingerprint, uppercase hex.
    certificate: String,
    /// The document as the mirror served it, signature and all.
    document: Vec<u8>,
}

/// A resolution, and the digest document it fetched to reach it.
pub(super) struct Resolution {
    /// The build, and the digest its tarball is held to.
    pub(super) stage3: Stage3,
    /// The digest document as a mirror served it, where the resolution fetched
    /// it rather than reading a copy the cache kept: what a provision keeps
    /// beside the tarball.
    pub(super) fetched: Option<Vec<u8>>,
}

/// What a build's digest document says about its tarball, once verified.
struct Digested {
    /// The SHA-512 the document records for the tarball.
    sha512: Digest,
    /// The verifying certificate's primary-key fingerprint, uppercase hex.
    certificate: String,
    /// The document as a mirror served it, where it was fetched rather than
    /// read from the cache.
    fetched: Option<Vec<u8>>,
}

/// Where the cache under `dir` keeps the digest document for the tarball
/// `file`: beside the tarball, under its name.
///
/// Named in two places that have to agree: a provision keeps the document
/// there, and a resolution reads it back.
pub(super) fn kept_digests(dir: &Path, file: &str) -> PathBuf {
    dir.join(format!("{file}.DIGESTS"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::gentoo::Silent;
    use crate::provision::gentoo::fixture::{
        ARCH, BUILD, archive, pointer_body, provisioner, tarball_sha512,
    };
    use crate::provision::openpgp::fixture;

    #[test]
    fn a_pointer_whose_age_the_clock_cannot_judge_is_refused() {
        // A clock before the epoch answers no time at all, and a bound on an age
        // that cannot be measured would admit a pointer of any age.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = now_epoch().expect("the clock is after the epoch");
        let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(now))));
        let pointer = gentoo
            .read_pointer(&mut Silent)
            .expect("the pointer verifies");
        gentoo
            .check_fresh("the pointer", &pointer, Some(now))
            .expect("the pointer is current");
        let err = gentoo
            .check_fresh("the pointer", &pointer, None)
            .expect_err("an age that cannot be judged is refused");
        assert!(
            matches!(err, GentooError::Stale { published: Some(at), age: None, .. } if at == now),
            "{err}",
        );
        assert!(err.to_string().contains("clock"), "{err}");

        gentoo.max_pointer_age = None;
        gentoo
            .check_fresh("the pointer", &pointer, None)
            .expect("the bound is cleared");
    }

    #[test]
    fn a_pointer_dated_ahead_of_the_clock_is_refused_past_the_margin() {
        // Its age would be read as none at all, and it would pass any bound on
        // it until its date came, so the margin is held with the bound cleared
        // too.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let now = now_epoch().expect("the clock is after the epoch");
        let ahead = now + 86_400;
        let mut gentoo = provisioner(&key, Box::new(archive(&key, Some(ahead))));
        let err = gentoo
            .read_pointer(&mut Silent)
            .expect_err("the pointer is dated tomorrow");
        assert!(
            matches!(&err, GentooError::Document { subject, .. } if subject.ends_with(".txt")),
            "{err}",
        );
        assert!(err.to_string().contains("not valid yet"), "{err}");

        let pointer =
            Pointer::parse("the pointer", &pointer_body(Some(ahead))).expect("the pointer reads");
        for bound in [gentoo.max_pointer_age, None] {
            gentoo.max_pointer_age = bound;
            gentoo
                .check_fresh("the pointer", &pointer, Some(ahead - MAX_FUTURE_SECONDS))
                .expect("within the margin");
            gentoo
                .check_fresh(
                    "the pointer",
                    &pointer,
                    Some(ahead - MAX_FUTURE_SECONDS - 1),
                )
                .expect_err("past the margin");
        }
    }

    #[test]
    fn a_pinned_build_id_skips_the_enumeration_and_is_checked_on_its_way_to_a_url() {
        // A pin is the caller saying which build they want, so the pointer --
        // which only ever names the current one -- is not consulted. That makes
        // the build id a caller's string with nothing between it and a request
        // line, which is why it passes the coordinate check.
        let key = fixture::signing_key("releng <releng@test.invalid>");
        let mut pinned = provisioner(&key, Box::new(archive(&key, Some(0))));
        pinned.build_id = Some(BUILD.to_string());
        let stage3 = pinned
            .resolve()
            .expect("a pin resolves without reading the pointer");
        assert_eq!(stage3.build_id(), BUILD);
        assert_eq!(stage3.sha512().hex(), tarball_sha512());
        // Nothing declared a size, so the fetch falls back to the fixed ceiling.
        assert_eq!(stage3.size(), MAX_STAGE3_BYTES);

        for hostile in ["../../etc", "/etc", "a/b", "", "a b"] {
            let err = Gentoo::builder(ARCH)
                .build_id(hostile)
                .build()
                .expect_err("the build id is refused");
            assert!(matches!(err, GentooError::Config { .. }), "{hostile:?}");
        }
    }
}
