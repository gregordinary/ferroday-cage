//! A Gentoo provisioner's configuration ([`GentooBuilder`]): each setting, and
//! the checks [`build`](GentooBuilder::build) holds them to before anything is
//! fetched.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use super::super::coordinate::{self, Nesting};
use super::super::openpgp::Keyring;
use super::super::{Delegate, Fetch, HttpFetch, compose_mirrors};
use super::error::GentooError;
use super::keyring::{EMBEDDED_KEYRING, RELEASE_CERTIFICATES};
use super::plan::Plan;
use super::stage3::Stage3;
use super::{DEFAULT_MAX_POINTER_AGE, DEFAULT_MIRROR, Gentoo, NO_BINHOST, atom, resolve};

impl Gentoo {
    /// Returns a builder for a bootstrap of `architecture` — the tree the
    /// archive publishes under, such as `amd64`, `arm64` or `x86`.
    pub fn builder(architecture: impl Into<String>) -> GentooBuilder {
        GentooBuilder {
            architecture: architecture.into(),
            variant: None,
            binhost: None,
            install: Vec::new(),
            prefer_use: Vec::new(),
            plan: None,
            build_id: None,
            stage3: None,
            max_pointer_age: Some(DEFAULT_MAX_POINTER_AGE),
            mirror: None,
            fallbacks: Vec::new(),
            cache_dir: None,
            fetcher: None,
        }
    }
}

/// A [`Gentoo`] under construction.
///
/// It takes no identity map and no identity-map delegate, where the Debian and
/// Alpine builders take both. Those layers run package scripts in sandboxes,
/// under the map the root is built for. This one runs nothing in a sandbox: the
/// stage3 and every binary package are extracted by the calling user, and a
/// staged layer is removed under the single-identity map.
pub struct GentooBuilder {
    architecture: String,
    variant: Option<String>,
    binhost: Option<String>,
    /// The atoms as the caller wrote them, parsed at
    /// [`build`](GentooBuilder::build) so a refusal names the whole
    /// configuration rather than the call that added a line to it.
    install: Vec<String>,
    prefer_use: Vec<String>,
    plan: Option<Plan>,
    build_id: Option<String>,
    stage3: Option<Stage3>,
    max_pointer_age: Option<Duration>,
    /// The archive to read, or `None` for the default one.
    ///
    /// Kept apart from the backstops, as the other two userlands keep theirs,
    /// so that the two methods compose whichever order a caller writes them in.
    /// The walk list is assembled in [`build`](GentooBuilder::build).
    mirror: Option<String>,
    fallbacks: Vec<String>,
    cache_dir: Option<PathBuf>,
    fetcher: Option<Box<dyn Fetch>>,
}

impl fmt::Debug for GentooBuilder {
    /// Renders the configuration, with the transport named by its presence
    /// rather than its contents.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let GentooBuilder {
            architecture,
            variant,
            binhost,
            install,
            prefer_use,
            plan,
            build_id,
            stage3,
            max_pointer_age,
            mirror,
            fallbacks,
            cache_dir,
            fetcher,
        } = self;
        f.debug_struct("GentooBuilder")
            .field("architecture", architecture)
            .field("variant", variant)
            .field("binhost", binhost)
            .field("install", install)
            .field("prefer_use", prefer_use)
            .field("plan", plan)
            .field("build_id", build_id)
            .field("stage3", stage3)
            .field("max_pointer_age", max_pointer_age)
            .field("mirror", mirror)
            .field("fallbacks", fallbacks)
            .field("cache_dir", cache_dir)
            .field("fetcher", &fetcher.as_ref().map(|_| Delegate("dyn Fetch")))
            .finish()
    }
}

impl GentooBuilder {
    /// The variant to provision, as the pointer document spells it —
    /// `amd64-openrc`, `amd64-hardened-systemd`, `x32-openrc`.
    ///
    /// The spelling is the whole compound the archive publishes, not a variant
    /// relative to the architecture: amd64's own document lists `amd64-openrc`
    /// and `x32-openrc` as siblings, so a name relative to `amd64` could not
    /// reach the second at all.
    ///
    /// It is matched exactly against the signed enumeration once the pointer
    /// document is read. An unknown one is refused there, before the digest
    /// document or the tarball is fetched, naming what the architecture does
    /// offer; [`Gentoo::variants`] lists them. Under a
    /// [`build_id`](Self::build_id) pin nothing is enumerated: the variant
    /// names the tarball inside the pinned build, and one the build does not
    /// hold is a digest document no mirror serves.
    pub fn variant(mut self, variant: impl Into<String>) -> GentooBuilder {
        self.variant = Some(variant.into());
        self
    }

    /// Install binary packages from the binhost for this sub-architecture, such
    /// as `x86-64`, `x86-64-v3` or `x86-64_hardened`.
    ///
    /// The binhost publishes one tree per sub-architecture under the
    /// architecture's own, and there is no default: the set changes over time,
    /// and the only thing that enumerates it is an unsigned directory listing.
    /// Reading that listing as discovery would put an unauthenticated document
    /// at the head of the trust chain, which is the reason the keyring is
    /// vendored, so the sub-architecture is the caller's and a wrong one is a
    /// 404 rather than a silently different userland.
    ///
    /// This selects the archive to read. What to install from it is
    /// [`install`](Self::install), and a builder that names a binhost and asks
    /// for no package bootstraps exactly as one that names neither.
    pub fn binhost(mut self, sub_architecture: impl Into<String>) -> GentooBuilder {
        self.binhost = Some(sub_architecture.into());
        self
    }

    /// Install these atoms and their runtime dependencies from the binhost.
    ///
    /// An atom is the dependency grammar Gentoo itself writes:
    /// `dev-vcs/git`, `>=dev-lang/python-3.12`, `dev-libs/openssl:0`,
    /// `dev-vcs/git[keyring]`. Repeating this adds to the list.
    ///
    /// **A USE dependency in an atom is a constraint.** `dev-vcs/git[keyring]`
    /// removes every build that was not compiled with the flag, and if the
    /// binhost publishes none the atom is unsatisfiable and says so. That is
    /// the difference from [`prefer_use`](Self::prefer_use), which reorders the
    /// candidates and never makes an atom unsatisfiable: state a flag the
    /// install *must* have here, and a flag you would rather it had there.
    ///
    /// A blocker — an atom written `!` or `!!` — is refused. It says what must
    /// not be installed alongside a package rather than what to install, and
    /// this layer installs into a root it is building rather than removing from
    /// one.
    ///
    /// Resolution starts from what the root already has, so an atom the stage3
    /// already satisfies costs nothing and pulls nothing.
    pub fn install<I, S>(mut self, atoms: I) -> GentooBuilder
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.install.extend(atoms.into_iter().map(Into::into));
        self
    }

    /// Prefer builds carrying these USE flags, and builds without the ones
    /// written `-flag`.
    ///
    /// A preference, never a constraint. The archive publishes a version more
    /// than once — up to twenty-four times — and the builds differ in the flags
    /// they were compiled with; this reorders those candidates and removes
    /// none, so an atom some build satisfies stays satisfiable. Measured over
    /// four hundred package names, the count of unsatisfiable atoms is the same
    /// under every preference as under none.
    ///
    /// The build it picks can still refuse a request the default pick
    /// resolves: its own dependencies can name a package the binhost does not
    /// publish, or meet a blocker. A broad preference costs a larger closure,
    /// and a larger closure meets more of the archive's own conflicts:
    /// preferring `X`, `gtk`, `qt6` and `systemd` together doubles them, and
    /// clean resolutions fall from 361 of 400 to 284. A narrow one costs
    /// nothing measurable.
    ///
    /// State a flag an install must have in the atom instead, where
    /// [`install`](Self::install) explains why.
    pub fn prefer_use<I, S>(mut self, flags: I) -> GentooBuilder
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.prefer_use.extend(flags.into_iter().map(Into::into));
        self
    }

    /// Install what this plan names, resolving nothing.
    ///
    /// A [`Plan`] carries the build id, path, size and MD5 of every package,
    /// what the index stated about each build, and the order they merge in. A
    /// run given one fetches no index and makes no choice, and holds each
    /// container to its entry. That is the reproducibility story for a root
    /// built from binaries: the binhost keeps a published version far longer
    /// than the five weeks the stage3 autobuilds tree keeps a build. A plan
    /// replays for as long as the archive carries what it names and the key
    /// that signs its Manifests is in force. Each Manifest is verified at the
    /// time of the install, so a plan stops replaying when that key lapses,
    /// 2028-07-01 for the subkey Gentoo signs with today.
    ///
    /// A plan is normally replayed over a newer root than the one it was
    /// resolved against, so it is held to the root it installs into. A package
    /// the root already holds as the build the plan names is skipped, as a
    /// resolution would skip it: the same version, slot and USE flags, and the
    /// same container where the root's entry records one. Another build of
    /// that version occupies its slot, and is refused below. The rest are
    /// verified before anything is
    /// merged, and their own metadata is held to the root with the checks a
    /// resolution applies. A build whose slot the root or an earlier entry
    /// already holds, a blocker either side states against the other, or a
    /// dependency neither the root nor the plan answers refuses the run with
    /// [`GentooError::Resolve`] and merges nothing.
    ///
    /// # Errors
    ///
    /// [`build`](Self::build) refuses a plan the configuration cannot install,
    /// with [`GentooError::Config`]: one resolved for another architecture or
    /// another binhost, and one naming a package no index could have published.
    /// It also refuses the combinations that would silently drop half of what
    /// was asked for. [`install`](Self::install) and
    /// [`prefer_use`](Self::prefer_use) both describe a resolution, and a plan
    /// is one already.
    pub fn plan(mut self, plan: Plan) -> GentooBuilder {
        self.plan = Some(plan);
        self
    }

    /// Resolves within a named build directory instead of the one the pointer
    /// currently names — `20260810T204554Z`.
    ///
    /// What a caller records to provision the same root again later. It skips
    /// the enumeration entirely, so the digest document beside that build is
    /// what vouches for the tarball.
    ///
    /// The archive keeps about five weeks of builds and publishes no snapshot
    /// service, so a pin resolves against the archive for roughly a month.
    /// Past that the build id answers 404, which is a fact about Gentoo rather
    /// than about this layer. A provision keeps the digest document beside the
    /// tarball in the [`cache_dir`](Self::cache_dir), and a pin resolves from
    /// that copy once the archive has dropped the build.
    ///
    /// Either way it resolves only while the key that signed the document is
    /// in force. The copy is verified at every use as a fetched document is, at
    /// the current time, so a pin stops resolving when that key lapses:
    /// 2028-07-01 for the subkey Gentoo signs with today.
    pub fn build_id(mut self, build_id: impl Into<String>) -> GentooBuilder {
        self.build_id = Some(build_id.into());
        self
    }

    /// Provisions a resolution already in hand, performing none.
    ///
    /// A [`Stage3`] carries everything a provision needs, digest included, so a
    /// caller who has resolved once can provision several roots from that one
    /// answer without fetching the pointer again.
    ///
    /// It is the answer for one architecture, variant and build, and the
    /// builder has to agree with it. [`build`](Self::build) refuses one
    /// resolved for another architecture than the builder's, and one whose
    /// variant or build id is not the one the builder names, where it names
    /// one.
    pub fn stage3(mut self, stage3: Stage3) -> GentooBuilder {
        self.stage3 = Some(stage3);
        self
    }

    /// How old the pointer document may be before it is refused, or `None` to
    /// accept one of any age.
    ///
    /// Defaults to thirty days, about four of the weekly regeneration cycles.
    /// Gentoo publishes no `Valid-Until` and no signature expiration, so the
    /// timestamp inside the signed pointer is the only thing that says when the
    /// document stopped being current; without a bound on it, a mirror can
    /// replay a correctly signed but months-old pointer forever and pass every
    /// other check the crate makes.
    ///
    /// Clearing the bound gives that up, and is the right answer for a
    /// deliberately archived mirror where a stale pointer is the point. It also
    /// accepts a pointer that states no timestamp at all, which is otherwise
    /// refused: reading its absence as permission would let whoever serves the
    /// document disable the check by deleting a line.
    ///
    /// It does not relax the signature. Every document is verified at the
    /// current time, so the key that signed an archived pointer must still be
    /// in force when it is read.
    pub fn max_pointer_age(mut self, age: impl Into<Option<Duration>>) -> GentooBuilder {
        self.max_pointer_age = age.into();
        self
    }

    /// The archive to read, replacing the default `distfiles.gentoo.org`.
    ///
    /// The URL names the root the `releases/` tree sits under. Repeating this
    /// takes the last value; the backstops are
    /// [`mirror_fallback`](Self::mirror_fallback)'s and are unaffected.
    pub fn mirror(mut self, url: impl Into<String>) -> GentooBuilder {
        self.mirror = Some(url.into());
        self
    }

    /// Adds a backstop mirror, tried after the primary and after the backstops
    /// already added.
    ///
    /// The list is walked in order, advancing past a mirror that could not serve
    /// a document. A mirror that serves one that does not verify is fatal rather
    /// than a reason to try the next: what it served was answered for by the URL
    /// that was asked for, and the answer to a refused signature is never to ask
    /// somewhere else.
    pub fn mirror_fallback(mut self, url: impl Into<String>) -> GentooBuilder {
        self.fallbacks.push(url.into());
        self
    }

    /// Where downloads are kept across runs: the stage3 tarball, and the binary
    /// packages an install merges.
    ///
    /// A directory the caller owns and that survives the run. Without one the
    /// downloads land beside the tree being built and are removed with it,
    /// which costs a re-download on the next provision of the same build.
    ///
    /// The tarball is held under its file name, which names the variant and
    /// the build, and the digest document that vouches for it beside it, under
    /// the same name with `.DIGESTS` added; [`build_id`](Self::build_id) says
    /// what that is for. A binary package is held under the path the archive
    /// publishes it at, such as
    /// `releases/amd64/binpackages/23.0/x86-64/dev-vcs/git/git-2.54.0-5.gpkg.tar`,
    /// which names the architecture and the binhost as well. So one directory
    /// serves several architectures and binhosts without one serving another's
    /// build. Every entry is verified each time it is read, and one that does
    /// not verify is downloaded again.
    pub fn cache_dir(mut self, dir: impl AsRef<std::path::Path>) -> GentooBuilder {
        self.cache_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// The transport every fetch goes through, replacing the bundled HTTP
    /// client.
    ///
    /// The archive serves plain HTTP with no redirect to HTTPS, so the bundled
    /// client suffices; a caller wanting TLS, a proxy, or a private mirror
    /// protocol supplies their own.
    ///
    /// The transport is taken by value and kept for the provisioner's whole
    /// life; [`Fetch`] says why.
    pub fn fetcher(mut self, fetcher: impl Fetch + 'static) -> GentooBuilder {
        self.fetcher = Some(Box::new(fetcher));
        self
    }

    /// Builds the provisioner.
    ///
    /// # Errors
    ///
    /// Returns [`GentooError::Config`] for an architecture, a binhost or a build
    /// id a request line or a path cannot carry, for a mirror URL carrying
    /// whitespace or a control character, for an install list or a
    /// preference that does not parse, and for a [`plan`](Self::plan) or a
    /// [`stage3`](Self::stage3) the configuration contradicts: a plan given
    /// with an install list or a preference, or one the
    /// [`plan`](Self::plan) documentation says cannot be installed, and a
    /// stage3 resolved for another architecture, variant or build. Returns [`GentooError::Signature`] if the keyring the crate
    /// vendors does not parse — which is a defect in this crate rather than
    /// anything a caller did.
    pub fn build(self) -> Result<Gentoo, GentooError> {
        // Both become directory segments in every URL the layer fetches, so
        // both are checked before they can reach one. The build id is the one
        // worth naming: a pin skips the signed enumeration, so it is a caller's
        // string with nothing between it and a request line.
        coordinate::check(
            "the archive's architecture",
            &self.architecture,
            Nesting::Single,
        )
        .map_err(GentooError::config)?;
        if let Some(build_id) = &self.build_id {
            coordinate::check("the archive's build id", build_id, Nesting::Single)
                .map_err(GentooError::config)?;
        }
        if let Some(binhost) = &self.binhost {
            coordinate::check("the archive's binhost", binhost, Nesting::Single)
                .map_err(GentooError::config)?;
        }
        // The install list and the preferences are parsed here rather than
        // where they were set, so a misspelled atom is refused before anything
        // is fetched and the refusal names the whole configuration rather than
        // one call. It is also what makes an atom's USE dependency a real
        // constraint: it is part of the grammar the resolver matches with, so
        // parsing it is the only thing that has to happen for it to apply.
        let install = self
            .install
            .iter()
            .map(|text| atom::parse(text))
            .collect::<Result<Vec<_>, String>>()
            .map_err(GentooError::config)?;
        if let Some(blocked) = install.iter().find(|atom| atom.blocker().is_some()) {
            return Err(GentooError::config(format!(
                "the install list holds the blocker {blocked}; a blocker says what must not be \
                 installed alongside a package rather than what to install, and this layer \
                 installs into a root it is building rather than removing from one",
            )));
        }
        let prefer_use = self
            .prefer_use
            .iter()
            .map(|text| resolve::Preference::parse(text))
            .collect::<Result<Vec<_>, String>>()
            .map_err(GentooError::config)?;
        // Both are refused where the resolution would otherwise be the first to
        // ask: a bootstrap resolves once the stage3, half a gigabyte or more, is
        // down.
        if self.plan.is_none() {
            if !install.is_empty() && self.binhost.is_none() {
                return Err(GentooError::config(NO_BINHOST));
            }
            if install.is_empty() && !prefer_use.is_empty() {
                return Err(GentooError::config(
                    "prefer_use() orders the builds of what install() names, and nothing is \
                     named; call GentooBuilder::install with an atom such as \"dev-vcs/git\"",
                ));
            }
        }
        if let Some(plan) = &self.plan {
            validate_plan(
                plan,
                &self.architecture,
                self.binhost.as_deref(),
                &install,
                &prefer_use,
            )?;
        }
        if let Some(stage3) = &self.stage3 {
            validate_stage3(
                stage3,
                &self.architecture,
                self.variant.as_deref(),
                self.build_id.as_deref(),
            )?;
        }
        let keyring = Keyring::parse(EMBEDDED_KEYRING)
            .map_err(|err| GentooError::signature("the vendored Gentoo keyring", err))?
            .retaining(|fingerprint| RELEASE_CERTIFICATES.contains(&fingerprint));
        // The walk list is the primary followed by its backstops, composed
        // here so that neither method can undo the other.
        let mirrors = compose_mirrors(
            self.mirror.unwrap_or_else(|| DEFAULT_MIRROR.to_string()),
            self.fallbacks,
        )
        .map_err(GentooError::config)?;
        Ok(Gentoo {
            architecture: self.architecture,
            variant: self.variant,
            binhost: self.binhost,
            install,
            prefer_use,
            plan: self.plan,
            build_id: self.build_id,
            stage3: self.stage3,
            max_pointer_age: self.max_pointer_age,
            mirrors,
            cache_dir: self.cache_dir,
            keyring,
            fetcher: self
                .fetcher
                .unwrap_or_else(|| Box::new(HttpFetch::new()) as Box<dyn Fetch>),
        })
    }
}

/// Refuses a plan handed to [`plan`](GentooBuilder::plan) that cannot be
/// installed as configured: one beside an install list or a preference, one
/// [`Plan::unusable`] refuses, or one resolved for other coordinates than the
/// builder's.
fn validate_plan(
    plan: &Plan,
    architecture: &str,
    binhost: Option<&str>,
    install: &[atom::Atom],
    prefer_use: &[resolve::Preference],
) -> Result<(), GentooError> {
    // A plan describes a resolution that already happened, so a setting
    // shaping one is a contradiction rather than a refinement, and
    // letting either win in silence would install something the caller
    // did not describe. The Debian and Alpine layers refuse their pairs
    // the same way.
    if !install.is_empty() {
        return Err(GentooError::config(
            "a plan already names every package to install, so install() has nothing \
             to add; drop one of the two",
        ));
    }
    if !prefer_use.is_empty() {
        return Err(GentooError::config(
            "a plan already names the build of every package, so prefer_use() has no \
             candidates to rank; drop one of the two",
        ));
    }
    if let Some(reason) = plan.unusable() {
        return Err(GentooError::config(reason));
    }
    // A plan names the architecture and the binhost it was resolved
    // for, and the install wave composes a URL from the builder's
    // architecture and the plan's binhost. Left unchecked, a plan
    // resolved for one architecture and replayed through a builder for
    // another fetches `releases/<builder>/binpackages/23.0/<plan>/...`
    // and 404s against a mirror that was spelled correctly -- and where
    // the two happen to publish a tree of the same name, it does not
    // fail at all. Refusing the pair here is the diagnostic that names
    // what is actually wrong.
    if plan.architecture != architecture {
        return Err(GentooError::config(format!(
            "the plan was resolved for the architecture {:?} and this builder provisions \
             {:?}; build the plan's own architecture, or resolve a plan for this one",
            plan.architecture, architecture,
        )));
    }
    if let Some(binhost) = binhost
        && binhost != plan.binhost
    {
        return Err(GentooError::config(format!(
            "the plan names the binhost {:?} and this builder names {:?}; a plan installs \
             the containers it resolved, so the two cannot differ",
            plan.binhost, binhost,
        )));
    }
    Ok(())
}

/// Refuses a stage3 handed to [`stage3`](GentooBuilder::stage3) that was
/// resolved for another architecture, variant or build than the builder names.
fn validate_stage3(
    stage3: &Stage3,
    architecture: &str,
    variant: Option<&str>,
    build_id: Option<&str>,
) -> Result<(), GentooError> {
    // A stage3 is a resolution already made, and a provision acts on
    // it rather than on the builder's coordinates, so a builder naming
    // others is a contradiction rather than a refinement. The tarball
    // is fetched from under the builder's architecture by the
    // stage3's path, so another's would be a 404 from a mirror that
    // was spelled correctly -- or, from a cache holding the other
    // architecture's tarball, a root silently built for it.
    let disagree = |what: &str, carried: &str, named: &str| {
        GentooError::config(format!(
            "the stage3 was resolved for the {what} {carried:?} and this builder names \
             {named:?}; resolve the stage3 with this builder, or name what it was \
             resolved for",
        ))
    };
    if stage3.architecture != architecture {
        return Err(disagree("architecture", &stage3.architecture, architecture));
    }
    if let Some(variant) = variant
        && variant != stage3.variant
    {
        return Err(disagree("variant", &stage3.variant, variant));
    }
    if let Some(build_id) = build_id
        && build_id != stage3.build_id
    {
        return Err(disagree("build id", &stage3.build_id, build_id));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::gentoo::fixture::{ARCH, current};

    #[test]
    fn an_architecture_a_url_cannot_carry_is_refused_before_anything_is_fetched() {
        // The architecture becomes a directory in every URL the layer fetches,
        // so a traversal in it is refused at the boundary rather than resolved
        // against the archive root.
        for architecture in ["../etc", "/etc", "amd64/x32", "", "amd 64"] {
            let err = Gentoo::builder(architecture)
                .build()
                .expect_err("the architecture is refused");
            assert!(
                matches!(err, GentooError::Config { .. }),
                "{architecture:?}: {err}",
            );
        }
        Gentoo::builder("arm64")
            .build()
            .expect("an ordinary architecture is accepted");
    }

    #[test]
    fn a_stage3_carried_into_a_builder_for_other_coordinates_is_refused_at_build() {
        // A carried resolution names the build it acts on, and the tarball is
        // fetched from under the builder's architecture by its path. A builder
        // for another architecture would fetch from a tree that does not hold
        // it, or take another architecture's tarball from a shared cache.
        let (_, mut resolved) = current();
        let stage3 = resolved.resolve().expect("the archive resolves");
        Gentoo::builder(ARCH)
            .stage3(stage3.clone())
            .build()
            .expect("a builder naming nothing else agrees");
        Gentoo::builder(ARCH)
            .variant(stage3.variant())
            .build_id(stage3.build_id())
            .stage3(stage3.clone())
            .build()
            .expect("a builder naming what it was resolved for agrees");
        for (builder, what) in [
            (Gentoo::builder("arm64"), "the architecture \"amd64\""),
            (
                Gentoo::builder(ARCH).variant("amd64-systemd"),
                "the variant \"amd64-openrc\"",
            ),
            (
                Gentoo::builder(ARCH).build_id("20990101T000000Z"),
                "the build id",
            ),
        ] {
            let err = builder
                .stage3(stage3.clone())
                .build()
                .expect_err("the builder contradicts the stage3");
            assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
            assert!(
                err.to_string().contains(&format!("resolved for {what}")),
                "{err}"
            );
        }
    }

    #[test]
    fn the_primary_leads_the_walk_whichever_order_the_two_methods_are_called_in() {
        // The two are separate settings composed at build time, as they are on
        // the other two builders, so a caller who names a backstop before the
        // mirror it backs still has both.
        let walked = |gentoo: Gentoo| gentoo.mirrors;
        let built = |builder: GentooBuilder| walked(builder.build().expect("the builder is sound"));

        assert_eq!(
            built(
                Gentoo::builder(ARCH)
                    .mirror_fallback("http://b.invalid")
                    .mirror("http://a.invalid"),
            ),
            ["http://a.invalid", "http://b.invalid"],
        );
        assert_eq!(
            built(
                Gentoo::builder(ARCH)
                    .mirror("http://a.invalid")
                    .mirror_fallback("http://b.invalid"),
            ),
            ["http://a.invalid", "http://b.invalid"],
        );

        // A backstop alone backs the default mirror rather than replacing it,
        // and repeating the primary takes the last value.
        assert_eq!(
            built(Gentoo::builder(ARCH).mirror_fallback("http://b.invalid")),
            [DEFAULT_MIRROR, "http://b.invalid"],
        );
        assert_eq!(
            built(
                Gentoo::builder(ARCH)
                    .mirror("http://a.invalid")
                    .mirror("http://c.invalid"),
            ),
            ["http://c.invalid"],
        );
        assert_eq!(built(Gentoo::builder(ARCH)), [DEFAULT_MIRROR]);
    }

    #[test]
    fn a_plan_resolved_for_other_coordinates_is_refused_before_anything_is_fetched() {
        // The install wave composes the *builder's* architecture with the
        // *plan's* binhost, so a mismatch that reached the wave would fetch
        // `releases/<builder>/binpackages/23.0/<plan>/...` and 404 against a
        // mirror that was spelled correctly -- and where the two publish a tree
        // of the same name it would not fail at all. The refusal says which
        // pair disagrees, which is what a 404 cannot.
        let plan = Plan::parse_document(
            "Format: ferroday-cage-gentoo-plan 2\nArchitecture: arm64\nBinhost: arm64\n",
        )
        .expect("a fixture plan");

        let err = Gentoo::builder("amd64")
            .plan(plan.clone())
            .build()
            .expect_err("a plan for another architecture is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("arm64"), "{err}");

        // The same for a binhost the builder named and the plan does not agree
        // with; a builder that names none takes the plan's, which is what it
        // resolved against.
        let err = Gentoo::builder("arm64")
            .binhost("x86-64")
            .plan(plan.clone())
            .build()
            .expect_err("a plan for another binhost is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("binhost"), "{err}");

        Gentoo::builder("arm64")
            .plan(plan.clone())
            .build()
            .expect("a plan whose architecture is the builder's builds");
        Gentoo::builder("arm64")
            .binhost("arm64")
            .plan(plan)
            .build()
            .expect("a plan that agrees with the builder on both builds");
    }

    #[test]
    fn an_install_list_nothing_could_resolve_is_refused_before_anything_is_fetched() {
        // A bootstrap resolves once the stage3 is down, so each of these was
        // half a gigabyte of download before it was an error, and a preference
        // with nothing to prefer among was no error at all.
        let err = Gentoo::builder(ARCH)
            .install(["dev-vcs/git"])
            .build()
            .expect_err("an install list with no binhost is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("GentooBuilder::binhost"), "{err}");

        let err = Gentoo::builder(ARCH)
            .binhost("x86-64")
            .prefer_use(["keyring"])
            .build()
            .expect_err("a preference with no install list is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("prefer_use()"), "{err}");

        Gentoo::builder(ARCH)
            .binhost("x86-64")
            .build()
            .expect("a binhost alone is what the read calls want");
    }

    #[test]
    fn a_plan_beside_a_setting_that_shapes_a_resolution_is_refused() {
        // A plan is a resolution that already happened, so an install list or
        // a preference beside one describes a resolution that will not happen.
        // Letting the plan win in silence would drop what the caller asked for.
        let plan = Plan::parse_document(
            "Format: ferroday-cage-gentoo-plan 2\nArchitecture: amd64\nBinhost: x86-64\n",
        )
        .expect("a fixture plan");

        let err = Gentoo::builder(ARCH)
            .install(["dev-vcs/git"])
            .plan(plan.clone())
            .build()
            .expect_err("an install list beside a plan is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("install()"), "{err}");

        let err = Gentoo::builder(ARCH)
            .prefer_use(["keyring"])
            .plan(plan.clone())
            .build()
            .expect_err("a preference beside a plan is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("prefer_use()"), "{err}");

        // An empty list shapes nothing, so it contradicts nothing.
        Gentoo::builder(ARCH)
            .install(Vec::<String>::new())
            .prefer_use(Vec::<String>::new())
            .plan(plan)
            .build()
            .expect("empty settings beside a plan build");
    }

    #[test]
    fn a_plan_edited_into_one_its_reader_refuses_is_refused_before_anything_is_fetched() {
        // A plan's fields are the caller's to change after it is read, so the
        // build holds it to the reader's checks again. This binhost would put
        // the archive's tree outside the architecture's directory.
        let mut plan = Plan::parse_document(
            "Format: ferroday-cage-gentoo-plan 2\nArchitecture: amd64\nBinhost: x86-64\n",
        )
        .expect("a fixture plan");
        plan.binhost = "../x86-64".to_string();
        let err = Gentoo::builder(ARCH)
            .plan(plan)
            .build()
            .expect_err("an edited plan is refused");
        assert!(matches!(err, GentooError::Config { .. }), "{err:?}");
        assert!(err.to_string().contains("../x86-64"), "{err}");
    }
}
