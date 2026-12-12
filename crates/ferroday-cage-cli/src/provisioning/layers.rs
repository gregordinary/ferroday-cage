//! The provisioner each userland's flags build: Debian's, Alpine's with the
//! key set its flags name, and Gentoo's with the archive it reads, which the
//! Gentoo listings read as well.

use std::path::PathBuf;
use std::process::ExitCode;

use ferroday_cage::ErrorChain;
use ferroday_cage::provision::alpine::KeySet as AlpineKeySet;

use super::plan_from;
use crate::args::{AlpineKeys, Options};
use crate::events::Fault;
use crate::exit::{fail, usage_error};

/// Builds the key set `keys` names, for a bootstrap targeting `architecture`.
///
/// A directory is read as `/etc/apk/keys` is: every regular file in it is a PEM
/// public key held under its own file name, which is the name a signature spells
/// its key by. The directory is read in name order so that two runs over one
/// directory report the same first failure.
fn alpine_key_set(
    flag: &str,
    keys: &AlpineKeys,
    architecture: &str,
) -> Result<AlpineKeySet, Fault> {
    let directory = match keys {
        AlpineKeys::Alpine => {
            return AlpineKeySet::alpine(architecture)
                .map_err(|err| Fault::doing("fcage", flag, &err));
        }
        AlpineKeys::PostmarketOs => return Ok(AlpineKeySet::postmarketos()),
        AlpineKeys::Dir(directory) => directory,
    };

    // A read that fails names the errno beneath it, as the library's do.
    let reading = |path: &std::path::Path, err: &std::io::Error| {
        Fault::doing(
            "fcage",
            format_args!("{flag}: reading {}", path.display()),
            err,
        )
    };
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .map_err(|err| reading(directory, &err))?
        .map(|entry| {
            entry
                .map(|entry| entry.path())
                .map_err(|err| reading(directory, &err))
        })
        .collect::<Result<_, _>>()?;
    entries.sort();

    let mut set = AlpineKeySet::new();
    for path in entries {
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return Err(Fault::plain(
                "fcage",
                format!(
                    "{flag}: {} is not a usable key name; a signature names its key by exactly \
                     the file name the repository publishes it under",
                    path.display(),
                ),
            ));
        };
        let pem = crate::input::read_document(&path).map_err(|err| reading(&path, &err))?;
        set.insert(name, &pem)
            .map_err(|err| Fault::doing("fcage", flag, &err))?;
    }
    if set.is_empty() {
        return Err(Fault::plain(
            "fcage",
            format!(
                "{flag}: {} holds no keys, so nothing the repository serves could be verified",
                directory.display(),
            ),
        ));
    }
    Ok(set)
}

/// The Debian bootstrap the `--debian-*` flags configure, built.
pub(super) fn debian_provisioner(
    suite: &str,
    options: &Options,
) -> Result<ferroday_cage::provision::debian::Debian, ExitCode> {
    use ferroday_cage::provision::debian::{Debian, Plan};

    let mut builder = Debian::builder(suite).extract_only(options.debian_extract_only);
    if let Some(arch) = &options.debian_arch {
        builder = builder.architecture(arch.as_str());
    }
    if let Some(mirror) = &options.debian_mirror {
        builder = builder.mirror(mirror.as_str());
    }
    if !options.debian_components.is_empty() {
        builder = builder.components(options.debian_components.clone());
    }
    if !options.debian_include.is_empty() {
        builder = builder.include(options.debian_include.clone());
    }
    if !options.debian_exclude.is_empty() {
        builder = builder.exclude(options.debian_exclude.clone());
    }
    if let Some(path) = &options.debian_plan {
        builder = builder.plan(plan_from(path, Plan::parse_document)?);
    }
    if let Some(path) = &options.debian_pin {
        builder = builder.pin(plan_from(path, Plan::parse_document)?);
    }
    if let Some(cache) = &options.debian_cache {
        builder = builder.cache_dir(cache);
    }
    if let Some(keyring) = &options.debian_keyring {
        builder = builder.keyring(keyring);
    }
    for fallback in &options.debian_mirror_fallback {
        builder = builder.mirror_fallback(fallback.as_str());
    }
    for snapshot in &options.debian_snapshot_fallback {
        builder = builder.snapshot_fallback(snapshot.as_str());
    }
    if let Some(priority) = options.debian_base_priority {
        builder = builder.base_priority(priority);
    }
    if options.debian_trust_unsigned {
        builder = builder.trust_unsigned(true);
    }
    if options.debian_allow_stale_release {
        builder = builder.allow_stale_release(true);
    }
    if let Some(overlay) = &options.debian_pre_configure_overlay {
        builder = builder.pre_configure_overlay(overlay);
    }
    if let Some(epoch) = options.debian_source_date_epoch {
        builder = builder.source_date_epoch(epoch);
    }
    if let Some(map) = &options.debian_identity_map {
        builder = builder.identity_map(map.clone());
    }
    for repository in &options.debian_repositories {
        builder = builder.repository(repository.clone());
    }

    builder.build().map_err(fail)
}

/// The Alpine bootstrap the `--alpine-*` flags configure, built.
///
/// Mirrors [`debian_provisioner`] flag for flag where the two layers agree.
/// Where they do not, the difference is the archive's: apk publishes no
/// priority band, so there is no base-set floor and the install set is exactly
/// what `--alpine-include` names closed over its dependencies; and it has no
/// unsigned mode and no freshness window, so there is nothing for a
/// `--debian-*` counterpart of `trust-unsigned` or `allow-stale-release` to
/// relax.
pub(super) fn alpine_provisioner(
    release: &str,
    options: &Options,
) -> Result<ferroday_cage::provision::alpine::Alpine, ExitCode> {
    use ferroday_cage::provision::alpine::{Alpine, Plan, Repository};

    let usage = |message: String| usage_error(format_args!("{message}"));
    // The architecture the key sets are chosen by: the one named, or the host's,
    // which is what the builder would default to.
    let architecture = options
        .alpine_arch
        .clone()
        .unwrap_or_else(ferroday_cage::provision::alpine::host_architecture);

    let mut builder = Alpine::builder(release)
        .architecture(&architecture)
        .extract_only(options.alpine_extract_only);
    if let Some(mirror) = &options.alpine_mirror {
        builder = builder.mirror(mirror);
    }
    for fallback in &options.alpine_mirror_fallback {
        builder = builder.mirror_fallback(fallback);
    }
    if !options.alpine_components.is_empty() {
        builder = builder.components(options.alpine_components.clone());
    }
    if !options.alpine_include.is_empty() {
        builder = builder.include(options.alpine_include.clone());
    }
    if !options.alpine_exclude.is_empty() {
        builder = builder.exclude(options.alpine_exclude.clone());
    }
    if let Some(path) = &options.alpine_plan {
        builder = builder.plan(plan_from(path, Plan::parse_document)?);
    }
    if let Some(path) = &options.alpine_pin {
        builder = builder.pin(plan_from(path, Plan::parse_document)?);
    }
    if let Some(cache) = &options.alpine_cache {
        builder = builder.cache_dir(cache);
    }
    // Reading a key set is not spelling: the selector was checked when the
    // command line was parsed, so what is left is whether this machine can
    // supply the keys — an unreadable directory, a file that is not a PEM key,
    // a bundle holding none for the architecture. Those fail, as the library
    // reports the same failures when it resolves the keys itself, where a
    // repository spelled wrong is a usage error. A script telling "fix my
    // command line" from "fix my machine" reads the two codes.
    if let Some(keys) = &options.alpine_keys {
        builder = builder.keys(alpine_key_set("--alpine-keys", keys, &architecture).map_err(fail)?);
    }
    if let Some(overlay) = &options.alpine_pre_configure_overlay {
        builder = builder.pre_configure_overlay(overlay);
    }
    if let Some(map) = &options.alpine_identity_map {
        builder = builder.identity_map(map.clone());
    }
    if let Some(epoch) = options.alpine_source_date_epoch {
        builder = builder.source_date_epoch(epoch);
    }
    for spec in &options.alpine_repositories {
        let mut repository = Repository::builder(&spec.release)
            .keys(alpine_key_set("--alpine-repository", &spec.keys, &architecture).map_err(fail)?);
        if let Some(primary) = &spec.mirror {
            repository = repository.mirror(primary);
        }
        for fallback in &spec.fallbacks {
            repository = repository.mirror_fallback(fallback);
        }
        if !spec.components.is_empty() {
            repository = repository.components(spec.components.clone());
        }
        builder =
            builder.repository(repository.build().map_err(|error| {
                usage(format!("--alpine-repository: {}", ErrorChain::new(&error)))
            })?);
    }

    builder.build().map_err(fail)
}

/// The Gentoo bootstrap the `--gentoo-*` flags configure, built.
///
/// A run is two waves where the other two layers have one of a different shape:
/// the stage3 is extracted, and then the binary packages `--gentoo-install`
/// names are resolved against the root that produced and merged into it. A
/// command line that names no package does exactly the first: a stage3
/// bootstrap and nothing more.
pub(super) fn gentoo_provisioner(
    architecture: &str,
    options: &Options,
) -> Result<ferroday_cage::provision::gentoo::Gentoo, ExitCode> {
    use ferroday_cage::provision::gentoo::Plan;

    let mut builder = gentoo_archive(
        architecture,
        options.gentoo_mirror.as_deref(),
        &options.gentoo_mirror_fallback,
        options.gentoo_max_pointer_age,
    );
    if let Some(variant) = &options.gentoo_variant {
        builder = builder.variant(variant);
    }
    if let Some(binhost) = &options.gentoo_binhost {
        builder = builder.binhost(binhost);
    }
    if !options.gentoo_install.is_empty() {
        builder = builder.install(&options.gentoo_install);
    }
    if !options.gentoo_prefer_use.is_empty() {
        builder = builder.prefer_use(&options.gentoo_prefer_use);
    }
    if let Some(path) = &options.gentoo_plan {
        builder = builder.plan(plan_from(path, Plan::parse_document)?);
    }
    if let Some(build_id) = &options.gentoo_build_id {
        builder = builder.build_id(build_id);
    }
    if let Some(cache) = &options.gentoo_cache {
        builder = builder.cache_dir(cache);
    }

    builder.build().map_err(fail)
}

/// A Gentoo layer for `architecture`, reading the archive the flags name: the
/// primary `mirror` where one was given, the `fallbacks` behind it in order,
/// and the pointer age a listing or a bootstrap accepts.
///
/// A provisioning run and both listings start here, so a command line that
/// lists what an archive offers and one that installs from it read the same
/// archive, configured the same way.
pub(crate) fn gentoo_archive(
    architecture: &str,
    mirror: Option<&str>,
    fallbacks: &[String],
    max_pointer_age: Option<Option<u64>>,
) -> ferroday_cage::provision::gentoo::GentooBuilder {
    let mut builder = ferroday_cage::provision::gentoo::Gentoo::builder(architecture);
    if let Some(mirror) = mirror {
        builder = builder.mirror(mirror);
    }
    for fallback in fallbacks {
        builder = builder.mirror_fallback(fallback);
    }
    if let Some(age) = max_pointer_age {
        builder = builder.max_pointer_age(age.map(days));
    }
    builder
}

/// A count of days as a duration.
fn days(count: u64) -> std::time::Duration {
    std::time::Duration::from_secs(count.saturating_mul(24 * 60 * 60))
}
