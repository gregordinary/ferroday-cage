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
    for spec in &options.debian_repositories {
        // As `--debian-keyring`'s is, a keyring this machine cannot supply is a
        // failure, where a repository spelled wrong is a usage error. A spec
        // trusted unsigned beside a keyring is the second, and is refused
        // before the keyring is read.
        if let Some(keyring) = spec.keyring.as_deref().filter(|_| !spec.trust_unsigned) {
            readable_keyring(keyring)?;
        }
        builder = builder.repository(spec.build().map_err(|error| {
            usage_error(format_args!(
                "--debian-repository: {}",
                ErrorChain::new(&error)
            ))
        })?);
    }

    builder.build().map_err(fail)
}

/// Refuses a `--debian-repository`'s `keyring` that does not read as one.
///
/// The library reads a repository's keyring as it builds the repository, so one
/// is built around this alone: its suite and its mirror are coordinates the
/// keyring knows nothing about, and nothing is fetched.
fn readable_keyring(keyring: &std::path::Path) -> Result<(), ExitCode> {
    ferroday_cage::provision::debian::Repository::builder("suite")
        .mirror("file:///")
        .keyring(keyring)
        .build()
        .map(drop)
        .map_err(|error| fail(Fault::doing("provision", "--debian-repository", &error)))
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
    let plan = match &options.alpine_plan {
        Some(path) => Some(plan_from(path, Plan::parse_document)?),
        None => None,
    };
    let pin = match &options.alpine_pin {
        Some(path) => Some(plan_from(path, Plan::parse_document)?),
        None => None,
    };
    // The architecture the key sets are chosen by, which is the one the builder
    // settles on: the one named, or the one a plan or a pin states, or the
    // host's. The builder is told only of one that was named, so it settles the
    // rest, and refuses a plan for another than the one named.
    let architecture = options
        .alpine_arch
        .clone()
        .or_else(|| {
            let stated = plan.as_ref().or(pin.as_ref());
            stated.map(|plan| plan.architecture.clone())
        })
        .unwrap_or_else(ferroday_cage::provision::alpine::host_architecture);

    let mut builder = Alpine::builder(release).extract_only(options.alpine_extract_only);
    if let Some(named) = &options.alpine_arch {
        builder = builder.architecture(named);
    }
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
    if let Some(plan) = plan {
        builder = builder.plan(plan);
    }
    if let Some(pin) = pin {
        builder = builder.pin(pin);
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

#[cfg(test)]
mod tests {
    use ferroday_cage::provision::alpine::host_architecture;

    use super::*;
    use crate::args::fixture::run_options;
    use crate::exit::{FAILED, USAGE};

    #[test]
    fn a_keyring_that_does_not_read_is_a_failure_and_a_repository_spelled_wrong_is_usage() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-repository-keyring");
        let text = dir.join("not-a-keyring");
        std::fs::write(&text, "not a keyring").expect("the file is written");
        let code = |spec: &str| {
            let args = [
                "--rootfs",
                "/roots/debian",
                "--provision-debian",
                "trixie",
                "--debian-repository",
                spec,
            ];
            debian_provisioner("trixie", &run_options(&args)).err()
        };
        let keyring = |path: &str, rest: &str| code(&format!("suite=a keyring={path} {rest}"));
        let (failed, usage) = (Some(ExitCode::from(FAILED)), Some(ExitCode::from(USAGE)));
        for path in ["/nonexistent", text.to_str().expect("a UTF-8 scratch path")] {
            assert_eq!(keyring(path, "mirror=http://a.invalid"), failed, "{path}");
        }
        // Neither reaches a keyring: the two trusts contradict each other, and
        // a signed repository names none.
        assert_eq!(
            keyring("/nonexistent", "mirror=file:///srv trust-unsigned"),
            usage
        );
        assert_eq!(code("suite=a mirror=http://a.invalid"), usage);
        assert_eq!(code("suite=a mirror=file:///srv trust-unsigned"), None);
    }

    /// Alpine's name for an architecture this host is not.
    fn foreign() -> &'static str {
        match host_architecture().as_str() {
            "aarch64" => "x86_64",
            _ => "aarch64",
        }
    }

    #[test]
    fn an_alpine_plan_for_another_architecture_needs_no_flag_to_repeat_it() {
        let dir = ferroday_cage_testkit::scratch::scratch_dir("fcage-alpine-foreign-plan");
        let document = dir.join("plan");
        std::fs::write(
            &document,
            format!(
                "Format: ferroday-cage-alpine-plan 2\nKind: whole-root\nRelease: v3.23\n\
                 Architecture: {}\n",
                foreign()
            ),
        )
        .expect("the plan is written");
        let document = document.to_str().expect("a UTF-8 scratch path");
        let built = |further: &[&str]| {
            let mut args = vec!["--rootfs", "/roots/alpine", "--provision-alpine", "v3.23"];
            args.extend(further);
            alpine_provisioner("v3.23", &run_options(&args)).is_ok()
        };
        for flag in ["--alpine-plan", "--alpine-pin"] {
            assert!(built(&[flag, document]), "{flag}");
            // The key sets are chosen for the plan's architecture too, and one
            // named beside it is held to it.
            assert!(
                built(&[flag, document, "--alpine-keys", "alpine"]),
                "{flag} with a key set"
            );
            assert!(
                built(&[flag, document, "--alpine-arch", foreign()]),
                "{flag} with its own architecture"
            );
            assert!(
                !built(&[flag, document, "--alpine-arch", &host_architecture()]),
                "{flag} with another architecture"
            );
        }
    }
}
