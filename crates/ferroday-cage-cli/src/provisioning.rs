//! A root file system provisioned from the command line: the provisioner
//! the flags select, built for Debian, Alpine or Gentoo, the plan it resolves
//! or is given, and the progress it reports on standard error or an event
//! stream, which ends the run when the reader has gone.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use ferroday_cage::provision::alpine::{Alpine, KeySet as AlpineKeySet};
use ferroday_cage::provision::debian::Debian;
use ferroday_cage::provision::gentoo::Gentoo;
use ferroday_cage::provision::{Interrupt, Provision, ProvisionError, Provisioned, Tarball};
use ferroday_cage::{ErrorChain, ExitStatus};

use crate::args::{AlpineKeys, Options};
use crate::events::Event;
use crate::exit::{fail, usage_error};
use crate::output;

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
) -> Result<AlpineKeySet, String> {
    let directory = match keys {
        AlpineKeys::Alpine => {
            return AlpineKeySet::alpine(architecture)
                .map_err(|err| format!("{flag}: {}", ErrorChain::new(&err)));
        }
        AlpineKeys::PostmarketOs => return Ok(AlpineKeySet::postmarketos()),
        AlpineKeys::Dir(directory) => directory,
    };

    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .map_err(|err| {
            format!(
                "{flag}: reading {}: {}",
                directory.display(),
                ErrorChain::new(&err)
            )
        })?
        .map(|entry| {
            entry.map(|entry| entry.path()).map_err(|err| {
                format!(
                    "{flag}: reading {}: {}",
                    directory.display(),
                    ErrorChain::new(&err)
                )
            })
        })
        .collect::<Result<_, _>>()?;
    entries.sort();

    let mut set = AlpineKeySet::new();
    for path in entries {
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            return Err(format!(
                "{flag}: {} is not a usable key name; a signature names its key by exactly the \
                 file name the repository publishes it under",
                path.display(),
            ));
        };
        let pem = std::fs::read_to_string(&path).map_err(|err| {
            format!(
                "{flag}: reading {}: {}",
                path.display(),
                ErrorChain::new(&err)
            )
        })?;
        set.insert(name, &pem)
            .map_err(|err| format!("{flag}: {}", ErrorChain::new(&err)))?;
    }
    if set.is_empty() {
        return Err(format!(
            "{flag}: {} holds no keys, so nothing the repository serves could be verified",
            directory.display(),
        ));
    }
    Ok(set)
}

/// Reads the plan document a `--*-plan` or `--*-pin` flag names and parses it
/// with `parse`.
///
/// The parse is each userland's own -- three formats, three `Plan` types, three
/// `parse_document` functions -- but reading the file and saying what stopped it
/// is one question, and its answer names the path the caller typed rather than
/// the layer that could not read it. Both failures are environment failures, so
/// both are 125.
fn plan_from<P, E: std::error::Error + 'static>(
    path: &Path,
    parse: impl FnOnce(&str) -> Result<P, E>,
) -> Result<P, ExitCode> {
    let document = std::fs::read_to_string(path).map_err(|error| {
        fail(format_args!(
            "reading {}: {}",
            path.display(),
            ErrorChain::new(&error)
        ))
    })?;
    parse(&document).map_err(|error| {
        fail(format_args!(
            "{}: {}",
            path.display(),
            ErrorChain::new(&error)
        ))
    })
}

/// The provisioner a `--provision-*` flag configures.
///
/// Named by kind rather than held as a trait object, because a run reports an
/// archive layer's progress through an observer bound to that layer, which
/// only the layer's own type can bind.
pub(crate) enum Selected {
    Tarball(Tarball),
    Debian(Debian),
    Alpine(Alpine),
    Gentoo(Gentoo),
}

/// The provisioner a `--provision-*` flag configures, built, or `None` for a
/// run that provisions nothing.
///
/// Built before anything else a run does. A configuration the layer refuses, a
/// plan or pin document that does not read, and a key set this machine cannot
/// supply are each reported before a launch is composed, and before a
/// bootstrap spends minutes on a root that would then go unused.
pub(crate) fn provisioner(options: &Options) -> Result<Option<Selected>, ExitCode> {
    if let Some(tarball) = &options.provision_tar {
        return Ok(Some(Selected::Tarball(Tarball::new(tarball))));
    }
    if let Some(suite) = &options.provision_debian {
        return Ok(Some(Selected::Debian(debian_provisioner(suite, options)?)));
    }
    if let Some(release) = &options.provision_alpine {
        return Ok(Some(Selected::Alpine(alpine_provisioner(
            release, options,
        )?)));
    }
    if let Some(architecture) = &options.provision_gentoo {
        return Ok(Some(Selected::Gentoo(gentoo_provisioner(
            architecture,
            options,
        )?)));
    }
    Ok(None)
}

/// Publishes a root filesystem at `rootfs` through `provisioner`, reporting its
/// progress on standard error, or on the run's event stream.
///
/// An existing directory is reused as it stands. A reader of the progress that
/// goes away stops the run at the provisioner's next clean point, which leaves
/// no destination behind, and the run exits 141. So does a run that finished
/// before it reached such a point, since the reader left before the run did.
///
/// A `SIGINT` stops the run the same way, through an [`Interrupt`] held for
/// the run alone, and `fcage` then ends by the signal, as an interrupted
/// process does, with nothing of the run left behind. One that arrives after
/// the run's last clean point leaves the root it published, and `fcage` ends
/// by it all the same rather than launch. The launch that may follow an
/// uninterrupted run keeps `SIGINT` as it was. Where the hold cannot be taken, the run
/// goes ahead without it, and a `SIGINT` ends `fcage` as it did before.
pub(crate) fn provision(
    rootfs: &Path,
    provisioner: &mut Selected,
) -> Result<Provisioned, ExitCode> {
    let mut progress = Progress::new(std::io::stderr());
    progress.events = output::events();
    progress.interrupt = Interrupt::hold().ok();
    // A layer reports to the observer bound to it, which stops the run too. A
    // tarball reports nothing `fcage` prints, so its run's observer only stops
    // it.
    let publication = Provision::new(rootfs);
    let published = match provisioner {
        Selected::Tarball(tarball) => publication.observe(&mut progress).run(tarball),
        Selected::Debian(debian) => publication.run(&mut debian.observe(&mut progress)),
        Selected::Alpine(alpine) => publication.run(&mut alpine.observe(&mut progress)),
        Selected::Gentoo(gentoo) => publication.run(&mut gentoo.observe(&mut progress)),
    };
    let interrupted = progress
        .interrupt
        .take()
        .is_some_and(|interrupt| interrupt.requested());
    match published {
        Ok(_) | Err(ProvisionError::Cancelled) if progress.gone => {
            Err(ExitCode::from(output::broken_pipe()))
        }
        // An interrupt that arrived after the run's last clean point leaves the
        // root published, and is still an interrupt.
        Ok(_) | Err(ProvisionError::Cancelled) if interrupted => Err(end_by_interrupt()),
        Ok(provisioned) => Ok(provisioned),
        Err(error) => Err(fail(error)),
    }
}

/// Ends `fcage` by `SIGINT`, once an interrupted run has stopped.
///
/// A process that cleans up on `SIGINT` raises it again rather than exiting
/// with a code of its own, so that its parent learns it was interrupted: a
/// shell running a script stops the script when a command it waited for died
/// of `SIGINT`, and goes on when the command merely exited 130. The hold has
/// ended by the time this runs, so the signal does what it would have done
/// without one. The shell's code for it is what is returned, should the raise
/// return.
fn end_by_interrupt() -> ExitCode {
    let interrupt = rustix::process::Signal::INT;
    let _ = rustix::process::kill_process(rustix::process::getpid(), interrupt);
    ExitCode::from(ExitStatus::signaled(interrupt.as_raw()).shell_code())
}

/// What a provisioning run reports as it goes: each userland's progress, and
/// the output of the commands its bootstrap runs in a cage. Also whether the
/// run should stop, which it should once nothing reads what it reports, or
/// once it is interrupted.
///
/// Generic over where the report goes so that a test can hand it a pipe whose
/// reader has gone; a run hands it standard error. A run with an event stream
/// writes there instead, each line and each output a `provision` event.
struct Progress<W> {
    out: W,
    /// The run's event stream, which takes the place of `out` where the run
    /// has one.
    events: Option<Arc<output::EventStream>>,
    /// Whether a write found the reader gone. Nothing more is written once it
    /// has, and the run is asked to stop.
    gone: bool,
    /// The hold on `SIGINT` a run takes, whose `SIGINT` asks the run to stop.
    interrupt: Option<Interrupt>,
}

impl<W: std::io::Write> Progress<W> {
    fn new(out: W) -> Progress<W> {
        Progress {
            out,
            events: None,
            gone: false,
            interrupt: None,
        }
    }

    /// Writes one line of progress.
    fn line(&mut self, line: std::fmt::Arguments<'_>) -> Result<(), output::ReaderGone> {
        match &self.events {
            Some(events) => events.write(&Event::progress(line.to_string())),
            None => output::say_to(&mut self.out, line),
        }
    }

    /// Writes what a command the run started wrote to `stream`, as it wrote
    /// it.
    fn output(
        &mut self,
        stream: ferroday_cage::provision::Stream,
        bytes: &[u8],
    ) -> Result<(), output::ReaderGone> {
        match &self.events {
            Some(events) => events.write(&Event::command_output(stream, bytes)),
            None => output::pass_to(&mut self.out, bytes),
        }
    }

    /// Reports one step through `write`, unless the reader has already gone.
    fn report(&mut self, write: impl FnOnce(&mut Self) -> Result<(), output::ReaderGone>) {
        if self.gone {
            return;
        }
        self.gone = write(self).is_err();
    }

    /// Whether the run should stop: once nothing reads what it reports, or
    /// once it is interrupted.
    fn stops(&self) -> bool {
        self.gone || self.interrupt.as_ref().is_some_and(Interrupt::requested)
    }

    /// Reports a Debian bootstrap's step.
    fn debian(
        &mut self,
        event: &ferroday_cage::provision::debian::DebianEvent<'_>,
    ) -> Result<(), output::ReaderGone> {
        use ferroday_cage::provision::debian::DebianEvent;
        match event {
            DebianEvent::Fetching { url, .. } => self.line(format_args!("fcage: fetching {url}")),
            DebianEvent::Index {
                packages, skipped, ..
            } => self.line(format_args!(
                "fcage: the indexes offer {packages} packages{}",
                match skipped {
                    0 => String::new(),
                    skipped => format!(", skipping {skipped} stanzas this layer cannot act on"),
                },
            )),
            DebianEvent::Resolving => self.line(format_args!("fcage: resolving the package set")),
            DebianEvent::Unsatisfiable {
                requirement,
                required_by,
                reason,
                ..
            } => self.line(format_args!(
                "fcage: {required_by} requires {requirement:?}, and {reason}"
            )),
            DebianEvent::Conflict {
                relation,
                stated_by,
                stated_in_base,
                against,
                against_in_base,
                ..
            } => self.line(format_args!(
                "fcage: {stated_by}{} states {relation:?}, and {}",
                if *stated_in_base {
                    ", which the base layer keeps,"
                } else {
                    ""
                },
                if *against_in_base {
                    format!("the base layer keeps {against}")
                } else {
                    format!("the resolution selects {against} too")
                },
            )),
            DebianEvent::Downloading {
                package,
                index,
                total,
                ..
            } => self.line(format_args!(
                "fcage: downloading {package} ({index}/{total})"
            )),
            DebianEvent::Extracting { package, .. } => {
                self.line(format_args!("fcage: extracting {package}"))
            }
            // dpkg's own output passes straight through.
            DebianEvent::CommandOutput { stream, bytes, .. } => self.output(*stream, bytes),
            _ => Ok(()),
        }
    }

    /// Reports an Alpine bootstrap's step, in the same shape as a Debian one's,
    /// which is the point of
    /// [`AlpineEvent`](ferroday_cage::provision::alpine::AlpineEvent) carrying
    /// the same progress.
    fn alpine(
        &mut self,
        event: &ferroday_cage::provision::alpine::AlpineEvent<'_>,
    ) -> Result<(), output::ReaderGone> {
        use ferroday_cage::provision::alpine::AlpineEvent;
        match event {
            AlpineEvent::Fetching { url, .. } => self.line(format_args!("fcage: fetching {url}")),
            // Said only where the release's own `apk` may resolve otherwise.
            AlpineEvent::Rules {
                apk_tools,
                measured_against,
                measured: false,
                ..
            } => self.line(format_args!(
                "fcage: {}, and the package set follows apk-tools {measured_against}'s rules",
                match apk_tools {
                    Some(version) => format!("the repositories offer apk-tools {version}"),
                    None => "no repository offers apk-tools".to_string(),
                },
            )),
            AlpineEvent::Resolving => self.line(format_args!("fcage: resolving the package set")),
            AlpineEvent::Downloading {
                package,
                index,
                total,
                ..
            } => self.line(format_args!(
                "fcage: downloading {package} ({index}/{total})"
            )),
            AlpineEvent::Extracting { package, .. } => {
                self.line(format_args!("fcage: extracting {package}"))
            }
            AlpineEvent::Script {
                package, script, ..
            } => self.line(format_args!("fcage: {package}: {script}")),
            // An install script's own output passes straight through.
            AlpineEvent::CommandOutput { stream, bytes, .. } => self.output(*stream, bytes),
            _ => Ok(()),
        }
    }
}

impl<W: std::io::Write> Progress<W> {
    /// Reports a Gentoo bootstrap's step, as the other layers do.
    fn gentoo(
        &mut self,
        event: &ferroday_cage::provision::gentoo::GentooEvent<'_>,
    ) -> Result<(), output::ReaderGone> {
        use ferroday_cage::provision::gentoo::GentooEvent;
        match event {
            GentooEvent::Fetching { url, .. } => self.line(format_args!("fcage: fetching {url}")),
            GentooEvent::Resolved { stage3, .. } => self.line(format_args!(
                "fcage: resolved {} to build {} ({} bytes), vouched for by {}",
                stage3.variant(),
                stage3.build_id(),
                stage3.size(),
                stage3.certificate(),
            )),
            GentooEvent::Verifying { path, .. } => {
                self.line(format_args!("fcage: verifying {}", path.display()))
            }
            GentooEvent::Extracting { path, .. } => {
                self.line(format_args!("fcage: extracting {}", path.display()))
            }
            GentooEvent::Index {
                builds,
                skipped,
                generated,
                ..
            } => self.line(format_args!(
                "fcage: the binhost index names {builds} builds{}{}",
                match skipped {
                    0 => String::new(),
                    skipped => format!(", {skipped} of which this layer cannot act on"),
                },
                generated.map_or_else(String::new, |at| format!(", generated at {at}")),
            )),
            GentooEvent::Database {
                packages, skipped, ..
            } => self.line(format_args!(
                "fcage: the root's package database describes {packages} packages{}",
                match skipped {
                    0 => String::new(),
                    skipped => format!(", skipping {skipped} entries that name no package"),
                },
            )),
            GentooEvent::Planned {
                packages, bytes, ..
            } => self.line(format_args!(
                "fcage: installing {packages} packages ({bytes} bytes)"
            )),
            GentooEvent::Merging {
                package, version, ..
            } => self.line(format_args!("fcage: merging {package}-{version}")),
            GentooEvent::PhasesNotRun {
                package,
                version,
                phases,
                ..
            } => self.line(format_args!(
                "fcage: {package}-{version} defines pkg_{} which this install does not run",
                phases.join(", pkg_"),
            )),
            GentooEvent::Replaced {
                package,
                version,
                paths,
                ..
            } => self.line(format_args!(
                "fcage: {package}-{version} replaced {} the root already held: {}",
                match paths.len() {
                    1 => "a path".to_string(),
                    count => format!("{count} paths"),
                },
                paths.join(", "),
            )),
            GentooEvent::DependencyCycle { packages, .. } => self.line(format_args!(
                "fcage: a runtime dependency cycle among {} was broken to order the merge",
                packages.join(", "),
            )),
            // Reported before the run fails, so a caller fixing an install list
            // sees every atom the binhost cannot answer rather than the first.
            GentooEvent::Unsatisfiable {
                atom,
                wanted_by,
                reason,
                ..
            } => self.line(format_args!(
                "fcage: {wanted_by} requires {atom}, and no build {reason}"
            )),
            GentooEvent::Conflict {
                atom,
                stated_by,
                blocks,
                installed,
                ..
            } => self.line(format_args!(
                "fcage: {stated_by} blocks {blocks} with {atom}, which {}",
                if *installed {
                    "the root already has"
                } else {
                    "this same resolution would install"
                },
            )),
            GentooEvent::Occupied {
                package,
                slot,
                held,
                second,
                installed,
                atom,
                wanted_by,
                ..
            } => self.line(format_args!(
                "fcage: {wanted_by} requires {atom}, and {second} would occupy slot {slot:?} of \
                 {package}, which {held} already takes {}",
                if *installed {
                    "in the root"
                } else {
                    "in this same resolution"
                },
            )),
            _ => Ok(()),
        }
    }
}

/// A tarball's run: its entries and reads go unreported, and the run stops as
/// a layer's does.
impl<W: std::io::Write> ferroday_cage::provision::ProvisionObserver for Progress<W> {
    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::debian::DebianObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::debian::DebianEvent<'_>) {
        self.report(|progress| progress.debian(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::alpine::AlpineObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::alpine::AlpineEvent<'_>) {
        self.report(|progress| progress.alpine(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::gentoo::GentooObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::gentoo::GentooEvent<'_>) {
        self.report(|progress| progress.gentoo(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

/// The Debian bootstrap the `--debian-*` flags configure, built.
fn debian_provisioner(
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
fn alpine_provisioner(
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
fn gentoo_provisioner(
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
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_provisioning_run_whose_progress_reader_has_gone_stops() {
        use ferroday_cage::provision::debian::{DebianEvent, DebianObserver as _};

        // The reader goes first, so the first line of progress finds the pipe
        // closed, as a `2>&1 | head` does once `head` has its lines. A process
        // another test starts meanwhile holds a copy of the read end until it
        // execs, which the wait outlasts.
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        assert!(
            ferroday_cage_testkit::fd::readerless_by(&writer, deadline),
            "the reader has gone",
        );
        let mut progress = Progress::new(writer);
        assert!(!progress.cancelled(), "nothing has been written yet");
        progress.progress(DebianEvent::Resolving);
        assert!(
            progress.cancelled(),
            "a run whose progress nobody reads goes on to the end",
        );

        // A reader still there sees the progress, and the run goes on.
        let (mut reader, writer) = std::io::pipe().expect("a pipe");
        let mut progress = Progress::new(writer);
        progress.progress(DebianEvent::Resolving);
        assert!(!progress.cancelled());
        drop(progress);
        let mut seen = String::new();
        std::io::Read::read_to_string(&mut reader, &mut seen).expect("the line arrives");
        assert_eq!(seen, "fcage: resolving the package set\n");
    }

    #[test]
    fn a_provisioning_run_with_an_event_stream_writes_its_progress_there() {
        use ferroday_cage::provision::Stream;
        use ferroday_cage::provision::debian::{DebianEvent, DebianObserver as _};

        let kept = output::tests::Kept::default();
        // Standard error's stand-in, which must stay empty.
        let (mut reader, writer) = std::io::pipe().expect("a pipe");
        let mut progress = Progress::new(writer);
        progress.events = Some(Arc::new(output::EventStream::new(kept.clone())));
        progress.progress(DebianEvent::Resolving);
        progress
            .output(Stream::Stderr, b"dpkg: \xff not text\n")
            .expect("the stream takes it");
        drop(progress);
        let mut said = String::new();
        std::io::Read::read_to_string(&mut reader, &mut said).expect("the pipe closes");
        assert_eq!(said, "", "nothing goes to standard error");

        let lines: Vec<serde_json::Value> = kept
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON"))
            .collect();
        assert_eq!(
            lines,
            [
                serde_json::json!({
                    "event": "provision",
                    "report": "progress",
                    "text": "fcage: resolving the package set",
                }),
                serde_json::json!({
                    "event": "provision",
                    "report": "output",
                    "stream": "stderr",
                    "output": {"base64": "ZHBrZzog/yBub3QgdGV4dAo="},
                }),
            ]
        );
    }
}
