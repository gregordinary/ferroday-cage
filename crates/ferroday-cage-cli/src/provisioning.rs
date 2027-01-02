//! A root file system provisioned from the command line: the provisioner
//! the flags select, built for Debian, Alpine or Gentoo, the plan it resolves
//! or is given, and the progress it reports on standard error or an event
//! stream, which ends the run when the reader has gone.

mod layers;
mod progress;

pub(crate) use layers::gentoo_archive;

use std::path::Path;
use std::process::ExitCode;

use ferroday_cage::ExitStatus;
use ferroday_cage::provision::alpine::Alpine;
use ferroday_cage::provision::debian::Debian;
use ferroday_cage::provision::gentoo::Gentoo;
use ferroday_cage::provision::{Interrupt, Provision, ProvisionError, Provisioned, Tarball};

use crate::args::Options;
use crate::events::Fault;
use crate::exit::{Diagnostic, fail};
use crate::output;
use layers::{alpine_provisioner, debian_provisioner, gentoo_provisioner};
use progress::Progress;

/// Reads the plan document a `--*-plan` or `--*-pin` flag names, where one was
/// given, and parses it with `parse`.
///
/// The parse is each userland's own -- three formats, three `Plan` types, three
/// `parse_document` functions -- but reading the file and saying what stopped it
/// is one question, and its answer names the path the caller typed rather than
/// the layer that could not read it. Both failures are environment failures, so
/// both are 125.
fn plan_from<P, E: std::error::Error + 'static>(
    path: Option<&Path>,
    parse: impl FnOnce(&str) -> Result<P, E>,
) -> Result<Option<P>, ExitCode> {
    let Some(path) = path else {
        return Ok(None);
    };
    match parse(&plan_document(path)?) {
        Ok(plan) => Ok(Some(plan)),
        Err(error) => Err(unusable_plan(format_args!("{}", path.display()), &error)),
    }
}

/// The text of the plan document at `path`.
fn plan_document(path: &Path) -> Result<String, ExitCode> {
    crate::input::read_document(path)
        .map_err(|error| unusable_plan(format_args!("reading {}", path.display()), &error))
}

/// Reports that a plan document could not be used, for `error`, met while
/// `doing` what it says.
fn unusable_plan(
    doing: std::fmt::Arguments<'_>,
    error: &(dyn std::error::Error + 'static),
) -> ExitCode {
    fail(Diagnostic(Fault::doing("fcage", doing, error)))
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
        let mut tarball = Tarball::new(tarball);
        if let Some(answer) = options.tar_list_disagreement {
            tarball = tarball.list_disagreement(answer);
        }
        return Ok(Some(Selected::Tarball(tarball)));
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

/// Resolves the packages `provisioner` would install and prints them as a plan
/// document, in place of the provisioning run: `--print-plan`.
///
/// Gentoo's are resolved against the root at `rootfs`, which has its stage3
/// already. The other two layers resolve a whole root, and read no tree.
///
/// Nothing is published and nothing is staged, so a `SIGINT` ends `fcage` as
/// it ends any process. A reader of the progress that goes away stops the
/// resolution, which exits 141, as it stops a provisioning run.
pub(crate) fn print_plan(provisioner: &mut Selected, rootfs: Option<&Path>) -> ExitCode {
    /// The document `$resolved` holds, or the failure, as a diagnostic.
    macro_rules! document {
        ($resolved:expr) => {
            $resolved
                .and_then(|plan| plan.to_document())
                .map_err(Diagnostic::from)
        };
    }
    let mut progress = Progress::new(std::io::stderr());
    progress.events = output::events();
    let document = match provisioner {
        Selected::Debian(debian) => document!(debian.observe(&mut progress).resolve()),
        Selected::Alpine(alpine) => document!(alpine.observe(&mut progress).resolve()),
        Selected::Gentoo(gentoo) => {
            let root = rootfs.expect("checked at parse time");
            document!(gentoo.observe(&mut progress).resolve_packages(root))
        }
        Selected::Tarball(_) => unreachable!("refused at parse time"),
    };
    if progress.gone {
        return ExitCode::from(output::broken_pipe());
    }
    match document {
        Ok(document) => output::print_stdout("the plan", |out| out.write_all(document.as_bytes())),
        Err(diagnostic) => fail(diagnostic),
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
