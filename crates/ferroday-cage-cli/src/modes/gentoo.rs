//! The Gentoo listings: `--gentoo-variants`, the stage3 variants an
//! architecture publishes; `--gentoo-packages`, what a binhost publishes;
//! `--gentoo-installed`, what a root already has; and
//! `--gentoo-keyring-horizon`, what the vendored keyring's release
//! certificates can still be trusted to do, and until when.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use super::tree_value;
use crate::args::{
    Invocation, fetchable_mirror, help_or_version, into_string, mode_conflict, mode_value,
    parse_pointer_age,
};
use crate::exit::fail;
use crate::output;
use crate::provisioning::gentoo_archive;

/// Parses a `--gentoo-variants` command line, excluding the program name.
///
/// A listing reads the signed enumeration and prints it, so it takes the
/// architecture, where to read it from, and how old it may be. As with a removal
/// and an export, every other flag configures a launch that does not happen
/// here, and parsing the mode separately is what keeps that true of a flag added
/// to a launch later.
pub(crate) fn parse_gentoo_variants(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut architecture: Option<String> = None;
    // The primary and its backstops are separate settings here exactly as they
    // are on a provisioning command line: repeating the primary takes the last
    // value, and a backstop given alone backs the default archive rather than
    // replacing it.
    let mut mirror: Option<String> = None;
    let mut fallbacks: Vec<String> = Vec::new();
    let mut max_pointer_age: Option<Option<u64>> = None;
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--gentoo-variants", &arg, &mut args)? {
            architecture = Some(into_string("--gentoo-variants", value)?);
        } else if let Some(value) = mode_value("--gentoo-mirror", &arg, &mut args)? {
            let url = into_string("--gentoo-mirror", value)?;
            mirror = Some(fetchable_mirror("--gentoo-mirror", url)?);
        } else if let Some(value) = mode_value("--gentoo-mirror-fallback", &arg, &mut args)? {
            let url = into_string("--gentoo-mirror-fallback", value)?;
            fallbacks.push(fetchable_mirror("--gentoo-mirror-fallback", url)?);
        } else if let Some(value) = mode_value("--gentoo-max-pointer-age", &arg, &mut args)? {
            max_pointer_age = Some(parse_pointer_age(&into_string(
                "--gentoo-max-pointer-age",
                value,
            )?)?);
        } else {
            return Err(mode_conflict(
                &arg,
                "--gentoo-variants",
                &[
                    "--gentoo-variants",
                    "--gentoo-mirror",
                    "--gentoo-mirror-fallback",
                    "--gentoo-max-pointer-age",
                ],
            ));
        }
    }

    // As for a removal, the caller established that the flag is present, so
    // this is a guard rather than a live path.
    let architecture =
        architecture.ok_or_else(|| "--gentoo-variants requires a value".to_string())?;
    Ok(Invocation::GentooVariants {
        architecture,
        mirror,
        fallbacks,
        max_pointer_age,
    })
}

/// Parses a `--gentoo-keyring-horizon` command line, excluding the program name.
///
/// It reads the keyring the crate vendors and nothing else, so it takes no
/// settings at all: there is no mirror to name and no network to reach.
pub(crate) fn parse_gentoo_keyring(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    for arg in args {
        if arg != "--gentoo-keyring-horizon" {
            return Err(mode_conflict(
                &arg,
                "--gentoo-keyring-horizon",
                &["--gentoo-keyring-horizon"],
            ));
        }
    }
    Ok(Invocation::GentooKeyring)
}

/// Parses a `--gentoo-packages` command line, excluding the program name.
///
/// A listing reads the binhost index and prints it, so it takes the
/// architecture, the sub-architecture tree, and where to read them from. As
/// with the other listing modes, every other flag configures a launch that does
/// not happen here.
///
/// The tree has no default, so a listing without `--gentoo-binhost` is refused
/// here, as the usage error it is, rather than by the layer once it runs.
pub(crate) fn parse_gentoo_packages(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut architecture: Option<String> = None;
    let mut binhost: Option<String> = None;
    let mut mirror: Option<String> = None;
    let mut fallbacks: Vec<String> = Vec::new();
    let mut args = args.into_iter();

    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--gentoo-packages", &arg, &mut args)? {
            architecture = Some(into_string("--gentoo-packages", value)?);
        } else if let Some(value) = mode_value("--gentoo-binhost", &arg, &mut args)? {
            binhost = Some(into_string("--gentoo-binhost", value)?);
        } else if let Some(value) = mode_value("--gentoo-mirror", &arg, &mut args)? {
            let url = into_string("--gentoo-mirror", value)?;
            mirror = Some(fetchable_mirror("--gentoo-mirror", url)?);
        } else if let Some(value) = mode_value("--gentoo-mirror-fallback", &arg, &mut args)? {
            let url = into_string("--gentoo-mirror-fallback", value)?;
            fallbacks.push(fetchable_mirror("--gentoo-mirror-fallback", url)?);
        } else {
            return Err(mode_conflict(
                &arg,
                "--gentoo-packages",
                &[
                    "--gentoo-packages",
                    "--gentoo-binhost",
                    "--gentoo-mirror",
                    "--gentoo-mirror-fallback",
                ],
            ));
        }
    }
    let architecture =
        architecture.ok_or_else(|| "--gentoo-packages requires a value".to_string())?;
    let binhost = binhost.ok_or_else(|| {
        "--gentoo-packages requires --gentoo-binhost to name the sub-architecture tree to list; \
         nothing signed enumerates the trees, so there is no default"
            .to_string()
    })?;
    Ok(Invocation::GentooPackages {
        architecture,
        binhost,
        mirror,
        fallbacks,
    })
}

/// Parses a `--gentoo-installed` command line, excluding the program name.
///
/// It reads a root's own package database and reaches nothing else, so it takes
/// a path and no other flag.
pub(crate) fn parse_gentoo_installed(args: Vec<OsString>) -> Result<Invocation, String> {
    if let Some(answer) = help_or_version(&args) {
        return Ok(answer);
    }
    let mut root: Option<PathBuf> = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if let Some(value) = mode_value("--gentoo-installed", &arg, &mut args)? {
            root = Some(tree_value("--gentoo-installed", value)?);
        } else {
            return Err(mode_conflict(
                &arg,
                "--gentoo-installed",
                &["--gentoo-installed"],
            ));
        }
    }
    match root {
        Some(root) => Ok(Invocation::GentooInstalled { root }),
        None => Err("--gentoo-installed requires a value".to_string()),
    }
}

/// Prints the stage3 variants an architecture publishes, from the signed
/// enumeration.
pub(crate) fn gentoo_variants(
    architecture: &str,
    mirror: Option<&str>,
    fallbacks: &[String],
    max_pointer_age: Option<Option<u64>>,
) -> ExitCode {
    let builder = gentoo_archive(architecture, mirror, fallbacks, max_pointer_age);
    let mut gentoo = match builder.build() {
        Ok(gentoo) => gentoo,
        Err(error) => return fail(error),
    };
    let variants = match gentoo.variants() {
        Ok(variants) => variants,
        Err(error) => return fail(error),
    };
    // The build id belongs beside the variant rather than in a heading: a
    // sub-architecture is built on its own cadence, so one document routinely
    // points different variants at different builds.
    output::print_stdout("the variant listing", |out| {
        for variant in variants.names() {
            let build = variants.build_id(variant).unwrap_or("");
            let size = variants.size(variant).unwrap_or(0);
            writeln!(out, "{variant}\t{build}\t{size}")?;
        }
        Ok(())
    })
}

/// Prints what the binhost publishes: every package name and its versions.
pub(crate) fn gentoo_packages(
    architecture: &str,
    binhost: &str,
    mirror: Option<&str>,
    fallbacks: &[String],
) -> ExitCode {
    let builder = gentoo_archive(architecture, mirror, fallbacks, None).binhost(binhost);
    let mut gentoo = match builder.build() {
        Ok(gentoo) => gentoo,
        Err(error) => return fail(error),
    };
    let catalogue = match gentoo.packages() {
        Ok(catalogue) => catalogue,
        Err(error) => return fail(error),
    };
    // One line per package, its versions after it: a name is what a caller
    // writes in an atom, and the versions are what tells them whether the one
    // they meant is on offer.
    output::print_stdout("the package listing", |out| {
        for name in catalogue.names() {
            let versions: Vec<&str> = catalogue.versions(name).collect();
            writeln!(out, "{name}\t{}", versions.join(" "))?;
        }
        Ok(())
    })
}

/// Prints what the Gentoo root at `root` already has installed.
///
/// An empty listing is reported on stderr rather than left as silence. The
/// library answers "no packages" for a root whose `/var/db/pkg` is absent,
/// which is a true answer about a directory that is not there and also exactly
/// what a mistyped path or a root of some other distribution produces. The
/// listing itself stays on stdout and the exit stays 0, because nothing failed;
/// what the note adds is that the reader learns the answer was empty rather
/// than inferring it from a blank screen. Entries the database holds that name
/// no package are left out of the listing, and their count is reported on
/// stderr the same way.
pub(crate) fn gentoo_installed(root: &Path) -> ExitCode {
    let installed = match ferroday_cage::provision::gentoo::installed(root) {
        Ok(installed) => installed,
        Err(error) => return fail(error),
    };
    // Said before the listing, so a reader that has gone stops it there.
    if installed.skipped() > 0
        && output::say(format_args!(
            "fcage: {} entries of the package database at {} name no package, and are not \
             listed",
            installed.skipped(),
            root.display(),
        ))
        .is_err()
    {
        return ExitCode::from(output::broken_pipe());
    }
    // Where entries were left out, the database is there and holds entries, so
    // the note says that none of them names a package rather than that it is
    // empty or absent.
    let said = match (installed.is_empty(), installed.skipped()) {
        (false, _) => Ok(()),
        (true, 0) => output::say(format_args!(
            "fcage: no packages are installed at {}: its package database is empty or \
             absent, and an absent one is what a root that is not a Gentoo root looks like",
            root.display(),
        )),
        (true, _) => output::say(format_args!(
            "fcage: no packages are installed at {}: no entry of its package database names one",
            root.display(),
        )),
    };
    if said.is_err() {
        return ExitCode::from(output::broken_pipe());
    }
    output::print_stdout("the installed listing", |out| {
        for package in installed.packages() {
            writeln!(
                out,
                "{}-{}\t{}\t{}",
                package.name(),
                package.version(),
                package.slot(),
                package.use_flags().collect::<Vec<_>>().join(" "),
            )?;
        }
        Ok(())
    })
}

/// Prints what each Gentoo release certificate the vendored keyring trusts can
/// still be trusted to do, and until when.
pub(crate) fn gentoo_keyring_horizon() -> ExitCode {
    use ferroday_cage::provision::gentoo::{Expiry, Gentoo};

    // The architecture is a coordinate the keyring knows nothing about, and a
    // listing reads no archive, so any well-formed one names the same keyring.
    let gentoo = match Gentoo::builder("amd64").build() {
        Ok(gentoo) => gentoo,
        Err(error) => return fail(error),
    };
    let horizon = gentoo.keyring_horizon();
    output::print_stdout("the keyring horizon", |out| {
        for held in &horizon {
            writeln!(
                out,
                "{}\t{}\t{}\t{}",
                held.fingerprint,
                if held.signs { "signs" } else { "cannot-sign" },
                match held.expires {
                    Expiry::At(at) => at.to_string(),
                    Expiry::Never => "never".to_string(),
                    // No date established, and any reading added later that
                    // is not one.
                    _ => "unknown".to_string(),
                },
                held.user_id.as_deref().unwrap_or(""),
            )?;
        }
        // The spread, and deliberately not a single date to act on. Every
        // certificate in the keyring is an equally trusted anchor, so which one
        // signs a given document is the archive's choice rather than a property
        // this command can read: reducing the list to its earliest expiry
        // reports the keyring as nearly stale whenever the keyring holds a
        // short-dated certificate nothing currently signs with. The per-
        // certificate lines above are the answer, and this says how far apart
        // they run so a reader knows whether reading them matters.
        let signing = horizon.iter().filter(|held| held.signs).count();
        let mut dated = horizon.iter().filter_map(|held| held.expires.epoch());
        let bounds = dated.next().map(|first| {
            dated.fold((first, first), |(low, high), at| {
                (low.min(at), high.max(at))
            })
        });
        writeln!(
            out,
            "{} certificates, {signing} can sign\t{}",
            horizon.len(),
            match bounds {
                Some((low, high)) if low == high => format!("all expiring {low}"),
                Some((low, high)) => format!("expiring between {low} and {high}"),
                None => "none carrying an expiry".to_string(),
            },
        )
    })
}
