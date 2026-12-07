//! The Gentoo listings: `--gentoo-variants`, the stage3 variants an
//! architecture publishes; `--gentoo-packages`, what a binhost publishes;
//! `--gentoo-installed`, what a root already has; and
//! `--gentoo-keyring-horizon`, what the vendored keyring's release
//! certificates can still be trusted to do, and until when.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::args::{Invocation, Options};
use crate::exit::fail;
use crate::output;
use crate::provisioning::gentoo_archive;

/// What the Gentoo listings take of their own: the architecture a listing
/// of variants or of a binhost names, and the root whose installed packages
/// are listed.
///
/// The listings' mirrors, backstops, pointer age and binhost tree are a
/// provisioning run's flags, meaning the same in both, and are read from the
/// options a launch reads them from.
#[derive(Default)]
pub(crate) struct ListingArgs {
    pub(crate) architecture: Option<String>,
    pub(crate) installed: Option<PathBuf>,
}

/// What `--gentoo-variants` asks for: the architecture, and the archive its
/// variants are read from.
pub(crate) struct GentooVariantsRequest {
    pub(crate) architecture: String,
    /// The archive to read, or `None` for the library's default.
    ///
    /// Kept apart from the backstops, as a provisioning run keeps them, so
    /// that the two flags mean the same thing in both modes.
    pub(crate) mirror: Option<String>,
    pub(crate) fallbacks: Vec<String>,
    pub(crate) max_pointer_age: Option<Option<u64>>,
}

/// A `--gentoo-variants` invocation, from the options its command line gave.
///
/// A listing reads the signed enumeration and prints it, so it takes the
/// architecture, where to read it from, and how old it may be. As with a removal
/// and an export, every other flag configures a launch that does not happen
/// here, and the table's `modes` is what keeps that true of a flag added to a
/// launch later.
pub(crate) fn gentoo_variants_invocation(options: Options) -> Result<Invocation, String> {
    // The primary and its backstops are separate settings here exactly as they
    // are on a provisioning command line: repeating the primary takes the last
    // value, and a backstop given alone backs the default archive rather than
    // replacing it.
    //
    // As for a removal, the walk established that the flag is present, so this
    // is a guard rather than a live path.
    let architecture = options
        .listing
        .architecture
        .ok_or_else(|| "--gentoo-variants requires a value".to_string())?;
    Ok(Invocation::GentooVariants(GentooVariantsRequest {
        architecture,
        mirror: options.gentoo_mirror,
        fallbacks: options.gentoo_mirror_fallback,
        max_pointer_age: options.gentoo_max_pointer_age,
    }))
}

/// What `--gentoo-packages` asks for: the architecture and its
/// sub-architecture tree, and the archive they are read from.
pub(crate) struct GentooPackagesRequest {
    pub(crate) architecture: String,
    /// The sub-architecture tree, which has no default: nothing signed
    /// enumerates them.
    pub(crate) binhost: String,
    pub(crate) mirror: Option<String>,
    pub(crate) fallbacks: Vec<String>,
}

/// A `--gentoo-packages` invocation, from the options its command line gave.
///
/// A listing reads the binhost index and prints it, so it takes the
/// architecture, the sub-architecture tree, and where to read them from. As
/// with the other listing modes, every other flag configures a launch that does
/// not happen here.
///
/// The tree has no default, so a listing without `--gentoo-binhost` is refused
/// here, as the usage error it is, rather than by the layer once it runs.
pub(crate) fn gentoo_packages_invocation(options: Options) -> Result<Invocation, String> {
    let architecture = options
        .listing
        .architecture
        .ok_or_else(|| "--gentoo-packages requires a value".to_string())?;
    let binhost = options.gentoo_binhost.ok_or_else(|| {
        "--gentoo-packages requires --gentoo-binhost to name the sub-architecture tree to list; \
         nothing signed enumerates the trees, so there is no default"
            .to_string()
    })?;
    Ok(Invocation::GentooPackages(GentooPackagesRequest {
        architecture,
        binhost,
        mirror: options.gentoo_mirror,
        fallbacks: options.gentoo_mirror_fallback,
    }))
}

/// What `--gentoo-installed` asks for: the root whose package database is
/// read.
pub(crate) struct GentooInstalledRequest {
    pub(crate) root: PathBuf,
}

/// A `--gentoo-installed` invocation, from the options its command line gave.
///
/// It reads a root's own package database and reaches nothing else, so it takes
/// a path and no other flag.
pub(crate) fn gentoo_installed_invocation(options: Options) -> Result<Invocation, String> {
    match options.listing.installed {
        Some(root) => Ok(Invocation::GentooInstalled(GentooInstalledRequest { root })),
        None => Err("--gentoo-installed requires a value".to_string()),
    }
}

impl GentooVariantsRequest {
    /// Prints the stage3 variants an architecture publishes, from the signed
    /// enumeration.
    pub(crate) fn run(self) -> ExitCode {
        let GentooVariantsRequest {
            architecture,
            mirror,
            fallbacks,
            max_pointer_age,
        } = self;
        let builder = gentoo_archive(
            &architecture,
            mirror.as_deref(),
            &fallbacks,
            max_pointer_age,
        );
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
}

impl GentooPackagesRequest {
    /// Prints what the binhost publishes: every package name and its versions.
    pub(crate) fn run(self) -> ExitCode {
        let GentooPackagesRequest {
            architecture,
            binhost,
            mirror,
            fallbacks,
        } = self;
        let builder =
            gentoo_archive(&architecture, mirror.as_deref(), &fallbacks, None).binhost(&binhost);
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
}

impl GentooInstalledRequest {
    /// Prints what the Gentoo root at `root` already has installed.
    ///
    /// An empty listing is reported on stderr rather than left as silence. The
    /// library answers "no packages" for a root whose `/var/db/pkg` is absent,
    /// which is a true answer about a directory that is not there and also
    /// exactly what a mistyped path or a root of some other distribution
    /// produces. The listing itself stays on stdout and the exit stays 0,
    /// because nothing failed; what the note adds is that the reader learns the
    /// answer was empty rather than inferring it from a blank screen. Entries
    /// the database holds that name no package are left out of the listing, and
    /// their count is reported on stderr the same way.
    pub(crate) fn run(self) -> ExitCode {
        let GentooInstalledRequest { root } = self;
        let installed = match ferroday_cage::provision::gentoo::installed(&root) {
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
}

/// Prints what each Gentoo release certificate the vendored keyring trusts can
/// still be trusted to do, and until when.
pub(crate) fn gentoo_keyring_horizon() -> ExitCode {
    use ferroday_cage::provision::gentoo::Gentoo;

    // The architecture is a coordinate the keyring knows nothing about, and a
    // listing reads no archive, so any well-formed one names the same keyring.
    let gentoo = match Gentoo::builder("amd64").build() {
        Ok(gentoo) => gentoo,
        Err(error) => return fail(error),
    };
    print_horizon(&gentoo.keyring_horizon())
}

/// Prints `horizon`, a keyring's report of each certificate it trusts: a line
/// per certificate, then one of how far apart their expiries run.
fn print_horizon(horizon: &[ferroday_cage::provision::gentoo::CertificateHorizon]) -> ExitCode {
    use ferroday_cage::provision::gentoo::Expiry;

    output::print_stdout("the keyring horizon", |out| {
        for held in horizon {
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
