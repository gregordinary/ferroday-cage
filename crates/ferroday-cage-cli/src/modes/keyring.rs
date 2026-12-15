//! `--gentoo-keyring-horizon` and `--debian-keyring-horizon`: what a keyring's
//! certificates can still be trusted to do, and until when.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::args::{Invocation, Options};
use crate::exit::fail;
use crate::line::escaped;
use crate::output;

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

/// What `--debian-keyring-horizon` asks for: the keyring a Debian bootstrap's
/// primary repository would verify against, the caller's where
/// `--debian-keyring` names one.
pub(crate) struct DebianKeyringRequest {
    /// The keyring `--debian-keyring` names, read in place of the embedded one.
    keyring: Option<PathBuf>,
}

/// The request `--debian-keyring-horizon`'s command line makes.
pub(crate) fn debian_keyring_invocation(options: Options) -> Invocation {
    Invocation::DebianKeyring(DebianKeyringRequest {
        keyring: options.debian_keyring,
    })
}

impl DebianKeyringRequest {
    /// The keyring `--debian-keyring` named, for the parser's tests.
    #[cfg(test)]
    pub(crate) fn keyring(&self) -> Option<&std::path::Path> {
        self.keyring.as_deref()
    }

    /// Prints what each certificate of the keyring can still be trusted to do,
    /// and until when.
    pub(crate) fn run(self) -> ExitCode {
        use ferroday_cage::provision::debian::Debian;

        // The suite is a coordinate the keyring knows nothing about, and a
        // listing reads no archive, so any well-formed one names the same
        // keyring. Reading a named keyring is the build's, which refuses one
        // that is not a keyring as a provisioning command line's build does.
        let mut builder = Debian::builder("trixie");
        if let Some(keyring) = &self.keyring {
            builder = builder.keyring(keyring);
        }
        let debian = match builder.build() {
            Ok(debian) => debian,
            Err(error) => return fail(error),
        };
        // The primary, which the builder's own settings describe; it is signed,
        // since nothing on this command line can ask for it to be trusted
        // unsigned.
        let horizon = debian
            .repositories()
            .first()
            .and_then(|primary| primary.keyring_horizon())
            .unwrap_or_default();
        print_horizon(&horizon)
    }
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
                // A certificate's own words, and the mode reads a keyring the
                // caller was handed.
                escaped(held.user_id.as_deref().unwrap_or("")),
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
