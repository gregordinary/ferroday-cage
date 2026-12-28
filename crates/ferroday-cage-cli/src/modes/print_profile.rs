//! `--print-profile`: the one profile that the profiles a command line names
//! compose, with where each setting came from.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::args::{Invocation, Options};
use crate::exit::{Diagnostic, fail};
use crate::output;
use crate::profile::compose_profiles;

/// What `--print-profile` asks for: the profiles, and how they are printed.
pub(crate) struct PrintProfileRequest {
    /// The `--profile` files, in the order given.
    pub(crate) profiles: Vec<PathBuf>,
    /// Whether the profile is printed as JSON rather than TOML.
    pub(crate) json: bool,
}

/// A `--print-profile` invocation, from the options its command line gave.
///
/// It takes no setting of a launch. A flag beside a profile is not part of one,
/// so printing the profiles alone would leave it out unsaid;
/// `--print-resolved` answers for the two together.
pub(crate) fn print_profile_invocation(options: Options) -> Result<Invocation, String> {
    if options.profiles.is_empty() {
        return Err("--print-profile requires --profile, which names what it prints".to_string());
    }
    Ok(Invocation::PrintProfile(PrintProfileRequest {
        profiles: options.profiles,
        json: options.json,
    }))
}

impl PrintProfileRequest {
    /// Composes the profiles, and what each extends, as a launch does, and
    /// prints the one they come to: `--print-profile`.
    ///
    /// What is wrong with a profile, or with the composition as a profile, is
    /// refused as a launch refuses it. Whether a sandbox can be built of it is
    /// not asked: a flag can still give what it leaves out, a root for one.
    pub(crate) fn run(self) -> ExitCode {
        let composed = match compose_profiles(&self.profiles, false) {
            Ok(composed) => composed,
            Err(fault) => return fail(Diagnostic(fault)),
        };
        if self.json {
            return output::print_json("the profile", &composed.document());
        }
        let text = composed.text();
        output::print_stdout("the profile", |out| out.write_all(text.as_bytes()))
    }
}
