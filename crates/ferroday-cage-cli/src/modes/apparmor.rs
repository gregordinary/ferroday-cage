//! `--apparmor-profile`: the AppArmor profile this `fcage` ships with.

use std::process::ExitCode;

use crate::output;

/// The profile, as the repository holds it.
///
/// It is compiled in so that the profile a host loads is the one its `fcage`
/// was built with: `cargo install` installs a binary and nothing beside it.
const PROFILE: &str = include_str!("../../apparmor/fcage");

/// Prints the AppArmor profile that exempts `fcage` from the restriction of
/// unprivileged user namespaces and confines the commands it runs:
/// `--apparmor-profile`.
///
/// The file is printed as it is, for whichever path this binary runs from.
/// The profile names the paths it attaches to, and a site adds one in a file
/// of its own, so nothing here depends on the host and two copies of one
/// release compare equal.
pub(crate) fn apparmor_profile() -> ExitCode {
    output::print_stdout("the AppArmor profile", |out| {
        out.write_all(PROFILE.as_bytes())
    })
}
