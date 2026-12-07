//! The ferroday-cage command-line interface.
//!
//! `fcage` runs a command inside an unprivileged Linux sandbox built by the
//! ferroday-cage library: fresh namespaces, the given root filesystem
//! presented at `/` with the default mount profile assembled over it, and
//! the calling user mapped to root inside. Almost every flag maps onto a call
//! on the library's builder, and `--profile` loads a sandbox specification,
//! TOML or JSON, through the library's `serde` feature; the binary contains
//! no sandboxing logic of its own. `--restrict` selects the library's
//! restriction fallback instead: Landlock and seccomp confinement of a
//! plain process, for hosts without unprivileged user namespaces.
//!
//! Not every flag configures a launch. The `--provision-*` family publishes a
//! rootfs before the command runs, and given without a command provisions and
//! exits. `--remove-rootfs` deletes a provisioned rootfs and `--export-rootfs`
//! writes one to a tar archive, each a mode of its own that accepts no other
//! option. All three carry the library's `provision` calls to a shell prompt,
//! which is the whole lifecycle of a rootfs: make it, ship it, delete it.
//!
//! The binary is built with every library feature enabled, so any profile the
//! library accepts loads here, and every capability of the launch builder --
//! `CageBuilder`, and the `RestrictionBuilder` behind `--restrict` -- has a
//! flag. Two library seams have no command-line form, because neither is
//! expressible as an argument: `Stdio::Fd`, which hands the command an open
//! descriptor, and `CageBuilder::id_mapper`, which supplies an identity-map
//! delegate as code. `--stdin` therefore offers the two dispositions a profile
//! can name, and `--identity-map` the delegates the library bundles. The output
//! pair has no flag at all: a shell already spells both of its dispositions,
//! and a profile carries `stdout` and `stderr` where they belong. `fcage` does
//! reach for `Stdio::Fd` itself, for one purpose: a standard stream that is a
//! file is relayed through a pipe rather than handed to the command, which
//! [`streams`] explains.
//!
//! The same holds for the native network stack: every `NetStackBuilder` setting
//! has a `--netstack-*` flag, and a profile's `[netstack]` table carries the
//! builder's own format, which the library's sandbox format has no key for.
//! The provisioners are narrower, and deliberately:
//! each one's bootstrap surface has flags, including the plan and pin documents
//! that make an install reproducible, but a *layered* build has none. A
//! provisioner given a base layer produces an increment in a disposable overlay
//! upper rather than a published rootfs, which is a mode `fcage` does not have;
//! and only Gentoo has read-only inspection modes, because only its archive
//! publishes the enumerations they print. `tools/parity.toml` records the whole
//! comparison, setting by setting, and a check holds it to the code.

mod args;
mod client;
mod events;
mod exit;
mod forward;
mod launch;
mod listing;
mod modes;
mod netstack;
mod output;
mod profile;
mod provisioning;
mod seccomp;
mod session;
mod streams;
mod terminal;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

use crate::args::{Invocation, parse, usage};
use crate::exit::usage_error;
use crate::launch::{open_event_stream, run};
use crate::modes::{
    apply_changes, export_rootfs, gentoo_installed, gentoo_keyring_horizon, gentoo_packages,
    gentoo_variants, host_report, list_changes, remove_tree,
};

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(Invocation::Help) => {
            output::print_stdout("the help", |out| out.write_all(usage().as_bytes()))
        }
        Ok(Invocation::Version) => output::print_stdout("the version", |out| {
            // Both numbers, because they move independently: one `fcage`
            // release can be built against several library releases, and the
            // library is where a containment defect would be.
            writeln!(
                out,
                "fcage {} (ferroday-cage {})",
                env!("CARGO_PKG_VERSION"),
                ferroday_cage::VERSION,
            )
        }),
        Ok(Invocation::Run(options)) => run(*options),
        Ok(Invocation::Exec { call, events }) => match open_event_stream(events.as_deref()) {
            Ok(()) => client::run(*call),
            Err(code) => code,
        },
        Ok(Invocation::Remove { dest, map, removal }) => remove_tree(&dest, map, removal),
        Ok(Invocation::GentooVariants {
            architecture,
            mirror,
            fallbacks,
            max_pointer_age,
        }) => gentoo_variants(
            &architecture,
            mirror.as_deref(),
            &fallbacks,
            max_pointer_age,
        ),
        Ok(Invocation::GentooPackages {
            architecture,
            binhost,
            mirror,
            fallbacks,
        }) => gentoo_packages(&architecture, &binhost, mirror.as_deref(), &fallbacks),
        Ok(Invocation::GentooInstalled { root }) => gentoo_installed(&root),
        Ok(Invocation::GentooKeyring) => gentoo_keyring_horizon(),
        Ok(Invocation::HostReport { json }) => host_report(json),
        Ok(Invocation::Export {
            source,
            dest,
            map,
            clamp_mtime,
        }) => export_rootfs(&source, dest.as_deref(), map, clamp_mtime),
        Ok(Invocation::Changes { overlay, json }) => list_changes(&overlay, json),
        Ok(Invocation::ApplyChanges {
            overlay,
            to,
            protected,
            only,
            since,
            links_leading_out,
            json,
        }) => apply_changes(
            &overlay,
            &to,
            protected,
            only,
            since,
            links_leading_out,
            json,
        ),
        Err(message) => usage_error(format_args!("{message}")),
    }
}

/// Refuses an environment variable name `flag` gives that the library would
/// refuse: an empty one, or one holding `=`.
///
/// Checked as the command line is read, so a bad name is the usage error it is
/// (exit 2), rather than the library's refusal when the command is built (exit
/// 125). The rule is the library's.
fn check_env_name(flag: &str, name: &OsStr) -> Result<(), String> {
    if name.is_empty() || name.as_bytes().contains(&b'=') {
        return Err(format!(
            "{flag}: {name:?} is not a valid environment variable name (it is empty or contains \
             '=')"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
