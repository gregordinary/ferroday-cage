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
//! writes one to a tar archive, each a mode of its own that takes its own
//! options and no other. All three carry the library's `provision` calls to a
//! shell prompt, which is the whole lifecycle of a rootfs: make it, ship it,
//! delete it.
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
//! and the read-only inspection modes are few: Gentoo's listings, since only its
//! archive publishes the enumerations they print, and the two keyring
//! horizons. `tools/parity.toml` records the whole comparison, setting by
//! setting, and a check holds it to the code.

mod apparmor;
mod args;
mod client;
mod events;
mod exit;
mod forward;
mod input;
mod launch;
mod line;
mod listing;
mod modes;
mod netstack;
mod output;
mod parent;
mod poll;
mod profile;
mod provisioning;
mod seccomp;
mod session;
mod streams;
mod terminal;

use std::process::ExitCode;

use crate::args::{Invocation, parse, usage};
use crate::exit::usage_error;
use crate::launch::run;
use crate::modes::{apparmor_profile, gentoo_keyring_horizon};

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
        Ok(Invocation::Exec(request)) => request.run(),
        Ok(Invocation::Approve(request)) => request.run(),
        Ok(Invocation::Remove(request)) => request.run(),
        Ok(Invocation::GentooVariants(request)) => request.run(),
        Ok(Invocation::GentooPackages(request)) => request.run(),
        Ok(Invocation::GentooInstalled(request)) => request.run(),
        Ok(Invocation::GentooKeyring) => gentoo_keyring_horizon(),
        Ok(Invocation::DebianKeyring(request)) => request.run(),
        Ok(Invocation::HostReport(request)) => request.run(),
        Ok(Invocation::PrintProfile(request)) => request.run(),
        Ok(Invocation::Export(request)) => request.run(),
        Ok(Invocation::Changes(request)) => request.run(),
        Ok(Invocation::ApplyChanges(request)) => request.run(),
        Ok(Invocation::AppArmorProfile) => apparmor_profile(),
        Err(message) => usage_error(format_args!("{message}")),
    }
}
