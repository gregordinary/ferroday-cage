//! Command-line scaffolding shared by the examples.
//!
//! Each example is a worked consumer of the library, so what it *shows* is the
//! library's API. Argument parsing is not that: it is the same few functions
//! every time, down to handing the command line it collected to the builder,
//! and a reader who meets them once has met them all. They live here so each
//! example's own file is about the sandbox it builds.
//!
//! What reads the library's events, reports its errors and provisions a root is
//! the library's API in use, so it stays in each example, alike as it is from
//! one to the next: `print_progress` is the same match in every Debian example
//! but for the name it prints, and `report_build_error` is nearly so. The
//! copies are deliberate. An example is read on its own, and how it is told of
//! a bootstrap's progress, and what it makes of a refusal, is part of what it
//! shows.
//!
//! Cargo builds `examples/*.rs` as binaries and leaves a subdirectory without a
//! `main.rs` alone, so this file is included with `mod common;` rather than
//! compiled as an example of its own. Each example includes only what it uses,
//! so `#[allow(dead_code)]` sits on every item here.
//!
//! A status maps to a process exit code through
//! [`ExitStatus::shell_code`](ferroday_cage::ExitStatus::shell_code) and a
//! library failure through [`Error::shell_code`](ferroday_cage::Error::shell_code):
//! the library owns those conventions and states them once. An error is printed
//! through [`ErrorChain`](ferroday_cage::ErrorChain), which renders it with the
//! causes its own message leaves to `source()`, and that rendering is the
//! library's too. What is here is the two codes an example reports of itself,
//! for a command line it cannot understand and for a failure that is not a
//! launch's.
//!
//! The `fcage` binary keeps helpers of its own that answer the same three
//! questions, and that is where the sharing stops. A crate's examples are not
//! reachable from another crate, so the two could only meet in a crate
//! published for the purpose — a dependency on every consumer's build for four
//! functions that parse arguments. The boundary is therefore deliberate: each
//! side owns the wording of its own diagnostics, and neither is the reference
//! for the other.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ferroday_cage::provision::Remove;
use ferroday_cage::{CageBuilder, ErrorChain, IdentityMap};

/// Consumes the next argument as a required value.
#[allow(dead_code)]
pub fn value_for(name: &str, args: &mut dyn Iterator<Item = OsString>) -> Result<OsString, String> {
    args.next()
        .ok_or_else(|| format!("{name} requires a value"))
}

/// Requires a value to be UTF-8, naming the option on failure.
///
/// A path, and therefore an argument, is bytes rather than text, so this is the
/// one place an example decides that a particular option's value has to be
/// text. Values that stay bytes — a rootfs path, the command to run — never
/// pass through here.
#[allow(dead_code)]
pub fn into_string(name: &str, value: OsString) -> Result<String, String> {
    value.into_string().map_err(|value| {
        format!(
            "{name} value {} is not valid UTF-8",
            value.to_string_lossy()
        )
    })
}

/// Consumes the next argument as a required UTF-8 value.
#[allow(dead_code)]
pub fn string_value(
    name: &str,
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<String, String> {
    into_string(name, value_for(name, args)?)
}

/// Splits `--flag=value` syntax, preserving a non-UTF-8 value.
#[allow(dead_code)]
pub fn flag_value(arg: &OsStr, prefix: &[u8]) -> Option<OsString> {
    arg.as_bytes()
        .strip_prefix(prefix)
        .map(|value| OsString::from_vec(value.to_vec()))
}

/// Gives `builder` the command line `argv` names: its first word as the command
/// and the rest as the command's arguments.
///
/// # Panics
///
/// Where `argv` is empty. An example's parser collects a command line only
/// where a word follows it, so an empty one never reaches here.
#[allow(dead_code)]
pub fn with_command(builder: CageBuilder, argv: &[OsString]) -> CageBuilder {
    let (program, args) = argv
        .split_first()
        .expect("a command line is never empty here");
    builder.command(PathBuf::from(program)).args(args)
}

/// The overlay upper one run writes its root filesystem into, removed when this
/// is dropped.
///
/// A build root is provisioned once and reused, so a build that wrote into it
/// would leave its tree there for the next, and two builds over one root would
/// write over each other. Mounted as the lower of an overlay instead, the root
/// stays as it was provisioned, and what one run writes is its own and goes with
/// it.
#[allow(dead_code)]
pub struct RunUpper {
    program: &'static str,
    path: PathBuf,
}

#[allow(dead_code)]
impl RunUpper {
    /// An upper for this run of `program` over `root`, a directory beside it
    /// named for the process: the launch makes it.
    ///
    /// # Errors
    ///
    /// Why `root` has no directory to lie beside.
    pub fn beside(root: &Path, program: &'static str) -> Result<RunUpper, String> {
        let root = std::fs::canonicalize(root)
            .map_err(|err| format!("cannot resolve {}: {err}", root.display()))?;
        let name = root
            .file_name()
            .ok_or_else(|| format!("{} names no root filesystem", root.display()))?;
        let mut own = OsString::from(".");
        own.push(name);
        own.push(format!(".{program}-{}", std::process::id()));
        let upper = RunUpper {
            program,
            path: root.with_file_name(own),
        };
        // One a run of the same process id left when it was killed.
        upper.remove();
        Ok(upper)
    }

    /// Where the upper is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the upper, and the work directory the launch made beside it.
    fn remove(&self) {
        let removed = Remove::overlay_upper(&self.path)
            .identity_map(IdentityMap::Single)
            .run();
        if let Err(error) = removed {
            eprintln!(
                "{}: cannot remove {}: {}",
                self.program,
                self.path.display(),
                ErrorChain::new(&error)
            );
        }
    }
}

impl Drop for RunUpper {
    fn drop(&mut self) {
        self.remove();
    }
}

/// Prints a usage error naming `program`, and returns the usage exit code.
///
/// 2 is the conventional exit code for a command-line that could not be
/// understood, distinct from the 125-127 range a *launcher* uses to report that
/// it could not run what it was asked to.
#[allow(dead_code)]
pub fn usage_error(program: &str, message: &str) -> ExitCode {
    eprintln!("{program}: {message}");
    eprintln!("Try '{program} --help' for usage.");
    ExitCode::from(2)
}

/// Prints a failure of the example's own, naming `program`, and returns the
/// code a launcher exits with when it fails.
///
/// 125 is what [`Error::shell_code`](ferroday_cage::Error::shell_code) answers
/// for every launch failure but the exec step's. A failure that is not an
/// `Error` at all, such as a provisioning run or a host that lacks what the
/// example needs, exits the same way, so a caller reads one code for "the
/// launcher failed".
#[allow(dead_code)]
pub fn failure(program: &str, message: &str) -> ExitCode {
    eprintln!("{program}: {message}");
    ExitCode::from(125)
}
