//! Command-line scaffolding shared by the examples.
//!
//! Each example is a worked consumer of the library, so what it *shows* is the
//! library's API. Argument parsing is not that: it is the same few functions
//! every time, from answering `--help` and reading an option in either spelling
//! to refusing what the example does not know and handing the command line it
//! collected to the builder, and a reader who meets them once has met them all.
//! They live here so each example's own file is about the sandbox it builds:
//! its `parse` names the options it takes, and its `main` is [`dispatch`].
//! `testing` holds what the examples' own tests drive a `parse` with.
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
//! The `fcage` binary keeps helpers of its own that answer the same questions,
//! and that is where the sharing stops. A crate's examples are not reachable
//! from another crate, so the two could only meet in a crate published for the
//! purpose — a dependency on every consumer's build for a few functions that
//! parse arguments. The boundary is therefore deliberate: each
//! side owns the wording of its own diagnostics, and neither is the reference
//! for the other.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ferroday_cage::provision::Remove;
use ferroday_cage::{CageBuilder, ErrorChain, IdentityMap};

/// A parsed command line: what an example was asked for.
#[allow(dead_code)]
pub enum Invocation<T> {
    /// The usage text.
    Help,
    /// The version.
    Version,
    /// A run, as `T` configures it.
    Run(T),
}

/// Answers the command line `parsed` came from, and returns the example's exit
/// code: prints `usage` or the version for the invocations that ask for them,
/// refuses a command line that did not parse, and hands any other's
/// configuration to `run`.
#[allow(dead_code)]
pub fn dispatch<T>(
    program: &str,
    usage: &str,
    parsed: Result<Invocation<T>, String>,
    run: impl FnOnce(T) -> ExitCode,
) -> ExitCode {
    match parsed {
        Ok(Invocation::Help) => {
            print!("{usage}");
            ExitCode::SUCCESS
        }
        Ok(Invocation::Version) => {
            println!("{program} {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Invocation::Run(config)) => run(config),
        Err(message) => usage_error(program, &message),
    }
}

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

/// The value of the option `name` where `arg` is that option, in either
/// spelling: `--name value`, whose value is the next of `args`, or
/// `--name=value`. A value that is not UTF-8 is preserved. `None` where `arg` is
/// anything else.
///
/// # Errors
///
/// That the option requires a value, where `arg` is the last argument.
#[allow(dead_code)]
pub fn option(
    arg: &OsStr,
    name: &str,
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<Option<OsString>, String> {
    if arg == name {
        return value_for(name, args).map(Some);
    }
    let value = arg
        .as_bytes()
        .strip_prefix(name.as_bytes())
        .and_then(|rest| rest.strip_prefix(b"="));
    Ok(value.map(|value| OsString::from_vec(value.to_vec())))
}

/// [`option`], for an option whose value is a path.
#[allow(dead_code)]
pub fn path_option(
    arg: &OsStr,
    name: &str,
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<Option<PathBuf>, String> {
    Ok(option(arg, name, args)?.map(PathBuf::from))
}

/// [`option`], for an option whose value has to be text, as [`into_string`]
/// holds it to.
#[allow(dead_code)]
pub fn string_option(
    arg: &OsStr,
    name: &str,
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<Option<String>, String> {
    option(arg, name, args)?
        .map(|value| into_string(name, value))
        .transpose()
}

/// The name and the value the option `name` takes, the next two of `args`.
///
/// # Errors
///
/// That the option requires what `args` lacks.
#[allow(dead_code)]
pub fn name_and_value(
    name: &str,
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<(OsString, OsString), String> {
    let first = value_for(name, args)?;
    let second = args
        .next()
        .ok_or_else(|| format!("{name} requires a name and a value"))?;
    Ok((first, second))
}

/// Whether `arg` is written as an option is. A lone `-` is not: it is what many
/// programs call their standard input.
#[allow(dead_code)]
pub fn is_option(arg: &OsStr) -> bool {
    arg.as_bytes().starts_with(b"-") && arg != "-"
}

/// What an example says of an argument it does not know.
#[allow(dead_code)]
pub fn unrecognized(arg: &OsStr) -> String {
    let kind = if is_option(arg) {
        "unrecognized option"
    } else {
        "unexpected argument"
    };
    format!("{kind} {}", arg.to_string_lossy())
}

/// [`unrecognized`], for an example that runs a command given after `--`: a bare
/// word is most often that command, so its refusal says where one goes.
#[allow(dead_code)]
pub fn unrecognized_before_command(arg: &OsStr) -> String {
    let refusal = unrecognized(arg);
    if is_option(arg) {
        refusal
    } else {
        format!("{refusal}; a command goes after --")
    }
}

/// The command line given after `--`, which `args` holds the rest of.
///
/// # Errors
///
/// That `--` requires a command, where nothing follows it.
#[allow(dead_code)]
pub fn command_after_separator(
    args: &mut dyn Iterator<Item = OsString>,
) -> Result<Vec<OsString>, String> {
    let command: Vec<OsString> = args.collect();
    if command.is_empty() {
        return Err("-- requires a command".to_string());
    }
    Ok(command)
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

/// What the examples' tests hold a `parse` to.
#[cfg(test)]
#[allow(dead_code)]
pub mod testing {
    use std::ffi::OsString;

    use super::Invocation;

    /// The arguments a test's command line is parsed from.
    pub type Args = std::vec::IntoIter<OsString>;

    /// `line` as the arguments a `parse` takes.
    pub fn args(line: &[&str]) -> Args {
        line.iter()
            .map(OsString::from)
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// The configuration `line` parses to, a run invocation.
    #[track_caller]
    pub fn parse_run<T>(
        parse: impl FnOnce(Args) -> Result<Invocation<T>, String>,
        line: &[&str],
    ) -> T {
        match parse(args(line)) {
            Ok(Invocation::Run(config)) => config,
            Ok(_) => panic!("{line:?} is a run invocation"),
            Err(message) => panic!("{line:?}: {message}"),
        }
    }

    /// What `line` is refused with.
    #[track_caller]
    pub fn refusal<T>(
        parse: impl FnOnce(Args) -> Result<Invocation<T>, String>,
        line: &[&str],
    ) -> String {
        match parse(args(line)) {
            Err(message) => message,
            Ok(_) => panic!("{line:?} parses"),
        }
    }

    /// Holds `parse` to answering a request for the usage text in both
    /// spellings, and after `options`, a command line's first options, too.
    #[track_caller]
    pub fn assert_answers_help<T>(
        parse: impl Fn(Args) -> Result<Invocation<T>, String>,
        options: &[&str],
    ) {
        for line in [&["--help"][..], &["-h"], &[options, &["--help"]].concat()] {
            assert!(
                matches!(parse(args(line)), Ok(Invocation::Help)),
                "{line:?}"
            );
        }
    }

    /// Holds `parse` to answering a request for the version in both spellings.
    #[track_caller]
    pub fn assert_answers_version<T>(parse: impl Fn(Args) -> Result<Invocation<T>, String>) {
        for line in [["--version"], ["-V"]] {
            assert!(
                matches!(parse(args(&line)), Ok(Invocation::Version)),
                "{line:?}"
            );
        }
    }
}
