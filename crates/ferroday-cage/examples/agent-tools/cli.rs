//! The command line agent-tools reads: its usage text, and the invocation it
//! parses, with the run's configuration and what the run asks of its sandbox.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use ferroday_cage::{DestinationRule, SeccompRules};

use super::common::{flag_value, into_string, string_value, value_for};
use crate::changes::Settle;
use crate::git;
use crate::posture::Posture;

/// The loopback port the stand-in service answers on, unless `--port` says
/// otherwise. The port is the sandbox's own, so it collides with nothing on
/// the host.
const DEFAULT_PORT: u16 = 8080;

pub(crate) const USAGE: &str = "\
Run a coding agent's tool command in a sandbox of its own.

Usage:
  agent-tools [OPTIONS] [--] COMMAND [ARGS...]

The working tree:
  --worktree DIR        The working tree, bound read-write at its own path
                        (default: the current directory). Its .env is hidden
  --hide PATH           Hide PATH, so it reads empty and cannot be written
                        (repeatable). A relative PATH is in the working tree
  --read-only PATH      Make PATH read-only (repeatable). A relative PATH is in
                        the working tree, and PATH must exist
  --expose PATH         Bind host PATH read-only at its own path, such as a
                        toolchain in the hidden home directory (repeatable)

Git. A working tree that is no repository's gets none from the command: the name
.git at its top is held. Where it is a repository's:
  --git MODE            How the command's git reaches the repository. private
                        (the default): a private gitdir for each of the tree's,
                        whose commits come back into the repository and move
                        the checked-out branch where they fast-forward it.
                        read-only: the repository's gitdirs, read-only.
                        isolated: a checkout of HEAD in the session, whose
                        commits come back and move nothing
  --session DIR         Keep the session in DIR across commands, made where
                        missing (default: a temporary one, removed at exit)
  --no-repository-report
                        Report no repository the command makes in the tree
  --protected           Print the paths the command may not write, which a
                        runtime's own editing tool refuses as well, and exit

Reviewing what the command wrote:
  --overlay DIR         Overlay the working tree rather than binding it: the
                        command's writes land in DIR, which persists across
                        commands, and the tree is left as it was. The changes
                        are printed after each command
  --apply               Write the overlay's changes into the working tree, then
                        discard them; a change the tree also made since the
                        overlay was created, one to a path git or another tool
                        acts on, or a symbolic link leading out of the tree
                        refuses the whole apply. With no command, apply and
                        exit
  --skip PATH           Leave PATH, relative to the working tree or an absolute
                        path inside it, and what lies beneath it out of
                        --apply; its changes are discarded with the rest. A
                        PATH that leaves out no change refuses the apply
                        (repeatable)
  --discard             Discard the overlay's changes. With no command, discard
                        and exit

The root:
  --empty-root          Compose the root from the host's /usr and /etc alone,
                        rather than the host's whole tree, read-only

The network:
  --port PORT           The loopback port the stand-in service answers on
                        (default: 8080)
  --registries          Carry connections to the package registries of
                        crates.io, PyPI, npm and Go as well, through the
                        library's network stack, and print each connection
                        and lookup it refuses. Needs the host's own root
  --allow RULE          Admit RULE beside the registries (repeatable), a
                        destination rule such as github.com:443 or
                        192.0.2.0/24
  --ask PROGRAM         Ask before refusing anything else: run PROGRAM on the
                        host with the rule that would admit it, and what the
                        command attempted, as its arguments. Exit status 0
                        allows the rule until the command exits, and any other
                        refuses it. PROGRAM is a path outside the working tree,
                        and its question belongs somewhere the command cannot
                        write, such as a dialog

The restrictions:
  --relax SYSCALL       Leave the curated seccomp roster's entries for SYSCALL
                        out, so the command may make it (repeatable)

The command:
  --timeout SECONDS     Ask the command to stop after SECONDS, and kill it 5
                        seconds later
  --env NAME VALUE      Set an environment variable for the command (repeatable)

  -h, --help            Print this help
  -V, --version         Print the version

The command's exit code is the example's, or 128 plus the signal number when a
signal terminates it, and 124 when it outlives --timeout. 125 announces a
sandbox that could not be built or launched, 126 a command that cannot be
executed, 127 a command that does not exist, 1 an --apply refused, and 2 a
usage error.
";

/// A parsed command line.
pub(crate) enum Invocation {
    Help,
    Version,
    /// Boxed because a run's configuration is much the largest of the three.
    Run(Box<Config>),
}

/// A resolved run configuration.
pub(crate) struct Config {
    /// The working tree as given; `run` resolves it.
    pub(crate) worktree: Option<PathBuf>,
    /// Paths to hide, beyond the defaults.
    hide: Vec<PathBuf>,
    /// Paths to make read-only, beyond the defaults.
    read_only: Vec<PathBuf>,
    /// Host paths to bind read-only at their own paths.
    expose: Vec<PathBuf>,
    /// Whether the root is composed on an empty root rather than the host's.
    empty_root: bool,
    /// The loopback port the stand-in service answers on.
    pub(crate) port: u16,
    /// Whether the network stack carries connections to the registries.
    pub(crate) registries: bool,
    /// Destination rules admitted beside the registries.
    pub(crate) allow: Vec<DestinationRule>,
    /// The program that answers for a destination no rule admits, as given;
    /// `run` resolves it.
    pub(crate) ask: Option<PathBuf>,
    /// The syscalls whose curated entries are left out.
    relax: Vec<i64>,
    /// When the command is asked to stop.
    pub(crate) timeout: Option<Duration>,
    /// Environment variables for the command.
    env: Vec<(OsString, OsString)>,
    /// How the command's git reaches the repository.
    pub(crate) git: git::Mode,
    /// The session directory kept across commands, where one is named.
    pub(crate) session: Option<PathBuf>,
    /// Whether a repository the command makes in the tree is reported.
    pub(crate) report: bool,
    /// Whether the run prints the protected paths rather than running.
    pub(crate) print_protected: bool,
    /// The upper the working tree's overlay writes into, where `--overlay`
    /// names one.
    pub(crate) overlay: Option<PathBuf>,
    /// What becomes of the overlay's changes after the command, if anything.
    pub(crate) settle: Settle,
    /// Paths in the tree `--apply` leaves out, with what lies beneath them.
    pub(crate) skip: Vec<PathBuf>,
    /// The command line, never empty.
    pub(crate) command: Vec<OsString>,
}

impl Config {
    /// What the run asks of its sandbox beyond the working tree.
    pub(crate) fn posture(&self) -> Posture<'_> {
        Posture {
            empty_root: self.empty_root,
            expose: &self.expose,
            overlay: self.overlay.as_deref(),
            hide: &self.hide,
            read_only: &self.read_only,
            relax: &self.relax,
            env: &self.env,
        }
    }
}

/// Parses the command line, excluding the program name.
pub(crate) fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Invocation, String> {
    let mut config = Config {
        worktree: None,
        hide: Vec::new(),
        read_only: Vec::new(),
        expose: Vec::new(),
        empty_root: false,
        port: DEFAULT_PORT,
        registries: false,
        allow: Vec::new(),
        ask: None,
        relax: Vec::new(),
        timeout: None,
        env: Vec::new(),
        git: git::Mode::Private,
        session: None,
        report: true,
        print_protected: false,
        overlay: None,
        settle: Settle::Keep,
        skip: Vec::new(),
        command: Vec::new(),
    };
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Invocation::Help);
        } else if arg == "-V" || arg == "--version" {
            return Ok(Invocation::Version);
        } else if arg == "--" {
            config.command.extend(args.by_ref());
            break;
        } else if arg == "--worktree" {
            config.worktree = Some(PathBuf::from(value_for("--worktree", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--worktree=") {
            config.worktree = Some(PathBuf::from(value));
        } else if arg == "--hide" {
            config
                .hide
                .push(PathBuf::from(value_for("--hide", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--hide=") {
            config.hide.push(PathBuf::from(value));
        } else if arg == "--read-only" {
            config
                .read_only
                .push(PathBuf::from(value_for("--read-only", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--read-only=") {
            config.read_only.push(PathBuf::from(value));
        } else if arg == "--expose" {
            config
                .expose
                .push(PathBuf::from(value_for("--expose", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--expose=") {
            config.expose.push(PathBuf::from(value));
        } else if arg == "--git" {
            config.git = git::Mode::parse(&string_value("--git", &mut args)?)?;
        } else if let Some(value) = flag_value(&arg, b"--git=") {
            config.git = git::Mode::parse(&into_string("--git", value)?)?;
        } else if arg == "--session" {
            config.session = Some(PathBuf::from(value_for("--session", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--session=") {
            config.session = Some(PathBuf::from(value));
        } else if arg == "--no-repository-report" {
            config.report = false;
        } else if arg == "--protected" {
            config.print_protected = true;
        } else if arg == "--overlay" {
            config.overlay = Some(PathBuf::from(value_for("--overlay", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--overlay=") {
            config.overlay = Some(PathBuf::from(value));
        } else if arg == "--skip" {
            config
                .skip
                .push(PathBuf::from(value_for("--skip", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--skip=") {
            config.skip.push(PathBuf::from(value));
        } else if arg == "--apply" || arg == "--discard" {
            let settle = if arg == "--apply" {
                Settle::Apply
            } else {
                Settle::Discard
            };
            if config.settle != Settle::Keep && config.settle != settle {
                return Err("--apply and --discard are alternatives".to_string());
            }
            config.settle = settle;
        } else if arg == "--empty-root" {
            config.empty_root = true;
        } else if arg == "--port" {
            config.port = port(string_value("--port", &mut args)?)?;
        } else if let Some(value) = flag_value(&arg, b"--port=") {
            config.port = port(into_string("--port", value)?)?;
        } else if arg == "--registries" {
            config.registries = true;
        } else if arg == "--allow" {
            config
                .allow
                .push(rule(string_value("--allow", &mut args)?)?);
        } else if let Some(value) = flag_value(&arg, b"--allow=") {
            config.allow.push(rule(into_string("--allow", value)?)?);
        } else if arg == "--ask" {
            config.ask = Some(PathBuf::from(value_for("--ask", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--ask=") {
            config.ask = Some(PathBuf::from(value));
        } else if arg == "--relax" {
            config
                .relax
                .push(syscall(string_value("--relax", &mut args)?)?);
        } else if let Some(value) = flag_value(&arg, b"--relax=") {
            config.relax.push(syscall(into_string("--relax", value)?)?);
        } else if arg == "--timeout" {
            config.timeout = Some(seconds(string_value("--timeout", &mut args)?)?);
        } else if let Some(value) = flag_value(&arg, b"--timeout=") {
            config.timeout = Some(seconds(into_string("--timeout", value)?)?);
        } else if arg == "--env" {
            let name = value_for("--env", &mut args)?;
            let value = args
                .next()
                .ok_or_else(|| "--env requires a name and a value".to_string())?;
            config.env.push((name, value));
        } else if arg.as_bytes().starts_with(b"-") && arg != "-" {
            return Err(format!("unrecognized option {}", arg.to_string_lossy()));
        } else {
            // The first positional is the command; the rest are its arguments.
            config.command.push(arg);
            config.command.extend(args.by_ref());
            break;
        }
    }
    if !config.skip.is_empty() && config.settle != Settle::Apply {
        return Err("--skip requires --apply, which it leaves paths out of".to_string());
    }
    if config.settle != Settle::Keep && config.overlay.is_none() {
        return Err("--apply and --discard need --overlay, whose changes they settle".to_string());
    }
    if config.overlay.is_some() && config.git == git::Mode::Isolated {
        return Err(
            "--overlay and --git isolated are alternatives: an isolated session's checkout \
             already keeps the command's writes apart from the working tree"
                .to_string(),
        );
    }
    if config.command.is_empty() && !config.print_protected && config.settle == Settle::Keep {
        return Err("a command to run is required".to_string());
    }
    if !config.allow.is_empty() && !config.registries {
        return Err("--allow requires --registries".to_string());
    }
    if config.ask.is_some() && !config.registries {
        return Err("--ask requires --registries".to_string());
    }
    // The empty root binds the host's /etc, which claims its resolv.conf, so
    // the library places no file naming the stack's nameserver there, and
    // nothing in the sandbox would resolve a registry's name.
    if config.registries && config.empty_root {
        return Err(
            "--registries needs the host's own root: the empty root binds the host's /etc, \
             whose resolv.conf cannot name the network stack's nameserver"
                .to_string(),
        );
    }
    Ok(Invocation::Run(Box::new(config)))
}

/// Reads `--allow`'s value: a destination rule.
fn rule(value: String) -> Result<DestinationRule, String> {
    value
        .parse()
        .map_err(|err| format!("--allow {value:?}: {err}"))
}

/// Reads `--relax`'s value: a syscall by name.
fn syscall(value: String) -> Result<i64, String> {
    SeccompRules::syscall(&value).ok_or_else(|| format!("--relax: no syscall named {value:?}"))
}

/// Reads `--port`'s value: a port other than 0.
fn port(value: String) -> Result<u16, String> {
    match value.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(format!(
            "--port takes a port from 1 to 65535, not {value:?}"
        )),
    }
}

/// Reads `--timeout`'s value: a whole number of seconds.
fn seconds(value: String) -> Result<Duration, String> {
    value
        .parse::<u64>()
        .map(Duration::from_secs)
        .map_err(|_| format!("--timeout takes a whole number of seconds, not {value:?}"))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::fixture::parse_run;

    #[test]
    fn the_documented_invocations_parse() {
        let config = parse_run(&["--worktree", "/w", "--", "git", "status"]);
        assert_eq!(config.worktree.as_deref(), Some(Path::new("/w")));
        assert_eq!(config.command, ["git", "status"]);
        assert_eq!(config.port, DEFAULT_PORT);
        assert!(!config.registries);

        let config = parse_run(&[
            "--registries",
            "--allow",
            "github.com:443",
            "--allow=192.0.2.0/24",
            "--ask",
            "/usr/local/bin/ask",
            "--",
            "cargo",
            "fetch",
        ]);
        assert!(config.registries);
        assert_eq!(
            config.allow,
            [
                "github.com:443".parse::<DestinationRule>().unwrap(),
                "192.0.2.0/24".parse().unwrap(),
            ]
        );
        assert_eq!(config.ask, Some(PathBuf::from("/usr/local/bin/ask")));

        let config = parse_run(&["--relax", "unshare", "--relax=clone", "bwrap"]);
        // `libc`'s syscall numbers are a C `long`, 32 bits on some targets, and
        // a relaxation is kept as an `i64`: the conversion is a widening there
        // and the identity elsewhere, so `allow` rather than `expect`.
        #[allow(clippy::useless_conversion)]
        let relaxed = [i64::from(libc::SYS_unshare), i64::from(libc::SYS_clone)];
        assert_eq!(config.relax, relaxed);

        let config = parse_run(&[
            "--empty-root",
            "--port=4100",
            "--timeout",
            "30",
            "--hide",
            "secrets",
            "--read-only=.config",
            "--expose",
            "/opt/toolchain",
            "--env",
            "LANG",
            "C.UTF-8",
            "sh",
            "-c",
            "curl -s http://127.0.0.1:4100/",
        ]);
        assert!(config.empty_root);
        assert_eq!(config.port, 4100);
        assert_eq!(config.timeout, Some(Duration::from_secs(30)));
        assert_eq!(config.hide, [PathBuf::from("secrets")]);
        assert_eq!(config.read_only, [PathBuf::from(".config")]);
        assert_eq!(config.expose, [PathBuf::from("/opt/toolchain")]);
        assert_eq!(
            config.env,
            [(OsString::from("LANG"), OsString::from("C.UTF-8"))]
        );
        // Everything after the command is the command's, flags included.
        assert_eq!(
            config.command,
            ["sh", "-c", "curl -s http://127.0.0.1:4100/"]
        );
    }

    #[test]
    fn the_overlay_flags_parse_and_settle_only_an_overlay() {
        let config = parse_run(&["--overlay", "/u", "--apply", "--skip", ".envrc"]);
        assert_eq!(config.overlay.as_deref(), Some(Path::new("/u")));
        assert_eq!(config.settle, Settle::Apply);
        assert_eq!(config.skip, [PathBuf::from(".envrc")]);
        assert!(config.command.is_empty(), "an apply needs no command");
        for (line, said) in [
            (&["--apply"][..], "need --overlay"),
            (
                &["--overlay", "/u", "--apply", "--discard"][..],
                "alternatives",
            ),
            (
                &["--overlay", "/u", "--skip", "x", "true"][..],
                "--skip requires --apply",
            ),
            (
                &["--overlay", "/u", "--git", "isolated", "true"][..],
                "alternatives",
            ),
            (&["--overlay", "/u"][..], "a command to run is required"),
        ] {
            match parse(line.iter().map(OsString::from)) {
                Err(message) => assert!(message.contains(said), "{line:?}: {message}"),
                Ok(_) => panic!("{line:?} parses"),
            }
        }
    }

    #[test]
    fn a_command_line_the_example_cannot_run_is_a_usage_error() {
        for line in [
            &[][..],
            &["--worktree", "/w"],
            &["--"],
            &["--port", "0", "true"],
            &["--timeout", "soon", "true"],
            &["--no-such-flag", "true"],
            // A rule needs the stack that holds it, and a rule must parse.
            &["--allow", "github.com:443", "true"],
            &["--registries", "--allow", "github.com:0", "true"],
            // So does asking about what the rules leave out.
            &["--ask", "/usr/local/bin/ask", "true"],
            // The empty root's /etc keeps the stack's nameserver unnamed.
            &["--registries", "--empty-root", "true"],
            // A relaxation names a syscall.
            &["--relax", "nosuchcall", "true"],
        ] {
            assert!(
                parse(line.iter().map(OsString::from)).is_err(),
                "{line:?} parses"
            );
        }
    }
}
