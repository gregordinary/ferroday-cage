//! `--exec`: the command line of a client that has a serving session run a
//! further command, which takes that command's settings and the command
//! after them, since the session already holds the sandbox.

use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

use ferroday_cage::Stdio;

use crate::args::{
    Arity, Invocation, check_env_name, mode_conflict, mode_value, parse_seconds, parse_stdin,
    value_for,
};
use crate::{client, events, session};

/// The flags `fcage --exec` takes: the settings of a further command, each
/// spelled as a launch spells the setting it shares, and the stream it says
/// what it says on.
const EXEC_FLAGS: &[&str] = &[
    "--exec",
    "--chdir",
    "--setenv",
    "--path-lookup",
    "--no-path-lookup",
    "--stdin",
    "--timeout",
    "--kill-after",
    "--events",
];

/// Parses an `--exec` command line, excluding the program name.
///
/// The client takes a further command's settings and the command after them.
/// Every other flag configures a sandbox, which the session already holds, so
/// naming one is a usage error rather than a setting with no effect. As in a
/// launch, everything from the command on is the command's, `--help` among it.
pub(crate) fn parse_exec(args: Vec<OsString>) -> Result<Invocation, String> {
    let mut socket = None;
    let mut events = None;
    let mut params = session::ExecParams {
        command: events::Bytes(Vec::new()),
        args: Vec::new(),
        env: Vec::new(),
        cwd: None,
        path_lookup: None,
        stdin: session::Disposition::Passed,
        stdout: session::Disposition::Passed,
        stderr: session::Disposition::Passed,
        timeout: None,
        kill_after: None,
    };
    let mut command_line = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Invocation::Help);
        }
        if arg == "-V" || arg == "--version" {
            return Ok(Invocation::Version);
        }
        if arg == "--" {
            command_line.extend(args);
            break;
        }
        if let Some(value) = mode_value("--exec", &arg, &mut args)? {
            if value.is_empty() {
                return Err(
                    "--exec requires a socket, and was given an empty value, which is what an \
                     unset variable expands to"
                        .to_string(),
                );
            }
            socket = Some(PathBuf::from(value));
        } else if let Some(value) = mode_value("--chdir", &arg, &mut args)? {
            params.cwd = Some(events::Bytes(value.into_vec()));
        } else if arg == "--setenv" {
            let needs = "a name and a value";
            let name = value_for("--setenv", needs, Arity::Two, &mut args)?;
            let value = value_for("--setenv", needs, Arity::Two, &mut args)?;
            check_env_name("--setenv", &name)?;
            params.env.push((
                events::Bytes(name.into_vec()),
                events::Bytes(value.into_vec()),
            ));
        } else if arg == "--path-lookup" {
            params.path_lookup = Some(true);
        } else if arg == "--no-path-lookup" {
            params.path_lookup = Some(false);
        } else if let Some(value) = mode_value("--stdin", &arg, &mut args)? {
            params.stdin = match parse_stdin(&value)? {
                Stdio::Null => session::Disposition::Null,
                _ => session::Disposition::Passed,
            };
        } else if let Some(value) = mode_value("--timeout", &arg, &mut args)? {
            params.timeout = Some(parse_seconds("--timeout", &value)?.as_secs_f64());
        } else if let Some(value) = mode_value("--kill-after", &arg, &mut args)? {
            params.kill_after = Some(parse_seconds("--kill-after", &value)?.as_secs_f64());
        } else if let Some(value) = mode_value("--events", &arg, &mut args)? {
            events = Some(PathBuf::from(value));
        } else if arg.as_bytes().starts_with(b"-") && arg != "-" {
            return Err(mode_conflict(&arg, "--exec", EXEC_FLAGS));
        } else {
            command_line.push(arg);
            command_line.extend(args);
            break;
        }
    }
    // The caller established that the flag is present, so this is a guard
    // rather than a live path.
    let socket = socket.ok_or_else(|| "--exec requires a value".to_string())?;
    let mut command_line = command_line.into_iter();
    let command = command_line
        .next()
        .ok_or_else(|| "--exec requires a command to run in the session's sandbox".to_string())?;
    params.command = events::Bytes(command.into_vec());
    params.args = command_line
        .map(|arg| events::Bytes(arg.into_vec()))
        .collect();
    Ok(Invocation::Exec {
        call: Box::new(client::Call { socket, params }),
        events,
    })
}
