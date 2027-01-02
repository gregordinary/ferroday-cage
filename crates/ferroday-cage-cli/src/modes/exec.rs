//! `--exec`: the command line of a client that has a serving session run a
//! further command, which takes that command's settings and the command
//! after them, since the session already holds the sandbox.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::process::ExitCode;

use ferroday_cage::Stdio;

use crate::args::{Invocation, Options, selected};
use crate::launch::open_event_stream;
use crate::{client, events, parent, session};

/// What `--exec` asks for: the call to a session's socket, and where the run
/// says what it says.
pub(crate) struct ExecRequest {
    pub(crate) call: Box<client::Call>,
    /// `--events`: where the run says what it says, in place of standard
    /// error.
    pub(crate) events: Option<PathBuf>,
    /// `--die-with-parent`: whether the client ends when the process that
    /// started it does, and its command with it.
    pub(crate) die_with_parent: bool,
}

/// An `--exec` invocation, from the options its command line gave.
///
/// The client takes a further command's settings and the command after them.
/// Every other flag configures a sandbox, which the session already holds, so
/// naming one is a usage error rather than a setting with no effect. As in a
/// launch, everything from the command on is the command's, `--help` among it.
///
/// Each setting is spelled as a launch spells the one it shares and read from
/// the options a launch reads it from, then written as the session's request
/// carries it: paths and names as bytes, durations as seconds.
pub(crate) fn exec_invocation(options: Options) -> Result<Invocation, String> {
    let socket = selected(options.exec_socket);
    let process = options.process;
    // A terminal is all three of the command's streams, as for a launch, and
    // the session refuses a stream stated beside one.
    if options.terminal && matches!(process.stdin, Some(Stdio::Null)) {
        return Err("--terminal cannot be used with --stdin null".to_string());
    }
    let mut command_line = process.command_line.into_iter();
    let command = command_line
        .next()
        .ok_or_else(|| "--exec requires a command to run in the session's sandbox".to_string())?;
    let bytes = |value: OsString| events::Bytes(value.into_vec());
    let params = session::ExecParams {
        command: bytes(command),
        args: command_line.map(bytes).collect(),
        env: process
            .setenv
            .into_iter()
            .map(|(name, value)| (bytes(name), bytes(value)))
            .collect(),
        cwd: process.chdir.map(|cwd| bytes(cwd.into_os_string())),
        path_lookup: options.path_lookup,
        // On a terminal the client passes nothing: the session hands the
        // terminal over, and the client states its size when it runs.
        stdin: match process.stdin {
            Some(Stdio::Null) => session::Disposition::Null,
            _ if options.terminal => session::Disposition::Null,
            _ => session::Disposition::Passed,
        },
        stdout: streams_of(options.terminal),
        stderr: streams_of(options.terminal),
        terminal: None,
        timeout: options.timeout.map(|timeout| timeout.as_secs_f64()),
        kill_after: options.kill_after.map(|grace| grace.as_secs_f64()),
    };
    Ok(Invocation::Exec(ExecRequest {
        call: Box::new(client::Call {
            socket,
            params,
            terminal: options.terminal,
        }),
        events: options.events,
        die_with_parent: options.die_with_parent,
    }))
}

/// Where the command's output goes: to the client's own streams, or nowhere of
/// the request's where the command runs on a terminal.
fn streams_of(terminal: bool) -> session::Disposition {
    match terminal {
        true => session::Disposition::Null,
        false => session::Disposition::Passed,
    }
}

impl ExecRequest {
    /// Runs the call in the session's sandbox, saying what the run says on
    /// the event stream where one is named.
    pub(crate) fn run(self) -> ExitCode {
        let ExecRequest {
            call,
            events,
            die_with_parent,
        } = self;
        let ready = open_event_stream(events.as_deref()).and_then(|()| match die_with_parent {
            true => parent::die_with_it(),
            false => Ok(()),
        });
        match ready {
            Ok(()) => client::run(*call),
            Err(code) => code,
        }
    }
}
