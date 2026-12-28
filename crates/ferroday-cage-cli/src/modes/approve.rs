//! `--approve`: the command line of a client that puts the requests of a run
//! with `--netstack-ask` to a person at a terminal. The socket is all it takes.

use std::path::PathBuf;
use std::process::ExitCode;

use crate::args::{Invocation, Options};
use crate::netstack;

/// What `--approve` asks for: the socket the run asks on.
pub(crate) struct ApproveRequest {
    pub(crate) socket: PathBuf,
}

/// An `--approve` invocation, from the options its command line gave.
pub(crate) fn approve_invocation(options: Options) -> Result<Invocation, String> {
    // The walk established that the flag is present, so this is a guard
    // rather than a live path.
    let socket = options
        .approve
        .ok_or_else(|| "--approve requires a value".to_string())?;
    Ok(Invocation::Approve(ApproveRequest { socket }))
}

impl ApproveRequest {
    /// Puts the run's requests to the person until either is done.
    pub(crate) fn run(self) -> ExitCode {
        netstack::approve(&self.socket)
    }
}
