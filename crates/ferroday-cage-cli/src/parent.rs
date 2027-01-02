//! `--die-with-parent`: an `fcage` that ends when the process that started it
//! does.
//!
//! The library ties a sandbox to `fcage`, and nothing ties `fcage` to its own
//! caller: one whose caller is killed is adopted by another process and runs
//! on, its sandbox with it. The kernel ends it instead, through the signal it
//! sends a process whose parent has gone.
//!
//! That signal is `SIGKILL`. Any other can be held up: `--exec` and a terminal
//! forward `SIGTERM` to a command that may ignore it, and a caller that has gone
//! is there to send no second one.

use std::process::ExitCode;

use rustix::process::{Signal, getppid, set_parent_process_death_signal};

use crate::events::Fault;
use crate::exit::fail;

/// Has the kernel kill `fcage` when its parent ends, and answers the exit
/// status of a run that cannot be tied, the failure said.
///
/// The parent is the thread that started `fcage`: the kernel sends the signal
/// as that thread exits, whether or not its process goes on.
///
/// A parent that ends before the kernel is asked sends nothing. One that ends
/// during this call shows as a change of parent, and the run is refused. One
/// that had gone before it cannot be told from a parent that is there.
pub(crate) fn die_with_it() -> Result<(), ExitCode> {
    let parent = getppid();
    set_parent_process_death_signal(Some(Signal::KILL)).map_err(|errno| {
        fail(Fault::doing(
            "fcage",
            "tying fcage to the process that started it, for --die-with-parent",
            &std::io::Error::from(errno),
        ))
    })?;
    if getppid() != parent {
        return Err(fail(format_args!(
            "the process that started fcage has ended, and --die-with-parent ends fcage with it"
        )));
    }
    Ok(())
}
