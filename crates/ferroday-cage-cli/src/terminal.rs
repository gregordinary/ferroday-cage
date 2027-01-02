//! `fcage`'s side of `--terminal`: the decisions a binary makes and a library
//! does not. What tells `--approve` that a person is there to answer is one
//! more of them.
//!
//! The relay is [`ferroday_cage::relay`]. What is left here is what it
//! deliberately will not do on a caller's behalf: read the terminal `fcage` was
//! started from, decide whether that terminal is one at all, and install the
//! panic hook that restores it. All three are ambient readings of the process,
//! which a binary may make and a library may not.

use std::os::fd::AsFd;
use std::time::Duration;

use ferroday_cage::relay::{Escalation, Relay, RelayError, Remote, Signals, install_panic_restore};
use ferroday_cage::{Pty, Running, Terminal};
use rustix::termios;

use crate::exit::{Ended, Failure};

/// Whether `stream` is a terminal.
pub fn is_terminal(stream: impl AsFd) -> bool {
    termios::tcgetattr(stream).is_ok()
}

/// Whether `fcage`'s own standard input is a terminal.
///
/// Decides raw mode and the restoration that follows it, and nothing else. A run
/// whose input is a pipe still relays; it simply has no terminal of its own to
/// put into raw mode or restore.
fn caller_is_terminal() -> bool {
    is_terminal(rustix::stdio::stdin())
}

/// Whether a person can be asked something and answer it: `fcage`'s standard
/// input and its standard output are both a terminal.
pub fn has_a_person() -> bool {
    caller_is_terminal() && is_terminal(rustix::stdio::stdout())
}

/// The terminal to allocate for the sandbox: the caller's own size where there
/// is one, and the stated default otherwise.
///
/// The ambient read the library refuses to make. It is legitimate here: a binary
/// may read the terminal it was started from.
///
/// A dimension the caller's terminal reports as zero lands on
/// [`Terminal`]'s default, which is where the rule that zero means *unknown*
/// rather than *empty* is stated. A `--terminal` run from a script, where there
/// is no terminal to ask, degrades to a plain byte relay around a sandbox that
/// still has a real terminal of its own, at 80x24.
pub fn terminal_for_caller() -> Terminal {
    match termios::tcgetwinsize(rustix::stdio::stdin()) {
        Ok(size) => Terminal::new().size(size.ws_row, size.ws_col),
        Err(_) => Terminal::new(),
    }
}

/// The relay's signals, installed for a run's one session and given back to
/// the process when this drops.
///
/// The library blocks the relayed signals for as long as the process lives,
/// and a dropped handle leaves them blocked with nothing reading them, so
/// `fcage` winding down after its session, or failing before it, would ignore
/// a `^C` and a `SIGTERM`. `fcage` relays one session, so it gives them back
/// as soon as that session is over, or will not happen.
pub struct HeldSignals(Option<Signals>);

impl HeldSignals {
    /// Installs the relay's signals; see [`Signals::install`].
    pub fn install() -> Result<HeldSignals, RelayError> {
        Signals::install().map(|signals| HeldSignals(Some(signals)))
    }
}

impl Drop for HeldSignals {
    fn drop(&mut self) {
        if let Some(signals) = self.0.take() {
            // Left blocked where the mask cannot be restored, as a dropped
            // handle leaves them; there is nothing else to do about it.
            let _ = signals.release();
        }
    }
}

/// Drives an interactive session to its end and returns how the command ended.
///
/// An [`Ended`] with no status means the timeout expired,
/// whatever became of the command afterwards — the same convention the
/// non-terminal path follows, because both drive the same [`Escalation`].
pub fn relay(
    mut running: Running<'_>,
    pty: Pty,
    signals: HeldSignals,
    timeout: Option<Duration>,
    kill_after: Duration,
) -> Result<Ended, Failure> {
    let held = signals
        .0
        .as_ref()
        .expect("installed signals are held until dropped");
    let status = between_the_callers_terminal(|relay| {
        relay
            .escalation(Escalation::new(timeout, kill_after))
            .run(&mut running, &pty, held)
    });
    let usage = running.usage();
    match status {
        Ok(status) => Ok(Ended { status, usage }),
        Err(error) => Err(Failure::from(error).using(usage)),
    }
}

/// Relays `fcage`'s own terminal to `pty`, the terminal of a command a session
/// holds, until `remote` reports the command's end or the terminal closes.
///
/// `fcage --exec --terminal`'s side of [`relay`]: the same relay between the
/// same descriptors, with the session in the place of a handle.
pub fn relay_remote(
    remote: &mut dyn Remote,
    pty: &Pty,
    signals: &Signals,
) -> Result<(), RelayError> {
    between_the_callers_terminal(|relay| relay.run_remote(remote, pty, signals))
}

/// Runs `drive` with the relay between `fcage`'s standard input and output,
/// in raw mode where its input is a terminal, and with the lines `fcage`
/// writes meanwhile ended for a terminal in that mode.
fn between_the_callers_terminal<T>(drive: impl FnOnce(Relay<'_>) -> T) -> T {
    let interactive = caller_is_terminal();
    if interactive {
        // The hook is the binary's to install: setting one is process-global,
        // and what it buys — restoration before a backtrace prints, which a
        // guard's drop cannot arrange — only matters to a program that prints
        // one.
        install_panic_restore();
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    // Lines `fcage` writes while the relay runs, a network stack's or a
    // forward's reports among them, go to a terminal in raw mode where standard
    // error is one.
    let raw_stderr = interactive && is_terminal(rustix::stdio::stderr());
    let _lines = crate::output::RawLines::hold(raw_stderr);
    drive(Relay::new(stdin.as_fd(), stdout.as_fd()).raw(interactive))
}
