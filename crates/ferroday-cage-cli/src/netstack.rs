//! The native network stack's reports, written on standard error.
//!
//! The stack reports each flow of the sandbox's that it carries or refuses, and
//! each question its nameserver relays or refuses, and why, and each server it
//! reads a flow to ask for. Under destination
//! rules, `--netstack-allow` or `--netstack-deny`, `fcage` writes every
//! refusal, so the command's caller reads why a connection or a lookup failed.
//! `--netstack-log` writes every report, carried flows and relayed questions
//! too, which with no rules is a log of where the sandbox goes, by name, and
//! `--netstack-report-servers` has the stack read every flow for its server.
//! Every run writes the connections the stack cut short at the run's end, since
//! what they carried is lost. Each is one line, or on an event stream one
//! `network` event:
//!
//! ```text
//! fcage: the network stack refused tcp from 10.0.2.15:41234 to 192.0.2.1:443: no allow rule admits it
//! fcage: the network stack refused the A question for example.net from 10.0.2.15:53140: no allow rule admits it
//! ```
//!
//! A thread of its own takes the reports from the stack and hands each line to
//! the run's [`Reports`](crate::output::Reports) thread, which the forwards'
//! reports share, so neither the stack nor this thread waits on standard
//! error's reader. The stack drops a report its queue has no room for, and the
//! writer one it holds no room for. Each counts what it dropped, and the count
//! is written once the run ends.
//!
//! Under `--netstack-learn` the same thread hands every report to a
//! [`Learner`], written or not, which makes the run's allow rules of them
//! ([`learn`]).
//!
//! Under `--netstack-ask` the stack asks before it refuses a destination no
//! rule matches, and the clients of a socket answer ([`ask`]). `--approve` is
//! the client a person answers through ([`approve`](mod@approve)).

mod approve;
mod ask;
mod learn;

pub(crate) use approve::run as approve;
pub(crate) use ask::Asking;
pub(crate) use learn::{LearnFile, Learner, unbounded};

use std::io;
use std::thread::JoinHandle;

use ferroday_cage::{NetStackReport, Reports};

use crate::events::{self, Event};
use crate::output::Reporter;

/// Which of the stack's reports a run writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Shown {
    /// The flows it cut short at the run's end alone: every other run, since
    /// what a command sent is lost there with nothing else to say so.
    #[default]
    Cuts,
    /// Its refusals and the cuts: a run with destination rules, or one that asks.
    Refusals,
    /// Every report: a run with `--netstack-log`.
    Every,
}

impl Shown {
    /// What a run writes: every report under `--netstack-log`, the refusals
    /// where something can refuse, destination rules or an answer, and the
    /// flows cut short alone otherwise.
    pub(crate) fn of(log: bool, ruled: bool) -> Shown {
        match (log, ruled) {
            (true, _) => Shown::Every,
            (false, true) => Shown::Refusals,
            (false, false) => Shown::Cuts,
        }
    }

    /// Whether the run writes `report`.
    fn writes(self, report: &NetStackReport) -> bool {
        match (self, report) {
            // That the stack asks is said once, by what puts it to the clients,
            // under the id they answer to.
            (_, NetStackReport::DestinationAsked { .. }) => false,
            (Shown::Every, _) | (_, NetStackReport::FlowCut { .. }) => true,
            (Shown::Refusals, report) => report.is_refusal(),
            (Shown::Cuts, _) => false,
        }
    }
}

/// The thread that hands the stack's reports to the run's writer, and to its
/// learner.
pub(crate) struct StackReports {
    /// The thread, which ends once the stack has stopped and every report has
    /// been handed on, with the learner it was given.
    thread: JoinHandle<Option<Learner>>,
}

impl StackReports {
    /// Starts handing the reports `shown` selects from `reports` to
    /// `reporter`, and every one to `learner`, where the run has one.
    pub(crate) fn start(
        reports: Reports<NetStackReport>,
        shown: Shown,
        learner: Option<Learner>,
        reporter: Reporter,
    ) -> io::Result<StackReports> {
        let thread = std::thread::Builder::new()
            .name("fcage-netstack-reports".to_string())
            .spawn(move || hand_on(&reports, shown, learner, &reporter))?;
        Ok(StackReports { thread })
    }

    /// Waits until every report has been handed on, which is once the stack
    /// has stopped, and hands back the learner, which has then taken them all.
    pub(crate) fn finish(self) -> Option<Learner> {
        // A thread that panicked has nothing left to hand on.
        self.thread.join().ok().flatten()
    }
}

/// Hands each report `shown` selects to `reporter`, as a line of `fcage`'s, and
/// each one to `learner`, until the stack has stopped, and then how many
/// reports the stack dropped, where it dropped any and the run writes more than
/// the cuts.
fn hand_on(
    reports: &Reports<NetStackReport>,
    shown: Shown,
    mut learner: Option<Learner>,
    reporter: &Reporter,
) -> Option<Learner> {
    while let Ok(report) = reports.recv() {
        if let Some(learner) = &mut learner {
            learner.note(&report);
        }
        if shown.writes(&report) {
            reporter.offer(events::network(&report));
        }
    }
    let dropped = reports.dropped();
    if dropped > 0 && (shown != Shown::Cuts || learner.is_some()) {
        reporter.offer(Event::queue_full("network", "the network stack", dropped));
    }
    if let Some(learner) = &mut learner {
        learner.missed(dropped);
    }
    learner
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_writes_what_its_flags_ask_for() {
        assert_eq!(Shown::of(false, false), Shown::Cuts);
        assert_eq!(Shown::of(false, true), Shown::Refusals);
        assert_eq!(Shown::of(true, false), Shown::Every);
        assert_eq!(Shown::of(true, true), Shown::Every);
    }
}
