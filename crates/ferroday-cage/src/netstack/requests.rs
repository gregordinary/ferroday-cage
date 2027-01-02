//! The requests the stack makes of its caller before it refuses a destination
//! ([`NetStackRequest`]), and the answers that settle them ([`Requests`]).
//!
//! A request goes to the caller on one queue and its answer comes back on
//! another, and the pump waits on neither. The queue of requests is a bounded
//! [`queue`](crate::queue), which the caller can poll, and a request it has no
//! room for is not made. Each answer is followed by a [`Wake`], whose other end
//! the pump polls.
//!
//! One request stands for every attempt that the same rule would admit: a
//! resolver asks for a name's IPv4 and IPv6 addresses side by side, and asks
//! again while it waits. What waits on a request is held where it is decided,
//! by the request's [`RequestId`]: a question by the
//! [nameserver](super::nameserver), and a flow's first frame by the
//! [pump](super::pump).
//!
//! A request is open until it is answered, until the time its answer has is up,
//! or until the answer to another decides what it asks about. An answer that
//! comes after that still counts for the attempts that follow.

use std::fmt;
use std::net::SocketAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvError, RecvTimeoutError, Sender, TryRecvError, TrySendError};
use std::time::{Duration, Instant};

use super::builder::validate_rules;
use super::dns;
use super::error::NetStackError;
use super::pins::Pins;
use super::plan::Plan;
use super::policy::{DestinationRule, Transport, host_target};
use super::report::{FlowRefusal, NetStackReport, Reporter};
use crate::poll::{Wake, Woken};
use crate::queue::{Receiving, Sending};

/// The most requests open at once, and the most made and not yet taken from
/// their queue. A destination past either is refused without being asked about.
pub(super) const MAX_OPEN: usize = 32;

/// Written out as 32 in `NetStackBuilder::ask`'s, `NetStackRequests`' and
/// `FlowRefusal::TooManyAsked`'s documentation.
const _: () = assert!(MAX_OPEN == 32);

/// What a [`NetStackRequest`] asks about.
///
/// [`Display`](fmt::Display) writes it as part of a sentence: `example.com`, or
/// `tcp to 192.168.1.20:443 (printer.example), a local address`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestedDestination {
    /// A name the guest asked the stack's nameserver about. The stack has not
    /// resolved it: nothing about it leaves the host before the answer.
    #[non_exhaustive]
    Name {
        /// The name, in the spelling
        /// [`NetStackReport::QuestionRelayed`] uses.
        name: String,
    },
    /// A flow the guest opened: a TCP connection attempt, or a UDP flow's first
    /// datagram.
    #[non_exhaustive]
    Flow {
        /// The flow's transport.
        transport: Transport,
        /// The address and port the guest addressed.
        destination: SocketAddr,
        /// The name the stack's nameserver resolved to the address, where it
        /// resolved one.
        name: Option<String>,
        /// Whether the address is local: in a private range, or on one of the
        /// host's own networks, as an `@local` rule has it. A name anyone can
        /// register can resolve to one.
        local: bool,
    },
}

impl RequestedDestination {
    /// Whether the stack would still ask its caller about the destination
    /// under `plan`'s rules and answers as they stand, with the names `pins`
    /// holds.
    fn still_asks(&self, plan: &Plan, pins: Option<&Pins>) -> bool {
        match self {
            RequestedDestination::Name { name } => {
                let decided = plan.policy.decide_question(name);
                // The stack asks alike about each type a client connects by.
                decided.is_err_and(|refusal| {
                    let asked = plan.policy.suggest_question(name, dns::TYPE_A, &refusal);
                    asked.is_some()
                })
            }
            RequestedDestination::Flow {
                transport,
                destination,
                ..
            } => host_target(*transport, (*destination).into(), plan, pins)
                .is_err_and(|refused| refused.ask.is_some()),
        }
    }
}

impl fmt::Display for RequestedDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestedDestination::Name { name } => f.write_str(name),
            RequestedDestination::Flow {
                transport,
                destination,
                name,
                local,
            } => {
                write!(f, "{transport} to {destination}")?;
                if let Some(name) = name {
                    write!(f, " ({name})")?;
                }
                match local {
                    true => f.write_str(", a local address"),
                    false => Ok(()),
                }
            }
        }
    }
}

/// A request open at the pump, which what waits on it names it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct RequestId(u64);

/// What a caller made of a request.
#[derive(Debug)]
enum Answer {
    /// It allowed this rule.
    Allowed(DestinationRule),
    /// It refused the rule the request suggested.
    Refused,
    /// It dropped the request without answering.
    Dropped,
}

/// An answer on its way to the pump.
#[derive(Debug)]
struct Answered {
    id: RequestId,
    /// The rule the request suggested, which a refusal declines.
    suggested: DestinationRule,
    answer: Answer,
}

/// Where a request's answer goes: the pump's queue, and what wakes the pump to
/// read it.
#[derive(Debug, Clone)]
struct Answering {
    queue: Sender<Answered>,
    wake: Arc<Wake>,
}

/// A destination the network stack asks about before it refuses it, as
/// [`NetStackRequests`] delivers it.
///
/// What the guest attempted waits while the request is open: a question goes
/// unanswered, and a connection attempt or a datagram unacknowledged. Three
/// calls answer it:
///
/// - [`allow`](Self::allow) admits what was asked about, and
///   [`allow_rule`](Self::allow_rule) everything another rule matches. What
///   waited goes on.
/// - [`refuse`](Self::refuse) refuses it. What waited is refused, and so is
///   every later attempt a rule of the configuration does not admit, without the
///   stack asking again.
///
/// Either stands for as long as the stack is attached. A refusal stands against
/// a rule allowed later, however broad: refusing `api.example.com` and then
/// allowing `*.example.com` leaves the first refused. Neither changes what the
/// configuration's own [`allow`](super::NetStackBuilder::allow) and
/// [`deny`](super::NetStackBuilder::deny) rules decide.
///
/// Dropping an open request refuses it. One whose time is up has been refused
/// for want of an answer, and the stack asks again at the next attempt.
/// Dropping it then does nothing, and answering it still counts for the
/// attempts that follow, since a program often gives up sooner than a person
/// answers and is run again.
#[derive(Debug)]
pub struct NetStackRequest {
    id: RequestId,
    destination: RequestedDestination,
    suggested: DestinationRule,
    /// When the request's time is up; `None` where that is past what the clock
    /// counts to.
    deadline: Option<Instant>,
    /// Whether the stack serves a nameserver, without which a name rule admits
    /// nothing.
    nameserver: bool,
    /// Where the answer goes; `None` once it has gone.
    answering: Option<Answering>,
}

impl NetStackRequest {
    /// What the guest attempted.
    pub fn destination(&self) -> &RequestedDestination {
        &self.destination
    }

    /// The narrowest rule that admits what was asked about, which
    /// [`allow`](Self::allow) allows: the name, for a question, and for a flow
    /// its name or its address, on its port.
    ///
    /// A flow is named by its address where a name rule would not admit it:
    /// over UDP, to a local address, and to one the stack's nameserver resolved
    /// no name to.
    pub fn suggested(&self) -> &DestinationRule {
        &self.suggested
    }

    /// How long the request stays open unanswered: zero once its time is up,
    /// and [`Duration::MAX`] where it has no end the clock can count to.
    pub fn time_left(&self) -> Duration {
        self.deadline.map_or(Duration::MAX, |deadline| {
            deadline.saturating_duration_since(Instant::now())
        })
    }

    /// Allows the [suggested](Self::suggested) rule.
    pub fn allow(mut self) {
        let rule = self.suggested.clone();
        self.answer(Answer::Allowed(rule));
    }

    /// Allows `rule` in place of the suggested one, and so everything it
    /// matches.
    ///
    /// Where `rule` does not admit what was asked about, that is refused, and
    /// the next attempt is asked about again. The first rule taken is the
    /// request's answer, and a later call does nothing.
    ///
    /// # Errors
    ///
    /// [`NetStackError::RuleInvalid`] for a rule
    /// [`NetStackBuilder::build`](super::NetStackBuilder::build) refuses as an
    /// allow rule: one over nearly every name, or a name rule where the stack's
    /// nameserver is turned off. The request is then still to be answered.
    pub fn allow_rule(&mut self, rule: DestinationRule) -> Result<(), NetStackError> {
        validate_rules(std::slice::from_ref(&rule), self.nameserver)?;
        self.answer(Answer::Allowed(rule));
        Ok(())
    }

    /// Refuses the [suggested](Self::suggested) rule.
    pub fn refuse(mut self) {
        self.answer(Answer::Refused);
    }

    /// Sends `answer` to the pump, unless an answer has gone already.
    fn answer(&mut self, answer: Answer) {
        let Some(answering) = self.answering.take() else {
            return;
        };
        let answered = Answered {
            id: self.id,
            suggested: self.suggested.clone(),
            answer,
        };
        // A stack that has stopped takes no answer, and needs none.
        if answering.queue.send(answered).is_ok() {
            answering.wake.send();
        }
    }
}

impl Drop for NetStackRequest {
    fn drop(&mut self) {
        self.answer(Answer::Dropped);
    }
}

/// The receiving end of the network stack's requests, from
/// [`NetStackHandle::take_requests`](super::NetStackHandle::take_requests).
///
/// The stack does not wait on it. It makes at most 32 requests its reader has
/// not taken, and refuses a destination past them without asking.
///
/// The requests end once the stack has stopped and every request it made has
/// been taken: [`recv`](Self::recv) then answers [`RecvError`]. Dropping this
/// refuses the requests not yet taken, and the stack asks about nothing more. It
/// then refuses what no rule and no answer admits at once.
///
/// One reader reads at a time: a second thread's call waits for the first's to
/// return.
///
/// # In a poll loop
///
/// A program that already waits on descriptors waits for the requests with
/// them: the receiving end is a descriptor ([`AsFd`]), readable while a request
/// waits and from when the stack has stopped. Take the requests with
/// [`try_recv`](Self::try_recv) when it is readable, until that answers
/// [`TryRecvError::Empty`], or [`TryRecvError::Disconnected`] at their end.
// Not a `Reports`: a full queue there drops a report and counts it, and here
// a request is not made, which the stack has to know, since nothing then holds
// what the guest attempted.
pub struct NetStackRequests {
    /// The queue's receiving end.
    queue: Receiving<NetStackRequest>,
}

impl NetStackRequests {
    /// Waits for the next request.
    ///
    /// Answers [`RecvError`] once the stack has stopped and every request has
    /// been taken.
    pub fn recv(&self) -> Result<NetStackRequest, RecvError> {
        self.queue.recv()
    }

    /// Takes the next request, if one is waiting.
    ///
    /// Answers [`TryRecvError::Empty`] where none is, and
    /// [`TryRecvError::Disconnected`] once the stack has stopped and every
    /// request has been taken.
    pub fn try_recv(&self) -> Result<NetStackRequest, TryRecvError> {
        self.queue.try_recv()
    }

    /// Waits for the next request, for at most `timeout`.
    ///
    /// Answers [`RecvTimeoutError::Timeout`] where none arrived in that time,
    /// and [`RecvTimeoutError::Disconnected`] once the stack has stopped and
    /// every request has been taken.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<NetStackRequest, RecvTimeoutError> {
        self.queue.recv_timeout(timeout)
    }
}

impl AsFd for NetStackRequests {
    /// The descriptor a poll loop waits for the requests on, readable while a
    /// request waits and from when the stack has stopped.
    ///
    /// Register it with an event loop as readable, level-triggered, and take
    /// the requests with [`try_recv`](NetStackRequests::try_recv) each time it
    /// is readable. It can stay readable past the last request taken, and a
    /// `try_recv` or a [`recv_timeout`](NetStackRequests::recv_timeout) that
    /// finds none quiets it until the next. So a loop that polls takes with
    /// `try_recv`, since [`recv`](NetStackRequests::recv) would wait there.
    /// Once the requests have ended it is readable for good.
    ///
    /// Poll it, and neither read from it nor write to it. A duplicate, such as
    /// one an event loop that owns its descriptors takes, says the same.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.queue.as_fd()
    }
}

impl fmt::Debug for NetStackRequests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetStackRequests").finish_non_exhaustive()
    }
}

/// A request at the pump, waiting for its answer.
struct Open {
    id: RequestId,
    /// The rule it suggested, which tells an attempt it stands for.
    rule: DestinationRule,
    destination: RequestedDestination,
    /// When its time is up; `None` where that is past what the clock counts to.
    deadline: Option<Instant>,
}

/// Why no request was made for a destination the stack would ask about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Unasked {
    /// As much is asked, or waits on an answer, as the stack holds at once.
    TooMany,
    /// Nobody is there to answer.
    Unheard,
}

impl Unasked {
    /// Why the destination is refused, which the rules refused as `refusal`
    /// says.
    pub(super) fn refusal(self, refusal: FlowRefusal) -> FlowRefusal {
        match self {
            Unasked::TooMany => FlowRefusal::TooManyAsked,
            Unasked::Unheard => refusal,
        }
    }
}

/// The requests that ended in one iteration of the pump, for what waits on them
/// to be let go or refused.
#[derive(Debug, Default)]
pub(super) struct Ended {
    /// Those answered, or decided by the answer to another.
    answered: Vec<RequestId>,
    /// Those whose time was up.
    expired: Vec<RequestId>,
}

impl Ended {
    /// Why what waited on `request` is refused, where the rules and the answers
    /// still refuse it as `refusal` says and the stack would ask about it, or
    /// `None` where the request is open and it goes on waiting.
    pub(super) fn refusal(&self, request: RequestId, refusal: &FlowRefusal) -> Option<FlowRefusal> {
        if self.expired.contains(&request) {
            Some(FlowRefusal::Unanswered)
        } else if self.answered.contains(&request) {
            // Allowed by a rule that does not match it.
            Some(refusal.clone())
        } else {
            None
        }
    }
}

/// The pump's end of the requests: those open, and both queues.
pub(super) struct Requests {
    open: Vec<Open>,
    /// The number the next request takes.
    next: u64,
    /// How long a request waits for its answer.
    window: Duration,
    /// Whether the stack serves a nameserver; see [`NetStackRequest`].
    nameserver: bool,
    /// Where the requests go. Once their receiving end is gone, none is made.
    queue: Sending<NetStackRequest>,
    /// Where each request sends its answer.
    answering: Answering,
    answers: Receiver<Answered>,
    /// What the pump polls for the answers.
    woken: Woken,
}

impl Requests {
    /// The pump's end of the requests of a stack that waits `window` for an
    /// answer, and serves a nameserver where `nameserver` says, and the caller's
    /// end.
    pub(super) fn new(
        window: Duration,
        nameserver: bool,
    ) -> std::io::Result<(Requests, NetStackRequests)> {
        let (wake, woken) = Wake::new()?;
        let (queue, requests) = crate::queue::bounded(MAX_OPEN)?;
        let (answered, answers) = std::sync::mpsc::channel();
        Ok((
            Requests {
                open: Vec::new(),
                next: 0,
                window,
                nameserver,
                queue,
                answering: Answering {
                    queue: answered,
                    wake: Arc::new(wake),
                },
                answers,
                woken,
            },
            NetStackRequests { queue: requests },
        ))
    }

    /// What the pump polls for the answers, readable once one has come.
    pub(super) fn woken(&self) -> &Woken {
        &self.woken
    }

    /// The open request that suggests `rule`, for the attempt `destination`
    /// describes to wait on, made and reported to `reports` where none is open.
    pub(super) fn ask(
        &mut self,
        rule: DestinationRule,
        destination: impl FnOnce() -> RequestedDestination,
        reports: &mut Reporter,
        now: Instant,
    ) -> Result<RequestId, Unasked> {
        if let Some(open) = self.open.iter().find(|open| open.rule == rule) {
            return Ok(open.id);
        }
        if !self.queue.is_heard() {
            return Err(Unasked::Unheard);
        }
        if self.open.len() >= MAX_OPEN {
            return Err(Unasked::TooMany);
        }
        let id = RequestId(self.next);
        let destination = destination();
        let deadline = now.checked_add(self.window);
        let request = NetStackRequest {
            id,
            destination: destination.clone(),
            suggested: rule.clone(),
            deadline,
            nameserver: self.nameserver,
            answering: Some(self.answering.clone()),
        };
        // A request that did not go has no answer to give as it drops.
        match self.queue.try_send(request) {
            Ok(()) => {}
            Err(TrySendError::Full(mut request)) => {
                request.answering = None;
                return Err(Unasked::TooMany);
            }
            Err(TrySendError::Disconnected(mut request)) => {
                request.answering = None;
                return Err(Unasked::Unheard);
            }
        }
        self.next += 1;
        reports.offer(|| NetStackReport::destination_asked(&destination, &rule));
        self.open.push(Open {
            id,
            rule,
            destination,
            deadline,
        });
        Ok(id)
    }

    /// Takes the answers that have come into `plan`'s rules, and ends the
    /// requests they settle and those whose time is up as of `now`. `pins` holds
    /// the names a flow is decided by.
    ///
    /// Answers `None` where nothing has changed. Otherwise what waits is decided
    /// again, whichever request it waits on, since an answer can admit or refuse
    /// more than its own request asked about.
    pub(super) fn settle(
        &mut self,
        plan: &mut Plan,
        pins: Option<&Pins>,
        now: Instant,
    ) -> Option<Ended> {
        let mut ended = Ended::default();
        let mut changed = false;
        while let Ok(answered) = self.answers.try_recv() {
            let Answered {
                id,
                suggested,
                answer,
            } = answered;
            let open = self.open.iter().any(|open| open.id == id);
            let Some(answers) = &mut plan.policy.answers else {
                continue;
            };
            match answer {
                Answer::Allowed(rule) => answers.grant(rule),
                Answer::Refused => answers.decline(suggested),
                Answer::Dropped if open => answers.decline(suggested),
                // Its time was up, or another's answer had settled it.
                Answer::Dropped => continue,
            }
            changed = true;
            // Before the next answer is read: a caller that allows a broad rule
            // and drops the requests it settles refuses none of them.
            self.open.retain(|open| {
                let waits = open.id != id && open.destination.still_asks(plan, pins);
                if !waits {
                    ended.answered.push(open.id);
                }
                waits
            });
        }
        self.open.retain(|open| {
            let waits = open.deadline.is_none_or(|deadline| now < deadline);
            if !waits {
                ended.expired.push(open.id);
            }
            waits
        });
        (changed || !ended.expired.is_empty()).then_some(ended)
    }

    /// The time until the nearest request's is up, for the pump's poll timeout.
    pub(super) fn next_deadline(&self, now: Instant) -> Option<Duration> {
        self.open
            .iter()
            .filter_map(|open| open.deadline)
            .map(|deadline| deadline.saturating_duration_since(now))
            .min()
    }
}
