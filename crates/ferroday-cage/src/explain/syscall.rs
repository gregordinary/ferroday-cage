//! What a launch's seccomp filters answer a system call.
//!
//! A launch installs up to six filters: the keyring filter where the kernel
//! refuses it a session keyring, the network, process, mount and memfd filters
//! where its configuration calls for each, and the caller's policy last. The
//! kernel runs every one over each call and takes the most severe answer, and
//! between two of the same severity the answer of the one installed later.
//!
//! [`explain`] does the same over the programs the plan holds, with the
//! evaluator the launch's own listener answers by. An argument the query does
//! not state is unknown rather than zero: every branch a filter takes on it is
//! followed, so the finding lists each answer the filter can give.

use std::fmt;
use std::str::FromStr;

use super::{
    Decision, DependsOn, Explanation, Finding, Mechanism, Setting, SettingKind, Subject, Verdict,
};
use crate::mechanism::seccomp::eval::{self, Call, Ran};
use crate::mechanism::seccomp::{
    self, NATIVE_AUDIT_ARCH, NetworkFilter, RET_ACTION_FULL, RET_ALLOW, RET_DATA, RET_ERRNO,
    RET_KILL_THREAD, RET_LOG, RET_TRACE, RET_TRAP, RET_USER_NOTIF,
};
use crate::mechanism::{Confinement, LaunchPlan, SockFilter};
use crate::roster::write_series;

/// A system call to explain: which call, and the arguments that are known.
///
/// The call is one of the host's architecture, by its number or its name. Each
/// of its six arguments is a number or is left unstated. A filter that reads
/// an unstated argument is followed down every branch it could take, so the
/// answer says what the call's fate depends on.
///
/// As text, a query is the call and then its arguments, separated by commas:
/// `mount`, `socket,16,3`, or `ioctl,,0x5412`, where the first argument is
/// unstated. The call is a name or a number, and a number is decimal or
/// hexadecimal after `0x`.
///
/// ```
/// use ferroday_cage::SyscallQuery;
///
/// let query: SyscallQuery = "ioctl,,0x5412".parse().unwrap();
/// assert_eq!(query.name(), Some("ioctl"));
/// assert_eq!(query.arguments()[..2], [None, Some(0x5412)]);
/// assert_eq!(query.to_string(), "ioctl,,0x5412");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct SyscallQuery {
    /// The call's number in the host architecture's table.
    number: u32,
    /// Its name there, where the table has one for the number.
    name: Option<&'static str>,
    /// The six arguments, each stated or not.
    #[cfg_attr(feature = "serde", serde(serialize_with = "stated_arguments"))]
    arguments: [Option<u64>; 6],
}

/// Writes the arguments a query states, each with its position from 0, since
/// not every format has a way to write one that is not stated.
#[cfg(feature = "serde")]
fn stated_arguments<S: serde::Serializer>(
    arguments: &[Option<u64>; 6],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    /// One stated argument.
    #[derive(serde::Serialize)]
    struct Stated {
        index: u8,
        value: u64,
    }
    serializer.collect_seq(
        (0u8..)
            .zip(arguments)
            .filter_map(|(index, argument)| argument.map(|value| Stated { index, value })),
    )
}

impl SyscallQuery {
    /// A query about the call numbered `number` on the host's architecture,
    /// with no argument stated, or `None` for a number no call can have: a
    /// negative one, or one past 32 bits.
    pub fn new(number: i64) -> Option<SyscallQuery> {
        let narrowed = u32::try_from(number).ok()?;
        Some(SyscallQuery {
            number: narrowed,
            name: seccomp::syscall_name(number),
            arguments: [None; 6],
        })
    }

    /// A query about the call `name` names on the host's architecture, with no
    /// argument stated, or `None` where the host has no call of that name.
    ///
    /// The name is the kernel's, spelled exactly, as a seccomp rule's is.
    pub fn named(name: &str) -> Option<SyscallQuery> {
        SyscallQuery::new(seccomp::syscall_number(name)?)
    }

    /// States the call's arguments, from the first: `Some` for one that is
    /// known, `None` for one that is not.
    pub fn with_arguments(mut self, arguments: [Option<u64>; 6]) -> SyscallQuery {
        self.arguments = arguments;
        self
    }

    /// The call's number on the host's architecture.
    pub fn number(&self) -> i64 {
        i64::from(self.number)
    }

    /// The call's name, or `None` where the host's table has none for its
    /// number.
    pub fn name(&self) -> Option<&'static str> {
        self.name
    }

    /// The call's six arguments, each stated or not.
    pub fn arguments(&self) -> [Option<u64>; 6] {
        self.arguments
    }

    /// The call as the evaluator takes it, an unstated argument as zero, and
    /// the words of it that are unstated.
    fn call(&self) -> (Call, u16) {
        let stated = self.arguments.map(|argument| argument.unwrap_or(0));
        let unstated: Vec<u32> = (0u32..)
            .zip(&self.arguments)
            .filter(|(_, argument)| argument.is_none())
            .map(|(index, _)| index)
            .collect();
        (
            Call::new(NATIVE_AUDIT_ARCH, self.number, &stated),
            eval::unstated_words(&unstated),
        )
    }

    /// Whether the query states no argument at all.
    fn states_nothing(&self) -> bool {
        self.arguments.iter().all(Option::is_none)
    }
}

impl fmt::Display for SyscallQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name {
            Some(name) => f.write_str(name)?,
            None => write!(f, "{}", self.number)?,
        }
        let stated = self
            .arguments
            .iter()
            .rposition(Option::is_some)
            .map_or(0, |last| last + 1);
        for argument in self.arguments.iter().take(stated) {
            match argument {
                // A small number reads best in decimal, and a flag word or a
                // request in hexadecimal.
                Some(value) if *value < 1024 => write!(f, ",{value}")?,
                Some(value) => write!(f, ",{value:#x}")?,
                None => f.write_str(",")?,
            }
        }
        Ok(())
    }
}

/// The error from parsing a [`SyscallQuery`] that names no call of the host's,
/// or states an argument that is no number, or more than six.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseSyscallQueryError {
    text: String,
    flaw: QueryFlaw,
}

/// What is wrong with a system call query's text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum QueryFlaw {
    /// The call is neither a name of the host's table nor a number.
    Call(String),
    /// An argument is no number.
    Argument(String),
    /// More than six arguments.
    Count,
}

impl ParseSyscallQueryError {
    /// The text that was refused, as it was given.
    ///
    /// Named `text` on every parse error in this crate, so a caller moving
    /// between them does not have to check.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for ParseSyscallQueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = &self.text;
        match &self.flaw {
            QueryFlaw::Call(call) => write!(
                f,
                "{text:?} names no system call: {call:?} is neither a call of this \
                 architecture nor a number"
            ),
            QueryFlaw::Argument(argument) => write!(
                f,
                "{text:?} states the argument {argument:?}, which is no number: write one in \
                 decimal, or in hexadecimal after 0x, or leave it empty"
            ),
            QueryFlaw::Count => write!(
                f,
                "{text:?} states more than six arguments, and a system call takes six"
            ),
        }
    }
}

impl std::error::Error for ParseSyscallQueryError {}

/// A number as a query writes one: decimal, or hexadecimal after `0x`.
fn literal(text: &str) -> Option<u64> {
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => crate::number::digits_in(hex, 16),
        None => crate::number::digits(text),
    }
}

impl FromStr for SyscallQuery {
    type Err = ParseSyscallQueryError;

    fn from_str(text: &str) -> Result<SyscallQuery, ParseSyscallQueryError> {
        let refuse = |flaw| ParseSyscallQueryError {
            text: text.to_string(),
            flaw,
        };
        let mut parts = text.split(',').map(str::trim);
        let call = parts.next().unwrap_or("");
        let query = SyscallQuery::named(call)
            .or_else(|| SyscallQuery::new(i64::try_from(literal(call)?).ok()?))
            .ok_or_else(|| refuse(QueryFlaw::Call(call.to_string())))?;
        let mut arguments = [None; 6];
        let mut slots = arguments.iter_mut();
        for part in parts {
            let slot = slots.next().ok_or_else(|| refuse(QueryFlaw::Count))?;
            if !part.is_empty() {
                let value =
                    literal(part).ok_or_else(|| refuse(QueryFlaw::Argument(part.to_string())))?;
                *slot = Some(value);
            }
        }
        Ok(query.with_arguments(arguments))
    }
}

/// Reads `bytes` as a system call query's text, for a fuzz target: it may not
/// panic, a refusal names the text refused, and a query that parses is written
/// back in text that parses to an equal query and is written back the same.
#[cfg(any(test, fuzzing))]
pub(super) fn exercise(bytes: &[u8]) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let query = match text.parse::<SyscallQuery>() {
        Ok(query) => query,
        Err(err) => {
            assert_eq!(err.text(), text);
            return;
        }
    };
    let written = query.to_string();
    let reread = written
        .parse::<SyscallQuery>()
        .unwrap_or_else(|err| panic!("{text:?} is written {written:?}, which is refused: {err}"));
    assert_eq!(reread, query, "{text:?} is written {written:?}");
    assert_eq!(reread.to_string(), written);
}

/// What a seccomp filter answers a system call.
///
/// A second type beside `SeccompAction`, which names the actions a policy
/// written as rules can take. A precompiled program can
/// answer with any action the kernel has, and this names those too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum FilterAnswer {
    /// The call runs.
    Allow,
    /// The call runs, and the kernel logs it.
    Log,
    /// The call fails with this error number, without running.
    Errno(u16),
    /// The thread is sent `SIGSYS` in place of the call.
    Trap,
    /// The call is handed to the process's tracer, and fails with `ENOSYS`
    /// where it has none.
    Trace,
    /// The call is held for the filter's listener, whose answer it returns.
    Notify,
    /// The thread that made the call is killed.
    KillThread,
    /// The process that made the call is killed.
    KillProcess,
}

impl FilterAnswer {
    /// What the kernel does with the `SECCOMP_RET_*` value `ret`.
    ///
    /// An errno past 4095 is answered as 4095, and an action the kernel does
    /// not know kills the process.
    fn of(ret: u32) -> FilterAnswer {
        match ret & RET_ACTION_FULL {
            RET_ALLOW => FilterAnswer::Allow,
            RET_LOG => FilterAnswer::Log,
            RET_ERRNO => FilterAnswer::Errno((ret & RET_DATA).min(4095) as u16),
            RET_TRAP => FilterAnswer::Trap,
            RET_TRACE => FilterAnswer::Trace,
            RET_USER_NOTIF => FilterAnswer::Notify,
            RET_KILL_THREAD => FilterAnswer::KillThread,
            _ => FilterAnswer::KillProcess,
        }
    }

    /// Whether the call runs.
    fn runs(self) -> bool {
        matches!(self, FilterAnswer::Allow | FilterAnswer::Log)
    }

    /// Whether the call is handed to something that decides it during the run.
    fn hands_on(self) -> bool {
        matches!(self, FilterAnswer::Trace | FilterAnswer::Notify)
    }

    /// Whether the call does not run, whatever else happens.
    fn refuses(self) -> bool {
        !self.runs() && !self.hands_on()
    }
}

impl fmt::Display for FilterAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FilterAnswer::Allow => f.write_str("allowed"),
            FilterAnswer::Log => f.write_str("allowed and logged"),
            FilterAnswer::Errno(errno) => match seccomp::errno_name(i32::from(*errno)) {
                Some(name) => f.write_str(name),
                None => write!(f, "errno {errno}"),
            },
            FilterAnswer::Trap => f.write_str("SIGSYS"),
            FilterAnswer::Trace => f.write_str("handed to a tracer"),
            FilterAnswer::Notify => f.write_str("handed to a listener"),
            FilterAnswer::KillThread => f.write_str("the thread is killed"),
            FilterAnswer::KillProcess => f.write_str("the process is killed"),
        }
    }
}

/// What one seccomp filter answers the call of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct SyscallDecision {
    /// Each answer the filter can give the call, the most severe first. One
    /// answer where the arguments the query states settle it.
    ///
    /// A filter is followed down both branches of every test it makes on
    /// something the query did not state, so an answer may be listed that no
    /// value of the unstated arguments reaches. None is missing, unless
    /// [`complete`](Self::complete) says so.
    pub answers: Vec<FilterAnswer>,
    /// What the filter reads on the way to its answer that the query did not
    /// state: arguments, and the address the call is made from.
    pub reads: Vec<DependsOn>,
    /// Whether [`answers`](Self::answers) holds every answer the filter can
    /// give. It does not where the program returns a value it computed from
    /// something unstated, or has more branches than were followed.
    pub complete: bool,
    /// Whether the kernel's verifier takes the filter's program. One it
    /// refuses is a caller's precompiled program, and the launch fails where
    /// it installs it.
    pub accepted: bool,
    /// Whether the query stated no argument, which words the decision
    /// differently.
    #[cfg_attr(feature = "serde", serde(skip))]
    whatever: bool,
}

impl SyscallDecision {
    /// The one answer the filter gives the call, where the query settles it.
    fn settled(&self) -> Option<FilterAnswer> {
        match (&self.answers[..], self.complete) {
            (&[answer], true) => Some(answer),
            _ => None,
        }
    }

    /// Whether the call does not run under the filter whatever the query left
    /// unstated: every answer it can give refuses it.
    fn always_refuses(&self) -> bool {
        self.complete
            && !self.answers.is_empty()
            && self.answers.iter().all(|answer| answer.refuses())
    }
}

impl fmt::Display for SyscallDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.accepted {
            return f.write_str("the kernel refuses the program, so the launch fails");
        }
        if let Some(answer) = self.settled() {
            answer.fmt(f)?;
            return match (self.whatever, self.reads.is_empty()) {
                (true, _) => f.write_str(", whatever the arguments"),
                (false, true) => Ok(()),
                (false, false) => f.write_str(", whatever the arguments left out"),
            };
        }
        f.write_str("depends on ")?;
        match self.reads.is_empty() {
            true => f.write_str("a value the program computes")?,
            false => write_series(f, &self.reads, " and ")?,
        }
        if !self.answers.is_empty() {
            f.write_str(": ")?;
            write_series(f, &self.answers, " or ")?;
            if !self.complete {
                f.write_str(", among others")?;
            }
        }
        Ok(())
    }
}

/// How many runs of one program a decision follows before it stops and says
/// it is incomplete. Each run is one path through the program's tests of what
/// the query did not state, and takes at most the program's length in steps.
const MAX_RUNS: usize = 4096;

/// What `program` answers `call`, down every branch it takes on the words of
/// `unstated`. Each answer is a `SECCOMP_RET_*` value, the most severe first.
struct Answers {
    /// The values answered.
    values: Vec<u32>,
    /// The unstated words read on the way to them.
    reads: u16,
    /// Whether `values` holds every one.
    complete: bool,
    /// Whether the kernel's verifier takes the program.
    accepted: bool,
}

/// The severity the kernel orders two answers by, the most severe the least:
/// the action as a signed number.
fn severity(ret: u32) -> i32 {
    (ret & RET_ACTION_FULL) as i32
}

impl Answers {
    /// Runs `program` over `call` once for each path through its tests of the
    /// unstated words.
    ///
    /// The paths are taken in order: each run follows the choices of the one
    /// before up to its last test taken the first way, takes that test the
    /// other way, and takes every later test the first way.
    fn of(program: &[SockFilter], call: &Call, unstated: u16) -> Answers {
        let mut answers = Answers {
            values: Vec::new(),
            reads: 0,
            complete: true,
            accepted: eval::accepted(program),
        };
        if !answers.accepted {
            answers.complete = false;
            return answers;
        }
        // The branch taken at each unstated test of the run at hand.
        let mut path: Vec<bool> = Vec::new();
        for _ in 0..MAX_RUNS {
            let mut met = 0usize;
            let mut reads = 0u16;
            let ran = eval::execute_choosing(program, call, unstated, |words| {
                reads |= words;
                let taken = match path.get(met) {
                    Some(&taken) => taken,
                    None => {
                        path.push(false);
                        false
                    }
                };
                met += 1;
                Some(taken)
            });
            answers.reads |= reads;
            match ran {
                Ran::Answered(ret) if answers.values.contains(&ret) => {}
                Ran::Answered(ret) => answers.values.push(ret),
                Ran::Rests(words) => {
                    answers.reads |= words;
                    answers.complete = false;
                }
                Ran::Refused => answers.complete = false,
            }
            path.truncate(met);
            while path.last() == Some(&true) {
                path.pop();
            }
            match path.last_mut() {
                Some(last) => *last = true,
                None => {
                    answers.values.sort_by_key(|ret| severity(*ret));
                    return answers;
                }
            }
        }
        answers.complete = false;
        answers.values.sort_by_key(|ret| severity(*ret));
        answers
    }

    /// The one value answered, where the query settles it.
    fn settled(&self) -> Option<u32> {
        match (&self.values[..], self.complete) {
            (&[ret], true) => Some(ret),
            _ => None,
        }
    }

    /// The decision a finding states.
    fn decision(&self, query: &SyscallQuery) -> SyscallDecision {
        let (arguments, call_site) = eval::words_arguments(self.reads);
        let mut answers: Vec<FilterAnswer> = Vec::new();
        for answer in self.values.iter().map(|ret| FilterAnswer::of(*ret)) {
            if !answers.contains(&answer) {
                answers.push(answer);
            }
        }
        SyscallDecision {
            answers,
            reads: (0..6u8)
                .filter(|index| arguments & (1 << index) != 0)
                .map(DependsOn::Argument)
                .chain(call_site.then_some(DependsOn::CallSite))
                .collect(),
            complete: self.complete,
            accepted: self.accepted,
            whatever: query.states_nothing(),
        }
    }
}

/// One filter of a launch, as the explanation reads it.
struct Filter {
    /// Which filter it is.
    mechanism: Mechanism,
    /// Its program.
    program: &'static [SockFilter],
    /// The settings that have the launch install it.
    settings: Vec<Setting>,
}

/// The launch's own filters that a launch of `plan` installs whatever the
/// kernel answers it, in the order it installs them, which is the command
/// stage's own.
fn own_filters(plan: &LaunchPlan, call: &Call, unstated: u16) -> Vec<Filter> {
    let mut filters = Vec::new();
    if let Some(filter) = NetworkFilter::of(plan) {
        filters.push(Filter {
            mechanism: Mechanism::NetworkFilter,
            program: filter.program(),
            settings: network_settings(plan, filter, call, unstated),
        });
    }
    if seccomp::installs_process_filter(plan) {
        let mut settings = vec![Setting::new(SettingKind::LandlockScope, "signal")];
        // A restriction always shares the caller's PID namespace, and has no
        // setting that says so.
        if matches!(plan.confinement, Confinement::Container) {
            settings.push(Setting::new(SettingKind::PidNamespace, "false"));
        }
        filters.push(Filter {
            mechanism: Mechanism::ProcessFilter,
            program: seccomp::PROCESS_FILTER,
            settings,
        });
    }
    // Where no writable mount runs a program, that is what has the launch
    // carry the mount filter, whatever its mounts rest on.
    let noexec = || Setting::new(SettingKind::NoexecWritable, "true");
    if seccomp::installs_mount_filter(plan) {
        filters.push(Filter {
            mechanism: Mechanism::MountFilter,
            program: seccomp::MOUNT_FILTER,
            settings: vec![match plan.noexec_writable {
                true => noexec(),
                false => Setting::new(SettingKind::MountFilter, "true"),
            }],
        });
    }
    if seccomp::installs_memfd_filter(plan) {
        filters.push(Filter {
            mechanism: Mechanism::MemfdFilter,
            program: seccomp::MEMFD_FILTER,
            settings: vec![noexec()],
        });
    }
    filters
}

/// The settings behind the network filter's answer to `call`.
///
/// The filter has two reasons to be there, and its program is the two
/// reasons' programs in one. Where it is there for both, each reason's own
/// program says whether that reason has a part in this call.
fn network_settings(
    plan: &LaunchPlan,
    filter: NetworkFilter,
    call: &Call,
    unstated: u16,
) -> Vec<Setting> {
    let vsock = || vec![Setting::new(SettingKind::AllowVsock, "false")];
    let has_a_part = |form: NetworkFilter| {
        let answers = Answers::of(form.program(), call, unstated);
        answers
            .values
            .iter()
            .any(|ret| !FilterAnswer::of(*ret).runs())
    };
    match filter {
        NetworkFilter::Vsock => vsock(),
        NetworkFilter::Rights => network_grants(plan),
        NetworkFilter::VsockAndRights => {
            let (of_vsock, of_rights) = (
                has_a_part(NetworkFilter::Vsock),
                has_a_part(NetworkFilter::Rights),
            );
            let mut settings = Vec::new();
            // A call neither refuses is one the filter lets run, and both are
            // why the filter is there.
            if of_vsock || !of_rights {
                settings.extend(vsock());
            }
            if of_rights || !of_vsock {
                settings.extend(network_grants(plan));
            }
            settings
        }
    }
}

/// The launch's Landlock network grants, each as a setting.
#[cfg(feature = "hardening")]
fn network_grants(plan: &LaunchPlan) -> Vec<Setting> {
    let hardening = &plan.hardening;
    // The labels name the filesystem grants first, then the network grants.
    hardening
        .landlock_labels
        .iter()
        .skip(hardening.landlock.len())
        .map(|label| Setting::new(SettingKind::LandlockNet, label))
        .collect()
}

/// The launch's Landlock network grants: none, in a build without them.
#[cfg(not(feature = "hardening"))]
fn network_grants(_: &LaunchPlan) -> Vec<Setting> {
    Vec::new()
}

/// The caller's seccomp policy as the kernel runs it, with the settings that
/// decide `query`'s call, or `None` where the launch has no policy.
///
/// Where the policy's refusals are reported, the launch installs a program
/// that hands each refused call to its listener, and the listener answers by
/// the program as compiled. That one is read here, since its answer is the
/// one the command gets.
#[cfg(feature = "hardening")]
fn policy<'plan>(
    plan: &'plan LaunchPlan,
    query: &SyscallQuery,
) -> Option<(&'plan [SockFilter], Vec<Setting>)> {
    let hardening = &plan.hardening;
    let program = match &hardening.reported {
        Some(reported) => &reported.answers[..],
        None => hardening.seccomp.as_deref()?,
    };
    let call = query.to_string();
    // The call alone names the rule, without the query's arguments.
    let call = call.split(',').next().unwrap_or_default();
    let settings = match &hardening.seccomp_rules {
        Some(rules) => rules
            .parts_for(query.number())
            .into_iter()
            .map(|kind| match kind {
                SettingKind::SeccompDefault => Setting::new(kind, ""),
                _ => Setting::new(kind, call),
            })
            .collect(),
        None => vec![Setting::new(SettingKind::SeccompProgram, "")],
    };
    Some((program, settings))
}

/// What a launch of `plan` would answer the call `query` asks about.
pub(crate) fn explain(plan: &LaunchPlan, query: &SyscallQuery) -> Explanation {
    let (call, unstated) = query.call();
    let mut findings = Vec::new();
    // What each finding's filter answered, beside it.
    let mut answered: Vec<Answers> = Vec::new();
    let mut find = |mechanism, program: &[SockFilter], settings, only_where| {
        let answers = Answers::of(program, &call, unstated);
        findings.push(Finding {
            mechanism,
            decision: Decision::Syscall(answers.decision(query)),
            settings,
            only_where,
        });
        answered.push(answers);
    };

    // The keyring filter is installed first, and only where the kernel refuses
    // the launch a keyring, so it is a finding only for a call it refuses.
    let keyring = Answers::of(seccomp::KEYRING_FILTER, &call, unstated);
    let keyring_refuses = keyring
        .values
        .iter()
        .any(|ret| !FilterAnswer::of(*ret).runs());
    if keyring_refuses {
        find(
            Mechanism::KeyringFilter,
            seccomp::KEYRING_FILTER,
            Vec::new(),
            Some(DependsOn::SessionKeyring),
        );
    }
    for filter in own_filters(plan, &call, unstated) {
        find(filter.mechanism, filter.program, filter.settings, None);
    }
    #[cfg(feature = "hardening")]
    if let Some((program, settings)) = policy(plan, query) {
        find(Mechanism::SeccompPolicy, program, settings, None);
    }

    let verdict = verdict(&findings, &answered);
    Explanation {
        subject: Subject::Syscall(query.clone()),
        findings,
        verdict,
    }
}

/// What the findings come to, by the kernel's rule: the most severe answer of
/// every filter installed, and between two as severe, the later filter's.
///
/// `answered` is what each finding's filter answered, in the findings' order,
/// which is the order the launch installs the filters in.
fn verdict(findings: &[Finding], answered: &[Answers]) -> Verdict {
    if let Some(unread) = answered.iter().position(|answers| !answers.accepted) {
        return Verdict::FailsLaunch { by: unread };
    }
    // The filters every launch of the configuration installs.
    let certain = || {
        findings
            .iter()
            .zip(answered)
            .enumerate()
            .filter(|(_, (finding, _))| finding.only_where.is_none())
            .map(|(at, (_, answers))| (at, answers))
    };
    // The answer of the filters that are settled: the most severe, and the
    // latest of those.
    let mut settled: Option<(usize, u32)> = None;
    for (at, answers) in certain() {
        let Some(ret) = answers.settled() else {
            continue;
        };
        if settled.is_none_or(|(_, held)| severity(ret) <= severity(held)) {
            settled = Some((at, ret));
        }
    }
    let unsettled: Vec<&Answers> = certain()
        .map(|(_, answers)| answers)
        .filter(|answers| answers.settled().is_none())
        .collect();
    let settled_answer = settled.map(|(_, ret)| FilterAnswer::of(ret));

    // A filter that refuses the call whatever was left unstated refuses it
    // whatever the others answer, since no answer undoes a more severe one.
    if let Some((at, _)) = settled.filter(|(_, ret)| FilterAnswer::of(*ret).refuses()) {
        return Verdict::Refused { by: at };
    }
    let always = certain().find(|(_, answers)| {
        answers.complete
            && !answers.values.is_empty()
            && answers
                .values
                .iter()
                .all(|ret| FilterAnswer::of(*ret).refuses())
    });
    if let Some((at, _)) = always {
        return Verdict::Refused { by: at };
    }

    let mut on: Vec<DependsOn> = Vec::new();
    for answers in &unsettled {
        let (arguments, call_site) = eval::words_arguments(answers.reads);
        on.extend(
            (0..6u8)
                .filter(|index| arguments & (1 << index) != 0)
                .map(DependsOn::Argument),
        );
        on.extend(call_site.then_some(DependsOn::CallSite));
    }
    // A call handed to a tracer or a listener is decided by it, unless a
    // filter that may be there refuses it first.
    let hands_on = |answers: &Answers| {
        answers
            .values
            .iter()
            .any(|ret| FilterAnswer::of(*ret).hands_on())
    };
    if settled_answer.is_some_and(FilterAnswer::hands_on) || unsettled.iter().any(|a| hands_on(a)) {
        on.push(DependsOn::Supervisor);
    }
    // A filter the launch may or may not install, which refuses the call
    // where it does: nothing above refuses it, so whether it is there decides.
    on.extend(findings.iter().filter_map(|finding| finding.only_where));
    on.sort_unstable();
    on.dedup();
    match on.is_empty() {
        true => Verdict::NotRefused,
        false => Verdict::Depends { on },
    }
}

/// Writes the verdict of a system call's explanation as a sentence without
/// its full stop.
pub(super) fn write_verdict(explanation: &Explanation, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    /// A finding's decision, where it is a filter's.
    fn of(finding: &Finding) -> Option<&SyscallDecision> {
        match &finding.decision {
            Decision::Syscall(decision) => Some(decision),
            _ => None,
        }
    }
    let decision = |at: usize| {
        let finding = explanation.finding(at)?;
        Some((finding, of(finding)?))
    };
    // Whether every finding a launch is sure to have is settled, so that the
    // answer named is the one the command gets.
    let all_settled = explanation.findings.iter().all(|finding| {
        finding.only_where.is_some()
            || of(finding).is_some_and(|decision| decision.settled().is_some())
    });
    match &explanation.verdict {
        Verdict::Refused { by } => {
            let Some((finding, decision)) = decision(*by) else {
                return f.write_str("refused");
            };
            let mechanism = finding.mechanism;
            match (decision.settled(), all_settled) {
                (Some(answer @ (FilterAnswer::Errno(_) | FilterAnswer::Trap)), true) => {
                    write!(f, "refused with {answer}, by {mechanism}")
                }
                (Some(answer), true) => write!(f, "refused: {answer}, by {mechanism}"),
                (Some(answer), false) => write!(
                    f,
                    "refused: {mechanism} answers {answer} whatever the arguments, and \
                     another filter's answer depends on them"
                ),
                (None, _) if decision.always_refuses() => write!(
                    f,
                    "refused, by {mechanism}, with an answer that depends on the arguments"
                ),
                (None, _) => write!(f, "refused, by {mechanism}"),
            }
        }
        Verdict::NotRefused => f.write_str("not refused by the launch's filters"),
        Verdict::Depends { on } => {
            let at_launch = |item: &DependsOn| {
                matches!(item, DependsOn::SessionKeyring | DependsOn::Supervisor)
            };
            let (launch, query): (Vec<DependsOn>, Vec<DependsOn>) =
                on.iter().partition(|item| at_launch(item));
            if !query.is_empty() {
                f.write_str("depends on ")?;
                write_series(f, &query, " and ")?;
            }
            if !launch.is_empty() {
                f.write_str(match query.is_empty() {
                    true => "decided at launch, by ",
                    false => ", and at launch on ",
                })?;
                write_series(f, &launch, " and ")?;
            }
            Ok(())
        }
        // A path's verdict, which no system call has.
        Verdict::Partly { .. } => f.write_str("refused in part"),
        Verdict::FailsLaunch { by } => match decision(*by) {
            Some((finding, _)) => write!(
                f,
                "the launch fails: the kernel refuses the program of {}",
                finding.mechanism
            ),
            None => f.write_str("the launch fails"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mechanism::seccomp::{RET_KILL_PROCESS, bpf, ret_errno};

    /// An instruction that is no jump.
    fn stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// A jump, `jt` instructions on where its test holds and `jf` where not.
    fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    /// A call of syscall 0 with `arguments`, and the words left unstated.
    fn call(arguments: [Option<u64>; 6]) -> (Call, u16) {
        SyscallQuery::new(0)
            .expect("a number a call can have")
            .with_arguments(arguments)
            .call()
    }

    /// `first` and `second` as the first two arguments, the rest unstated.
    fn two(first: Option<u64>, second: Option<u64>) -> [Option<u64>; 6] {
        [first, second, None, None, None, None]
    }

    /// EPERM where the first argument is 5, the process killed where the
    /// second has bit 4, and allowed otherwise.
    fn by_two_arguments() -> [SockFilter; 7] {
        [
            stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW),
            jump(bpf::JMP_JEQ_K, 5, 0, 1),
            stmt(bpf::RET_K, ret_errno(1)),
            stmt(bpf::LD_W_ABS, bpf::OFF_ARG1_LOW),
            jump(bpf::JMP_JSET_K, 0x10, 0, 1),
            stmt(bpf::RET_K, RET_KILL_PROCESS),
            stmt(bpf::RET_K, RET_ALLOW),
        ]
    }

    #[test]
    fn a_query_reads_a_call_and_the_arguments_stated() {
        let query: SyscallQuery = "0".parse().expect("a number");
        assert_eq!(query.number(), 0);
        assert_eq!(query.arguments(), [None; 6]);

        let name = seccomp::syscall_name(0).expect("the host numbers a call 0");
        let named: SyscallQuery = name.parse().expect("a name");
        assert_eq!(named, query);
        assert_eq!(named.to_string(), name);

        let stated: SyscallQuery = "0x0, 16 ,,0x5412".parse().expect("arguments");
        assert_eq!(
            stated.arguments(),
            [Some(16), None, Some(0x5412), None, None, None]
        );
        assert_eq!(stated.to_string(), format!("{name},16,,0x5412"));
        assert_eq!(stated.to_string().parse(), Ok(stated));

        // A number the host's table has no name for is written as it stands.
        let unnamed = SyscallQuery::new(0x3fff_ffff).expect("a number a call can have");
        assert_eq!(unnamed.name(), None);
        assert_eq!(unnamed.to_string(), "1073741823");
        assert_eq!("1073741823".parse(), Ok(unnamed));
    }

    #[test]
    fn a_query_is_written_back_as_it_reads() {
        for text in [
            "0",
            "0,1,2,3,4,5,6",
            "0,,,,,,0xffffffffffffffff",
            "0,1023,1024",
            " 0 , 0X10 ",
            "0,,",
            "",
            ",",
            "0,1,2,3,4,5,6,7",
            "\u{e9},1",
        ] {
            exercise(text.as_bytes());
        }
    }

    #[test]
    fn a_query_refuses_what_names_no_call_or_no_number() {
        let flaw = |text: &str| {
            let error = text.parse::<SyscallQuery>().expect_err(text);
            assert_eq!(error.text(), text);
            error.to_string()
        };
        assert!(flaw("").contains("names no system call"));
        assert!(flaw("nosuchcall").contains("\"nosuchcall\" is neither"));
        assert!(flaw("-1").contains("names no system call"));
        assert!(flaw("+1").contains("names no system call"));
        // Past the 32 bits a call's number has.
        assert!(flaw("0x100000000").contains("names no system call"));
        assert!(flaw("0,AF_INET").contains("the argument \"AF_INET\""));
        assert!(flaw("0,-1").contains("the argument \"-1\""));
        assert!(flaw("0,0x").contains("the argument \"0x\""));
        assert!(flaw("0,1,2,3,4,5,6,7").contains("more than six"));
        assert_eq!(SyscallQuery::new(-1), None);
        assert_eq!(SyscallQuery::new(1 << 32), None);
        assert_eq!(SyscallQuery::named("nosuchcall"), None);
    }

    #[test]
    fn a_filter_is_followed_down_every_branch_of_an_unstated_argument() {
        let program = by_two_arguments();
        let of = |arguments| {
            let (call, unstated) = call(arguments);
            Answers::of(&program, &call, unstated)
        };
        let args = |reads: u16| eval::words_arguments(reads);

        // Nothing stated: every answer, the most severe first.
        let all = of(two(None, None));
        assert_eq!(all.values, [RET_KILL_PROCESS, ret_errno(1), RET_ALLOW]);
        assert_eq!(args(all.reads), (0b11, false));
        assert!(all.complete && all.accepted);
        assert_eq!(all.settled(), None);

        // The first argument settles it where it is 5, whatever the second.
        let refused = of(two(Some(5), None));
        assert_eq!(refused.settled(), Some(ret_errno(1)));
        assert_eq!(args(refused.reads), (0, false));

        // And leaves it to the second where it is not.
        let second = of(two(Some(6), None));
        assert_eq!(second.values, [RET_KILL_PROCESS, RET_ALLOW]);
        assert_eq!(args(second.reads), (0b10, false));

        assert_eq!(
            of(two(Some(6), Some(0x10))).settled(),
            Some(RET_KILL_PROCESS)
        );
        assert_eq!(of(two(Some(6), Some(0x20))).settled(), Some(RET_ALLOW));
        // The second alone leaves both of the first's answers open.
        assert_eq!(of(two(None, Some(0))).values, [ret_errno(1), RET_ALLOW]);
    }

    #[test]
    fn a_decision_names_the_answers_and_what_they_rest_on() {
        let program = by_two_arguments();
        let said = |arguments| {
            let query = SyscallQuery::new(0)
                .expect("a number a call can have")
                .with_arguments(arguments);
            let (call, unstated) = query.call();
            Answers::of(&program, &call, unstated)
                .decision(&query)
                .to_string()
        };
        assert_eq!(
            said(two(None, None)),
            "depends on argument 0 and argument 1: the process is killed, EPERM or allowed"
        );
        assert_eq!(said(two(Some(5), None)), "EPERM");
        assert_eq!(
            said(two(Some(6), None)),
            "depends on argument 1: the process is killed or allowed"
        );
        assert_eq!(said(two(Some(6), Some(0))), "allowed");
    }

    #[test]
    fn a_program_that_reads_nothing_answers_whatever_the_arguments() {
        let program = [stmt(bpf::RET_K, ret_errno(38))];
        let query = SyscallQuery::new(0).expect("a number a call can have");
        let (call, unstated) = query.call();
        let decision = Answers::of(&program, &call, unstated).decision(&query);
        assert_eq!(decision.answers, [FilterAnswer::Errno(38)]);
        assert!(decision.reads.is_empty());
        assert_eq!(decision.to_string(), "ENOSYS, whatever the arguments");
    }

    #[test]
    fn a_value_computed_from_an_unstated_argument_is_not_an_answer() {
        // Returns the first argument's low half as its answer.
        let program = [stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW), stmt(bpf::RET_A, 0)];
        let (unknown, unstated) = call(two(None, None));
        let answers = Answers::of(&program, &unknown, unstated);
        assert!(answers.values.is_empty());
        assert!(!answers.complete);
        assert_eq!(eval::words_arguments(answers.reads), (0b01, false));

        let (known, unstated) = call(two(Some(u64::from(RET_ALLOW)), None));
        assert_eq!(
            Answers::of(&program, &known, unstated).settled(),
            Some(RET_ALLOW)
        );
    }

    #[test]
    fn the_address_a_call_is_made_from_is_never_stated() {
        // Reads the low half of the instruction pointer.
        let low = if cfg!(target_endian = "little") {
            8
        } else {
            12
        };
        let program = [
            stmt(bpf::LD_W_ABS, low),
            jump(bpf::JMP_JEQ_K, 0, 0, 1),
            stmt(bpf::RET_K, RET_ALLOW),
            stmt(bpf::RET_K, ret_errno(1)),
        ];
        let query = SyscallQuery::new(0)
            .expect("a number a call can have")
            .with_arguments([Some(0); 6]);
        let (call, unstated) = query.call();
        let decision = Answers::of(&program, &call, unstated).decision(&query);
        assert_eq!(decision.reads, [DependsOn::CallSite]);
        assert_eq!(
            decision.answers,
            [FilterAnswer::Errno(1), FilterAnswer::Allow]
        );
    }

    #[test]
    fn a_program_the_kernel_refuses_has_no_answer() {
        // It does not end in a return.
        let program = [stmt(bpf::LD_W_ABS, bpf::OFF_NR)];
        let query = SyscallQuery::new(0).expect("a number a call can have");
        let (call, unstated) = query.call();
        let answers = Answers::of(&program, &call, unstated);
        assert!(!answers.accepted && !answers.complete);
        assert!(answers.values.is_empty());
        let decision = answers.decision(&query);
        assert_eq!(
            decision.to_string(),
            "the kernel refuses the program, so the launch fails"
        );
    }

    #[test]
    fn a_program_of_more_paths_than_are_followed_is_said_to_be_incomplete() {
        // Thirteen tests of the unstated argument, each going on either way:
        // 8192 paths to one answer.
        let mut program = Vec::new();
        for bit in 0..13 {
            program.push(stmt(bpf::LD_W_ABS, bpf::OFF_ARG0_LOW));
            program.push(jump(bpf::JMP_JSET_K, 1 << bit, 0, 0));
        }
        program.push(stmt(bpf::RET_K, RET_ALLOW));
        let (unknown, unstated) = call(two(None, None));
        let answers = Answers::of(&program, &unknown, unstated);
        assert_eq!(answers.values, [RET_ALLOW]);
        assert!(!answers.complete);
        assert_eq!(answers.settled(), None);

        // Twelve are followed to the end.
        let fewer = &program[2..];
        let answers = Answers::of(fewer, &unknown, unstated);
        assert_eq!(answers.settled(), Some(RET_ALLOW));
    }

    /// A finding of `mechanism` and what its filter answered: `values` where
    /// the query settles it or `complete` says they are all there are.
    fn answered(values: &[u32], reads: u16, complete: bool) -> (Finding, Answers) {
        let query = SyscallQuery::new(0).expect("a number a call can have");
        let answers = Answers {
            values: values.to_vec(),
            reads,
            complete,
            accepted: true,
        };
        let finding = Finding {
            mechanism: Mechanism::SeccompPolicy,
            decision: Decision::Syscall(answers.decision(&query)),
            settings: Vec::new(),
            only_where: None,
        };
        (finding, answers)
    }

    /// The verdict over `filters`, in the order a launch installs them.
    fn verdict_of(filters: Vec<(Finding, Answers)>) -> Verdict {
        let (findings, answers): (Vec<Finding>, Vec<Answers>) = filters.into_iter().unzip();
        verdict(&findings, &answers)
    }

    /// The words of the first argument.
    const FIRST: u16 = 0b11 << 4;

    #[test]
    fn the_most_severe_answer_stands_and_the_later_of_two_as_severe() {
        let settled = |ret| answered(&[ret], 0, true);
        // Two errnos: the filter installed later answers.
        assert_eq!(
            verdict_of(vec![settled(ret_errno(1)), settled(ret_errno(38))]),
            Verdict::Refused { by: 1 }
        );
        // A kill outranks an errno, whichever is later.
        assert_eq!(
            verdict_of(vec![settled(RET_KILL_PROCESS), settled(ret_errno(1))]),
            Verdict::Refused { by: 0 }
        );
        assert_eq!(
            verdict_of(vec![settled(ret_errno(1)), settled(RET_KILL_THREAD)]),
            Verdict::Refused { by: 1 }
        );
        // The process's end outranks the thread's, and a signal an errno.
        assert_eq!(
            verdict_of(vec![settled(RET_KILL_PROCESS), settled(RET_KILL_THREAD)]),
            Verdict::Refused { by: 0 }
        );
        assert_eq!(
            verdict_of(vec![settled(RET_TRAP), settled(ret_errno(1))]),
            Verdict::Refused { by: 0 }
        );
        // An errno outranks everything that runs the call or hands it on.
        assert_eq!(
            verdict_of(vec![
                settled(RET_ALLOW),
                settled(ret_errno(1)),
                settled(RET_LOG),
                settled(RET_TRACE),
                settled(RET_USER_NOTIF),
            ]),
            Verdict::Refused { by: 1 }
        );
        assert_eq!(
            verdict_of(vec![settled(RET_ALLOW), settled(RET_LOG)]),
            Verdict::NotRefused
        );
        assert_eq!(verdict_of(Vec::new()), Verdict::NotRefused);
    }

    #[test]
    fn a_call_handed_on_is_decided_at_launch() {
        let settled = |ret| answered(&[ret], 0, true);
        for ret in [RET_TRACE, RET_USER_NOTIF] {
            assert_eq!(
                verdict_of(vec![settled(RET_ALLOW), settled(ret)]),
                Verdict::Depends {
                    on: vec![DependsOn::Supervisor]
                }
            );
        }
    }

    #[test]
    fn an_answer_that_rests_on_an_argument_is_no_verdict_unless_another_refuses() {
        let settled = |ret| answered(&[ret], 0, true);
        let open = || answered(&[ret_errno(1), RET_ALLOW], FIRST, true);
        assert_eq!(
            verdict_of(vec![settled(RET_ALLOW), open()]),
            Verdict::Depends {
                on: vec![DependsOn::Argument(0)]
            }
        );
        // A filter that refuses it whatever the arguments settles it.
        assert_eq!(
            verdict_of(vec![open(), settled(ret_errno(38))]),
            Verdict::Refused { by: 1 }
        );
        // So does one whose every answer refuses it.
        let closed = answered(&[RET_KILL_PROCESS, ret_errno(1)], FIRST, true);
        assert_eq!(
            verdict_of(vec![settled(RET_ALLOW), closed]),
            Verdict::Refused { by: 1 }
        );
        // Unless there may be answers that were not found.
        let unfinished = answered(&[RET_KILL_PROCESS, ret_errno(1)], FIRST, false);
        assert_eq!(
            verdict_of(vec![settled(RET_ALLOW), unfinished]),
            Verdict::Depends {
                on: vec![DependsOn::Argument(0)]
            }
        );
    }

    #[test]
    fn a_filter_a_launch_may_not_install_decides_only_where_nothing_else_refuses() {
        let settled = |ret| answered(&[ret], 0, true);
        let maybe = || {
            let (mut finding, answers) = settled(ret_errno(38));
            finding.only_where = Some(DependsOn::SessionKeyring);
            (finding, answers)
        };
        assert_eq!(
            verdict_of(vec![maybe(), settled(RET_ALLOW)]),
            Verdict::Depends {
                on: vec![DependsOn::SessionKeyring]
            }
        );
        assert_eq!(
            verdict_of(vec![maybe(), settled(ret_errno(1))]),
            Verdict::Refused { by: 1 }
        );
    }

    /// A sandbox on an empty root, which a launch of gives the network filter
    /// and nothing else of its own.
    fn plain() -> crate::CageBuilder {
        crate::Cage::builder().empty_rootfs().command("/bin/true")
    }

    /// What `cage` answers the call `query` spells.
    fn explained(builder: crate::CageBuilder, query: &str) -> Explanation {
        let cage = builder.build().expect("the sandbox builds");
        cage.explain_syscall(&query.parse().expect("a query"))
    }

    /// A finding's decision, which is a filter's.
    fn decision_of(finding: &Finding) -> &SyscallDecision {
        match &finding.decision {
            Decision::Syscall(decision) => decision,
            other => panic!("{other:?} is no filter's decision"),
        }
    }

    /// The finding of `mechanism`, its one answer where the query settles it,
    /// and its place among the findings.
    fn found(
        explanation: &Explanation,
        mechanism: Mechanism,
    ) -> Option<(usize, &Finding, Option<FilterAnswer>)> {
        explanation
            .findings
            .iter()
            .enumerate()
            .find(|(_, finding)| finding.mechanism == mechanism)
            .map(|(at, finding)| (at, finding, decision_of(finding).settled()))
    }

    /// Holds `explanation` to `mechanism` refusing the call with `errno`, as
    /// the answer the command gets.
    #[track_caller]
    fn assert_refused_by(explanation: &Explanation, mechanism: Mechanism, errno: u16) {
        let (at, _, answer) = found(explanation, mechanism)
            .unwrap_or_else(|| panic!("no finding of {mechanism}:\n{explanation}"));
        assert_eq!(answer, Some(FilterAnswer::Errno(errno)), "{explanation}");
        assert_eq!(
            explanation.verdict,
            Verdict::Refused { by: at },
            "{explanation}"
        );
    }

    /// A query of `syscall` with `stated` as its first arguments, or `None`
    /// where the host has no call of that name.
    fn query_of(syscall: &str, stated: &[Option<u64>]) -> Option<String> {
        SyscallQuery::named(syscall)?;
        let arguments: Vec<String> = stated
            .iter()
            .map(|argument| argument.map_or(String::new(), |value| value.to_string()))
            .collect();
        Some(format!("{syscall},{}", arguments.join(",")))
    }

    #[test]
    fn the_network_filter_refuses_what_its_roster_lists() {
        let mut asked = 0;
        for refusal in NetworkFilter::Vsock.refusals() {
            let stated = [
                refusal.first_argument,
                refusal.second_argument,
                refusal.third_argument,
            ]
            .map(|argument| Some(u64::from(argument.unwrap_or(0))));
            let Some(query) = query_of(refusal.syscall, &stated) else {
                continue;
            };
            let explanation = explained(plain(), &query);
            assert_refused_by(&explanation, Mechanism::NetworkFilter, refusal.errno);
            let (_, finding, _) = found(&explanation, Mechanism::NetworkFilter).expect("found");
            assert_eq!(
                finding.settings,
                [Setting::new(SettingKind::AllowVsock, "false")]
            );
            asked += 1;
        }
        assert!(asked >= 2, "the host has socket and socketpair");

        // What it does not list runs, and with vsock allowed there is no
        // filter to ask.
        let unix = explained(plain(), "socket,1,1,0");
        assert_eq!(unix.verdict, Verdict::NotRefused, "{unix}");
        let allowed = explained(plain().allow_vsock(true), "socket,40,1,0");
        assert_eq!(found(&allowed, Mechanism::NetworkFilter), None);
        assert_eq!(allowed.verdict, Verdict::NotRefused);
    }

    #[test]
    fn a_family_left_out_leaves_the_network_filter_s_answer_open() {
        let explanation = explained(plain(), "socket");
        let (_, finding, answer) = found(&explanation, Mechanism::NetworkFilter).expect("found");
        assert_eq!(answer, None);
        let decision = decision_of(finding);
        assert_eq!(
            decision.answers,
            [FilterAnswer::Errno(97), FilterAnswer::Allow]
        );
        assert_eq!(decision.reads, [DependsOn::Argument(0)]);
        assert_eq!(
            explanation.verdict,
            Verdict::Depends {
                on: vec![DependsOn::Argument(0)]
            }
        );
        assert_eq!(
            explanation.to_string(),
            "syscall socket\n  \
             the network filter  depends on argument 0: EAFNOSUPPORT or allowed \
             [allow_vsock: false]\n  \
             verdict             depends on argument 0"
        );
    }

    #[test]
    fn the_keyring_s_calls_are_decided_at_launch_where_nothing_refuses_them() {
        for syscall in ["add_key", "request_key", "keyctl"] {
            let explanation = explained(plain(), syscall);
            let (_, finding, answer) =
                found(&explanation, Mechanism::KeyringFilter).expect("found");
            assert_eq!(answer, Some(FilterAnswer::Errno(38)));
            assert_eq!(finding.only_where, Some(DependsOn::SessionKeyring));
            assert!(finding.settings.is_empty());
            assert_eq!(
                explanation.verdict,
                Verdict::Depends {
                    on: vec![DependsOn::SessionKeyring]
                }
            );
        }
        // No other call has the filter among its findings.
        let other = explained(plain(), "getpid");
        assert_eq!(found(&other, Mechanism::KeyringFilter), None);
        assert_eq!(
            explained(plain(), "keyctl").to_string(),
            "syscall keyctl\n  \
             the keyring filter  ENOSYS, whatever the arguments, installed depending on \
             whether the kernel gives the launch a session keyring of its own\n  \
             the network filter  allowed, whatever the arguments [allow_vsock: false]\n  \
             verdict             decided at launch, by whether the kernel gives the launch \
             a session keyring of its own"
        );
    }

    #[test]
    fn the_mount_and_memfd_filters_refuse_what_their_rosters_list() {
        let noexec = || plain().noexec_writable(true);
        let setting = [Setting::new(SettingKind::NoexecWritable, "true")];
        let mut asked = 0;
        for refusal in seccomp::MOUNT_FILTER_REFUSALS {
            // A flag outside the ones a call runs with, where it runs with any.
            let stated: Vec<Option<u64>> = match refusal.permitted {
                None => Vec::new(),
                Some(permitted) => {
                    let refused = !permitted.flags;
                    assert_ne!(refused, 0, "{}", refusal.syscall);
                    let outside = 1u64 << refused.trailing_zeros();
                    let mut stated = vec![Some(0); usize::from(permitted.argument)];
                    stated.push(Some(outside));
                    stated
                }
            };
            let Some(query) = query_of(refusal.syscall, &stated) else {
                continue;
            };
            let explanation = explained(noexec(), &query);
            assert_refused_by(&explanation, Mechanism::MountFilter, refusal.errno);
            let (_, finding, _) = found(&explanation, Mechanism::MountFilter).expect("found");
            assert_eq!(finding.settings, setting);
            asked += 1;
        }
        assert!(asked >= 5, "the host has mount and its kin");

        for refusal in seccomp::MEMFD_FILTER_REFUSALS {
            let mut stated = vec![None; usize::from(refusal.argument)];
            stated.push(Some(0));
            let query = query_of(refusal.syscall, &stated).expect("the host has the call");
            let explanation = explained(noexec(), &query);
            assert_refused_by(&explanation, Mechanism::MemfdFilter, refusal.errno);
            let (_, finding, _) = found(&explanation, Mechanism::MemfdFilter).expect("found");
            assert_eq!(finding.settings, setting);
            // With the flag the filter asks for, the call runs.
            stated.pop();
            stated.push(Some(u64::from(refusal.required)));
            let query = query_of(refusal.syscall, &stated).expect("the host has the call");
            let sealed = explained(noexec(), &query);
            assert_eq!(sealed.verdict, Verdict::NotRefused, "{sealed}");
        }

        // Without the setting, neither filter is there.
        let plain = explained(plain(), "mount");
        assert_eq!(found(&plain, Mechanism::MountFilter), None);
        assert_eq!(found(&plain, Mechanism::MemfdFilter), None);
        assert_eq!(plain.verdict, Verdict::NotRefused);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn an_explanation_serializes_every_key() {
        let explanation = explained(plain(), "socket,40,,0");
        let rendered = toml::to_string(&explanation).expect("the explanation serializes");
        assert_eq!(
            crate::spec::fixture::profile_keys(&rendered),
            [
                "findings",
                "findings[].decision",
                "findings[].decision.syscall",
                "findings[].decision.syscall.accepted",
                "findings[].decision.syscall.answers",
                "findings[].decision.syscall.answers[].errno",
                "findings[].decision.syscall.complete",
                "findings[].decision.syscall.reads",
                "findings[].mechanism",
                "findings[].settings",
                "findings[].settings[].kind",
                "findings[].settings[].value",
                "subject",
                "subject.syscall",
                "subject.syscall.arguments",
                "subject.syscall.arguments[].index",
                "subject.syscall.arguments[].value",
                "subject.syscall.name",
                "subject.syscall.number",
                "verdict",
                "verdict.refused",
                "verdict.refused.by",
            ],
            "{rendered}"
        );
        assert!(
            rendered.contains("mechanism = \"network-filter\""),
            "{rendered}"
        );
        assert!(rendered.contains("kind = \"allow-vsock\""), "{rendered}");

        // What a verdict rests on, and a condition on a finding.
        let keyring = explained(plain(), "keyctl");
        let rendered = toml::to_string(&keyring).expect("the explanation serializes");
        assert!(
            rendered.contains("only-where = \"session-keyring\""),
            "{rendered}"
        );
        assert!(
            rendered.contains("on = [\"session-keyring\"]"),
            "{rendered}"
        );
        let open = explained(plain(), "socket");
        let rendered = toml::to_string(&open).expect("the explanation serializes");
        assert!(rendered.contains("argument = 0"), "{rendered}");
    }

    /// The tests of the caller's policy and of the filters Landlock brings,
    /// which need the hardening layer, and a host a policy compiles for.
    #[cfg(all(feature = "hardening", target_pointer_width = "64"))]
    mod hardened {
        use super::*;
        use crate::{
            LandlockScope, NetAccess, Restriction, SeccompAction, SeccompArg, SeccompPolicy,
            SeccompRules,
        };

        /// The number of the host's call `name`.
        fn number(name: &str) -> i64 {
            SeccompRules::syscall(name).unwrap_or_else(|| panic!("the host has {name}"))
        }

        /// A sandbox under `rules`.
        fn under(rules: SeccompRules) -> crate::CageBuilder {
            plain().seccomp(SeccompPolicy::Rules(rules))
        }

        /// The settings of the policy's finding.
        #[track_caller]
        fn policy_settings(explanation: &Explanation) -> Vec<(SettingKind, String)> {
            let (_, finding, _) = found(explanation, Mechanism::SeccompPolicy)
                .unwrap_or_else(|| panic!("no finding of the policy:\n{explanation}"));
            finding
                .settings
                .iter()
                .map(|setting| (setting.kind, setting.value.clone()))
                .collect()
        }

        #[test]
        fn the_curated_roster_refuses_its_entries_and_names_them() {
            let curated = || under(SeccompRules::curated());
            let mount = explained(curated(), "mount");
            assert_refused_by(&mount, Mechanism::SeccompPolicy, 1);
            assert_eq!(
                policy_settings(&mount),
                [(SettingKind::SeccompRoster, "mount".to_string())]
            );
            assert_eq!(
                mount.to_string(),
                "syscall mount\n  \
                 the network filter  allowed, whatever the arguments [allow_vsock: false]\n  \
                 the seccomp policy  EPERM, whatever the arguments \
                 [seccomp: the curated roster's entry for mount]\n  \
                 verdict             refused with EPERM, by the seccomp policy"
            );
            // An entry with an errno of its own.
            let clone3 = explained(curated(), "clone3");
            assert_refused_by(&clone3, Mechanism::SeccompPolicy, 38);
            // An entry that reads an argument: TIOCSTI is refused, and another
            // request runs.
            let injected = explained(curated(), "ioctl,,0x5412");
            assert_refused_by(&injected, Mechanism::SeccompPolicy, 1);
            let other = explained(curated(), "ioctl,,0x5401");
            assert_eq!(other.verdict, Verdict::NotRefused, "{other}");
            assert_eq!(
                policy_settings(&other),
                [(SettingKind::SeccompRoster, "ioctl".to_string())]
            );
            let open = explained(curated(), "ioctl");
            assert_eq!(
                open.verdict,
                Verdict::Depends {
                    on: vec![DependsOn::Argument(1)]
                },
                "{open}"
            );
            // What the roster does not list takes the default action.
            let read = explained(curated(), "read");
            assert_eq!(read.verdict, Verdict::NotRefused);
            assert_eq!(
                policy_settings(&read),
                [(SettingKind::SeccompDefault, String::new())]
            );
            assert!(
                read.to_string()
                    .contains("allowed, whatever the arguments [seccomp: the default action]"),
                "{read}"
            );
        }

        #[test]
        fn the_keyring_s_calls_are_refused_by_the_roster_over_the_keyring_filter() {
            let keyctl = explained(under(SeccompRules::curated()), "keyctl");
            // Both answer an errno, and the policy is installed later.
            assert_refused_by(&keyctl, Mechanism::SeccompPolicy, 1);
            assert!(found(&keyctl, Mechanism::KeyringFilter).is_some());
        }

        #[test]
        fn a_policy_s_own_parts_are_named_over_the_roster_s() {
            let rules = SeccompRules::curated()
                .rule(number("socket"), [SeccompArg::eq_dword(0, 2)])
                .errno_for(number("io_uring_setup"), 38)
                .relax(number("unshare"));
            let policy = || under(rules.clone());

            let inet = explained(policy(), "socket,2");
            assert_refused_by(&inet, Mechanism::SeccompPolicy, 1);
            assert_eq!(
                policy_settings(&inet),
                [(SettingKind::SeccompRule, "socket".to_string())]
            );
            let unix = explained(policy(), "socket,1");
            assert_eq!(unix.verdict, Verdict::NotRefused, "{unix}");

            let ring = explained(policy(), "io_uring_setup");
            assert_refused_by(&ring, Mechanism::SeccompPolicy, 38);
            assert_eq!(
                policy_settings(&ring),
                [(SettingKind::SeccompErrno, "io_uring_setup".to_string())]
            );

            // CLONE_NEWNS, which the roster refuses and the relaxation lets run.
            let unshare = explained(policy(), "unshare,0x20000");
            assert_eq!(unshare.verdict, Verdict::NotRefused, "{unshare}");
            assert_eq!(
                policy_settings(&unshare),
                [
                    (SettingKind::SeccompRelax, "unshare".to_string()),
                    (SettingKind::SeccompDefault, String::new()),
                ]
            );
            let kept = explained(under(SeccompRules::curated()), "unshare,0x20000");
            assert_refused_by(&kept, Mechanism::SeccompPolicy, 1);

            // A rule of the caller's own for a call the roster lists too.
            let both = under(
                SeccompRules::curated().rule(number("ioctl"), [SeccompArg::eq_dword(1, 0x5401)]),
            );
            let both = explained(both, "ioctl,,0x5401");
            assert_refused_by(&both, Mechanism::SeccompPolicy, 1);
            assert_eq!(
                policy_settings(&both),
                [
                    (SettingKind::SeccompRoster, "ioctl".to_string()),
                    (SettingKind::SeccompRule, "ioctl".to_string()),
                ]
            );
        }

        #[test]
        fn an_allowlist_refuses_what_it_does_not_list_by_its_default() {
            let rules =
                SeccompRules::allowing([number("read")]).default_action(SeccompAction::KillProcess);
            let write = explained(under(rules.clone()), "write");
            let (at, finding, answer) = found(&write, Mechanism::SeccompPolicy).expect("found");
            assert_eq!(answer, Some(FilterAnswer::KillProcess));
            assert_eq!(write.verdict, Verdict::Refused { by: at });
            assert_eq!(
                finding.settings,
                [Setting::new(SettingKind::SeccompDefault, "")]
            );
            assert!(
                write
                    .to_string()
                    .ends_with("refused: the process is killed, by the seccomp policy"),
                "{write}"
            );
            let read = explained(under(rules), "read");
            assert_eq!(read.verdict, Verdict::NotRefused);
            assert_eq!(
                policy_settings(&read),
                [(SettingKind::SeccompRule, "read".to_string())]
            );
        }

        #[test]
        fn the_policy_answers_over_a_filter_of_the_launch_s_that_refuses_alike() {
            let both = under(SeccompRules::curated()).noexec_writable(true);
            let mount = explained(both, "mount");
            let (filter, _, by_filter) = found(&mount, Mechanism::MountFilter).expect("found");
            let (policy, _, by_policy) = found(&mount, Mechanism::SeccompPolicy).expect("found");
            assert_eq!(by_filter, Some(FilterAnswer::Errno(1)));
            assert_eq!(by_policy, Some(FilterAnswer::Errno(1)));
            assert!(filter < policy);
            assert_eq!(mount.verdict, Verdict::Refused { by: policy });
        }

        #[test]
        fn a_precompiled_program_is_run_as_it_stands() {
            let getpid = u32::try_from(number("getpid")).expect("a call's number");
            let program = vec![
                stmt(bpf::LD_W_ABS, bpf::OFF_NR),
                jump(bpf::JMP_JEQ_K, getpid, 0, 1),
                stmt(bpf::RET_K, ret_errno(33)),
                stmt(bpf::RET_K, RET_ALLOW),
            ];
            let cage = || plain().seccomp(SeccompPolicy::Program(program.clone()));
            let refused = explained(cage(), "getpid");
            assert_refused_by(&refused, Mechanism::SeccompPolicy, 33);
            assert_eq!(
                policy_settings(&refused),
                [(SettingKind::SeccompProgram, String::new())]
            );
            assert!(
                refused
                    .to_string()
                    .contains("EDOM, whatever the arguments [seccomp: a precompiled program]"),
                "{refused}"
            );
            assert_eq!(explained(cage(), "getppid").verdict, Verdict::NotRefused);

            // One the kernel would not take fails the launch, whatever the call.
            let unfinished = vec![stmt(bpf::LD_W_ABS, bpf::OFF_NR)];
            let broken = explained(plain().seccomp(SeccompPolicy::Program(unfinished)), "read");
            let (at, _, _) = found(&broken, Mechanism::SeccompPolicy).expect("found");
            assert_eq!(broken.verdict, Verdict::FailsLaunch { by: at });
            assert!(
                broken.to_string().ends_with(
                    "the launch fails: the kernel refuses the program of the seccomp policy"
                ),
                "{broken}"
            );
        }

        #[test]
        fn a_policy_whose_refusals_are_reported_answers_as_one_whose_are_not() {
            let curated = || under(SeccompRules::curated());
            for query in [
                "mount",
                "clone3",
                "ioctl,,0x5412",
                "ioctl",
                "read",
                "keyctl",
            ] {
                assert_eq!(
                    explained(curated().seccomp_reports(true), query),
                    explained(curated(), query),
                    "{query}"
                );
            }
        }

        #[test]
        fn the_network_filter_names_the_grant_that_brings_its_other_form() {
            let granted = || plain().landlock_net(NetAccess::CONNECT, 443);
            let grant = Setting::new(SettingKind::LandlockNet, "c on tcp:443");
            let vsock = Setting::new(SettingKind::AllowVsock, "false");
            let mut asked = 0;
            for refusal in NetworkFilter::Rights.refusals() {
                let stated = [
                    refusal.first_argument,
                    refusal.second_argument,
                    refusal.third_argument,
                ]
                .map(|argument| Some(u64::from(argument.unwrap_or(0))));
                let Some(query) = query_of(refusal.syscall, &stated) else {
                    continue;
                };
                // With vsock allowed, the grant alone brings the filter.
                let rights = explained(granted().allow_vsock(true), &query);
                assert_refused_by(&rights, Mechanism::NetworkFilter, refusal.errno);
                let (_, finding, _) = found(&rights, Mechanism::NetworkFilter).expect("found");
                assert_eq!(finding.settings, std::slice::from_ref(&grant), "{query}");
                // With both forms in one filter, each setting is named for
                // the calls its own form refuses.
                let both = explained(granted(), &query);
                assert_refused_by(&both, Mechanism::NetworkFilter, refusal.errno);
                let (_, finding, _) = found(&both, Mechanism::NetworkFilter).expect("found");
                let of_vsock = NetworkFilter::Vsock
                    .refusals()
                    .iter()
                    .any(|other| other == refusal);
                match of_vsock {
                    true => assert_eq!(finding.settings, [vsock.clone(), grant.clone()]),
                    false => assert_eq!(finding.settings, std::slice::from_ref(&grant), "{query}"),
                }
                asked += 1;
            }
            assert!(asked >= 4, "the host has socket, socketpair and setsockopt");
            // A vsock socket is the other form's alone.
            let vsock_socket = explained(granted(), "socket,40,1,0");
            let (_, finding, _) = found(&vsock_socket, Mechanism::NetworkFilter).expect("found");
            assert_eq!(finding.settings, std::slice::from_ref(&vsock));
            // A call the filter lets run names both.
            let read = explained(granted(), "read");
            let (_, finding, _) = found(&read, Mechanism::NetworkFilter).expect("found");
            assert_eq!(finding.settings, [vsock, grant]);
        }

        #[test]
        fn the_process_filter_refuses_what_its_roster_lists_of_another_process() {
            // Both builds below need a kernel that enforces the signal scope.
            if !crate::host::landlock_enforces_scope(LandlockScope::Signal) {
                eprintln!("skipped: the kernel does not enforce Landlock's signal scope");
                return;
            }
            let shared = || {
                plain()
                    .pid_namespace(false)
                    .landlock_scope([LandlockScope::Signal])
            };
            // A restriction scopes signals by default. The rule is there so
            // that it restricts something, and is about none of the calls.
            let restriction = Restriction::builder()
                .command("/bin/true")
                .seccomp(SeccompPolicy::Rules(SeccompRules::denying([number(
                    "ptrace",
                )])))
                .build()
                .expect("the restriction builds");
            for refusal in seccomp::PROCESS_FILTER_REFUSALS {
                // The process argument names process 1, and the first says it
                // names one process where the call has it say.
                let mut stated = vec![None; usize::from(refusal.process_argument)];
                stated.push(Some(1));
                if let (Some(one), Some(first)) = (refusal.one_process, stated.first_mut()) {
                    *first = Some(u64::from(one));
                }
                let query = query_of(refusal.syscall, &stated).expect("the host has the call");
                let explanation = explained(shared(), &query);
                assert_refused_by(&explanation, Mechanism::ProcessFilter, refusal.errno);
                let (_, finding, _) = found(&explanation, Mechanism::ProcessFilter).expect("found");
                assert_eq!(
                    finding.settings,
                    [
                        Setting::new(SettingKind::LandlockScope, "signal"),
                        Setting::new(SettingKind::PidNamespace, "false"),
                    ]
                );
                // A restriction has no PID namespace to turn off.
                let restricted = restriction.explain_syscall(&query.parse().expect("a query"));
                assert_refused_by(&restricted, Mechanism::ProcessFilter, refusal.errno);
                let (_, finding, _) = found(&restricted, Mechanism::ProcessFilter).expect("found");
                assert_eq!(
                    finding.settings,
                    [Setting::new(SettingKind::LandlockScope, "signal")]
                );
                // Naming the caller itself runs.
                let own: Vec<Option<u64>> = stated
                    .iter()
                    .enumerate()
                    .map(
                        |(at, argument)| match at == usize::from(refusal.process_argument) {
                            true => Some(0),
                            false => *argument,
                        },
                    )
                    .collect();
                let query = query_of(refusal.syscall, &own).expect("the host has the call");
                let own = explained(shared(), &query);
                assert_eq!(own.verdict, Verdict::NotRefused, "{own}");
            }
            // Behind a PID namespace of its own the command names no other
            // process, and there is no filter.
            let isolated = explained(plain(), "prlimit64,1");
            assert_eq!(found(&isolated, Mechanism::ProcessFilter), None);
        }

        #[test]
        fn the_native_architecture_is_the_one_a_policy_compiles_for() {
            // A compiled policy kills a call under any other architecture, so
            // an answer other than that says the two agree.
            let read = explained(under(SeccompRules::curated()), "read");
            let (_, _, answer) = found(&read, Mechanism::SeccompPolicy).expect("found");
            assert_eq!(answer, Some(FilterAnswer::Allow));
        }
    }
}
