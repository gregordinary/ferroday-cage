//! One test of a test binary run again as a probe, and what it reports.
//!
//! A test that asks what a process meets from inside a sandbox, under a
//! profile, or with its standard descriptors closed runs its own binary again
//! there, for one test alone: the probe. The probe is a test like any other, so
//! it returns at once in an ordinary run, and probes where a variable asks it
//! to:
//!
//! ```no_run
//! use ferroday_cage_testkit::probe;
//!
//! const PROBE: &str = "FERRODAY_CAGE_TEST_EXAMPLE_PROBE";
//!
//! // Under `#[test]`, in the suite of the test that starts it.
//! fn probe_the_root() {
//!     if probe::asked(PROBE).is_none() {
//!         return;
//!     }
//!     probe::report("root", std::path::Path::new("/").is_dir());
//!     probe::done();
//! }
//! ```
//!
//! The test outside starts it with [`rerun_args`](crate::process::rerun_args)
//! and [`PROBE_PATH`], or with [`rerun`](crate::process::rerun), and reads its
//! run back with [`outcomes`] or [`outcomes_of`], which hold the run to having
//! succeeded and to having reached [`done`]. A probe that stopped early, or
//! that failed once it had reported, fails the test that started it.
//!
//! What passes between the two is text on the probe's standard output, one line
//! for each outcome, so nothing here knows how the run was started. Starting one
//! in a sandbox takes a `CageBuilder`, which the library's suites do through
//! their `common::probing`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Display;

/// Where a sandbox that runs a probe binds the test binary.
///
/// It stands in the root itself, whose names the command cannot change, so the
/// bind asks no filter of the launch that the sandbox's other mounts do not.
pub const PROBE_PATH: &str = "/probe";

/// [`PROBE_PATH`] in a sandbox on the host's own root, which has no `/probe`
/// and lets no launch make one: a name in the managed `/tmp`.
pub const HOST_ROOT_PROBE_PATH: &str = "/tmp/probe";

/// What every line of a probe's own begins with.
const MARK: &str = "probe ";

/// The line a probe that ran to its end writes last.
const DONE: &str = "probe done";

/// What `variable` asks of this run of a probe: its value, or `None` where it is
/// unset, which is an ordinary run of the suite, where the probe returns at
/// once.
///
/// Where it is set, the probe's reports are started on a line of their own:
/// under `--nocapture` the harness has printed `test <name> ... ` without ending
/// the line.
pub fn asked(variable: &str) -> Option<OsString> {
    let asked = std::env::var_os(variable)?;
    println!();
    Some(asked)
}

/// Reports `outcome` under `key`, for the test that started the probe to read.
///
/// # Panics
///
/// Where `key` is empty or holds whitespace, or `outcome` holds a line break:
/// neither would read back as it was reported.
#[track_caller]
pub fn report(key: impl Display, outcome: impl Display) {
    let (key, outcome) = (key.to_string(), outcome.to_string());
    assert!(
        !key.is_empty() && !key.contains(char::is_whitespace),
        "{key:?} is no key for an outcome"
    );
    assert!(
        !outcome.contains('\n'),
        "the outcome of {key} is more than a line: {outcome:?}"
    );
    println!("{MARK}{key} {outcome}");
}

/// [`report`], for what a call came to: success, or the errno it failed with.
/// [`Outcomes::errno`] reads it back.
#[track_caller]
pub fn report_errno(key: impl Display, outcome: Result<(), i32>) {
    match outcome {
        Ok(()) => report(key, "ok"),
        Err(errno) => report(key, format_args!("errno {errno}")),
    }
}

/// Says that the probe ran to its end. It is the last thing a probe does.
pub fn done() {
    println!("{DONE}");
}

/// The key and the outcome `line` of a probe's output reports, or `None` where
/// the line is another's, as the harness's own are.
///
/// For a test that reads a probe while it runs. One that waits for it to end
/// reads it whole with [`outcomes`].
pub fn reported(line: &str) -> Option<(&str, &str)> {
    line.strip_prefix(MARK)?.split_once(' ')
}

/// What a finished probe reported, by key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcomes(BTreeMap<String, String>);

impl Outcomes {
    /// The outcome reported under `key`, or `None` where the probe reported
    /// none.
    pub fn find(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    /// The outcome reported under `key`, failing the test where the probe
    /// reported none.
    #[track_caller]
    pub fn get(&self, key: &str) -> &str {
        self.find(key)
            .unwrap_or_else(|| panic!("the probe reported no {key}: {self:?}"))
    }

    /// The outcome [`report_errno`] reported under `key`, failing the test where
    /// the probe reported none.
    #[track_caller]
    pub fn errno(&self, key: &str) -> Result<(), i32> {
        match self.get(key) {
            "ok" => Ok(()),
            outcome => Err(outcome
                .strip_prefix("errno ")
                .and_then(|errno| errno.parse().ok())
                .unwrap_or_else(|| panic!("{key} came to no errno: {self:?}"))),
        }
    }

    /// Takes the outcome reported under `key` out of the rest.
    pub fn take(&mut self, key: &str) -> Option<String> {
        self.0.remove(key)
    }

    /// Every key and its outcome, in the keys' order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .map(|(key, outcome)| (key.as_str(), outcome.as_str()))
    }
}

/// What a probe that wrote `stdout` and `stderr` reported, failing the test
/// where its run did not succeed or did not reach [`done`].
///
/// `ended` is `Ok` for a run that succeeded, and says how it ended otherwise.
/// `what` names the run in the failure, which carries both streams.
#[track_caller]
pub fn outcomes(
    ended: Result<(), impl Display>,
    stdout: &[u8],
    stderr: &[u8],
    what: impl Display,
) -> Outcomes {
    let (stdout, stderr) = (
        String::from_utf8_lossy(stdout),
        String::from_utf8_lossy(stderr),
    );
    if let Err(ended) = ended {
        panic!("{what}: the probe failed, {ended}:\n{stdout}\n{stderr}");
    }
    assert!(
        stdout.lines().any(|line| line == DONE),
        "{what}: the probe did not finish:\n{stdout}\n{stderr}"
    );
    let mut reports = BTreeMap::new();
    for (key, outcome) in stdout.lines().filter_map(reported) {
        let earlier = reports.insert(key.to_string(), outcome.to_string());
        assert_eq!(earlier, None, "{what}: the probe reported {key} twice");
    }
    Outcomes(reports)
}

/// [`outcomes`], of a probe run as a process of the host's.
#[track_caller]
pub fn outcomes_of(output: &std::process::Output, what: impl Display) -> Outcomes {
    let ended = match output.status.success() {
        true => Ok(()),
        false => Err(output.status),
    };
    outcomes(ended, &output.stdout, &output.stderr, what)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::process::{rerun, run_bounded};

    /// Set in a rerun of [`probe_of_the_probe`], to how the probe is to end.
    const PROBE: &str = "FERRODAY_CAGE_TEST_KIT_PROBE";

    /// The probe the tests below start.
    #[test]
    fn probe_of_the_probe() {
        let Some(ending) = asked(PROBE) else {
            return;
        };
        report("text", "what it said, with spaces");
        report("empty", "");
        report_errno("held", Ok(()));
        report_errno("refused", Err(13));
        println!("a line of another's");
        if ending == "early" {
            return;
        }
        done();
        assert_ne!(ending, "failed", "the probe fails after it has reported");
    }

    /// The run of [`probe_of_the_probe`] that ends as `ending` says.
    fn ran(ending: &str) -> std::process::Output {
        run_bounded(
            rerun(&crate::test_name!(probe_of_the_probe)).env(PROBE, ending),
            Duration::from_secs(60),
        )
    }

    /// What `outcomes_of` fails with for the run that ends as `ending` says.
    fn failure(ending: &str) -> String {
        let output = ran(ending);
        let read = std::panic::catch_unwind(|| outcomes_of(&output, "this run"));
        *read
            .expect_err("the run is refused")
            .downcast::<String>()
            .expect("a formatted message")
    }

    #[test]
    fn a_probe_s_outcomes_read_back_as_they_were_reported() {
        let mut outcomes = outcomes_of(&ran("whole"), "this run");
        assert_eq!(outcomes.get("text"), "what it said, with spaces");
        assert_eq!(outcomes.get("empty"), "");
        assert_eq!(outcomes.errno("held"), Ok(()));
        assert_eq!(outcomes.errno("refused"), Err(13));
        assert_eq!(outcomes.find("absent"), None);
        assert_eq!(outcomes.iter().count(), 4, "{outcomes:?}");
        assert_eq!(outcomes.take("held").as_deref(), Some("ok"));
        assert_eq!(outcomes.find("held"), None);
    }

    #[test]
    fn a_probe_that_did_not_finish_fails_the_test_that_reads_it() {
        let message = failure("early");
        assert!(
            message.starts_with("this run: the probe did not finish"),
            "{message}"
        );
        // What it did report is in the failure.
        assert!(message.contains("probe refused errno 13"), "{message}");
    }

    #[test]
    fn a_probe_that_failed_once_it_had_reported_fails_the_test_that_reads_it() {
        let message = failure("failed");
        assert!(
            message.starts_with("this run: the probe failed, exit status: 101"),
            "{message}"
        );
        assert!(
            message.contains("the probe fails after it has reported"),
            "{message}"
        );
    }

    #[test]
    #[should_panic(expected = "is no key for an outcome")]
    fn a_key_of_two_words_is_refused() {
        report("two words", "ok");
    }

    #[test]
    #[should_panic(expected = "is more than a line")]
    fn an_outcome_of_two_lines_is_refused() {
        report("key", "one\ntwo");
    }
}
