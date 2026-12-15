//! What a provisioning run reports as it goes: each step a line on standard
//! error, or an event on an event stream, and the end of the run once the
//! reader of either has gone.

use std::sync::Arc;

use ferroday_cage::provision::Interrupt;

use crate::events::Event;
use crate::line::Line;
use crate::output;

/// What a provisioning run reports as it goes: each userland's progress, and
/// the output of the commands its bootstrap runs in a cage. Also whether the
/// run should stop, which it should once nothing reads what it reports, or
/// once it is interrupted.
///
/// Generic over where the report goes so that a test can hand it a pipe whose
/// reader has gone; a run hands it standard error. A run with an event stream
/// writes there instead, each line and each output a `provision` event.
pub(super) struct Progress<W> {
    out: W,
    /// The run's event stream, which takes the place of `out` where the run
    /// has one.
    pub(super) events: Option<Arc<output::EventStream>>,
    /// Whether a write found the reader gone. Nothing more is written once it
    /// has, and the run is asked to stop.
    pub(super) gone: bool,
    /// The hold on `SIGINT` a run takes, whose `SIGINT` asks the run to stop.
    pub(super) interrupt: Option<Interrupt>,
}

impl<W: std::io::Write> Progress<W> {
    pub(super) fn new(out: W) -> Progress<W> {
        Progress {
            out,
            events: None,
            gone: false,
            interrupt: None,
        }
    }

    /// Writes one line of progress.
    fn line(&mut self, line: String) -> Result<(), output::ReaderGone> {
        match &self.events {
            Some(events) => events.write(&Event::progress(line)),
            None => output::say_to(&mut self.out, &Line::of(line)),
        }
    }

    /// Writes what a command the run started wrote to `stream`, as it wrote
    /// it.
    fn output(
        &mut self,
        stream: ferroday_cage::provision::Stream,
        bytes: &[u8],
    ) -> Result<(), output::ReaderGone> {
        match &self.events {
            Some(events) => events.write(&Event::command_output(stream, bytes)),
            None => output::pass_to(&mut self.out, bytes),
        }
    }

    /// Writes `step`, where an event reports one, unless the reader has
    /// already gone.
    fn report(&mut self, step: Option<Step<'_>>) {
        if self.gone {
            return;
        }
        self.gone = match step {
            Some(Step::Line(line)) => self.line(line),
            Some(Step::Output(stream, bytes)) => self.output(stream, bytes),
            None => Ok(()),
        }
        .is_err();
    }

    /// Whether the run should stop: once nothing reads what it reports, or
    /// once it is interrupted.
    fn stops(&self) -> bool {
        self.gone || self.interrupt.as_ref().is_some_and(Interrupt::requested)
    }
}

/// A tarball's run: its entries and reads go unreported, and the run stops as
/// a layer's does.
impl<W: std::io::Write> ferroday_cage::provision::ProvisionObserver for Progress<W> {
    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::debian::DebianObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::debian::DebianEvent<'_>) {
        self.report(debian(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::alpine::AlpineObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::alpine::AlpineEvent<'_>) {
        self.report(alpine(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::gentoo::GentooObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::gentoo::GentooEvent<'_>) {
        self.report(gentoo(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

/// What a provisioning run reports of one step: a line of progress, or what a
/// command the run started wrote, passed on as it wrote it.
enum Step<'a> {
    Line(String),
    Output(ferroday_cage::provision::Stream, &'a [u8]),
}

/// The line each layer reports as it fetches a document.
fn fetching(url: &str) -> Step<'static> {
    Step::Line(format!("fcage: fetching {url}"))
}

/// The line a layer reports as it resolves the package set.
fn resolving() -> Step<'static> {
    Step::Line("fcage: resolving the package set".to_string())
}

/// The line a layer reports for each package it downloads: its name, and its
/// place among the packages downloaded.
fn downloading(package: &str, index: usize, total: usize) -> Step<'static> {
    Step::Line(format!("fcage: downloading {package} ({index}/{total})"))
}

/// The line each layer reports as it extracts a package or an archive.
fn extracting(what: impl std::fmt::Display) -> Step<'static> {
    Step::Line(format!("fcage: extracting {what}"))
}

/// The step a Debian bootstrap's event reports, if it reports one.
fn debian<'e>(event: &'e ferroday_cage::provision::debian::DebianEvent<'_>) -> Option<Step<'e>> {
    use ferroday_cage::provision::debian::DebianEvent;
    Some(match event {
        DebianEvent::Fetching { url, .. } => fetching(url),
        DebianEvent::Index {
            packages, skipped, ..
        } => Step::Line(format!(
            "fcage: the indexes offer {packages} packages{}",
            match skipped {
                0 => String::new(),
                skipped => format!(", skipping {skipped} stanzas this layer cannot act on"),
            },
        )),
        DebianEvent::Resolving => resolving(),
        DebianEvent::Unsatisfiable {
            requirement,
            required_by,
            reason,
            ..
        } => Step::Line(format!(
            "fcage: {required_by} requires {requirement:?}, and {reason}"
        )),
        DebianEvent::Conflict {
            relation,
            stated_by,
            stated_in_base,
            against,
            against_in_base,
            ..
        } => Step::Line(format!(
            "fcage: {stated_by}{} states {relation:?}, and {}",
            if *stated_in_base {
                ", which the base layer keeps,"
            } else {
                ""
            },
            if *against_in_base {
                format!("the base layer keeps {against}")
            } else {
                format!("the resolution selects {against} too")
            },
        )),
        DebianEvent::Downloading {
            package,
            index,
            total,
            ..
        } => downloading(package, *index, *total),
        DebianEvent::Extracting { package, .. } => extracting(package),
        // dpkg's own output passes straight through.
        DebianEvent::CommandOutput { stream, bytes, .. } => Step::Output(*stream, bytes),
        _ => return None,
    })
}

/// The step an Alpine bootstrap's event reports, in the same shape as a
/// Debian one's, which is the point of
/// [`AlpineEvent`](ferroday_cage::provision::alpine::AlpineEvent) carrying the
/// same progress.
fn alpine<'e>(event: &'e ferroday_cage::provision::alpine::AlpineEvent<'_>) -> Option<Step<'e>> {
    use ferroday_cage::provision::alpine::AlpineEvent;
    Some(match event {
        AlpineEvent::Fetching { url, .. } => fetching(url),
        // Said only where the release's own `apk` may resolve otherwise.
        AlpineEvent::Rules {
            apk_tools,
            measured_against,
            measured: false,
            ..
        } => Step::Line(format!(
            "fcage: {}, and the package set follows apk-tools {measured_against}'s rules",
            match apk_tools {
                Some(version) => format!("the repositories offer apk-tools {version}"),
                None => "no repository offers apk-tools".to_string(),
            },
        )),
        AlpineEvent::Resolving => resolving(),
        AlpineEvent::Downloading {
            package,
            index,
            total,
            ..
        } => downloading(package, *index, *total),
        AlpineEvent::Extracting { package, .. } => extracting(package),
        AlpineEvent::Script {
            package, script, ..
        } => Step::Line(format!("fcage: {package}: {script}")),
        // An install script's own output passes straight through.
        AlpineEvent::CommandOutput { stream, bytes, .. } => Step::Output(*stream, bytes),
        _ => return None,
    })
}

/// The line a Gentoo bootstrap reports where a merge replaced `paths` the root
/// already held something other than a directory at.
///
/// Each path is named as the package's image names it, which nothing holds to
/// an alphabet, so each is quoted with `{:?}`: a control character in one is
/// escaped rather than written to the terminal.
fn replaced(package: &str, version: &str, paths: &[String]) -> Step<'static> {
    let named: Vec<String> = paths.iter().map(|path| format!("{path:?}")).collect();
    Step::Line(format!(
        "fcage: {package}-{version} replaced {} the root already held: {}",
        match paths.len() {
            1 => "a path".to_string(),
            count => format!("{count} paths"),
        },
        named.join(", "),
    ))
}

/// The step a Gentoo bootstrap's event reports, as the other layers' do.
fn gentoo<'e>(event: &'e ferroday_cage::provision::gentoo::GentooEvent<'_>) -> Option<Step<'e>> {
    use ferroday_cage::provision::gentoo::GentooEvent;
    Some(match event {
        GentooEvent::Fetching { url, .. } => fetching(url),
        GentooEvent::Stage3Chosen { stage3, .. } => Step::Line(format!(
            "fcage: resolved {} to build {} ({} bytes), vouched for by {}",
            stage3.variant(),
            stage3.build_id(),
            stage3.size(),
            stage3.certificate(),
        )),
        GentooEvent::Verifying { path, .. } => {
            Step::Line(format!("fcage: verifying {}", path.display()))
        }
        GentooEvent::Extracting { path, .. } => extracting(path.display()),
        GentooEvent::Index {
            builds,
            skipped,
            generated,
            ..
        } => Step::Line(format!(
            "fcage: the binhost index names {builds} builds{}{}",
            match skipped {
                0 => String::new(),
                skipped => format!(", {skipped} of which this layer cannot act on"),
            },
            generated.map_or_else(String::new, |at| format!(", generated at {at}")),
        )),
        GentooEvent::Database {
            packages, skipped, ..
        } => Step::Line(format!(
            "fcage: the root's package database describes {packages} packages{}",
            match skipped {
                0 => String::new(),
                skipped => format!(", skipping {skipped} entries that name no package"),
            },
        )),
        GentooEvent::Resolving => resolving(),
        GentooEvent::Resolved { plan, .. } => Step::Line(format!(
            "fcage: installing {} packages ({} bytes)",
            plan.packages.len(),
            plan.size(),
        )),
        GentooEvent::Downloading {
            package,
            index,
            total,
            ..
        } => downloading(package, *index, *total),
        GentooEvent::Merging {
            package, version, ..
        } => Step::Line(format!("fcage: merging {package}-{version}")),
        GentooEvent::PhasesNotRun {
            package,
            version,
            phases,
            ..
        } => Step::Line(format!(
            "fcage: {package}-{version} defines pkg_{} which this install does not run",
            phases.join(", pkg_"),
        )),
        GentooEvent::Replaced {
            package,
            version,
            paths,
            ..
        } => replaced(package, version, paths),
        GentooEvent::DependencyCycle { packages, .. } => Step::Line(format!(
            "fcage: a runtime dependency cycle among {} was broken to order the merge",
            packages.join(", "),
        )),
        // Reported before the run fails, so a caller fixing an install list
        // sees every atom the binhost cannot answer rather than the first.
        GentooEvent::Unsatisfiable {
            atom,
            required_by,
            reason,
            ..
        } => Step::Line(format!(
            "fcage: {required_by} requires {atom}, and no build {reason}"
        )),
        GentooEvent::Conflict {
            atom,
            stated_by,
            blocks,
            installed,
            ..
        } => Step::Line(format!(
            "fcage: {stated_by} blocks {blocks} with {atom}, which {}",
            if *installed {
                "the root already has"
            } else {
                "this same resolution would install"
            },
        )),
        GentooEvent::Occupied {
            package,
            slot,
            held,
            second,
            installed,
            atom,
            required_by,
            ..
        } => Step::Line(format!(
            "fcage: {required_by} requires {atom}, and {second} would occupy slot {slot:?} of \
             {package}, which {held} already takes {}",
            if *installed {
                "in the root"
            } else {
                "in this same resolution"
            },
        )),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn the_lines_more_than_one_layer_reports_are_written_as_given() {
        let mut progress = Progress::new(Vec::new());
        progress.report(Some(fetching(
            "https://mirror.example/dists/trixie/InRelease",
        )));
        progress.report(Some(resolving()));
        progress.report(Some(downloading("busybox", 2, 17)));
        progress.report(Some(extracting("busybox")));
        progress.report(Some(extracting(
            std::path::Path::new("/cache/stage3.tar.xz").display(),
        )));
        progress.report(None);
        assert_eq!(
            String::from_utf8(progress.out).expect("text"),
            "fcage: fetching https://mirror.example/dists/trixie/InRelease\n\
             fcage: resolving the package set\n\
             fcage: downloading busybox (2/17)\n\
             fcage: extracting busybox\n\
             fcage: extracting /cache/stage3.tar.xz\n",
        );
    }

    #[test]
    fn a_replaced_path_is_quoted_and_its_control_characters_escaped() {
        let mut progress = Progress::new(Vec::new());
        progress.report(Some(replaced(
            "sys-apps/example",
            "1.0-r1",
            &["usr/bin/tool".to_string()],
        )));
        progress.report(Some(replaced(
            "sys-apps/example",
            "1.0-r1",
            &[
                "etc/\u{1b}]0;title\u{7}motd".to_string(),
                "etc/two\nlines".to_string(),
            ],
        )));
        assert_eq!(
            String::from_utf8(progress.out).expect("text"),
            "fcage: sys-apps/example-1.0-r1 replaced a path the root already held: \
             \"usr/bin/tool\"\n\
             fcage: sys-apps/example-1.0-r1 replaced 2 paths the root already held: \
             \"etc/\\u{1b}]0;title\\u{7}motd\", \"etc/two\\nlines\"\n",
        );
    }

    #[test]
    fn a_provisioning_run_whose_progress_reader_has_gone_stops() {
        use ferroday_cage::provision::debian::{DebianEvent, DebianObserver as _};

        // The reader goes first, so the first line of progress finds the pipe
        // closed, as a `2>&1 | head` does once `head` has its lines. A process
        // another test starts meanwhile holds a copy of the read end until it
        // execs, which the wait outlasts.
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        assert!(
            ferroday_cage_testkit::fd::readerless_by(&writer, deadline),
            "the reader has gone",
        );
        let mut progress = Progress::new(writer);
        assert!(!progress.cancelled(), "nothing has been written yet");
        progress.progress(DebianEvent::Resolving);
        assert!(
            progress.cancelled(),
            "a run whose progress nobody reads goes on to the end",
        );

        // A reader still there sees the progress, and the run goes on.
        let (mut reader, writer) = std::io::pipe().expect("a pipe");
        let mut progress = Progress::new(writer);
        progress.progress(DebianEvent::Resolving);
        assert!(!progress.cancelled());
        drop(progress);
        let mut seen = String::new();
        std::io::Read::read_to_string(&mut reader, &mut seen).expect("the line arrives");
        assert_eq!(seen, "fcage: resolving the package set\n");
    }

    #[test]
    fn a_provisioning_run_with_an_event_stream_writes_its_progress_there() {
        use ferroday_cage::provision::Stream;
        use ferroday_cage::provision::debian::{DebianEvent, DebianObserver as _};

        let kept = output::tests::Kept::default();
        // Standard error's stand-in, which must stay empty.
        let (mut reader, writer) = std::io::pipe().expect("a pipe");
        let mut progress = Progress::new(writer);
        progress.events = Some(Arc::new(output::EventStream::new(kept.clone())));
        progress.progress(DebianEvent::Resolving);
        progress
            .output(Stream::Stderr, b"dpkg: \xff not text\n")
            .expect("the stream takes it");
        drop(progress);
        let mut said = String::new();
        std::io::Read::read_to_string(&mut reader, &mut said).expect("the pipe closes");
        assert_eq!(said, "", "nothing goes to standard error");

        let lines: Vec<serde_json::Value> = kept
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("JSON"))
            .collect();
        assert_eq!(
            lines,
            [
                serde_json::json!({
                    "event": "provision",
                    "report": "progress",
                    "text": "fcage: resolving the package set",
                }),
                serde_json::json!({
                    "event": "provision",
                    "report": "output",
                    "stream": "stderr",
                    "output": {"base64": "ZHBrZzog/yBub3QgdGV4dAo="},
                }),
            ]
        );
    }
}
