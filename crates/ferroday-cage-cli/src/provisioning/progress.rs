//! What a provisioning run reports as it goes: each step a line on standard
//! error, or an event on an event stream, and the end of the run once the
//! reader of either has gone.

use std::sync::Arc;

use ferroday_cage::provision::Interrupt;

use crate::events::Event;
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
    fn line(&mut self, line: std::fmt::Arguments<'_>) -> Result<(), output::ReaderGone> {
        match &self.events {
            Some(events) => events.write(&Event::progress(line.to_string())),
            None => output::say_to(&mut self.out, line),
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

    /// Reports one step through `write`, unless the reader has already gone.
    fn report(&mut self, write: impl FnOnce(&mut Self) -> Result<(), output::ReaderGone>) {
        if self.gone {
            return;
        }
        self.gone = write(self).is_err();
    }

    /// Whether the run should stop: once nothing reads what it reports, or
    /// once it is interrupted.
    fn stops(&self) -> bool {
        self.gone || self.interrupt.as_ref().is_some_and(Interrupt::requested)
    }

    /// Reports a Debian bootstrap's step.
    fn debian(
        &mut self,
        event: &ferroday_cage::provision::debian::DebianEvent<'_>,
    ) -> Result<(), output::ReaderGone> {
        use ferroday_cage::provision::debian::DebianEvent;
        match event {
            DebianEvent::Fetching { url, .. } => self.line(format_args!("fcage: fetching {url}")),
            DebianEvent::Index {
                packages, skipped, ..
            } => self.line(format_args!(
                "fcage: the indexes offer {packages} packages{}",
                match skipped {
                    0 => String::new(),
                    skipped => format!(", skipping {skipped} stanzas this layer cannot act on"),
                },
            )),
            DebianEvent::Resolving => self.line(format_args!("fcage: resolving the package set")),
            DebianEvent::Unsatisfiable {
                requirement,
                required_by,
                reason,
                ..
            } => self.line(format_args!(
                "fcage: {required_by} requires {requirement:?}, and {reason}"
            )),
            DebianEvent::Conflict {
                relation,
                stated_by,
                stated_in_base,
                against,
                against_in_base,
                ..
            } => self.line(format_args!(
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
            } => self.line(format_args!(
                "fcage: downloading {package} ({index}/{total})"
            )),
            DebianEvent::Extracting { package, .. } => {
                self.line(format_args!("fcage: extracting {package}"))
            }
            // dpkg's own output passes straight through.
            DebianEvent::CommandOutput { stream, bytes, .. } => self.output(*stream, bytes),
            _ => Ok(()),
        }
    }

    /// Reports an Alpine bootstrap's step, in the same shape as a Debian one's,
    /// which is the point of
    /// [`AlpineEvent`](ferroday_cage::provision::alpine::AlpineEvent) carrying
    /// the same progress.
    fn alpine(
        &mut self,
        event: &ferroday_cage::provision::alpine::AlpineEvent<'_>,
    ) -> Result<(), output::ReaderGone> {
        use ferroday_cage::provision::alpine::AlpineEvent;
        match event {
            AlpineEvent::Fetching { url, .. } => self.line(format_args!("fcage: fetching {url}")),
            // Said only where the release's own `apk` may resolve otherwise.
            AlpineEvent::Rules {
                apk_tools,
                measured_against,
                measured: false,
                ..
            } => self.line(format_args!(
                "fcage: {}, and the package set follows apk-tools {measured_against}'s rules",
                match apk_tools {
                    Some(version) => format!("the repositories offer apk-tools {version}"),
                    None => "no repository offers apk-tools".to_string(),
                },
            )),
            AlpineEvent::Resolving => self.line(format_args!("fcage: resolving the package set")),
            AlpineEvent::Downloading {
                package,
                index,
                total,
                ..
            } => self.line(format_args!(
                "fcage: downloading {package} ({index}/{total})"
            )),
            AlpineEvent::Extracting { package, .. } => {
                self.line(format_args!("fcage: extracting {package}"))
            }
            AlpineEvent::Script {
                package, script, ..
            } => self.line(format_args!("fcage: {package}: {script}")),
            // An install script's own output passes straight through.
            AlpineEvent::CommandOutput { stream, bytes, .. } => self.output(*stream, bytes),
            _ => Ok(()),
        }
    }
}

impl<W: std::io::Write> Progress<W> {
    /// Reports a Gentoo bootstrap's step, as the other layers do.
    fn gentoo(
        &mut self,
        event: &ferroday_cage::provision::gentoo::GentooEvent<'_>,
    ) -> Result<(), output::ReaderGone> {
        use ferroday_cage::provision::gentoo::GentooEvent;
        match event {
            GentooEvent::Fetching { url, .. } => self.line(format_args!("fcage: fetching {url}")),
            GentooEvent::Resolved { stage3, .. } => self.line(format_args!(
                "fcage: resolved {} to build {} ({} bytes), vouched for by {}",
                stage3.variant(),
                stage3.build_id(),
                stage3.size(),
                stage3.certificate(),
            )),
            GentooEvent::Verifying { path, .. } => {
                self.line(format_args!("fcage: verifying {}", path.display()))
            }
            GentooEvent::Extracting { path, .. } => {
                self.line(format_args!("fcage: extracting {}", path.display()))
            }
            GentooEvent::Index {
                builds,
                skipped,
                generated,
                ..
            } => self.line(format_args!(
                "fcage: the binhost index names {builds} builds{}{}",
                match skipped {
                    0 => String::new(),
                    skipped => format!(", {skipped} of which this layer cannot act on"),
                },
                generated.map_or_else(String::new, |at| format!(", generated at {at}")),
            )),
            GentooEvent::Database {
                packages, skipped, ..
            } => self.line(format_args!(
                "fcage: the root's package database describes {packages} packages{}",
                match skipped {
                    0 => String::new(),
                    skipped => format!(", skipping {skipped} entries that name no package"),
                },
            )),
            GentooEvent::Planned {
                packages, bytes, ..
            } => self.line(format_args!(
                "fcage: installing {packages} packages ({bytes} bytes)"
            )),
            GentooEvent::Merging {
                package, version, ..
            } => self.line(format_args!("fcage: merging {package}-{version}")),
            GentooEvent::PhasesNotRun {
                package,
                version,
                phases,
                ..
            } => self.line(format_args!(
                "fcage: {package}-{version} defines pkg_{} which this install does not run",
                phases.join(", pkg_"),
            )),
            GentooEvent::Replaced {
                package,
                version,
                paths,
                ..
            } => self.line(format_args!(
                "fcage: {package}-{version} replaced {} the root already held: {}",
                match paths.len() {
                    1 => "a path".to_string(),
                    count => format!("{count} paths"),
                },
                paths.join(", "),
            )),
            GentooEvent::DependencyCycle { packages, .. } => self.line(format_args!(
                "fcage: a runtime dependency cycle among {} was broken to order the merge",
                packages.join(", "),
            )),
            // Reported before the run fails, so a caller fixing an install list
            // sees every atom the binhost cannot answer rather than the first.
            GentooEvent::Unsatisfiable {
                atom,
                wanted_by,
                reason,
                ..
            } => self.line(format_args!(
                "fcage: {wanted_by} requires {atom}, and no build {reason}"
            )),
            GentooEvent::Conflict {
                atom,
                stated_by,
                blocks,
                installed,
                ..
            } => self.line(format_args!(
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
                wanted_by,
                ..
            } => self.line(format_args!(
                "fcage: {wanted_by} requires {atom}, and {second} would occupy slot {slot:?} of \
                 {package}, which {held} already takes {}",
                if *installed {
                    "in the root"
                } else {
                    "in this same resolution"
                },
            )),
            _ => Ok(()),
        }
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
        self.report(|progress| progress.debian(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::alpine::AlpineObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::alpine::AlpineEvent<'_>) {
        self.report(|progress| progress.alpine(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

impl<W: std::io::Write> ferroday_cage::provision::gentoo::GentooObserver for Progress<W> {
    fn progress(&mut self, event: ferroday_cage::provision::gentoo::GentooEvent<'_>) {
        self.report(|progress| progress.gentoo(&event));
    }

    fn cancelled(&mut self) -> bool {
        self.stops()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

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
