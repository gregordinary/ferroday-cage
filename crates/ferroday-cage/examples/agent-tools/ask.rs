//! Where the command reaches for a destination nobody allowed: the network
//! stack asks before it refuses, and a program of the caller's answers.
//!
//! The program stands in for a runtime's own dialog, as `ssh-askpass` stands in
//! for a terminal. It runs on the host, outside the sandbox, once for each
//! request and one at a time, and its exit status is the answer. The command's
//! output shares the example's terminal, so a prompt there is one the command
//! could imitate. The program puts its question somewhere the command does not
//! write.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use ferroday_cage::{DestinationRule, NetStackRequests};

use crate::Failure;

/// How long the stack holds what the command attempted for an answer.
///
/// An answer that comes later still counts for the command's next attempt.
pub(crate) const WINDOW: Duration = Duration::from_secs(120);

/// How often a wait for the program checks whether it has exited, and how soon
/// it notices that the command has.
const RECHECK: Duration = Duration::from_millis(50);

/// The program that answers for the caller, as a path the command cannot write.
///
/// A program in the working tree is the command's to rewrite, and would answer
/// for it.
pub(crate) fn program(given: &Path, worktree: &Path) -> Result<PathBuf, Failure> {
    let program = std::fs::canonicalize(given).map_err(|err| {
        Failure::Own(format!(
            "cannot resolve the --ask program {}: {err}",
            given.display()
        ))
    })?;
    if program.starts_with(worktree) {
        return Err(Failure::Own(format!(
            "the --ask program {} is in the working tree, where the command could rewrite it",
            program.display()
        )));
    }
    Ok(program)
}

/// The thread that has a program answer the stack's requests.
pub(crate) struct Answers {
    /// Answers with the rules the program allowed, in order.
    thread: JoinHandle<Vec<DestinationRule>>,
    /// Dropped once the command has exited, which ends a program still running.
    running: SyncSender<()>,
}

impl Answers {
    /// Has `program` answer each of `requests` until the stack has stopped.
    pub(crate) fn start(requests: NetStackRequests, program: PathBuf) -> Result<Answers, Failure> {
        let (running, ended) = sync_channel(0);
        let thread = std::thread::Builder::new()
            .name("agent-tools-answers".to_string())
            .spawn(move || {
                let mut allowed = Vec::new();
                while let Ok(request) = requests.recv() {
                    let rule = request.suggested().clone();
                    let attempted = request.destination().to_string();
                    match answer(&program, &rule.to_string(), &attempted, &ended) {
                        Some(true) => {
                            request.allow();
                            allowed.push(rule);
                        }
                        Some(false) => request.refuse(),
                        // The command has exited, so nothing waits on it.
                        None => {}
                    }
                }
                allowed
            })
            .map_err(|err| Failure::Own(format!("cannot start the answers' thread: {err}")))?;
        Ok(Answers { thread, running })
    }

    /// Ends the program that is still being waited for, once the command has
    /// exited. The thread goes on until the stack has stopped.
    pub(crate) fn end(self) -> JoinHandle<Vec<DestinationRule>> {
        drop(self.running);
        self.thread
    }
}

/// Runs `program` with `rule` and what the command `attempted` as its
/// arguments, and answers whether it allows the rule: `None` where the command
/// `ended` first, which ends the program. One that cannot run, or that a signal
/// ends, allows nothing.
fn answer(program: &Path, rule: &str, attempted: &str, ended: &Receiver<()>) -> Option<bool> {
    let spawned = Command::new(program)
        .args([rule, attempted])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn();
    let failed = |err: std::io::Error| {
        eprintln!(
            "agent-tools: the --ask program {} did not answer, so {rule} is refused: {err}",
            program.display()
        );
        Some(false)
    };
    let mut child = match spawned {
        Ok(child) => child,
        Err(err) => return failed(err),
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status.success()),
            Ok(None) => {}
            Err(err) => return failed(err),
        }
        // Nothing is ever sent: the channel's end is the news.
        if ended.recv_timeout(RECHECK) == Err(RecvTimeoutError::Disconnected) {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    /// An executable shell script holding `body`, written by a process of its
    /// own: a descriptor this one held open for writing could be copied into
    /// another test's fork, and the script would then not run.
    fn script(name: &str, body: &str) -> PathBuf {
        let path = ferroday_cage_testkit::scratch::scratch_dir(name).join("answer");
        let status = Command::new("/bin/sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\n%s\\n' \"$1\" > \"$0\" && chmod 700 \"$0\"",
            ])
            .arg(&path)
            .arg(body)
            .status()
            .expect("the shell runs");
        assert!(status.success());
        path
    }

    #[test]
    fn the_program_s_exit_status_answers_what_its_arguments_say() {
        let (_running, ended) = sync_channel(0);
        let told = script(
            "agent-tools-ask-arguments",
            r#"[ $# = 2 ] && [ "$1" = crates.io:443 ] && [ "$2" = "tcp to it" ]"#,
        );
        let ask = |program: &Path, rule: &str| answer(program, rule, "tcp to it", &ended);
        assert_eq!(ask(&told, "crates.io:443"), Some(true));
        assert_eq!(ask(&told, "example.com:443"), Some(false));
        // One that cannot run, or does not live to say, allows nothing.
        assert_eq!(ask(Path::new("/nonexistent"), "crates.io:443"), Some(false));
        let killed = script("agent-tools-ask-killed", "kill -KILL $$");
        assert_eq!(ask(&killed, "crates.io:443"), Some(false));
    }

    #[test]
    fn the_command_s_exit_ends_a_program_still_asking() {
        let (running, ended) = sync_channel(0);
        let begun = Instant::now();
        drop(running);
        let answered = answer(Path::new("/bin/sleep"), "60", "0", &ended);
        assert_eq!(answered, None);
        assert!(begun.elapsed() < Duration::from_secs(30), "it was ended");
    }

    #[test]
    fn a_program_the_command_could_rewrite_is_refused() {
        let tree = ferroday_cage_testkit::scratch::scratch_dir("agent-tools-ask-tree");
        let tree = std::fs::canonicalize(tree).unwrap();
        std::fs::write(tree.join("answer"), "").unwrap();
        assert!(program(&tree.join("answer"), &tree).is_err());
        assert!(program(&tree.join("missing"), Path::new("/w")).is_err());
        let outside = program(&tree.join("answer"), Path::new("/w"));
        assert!(outside.is_ok_and(|path| path == tree.join("answer")));
    }
}
