//! A host program the library runs for its answer, from the caller's side.
//!
//! [`std::process::Command`] collects its child with a plain wait, which
//! answers `ECHILD` where something else in the caller took the exit first: the
//! kernel, where the caller ignores `SIGCHLD`, or a thread that reaps whatever
//! exits. The program ran, and its outcome is lost. Here the program is the
//! child of a process of the library's own, the keeper, which collects it and
//! exits with its code, and nothing but the keeper's pidfd collects the keeper;
//! see [`sys::fork_unseen`]. The keeper's half is
//! [`postfork::tool`](super::postfork::tool).

use std::ffi::{CString, OsStr};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::pipe::PipeFlags;

use super::channel;
use super::postfork::process::Forked;
use super::postfork::tool::{Invocation, keep};
use super::sys::{self, PidfdFork};
use super::{above_stdio, frame};

/// What a program did.
#[derive(Debug)]
pub(crate) struct ToolOutput {
    /// Whether it exited with code 0.
    pub(crate) success: bool,
    /// Everything it wrote to its standard output.
    pub(crate) stdout: Vec<u8>,
    /// Everything it wrote to its standard error.
    pub(crate) stderr: Vec<u8>,
}

/// Runs the program at `path` with `args` and exactly the environment `env`,
/// its standard input empty, and answers with what it did once it has exited.
///
/// Its output is what it wrote until then. A process it started and left behind
/// holding its output is not waited for, nor is one the caller forked beside it
/// that holds a copy of the pipes; see [`channel`].
///
/// # Errors
///
/// The errno that kept the program from being run, as `execve` answered it or
/// an earlier step did.
pub(crate) fn run_tool(
    path: &Path,
    args: &[String],
    env: &[(&str, &OsStr)],
) -> io::Result<ToolOutput> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let args = args
        .iter()
        .map(|arg| CString::new(arg.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    let env = env
        .iter()
        .map(|(name, value)| CString::new([name.as_bytes(), b"=", value.as_bytes()].concat()))
        .collect::<Result<Vec<_>, _>>()?;
    let pointers = |strings: &mut dyn Iterator<Item = &CString>| {
        strings
            .map(|string| string.as_ptr().cast::<u8>())
            .chain([std::ptr::null()])
            .collect::<Vec<_>>()
    };
    let argv = pointers(&mut std::iter::once(&path).chain(&args));
    let envp = pointers(&mut env.iter());

    let pipe = || {
        let (mut read, mut write) = rustix::pipe::pipe_with(PipeFlags::CLOEXEC)?;
        above_stdio(&mut read)?;
        above_stdio(&mut write)?;
        Ok::<_, Errno>((read, write))
    };
    let mut null = rustix::fs::open(
        c"/dev/null",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    above_stdio(&mut null)?;
    let (stdout, stdout_write) = pipe()?;
    let (stderr, stderr_write) = pipe()?;
    let (failure, failure_write) = pipe()?;
    let invocation = Invocation {
        path: &path,
        argv: &argv,
        envp: &envp,
        stdin: null.as_fd(),
        stdout: stdout_write.as_fd(),
        stderr: stderr_write.as_fd(),
        failure: failure_write.as_fd(),
    };

    // SAFETY: the child branch runs `keep`, which makes raw syscalls over the
    // data assembled above, with no allocation, no lock, no libc and no panic,
    // and ends in `exit_group` with its answer.
    let keeper = match unsafe { sys::fork_unseen() }? {
        PidfdFork::Child => sys::in_child(|| sys::exit_group(keep(&invocation))),
        PidfdFork::ParentOf(keeper) => keeper,
    };
    drop((stdout_write, stderr_write, failure_write));
    let output = read_both(stdout, stderr, &keeper);
    if output.is_err() {
        keeper.kill();
    }
    let code = keeper.reap();
    let [stdout, stderr] = output?;
    let mut refused = [0u8; 4];
    let reported = channel::receive(failure.as_fd(), &keeper, |failure| {
        frame::read_full_or_eof(failure, &mut refused)
    })?;
    if reported == Some(true) {
        return Err(io::Error::from_raw_os_error(i32::from_le_bytes(refused)));
    }
    Ok(ToolOutput {
        success: code? == Some(0),
        stdout,
        stderr,
    })
}

/// Reads two pipes to their ends, whichever has something first, so that a
/// program filling one while the other is read does not wait forever. Each ends
/// as well once `keeper` has exited, the program before it, and what they left
/// in it is read.
///
/// The wait is [`channel::wait`]'s over two channels, with the second look it
/// takes.
fn read_both(first: OwnedFd, second: OwnedFd, keeper: &Forked) -> Result<[Vec<u8>; 2], Errno> {
    let mut read = [Vec::new(), Vec::new()];
    let mut pipes = [Some(first), Some(second)];
    let mut chunk = [0u8; 4096];
    let mut exited = false;
    loop {
        let live: Vec<usize> = (0..2).filter(|&at| pipes[at].is_some()).collect();
        if live.is_empty() {
            return Ok(read);
        }
        let mut fds: Vec<PollFd<'_>> = pipes
            .iter()
            .flatten()
            .map(|pipe| PollFd::new(pipe, PollFlags::IN))
            .chain([PollFd::from_borrowed_fd(keeper.pidfd(), PollFlags::IN)])
            .collect();
        frame::retry_on_intr!(rustix::event::poll(&mut fds, None))?;
        let ready: Vec<bool> = fds.iter().map(|fd| !fd.revents().is_empty()).collect();
        // The keeper's is the last.
        if !ready[..live.len()].contains(&true) {
            if exited {
                return Ok(read);
            }
            exited = true;
        }
        for (at, _) in live.into_iter().zip(ready).filter(|(_, ready)| *ready) {
            let Some(pipe) = &pipes[at] else { continue };
            match frame::retry_on_intr!(rustix::io::read(pipe, &mut chunk))? {
                0 => pipes[at] = None,
                len => read[at].extend_from_slice(&chunk[..len]),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rustix::process::Signal;

    use super::*;

    /// Runs `script` in a shell.
    fn shell(script: &str) -> io::Result<ToolOutput> {
        run_tool(
            Path::new("/bin/sh"),
            &["-c".to_string(), script.to_string()],
            &[("GREETING", OsStr::new("hello"))],
        )
    }

    #[test]
    fn a_program_s_output_code_and_environment_are_its_own() {
        let output = shell("echo $GREETING; echo no >&2; exit 3").expect("the shell runs");
        assert!(!output.success);
        assert_eq!(output.stdout, b"hello\n");
        assert_eq!(output.stderr, b"no\n");
        let output = shell("cat; kill -TERM $$").expect("the shell runs");
        assert!(!output.success, "a signal is no success");
        assert!(shell("exit 0").expect("the shell runs").success);
        // More than a pipe holds, on the stream read second.
        let output = shell("head -c 200000 /dev/zero >&2; echo done").expect("the shell runs");
        assert_eq!(output.stderr.len(), 200_000);
        assert_eq!(output.stdout, b"done\n");
    }

    #[test]
    fn a_program_that_cannot_run_says_why() {
        let missing = run_tool(Path::new("/nonexistent/tool"), &[], &[]).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        let directory = run_tool(Path::new("/"), &[], &[]).unwrap_err();
        assert_eq!(directory.kind(), io::ErrorKind::PermissionDenied);
        let nul = run_tool(Path::new("/bin/sh"), &["a\0b".to_string()], &[]).unwrap_err();
        assert_eq!(nul.kind(), io::ErrorKind::InvalidInput);
    }

    /// Marks the child run of the test below.
    const COLLECTED: &str = "FERRODAY_CAGE_TEST_TOOL_COLLECTED";

    /// A caller that ignores `SIGCHLD`, or that reaps whatever exits, still
    /// reads a program's outcome and a probe's answer, and launches under a
    /// range map.
    ///
    /// Both are the whole process's, so each is set in a child run of this test
    /// binary.
    #[test]
    fn an_outcome_outlasts_a_caller_that_collects_its_children() {
        if std::env::var_os(COLLECTED).is_some() {
            let answers = |how: &str| {
                for _ in 0..50 {
                    let output = shell("echo out; exit 4").expect("the shell runs");
                    assert_eq!(output.stdout, b"out\n", "{how}");
                    assert!(!output.success, "{how}");
                    // SAFETY: the child only exits.
                    assert_eq!(unsafe { sys::probe(|| 42) }, Ok(Some(42)), "{how}");
                }
                // What both are for: a host probe, and a map the shadow helpers
                // write, beside a launch that needs neither.
                let launch = |map: crate::IdentityMap| {
                    crate::Cage::builder()
                        .host_rootfs()
                        .identity_map(map)
                        .command("/bin/true")
                        .build()
                        .expect("a valid configuration")
                        .run()
                        .expect("the sandbox runs")
                };
                if ferroday_cage_testkit::require::userns() {
                    assert!(launch(crate::IdentityMap::Single).success(), "{how}");
                    assert!(crate::host::seccomp_available(), "{how}");
                }
                if ferroday_cage_testkit::require::range_map() {
                    assert!(launch(crate::IdentityMap::Subordinate).success(), "{how}");
                }
            };
            sys::set_disposition(Signal::CHILD, sys::Disposition::Ignore)
                .expect("the disposition is set");
            answers("ignored");
            sys::set_disposition(Signal::CHILD, sys::Disposition::Default)
                .expect("the disposition is set");
            std::thread::spawn(|| {
                loop {
                    let _ = rustix::process::wait(rustix::process::WaitOptions::empty());
                }
            });
            answers("reaped");
            return;
        }
        let output = ferroday_cage_testkit::process::run_bounded(
            ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                an_outcome_outlasts_a_caller_that_collects_its_children
            ))
            .env(COLLECTED, "1"),
            Duration::from_secs(60),
        );
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// The output of a program that has exited is complete, while another
    /// process holds the write ends of its pipes.
    #[test]
    fn a_program_s_output_ends_with_it_while_a_sibling_holds_its_pipes() {
        use super::channel::testing::{ends, gone};

        let pipe = || rustix::pipe::pipe_with(PipeFlags::CLOEXEC).expect("a pipe is made");
        let ((stdout, held_stdout), (stderr, held_stderr)) = (pipe(), pipe());
        frame::write_full(held_stdout.as_fd(), b"out").expect("the output is written");
        let read = ends(move || read_both(stdout, stderr, &gone()));
        assert_eq!(read, Ok([b"out".to_vec(), Vec::new()]));
        drop((held_stdout, held_stderr));
    }
}
