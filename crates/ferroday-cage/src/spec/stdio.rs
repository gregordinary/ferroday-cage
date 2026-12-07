//! The disposition of one of the command's standard streams, and the two of
//! them a profile can name.

use std::os::fd::OwnedFd;
use std::sync::Arc;

/// The disposition of one of the command's standard streams.
///
/// One enum serves all three, through
/// [`stdin`](crate::spec::CageBuilder::stdin),
/// [`stdout`](crate::spec::CageBuilder::stdout), and
/// [`stderr`](crate::spec::CageBuilder::stderr). The two unit variants are
/// dispositions a profile can express; [`Fd`](Self::Fd) hands the command an
/// open descriptor and is therefore code, not configuration. See
/// [`from_fd`](Self::from_fd) for the descriptor form.
///
/// The variants read per position. On standard input,
/// [`Inherit`](Self::Inherit) hands the command the caller's own standard input
/// and [`Null`](Self::Null) is immediate end-of-file; on the output pair,
/// `Inherit` sends what the command writes wherever the caller's own output
/// goes and `Null` discards it.
///
/// `Inherit` states no destination: it is the absence of a choice rather than a
/// choice of the caller's descriptors, and what the command actually receives
/// follows from the launch. A capturing launch —
/// [`run_with`](crate::spec::Cage::run_with),
/// [`output`](crate::spec::Cage::output),
/// [`spawn_with`](crate::spec::Cage::spawn_with) — supplies the output pair
/// itself, and `Inherit` leaves it free to. `Null` and `Fd` state a
/// destination, so a launch that would supply its own is refused rather than
/// silently overriding what the caller said.
///
/// # The caller's terminal
///
/// Closing the caller's terminal to the sandbox takes all three streams, not
/// standard input alone. A controlling terminal is reached through the session
/// rather than through the filesystem — no namespace and no swapped root
/// affects it — and the rule is that a sandboxed command reaches the caller's
/// terminal exactly through the standard streams the caller handed it.
///
/// **The session follows standard input alone.**
/// [`Inherit`](Self::Inherit) there hands the command the caller's standard
/// input, so the command stays in the caller's session, where the terminal is
/// reachable through file descriptor 0 and equally through `/dev/tty`, which
/// names the same terminal. [`Null`](Self::Null) and [`Fd`](Self::Fd) do not,
/// so the command runs in a session of its own with no controlling terminal at
/// all: `/dev/tty` fails with `ENXIO`, and `TIOCSTI` — the ioctl that pushes
/// characters into a terminal's input queue, which the caller's shell would
/// then run — is refused on every terminal descriptor, since the kernel grants
/// it only for the caller's own controlling terminal.
///
/// **A session of the sandbox's own does not close the output pair.** It closes
/// what is reached *through the session*; a descriptor the caller handed over
/// is reached directly. Run from a shell with no redirection, file descriptors
/// 1 and 2 are dups of one read-write open of the caller's terminal, so a
/// command that inherits them can read what is typed at it, leave the caller's
/// terminal without echo with `tcsetattr`, and resize it with `TIOCSWINSZ`,
/// which delivers `SIGWINCH` to the caller's foreground process group. `Null`
/// or `Fd` on the output pair is what closes that, and a capturing launch
/// closes it too by supplying pipes of its own.
///
/// # A stream that is a file
///
/// A descriptor carries its file, and the file is reachable through it by path.
/// `/proc/self/fd/N` reopens whatever a descriptor names, with the access the
/// command's own credentials allow rather than the access the descriptor was
/// opened with. Under the single-identity map those credentials are the
/// caller's. A command whose standard input is an open file can therefore open
/// `/proc/self/fd/0` for writing and rewrite the file, and one whose standard
/// output is a log opened for appending can read the log back and truncate it.
/// [`Inherit`](Self::Inherit) and [`Fd`](Self::Fd) reach the file alike, and no
/// namespace or swapped root changes that.
///
/// A Landlock grant closes it: the reopened file lies outside every grant, so
/// the open is refused. Without one, a caller that means only a file's bytes to
/// cross hands the command a pipe and copies between the pipe and the file
/// itself. `fcage` does exactly that for a standard stream that is a regular
/// file or a block device.
///
/// A pipe, a socket, and `/dev/null` carry no such reach. Reopening a pipe
/// reaches the same pipe, and a socket cannot be reopened at all. A terminal is
/// the subject of the section above.
///
/// # A stream that is a directory
///
/// A directory descriptor reaches further than the directory. `/proc/self/fd/N`
/// and `openat(N, "..")` walk from it through the host's filesystem, past the
/// root the sandbox swapped in, so a command handed one could read and write
/// whatever the caller can. Every launch therefore refuses a directory on any
/// stream it hands over, with [`Error::StreamIsDirectory`](crate::Error::StreamIsDirectory),
/// before it creates anything. The rule covers [`Inherit`](Self::Inherit),
/// which hands over the caller's own descriptor as it stands at the launch,
/// and [`Fd`](Self::Fd) alike. A stream the launch replaces is not handed over
/// and is not examined: [`Null`](Self::Null), the output pair of a capturing
/// launch, and all three streams of a terminal launch.
///
/// # Job control
///
/// Job control has two senses, and the disposition decides where each happens.
///
/// *Caller-session job control* is the caller's shell managing the sandbox as
/// one of its own jobs: an interrupt typed at the caller's terminal reaches the
/// sandbox, `^Z` suspends it, `fg` resumes it. *Sandbox-session job control* is
/// a shell inside the sandbox running jobs of its own, which takes `tcsetpgrp`
/// on a terminal whose session that shell shares.
///
/// Under `Inherit` on standard input the sandbox stays in the caller's
/// session, so a shell inside it runs jobs of its own on the caller's
/// terminal, competing with the caller's own shell for it. With a PID
/// namespace, the default, the sandbox is a process group of its own in that
/// session, which keeps the caller's group out of reach of the signals the
/// sandbox sends its own. An interactive run, whose standard input and
/// standard output are both the caller's controlling terminal while the
/// caller's group holds its foreground, lends the sandbox's group the
/// foreground until the outcome is collected: an interrupt typed at the
/// terminal reaches the sandbox, and `^Z` does not suspend it. With output
/// piped, redirected, or captured, the caller's job keeps the terminal, so a
/// pipeline's far end reads it as before. The sandbox is then a background
/// group of the terminal, orphaned once the launch stage exits, so its reads
/// of the terminal fail, and an interrupt reaches the caller's job rather than
/// the sandbox. Without a PID namespace
/// the command is in the caller's own process group, and the caller's shell
/// manages it as any job.
///
/// Under `Null` or `Fd` neither sense works: the sandbox is outside the
/// caller's session, and the session it has instead owns no terminal to run
/// jobs against. A caller that wants to stop such a command on an interrupt
/// uses [`Running::terminate`](crate::Running::terminate) or
/// [`Running::kill`](crate::Running::kill).
///
/// [`Cage::spawn_terminal`] is the posture where the second sense works without
/// the first's cost: the sandbox gets a terminal of its own, so a shell inside
/// it takes *that* terminal's foreground process group and the caller's is not
/// involved at all.
///
/// [`Cage::spawn_terminal`]: crate::spec::Cage::spawn_terminal
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub enum Stdio {
    /// The stream is left as the launch inherited it: what the caller's own
    /// stream is wired to, unless the launch supplies its own destination.
    /// This is the default for all three.
    ///
    /// On standard input it also keeps the command in the caller's session,
    /// and with it the caller's controlling terminal; see
    /// [Job control](#job-control). A launch refuses a
    /// caller's stream that is a directory; see
    /// [A stream that is a directory](#a-stream-that-is-a-directory).
    ///
    /// A stream the caller has closed reaches the command closed. The launch
    /// keeps every descriptor of its own above the standard streams' numbers,
    /// so none of them takes the closed stream's place, and the caller's closed
    /// number stays closed through the launch.
    #[default]
    Inherit,
    /// The stream is wired to `/dev/null`: immediate end-of-file on standard
    /// input, and a discard on the output pair.
    ///
    /// On standard input the command also runs in a session of its own.
    Null,
    /// The stream is a descriptor the caller supplies.
    ///
    /// On standard input the command also runs in a session of its own.
    ///
    /// Built with [`from_fd`](Self::from_fd). The descriptor is shared rather
    /// than owned outright because a [`Cage`] is a clonable frozen plan that
    /// launches any number of times, so no single launch can consume it.
    ///
    /// [`Cage`]: crate::spec::Cage
    Fd(Arc<OwnedFd>),
}

impl Stdio {
    /// The stream is wired to `fd`.
    ///
    /// The descriptor is duplicated onto the command's own file descriptor
    /// after the pivot and survives `execve`; the caller's own copy is
    /// unaffected. What serves follows from the position: anything readable on
    /// standard input — the read end of a pipe the caller writes, an open file,
    /// a pseudoterminal replica — and anything writable on the output pair. A
    /// directory serves on neither, and a launch refuses one; see
    /// [A stream that is a directory](Stdio#a-stream-that-is-a-directory).
    ///
    /// The descriptor is *shared*, not consumed: a [`Cage`] is a frozen plan
    /// that can launch repeatedly, and every launch wires the same descriptor.
    /// For a pipe on standard input that means the second launch reads whatever
    /// the first left, so a cage feeding distinct input per launch is built per
    /// launch; for a file on an output stream it means the second launch appends
    /// where the first stopped, since the offset is a property of the open file
    /// description both share.
    ///
    /// The caller owns both ends of whatever it supplies. Feeding a pipe from
    /// the same thread that waits for the command deadlocks once the write
    /// exceeds the pipe's capacity (64 KiB by default), because nothing is
    /// draining the command's output meanwhile; write the input and close the
    /// write end before waiting, or drive the write from another thread.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use std::io::Write;
    ///
    /// use ferroday_cage::{Cage, Stdio};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let (reader, mut writer) = std::io::pipe()?;
    /// let cage = Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .stdin(Stdio::from_fd(reader.into()))
    ///     .command("/bin/sh")
    ///     .args(["-c", "wc -l"])
    ///     .build()?;
    ///
    /// // Write the input and close the write end, so the command sees
    /// // end-of-file rather than waiting for more.
    /// writer.write_all(b"one\ntwo\n")?;
    /// drop(writer);
    ///
    /// let output = cage.output()?;
    /// assert_eq!(output.stdout.trim_ascii(), b"2");
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`Cage`]: crate::spec::Cage
    pub fn from_fd(fd: OwnedFd) -> Stdio {
        Stdio::Fd(Arc::new(fd))
    }

    /// Whether a command whose standard input this is runs in a session of
    /// its own, which every disposition but [`Inherit`](Self::Inherit) gives
    /// it: the session follows standard input alone, as
    /// [Job control](Stdio#job-control) has it. The one answer for a sandbox's
    /// command, a restriction's, and a further command in a running sandbox.
    pub(crate) fn takes_own_session(&self) -> bool {
        !matches!(self, Stdio::Inherit)
    }
}

// A descriptor has no profile representation, so the two unit dispositions
// serialize as their lowercase names and `Fd` is refused outright rather than
// serialized as something a reader would take for a disposition it is not.
#[cfg(feature = "serde")]
impl serde::Serialize for Stdio {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Stdio::Inherit => serializer.serialize_str("inherit"),
            Stdio::Null => serializer.serialize_str("null"),
            Stdio::Fd(_) => Err(serde::ser::Error::custom(
                "a standard-stream descriptor cannot be represented in a profile",
            )),
        }
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for Stdio {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Stdio, D::Error> {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "inherit" => Ok(Stdio::Inherit),
            "null" => Ok(Stdio::Null),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["inherit", "null"],
            )),
        }
    }
}
