# Streaming output

By default, the command uses your program's standard streams. Its output goes
wherever yours goes, and nothing is captured. If you want the output in your
program, you can capture standard output and standard error. [`output`] returns
all of it at the end, and an observer receives it as it's written.

## Collecting the whole output

[`output`] runs the command and returns its exit status with everything it
wrote, much like `std::process::Command::output`:

```rust,no_run
use ferroday_cage::Cage;

fn main() -> ferroday_cage::Result<()> {
    let result = Cage::builder()
        .rootfs("/srv/rootfs/alpine")
        .command("/bin/sh")
        .args(["-c", "echo out; echo err >&2"])
        .build()?
        .output()?;

    assert!(result.status.success());
    assert_eq!(result.stdout, b"out\n");
    assert_eq!(result.stderr, b"err\n");
    Ok(())
}
```

`stdout` and `stderr` are raw bytes. They aren't split into lines, and they
might not be valid UTF-8. `status` is the same [`ExitStatus`] that the other
launch methods return, so a non-zero exit code isn't an error here either.

`output` keeps everything, however much there is. That's fine if you know how
much the command writes. A command that never stops writing would fill your
program's memory. For an untrusted build, model-generated code, or anything else
that might not stop, use the [`Capped`](#capping-what-you-keep) observer with a
deadline from [the process model](process-model.md).

## The observer

To receive output as it arrives, implement the `Observer` trait. It has one
method for each stream, and both do nothing by default. Each call gets a chunk
of raw bytes as it was read. A chunk can start or end anywhere, even in the
middle of a line or a UTF-8 character. If you want lines, put them together
yourself.

```rust,no_run
use ferroday_cage::{Cage, Observer};

#[derive(Default)]
struct Log {
    errors: Vec<u8>,
}

impl Observer for Log {
    fn stdout(&mut self, chunk: &[u8]) {
        print!("{}", String::from_utf8_lossy(chunk));
    }
    fn stderr(&mut self, chunk: &[u8]) {
        self.errors.extend_from_slice(chunk);
    }
}

fn main() -> ferroday_cage::Result<()> {
    let cage = Cage::builder()
        .rootfs("/srv/rootfs/alpine")
        .command("/bin/sh")
        .args(["-c", "echo out; echo err >&2"])
        .build()?;

    let mut log = Log::default();
    let status = cage.run_with(&mut log)?;
    assert!(status.success());
    assert_eq!(log.errors, b"err\n");
    Ok(())
}
```

`run_with` waits for the command to finish. `spawn_with` returns a running
handle instead, and the observer stays attached for as long as you have the
handle.

### Capping what you keep

If you can't control how much a command writes, use `Capped`. It keeps the first
and last bytes of each stream, up to the limits you set, and counts the bytes in
between. The start usually shows what the command was doing. The end has what it
reported last, such as a compiler's error or a test summary.

```rust,no_run
use ferroday_cage::{Cage, Capped};

fn main() -> ferroday_cage::Result<()> {
    let cage = Cage::builder()
        .rootfs("/srv/rootfs/alpine")
        .command("/usr/bin/analyze")
        .build()?;
    // The first and the last 32 KiB of each stream.
    let mut capped = Capped::new(32 * 1024, 32 * 1024);
    cage.run_with(&mut capped)?;

    let out = &capped.stdout;
    print!("{}", String::from_utf8_lossy(out.head()));
    if out.omitted() > 0 {
        println!("[{} bytes left out]", out.omitted());
    }
    print!("{}", String::from_utf8_lossy(out.tail()));
    Ok(())
}
```

The command still runs to the end. While you wait, the library keeps reading
past the limits, so the command isn't held up or stopped for writing too much.
If a stream fits within the two limits together, all of it is kept, and `head`
followed by `tail` is the whole stream.

The limits are in bytes, so a cut can fall in the middle of a line or a UTF-8
character. How you show the result is up to you, including how you mark the
place where bytes were left out.

`Capped` only limits what you keep. To limit how long the command runs, use
[`wait_deadline`](process-model.md#the-handle). To limit what it can use while
it runs, use [`rlimit`](hardening.md#resource-limits).

## Launch progress

An observer also has a `progress` method, which is called at three points in
each launch. Like the other methods, it does nothing by default. The points come
in this order:

- **`Launching`**: the launch has started. The library hasn't created the
  sandbox's channels or forked its launch stage yet.
- **`Supervised`**: the namespaces exist and the supervisor is running. In a
  direct launch, the command is about to run. In a held launch, this is where a
  network stack attaches before the command runs. See [Userspace
  networking](userspace-networking.md).
- **`Executing`**: the command is running.

These events come from the library and not from the command's output, so you can
show progress without parsing anything. They arrive on your own thread during
the launch, before any captured output. `Progress` is `#[non_exhaustive]`, so a
later version can add events without breaking your observer.

If you only want these events, pass a closure that takes a `Progress`:

```rust
# use ferroday_cage::{Cage, Progress};
# fn report(cage: Cage) -> ferroday_cage::Result<()> {
cage.run_with(&mut |event: Progress| eprintln!("{event:?}"))?;
# Ok(())
# }
```

A closure can't receive the command's output, because it couldn't tell which
stream a chunk came from. For the output, implement the trait.

## How delivery works

Output reaches your observer on your own thread, from inside `run_with`, or from
the handle's `wait`, `wait_deadline`, `wait_timeout` or `try_wait`. The library
starts no thread for this. It does start threads for other purposes, which
[Embedding in a runtime](embedding.md) lists.

In practice, this means:

- The observer can borrow freely from your program's state, without locks.
- Output is only delivered inside those calls. `try_wait` doesn't block, and
  delivers what is ready. Between `spawn_with` and your first wait, it collects
  in the pipes' kernel buffers. If those fill up, the command blocks until you
  wait, as with any pipe.
- A wait with a deadline delivers everything written before the deadline, even
  if the command is still running. After a [`kill`], the next wait delivers what
  the command wrote before the kill.

Capturing covers the whole sandbox. The command's child processes inherit its
streams, so their output is mixed in with its own, as it would be in a terminal.

### When a captured stream ends

A wait finishes once the command's outcome is known and its supervisor has
exited, and it delivers what the command wrote. With a PID namespace, which is
the default, the sandbox is torn down when the command exits. That closes every
copy of the streams.

In some cases, a process that is still running can keep a stream open. One is
any process that the command started under `pid_namespace(false)`. Another is a
process started by a further command, which has no PID namespace of its own.

The wait doesn't wait for those processes. Once the outcome is known, it reads
what each stream still contains and closes it. It reads up to the pipe's
capacity, which is the most the command can have left there. Anything the other
processes write after that isn't delivered.

## Stream dispositions

You can set each standard stream separately, with `stdin`, `stdout` and
`stderr`. All three take a `Stdio`:

- **`Stdio::Inherit`** is the default. The command uses the same stream as your
  program.
- **`Stdio::Null`** is `/dev/null`. Reading standard input gives end-of-file at
  once, so a batch job doesn't compete with your program for input. Anything
  written to standard output or standard error is discarded.
- **[`Stdio::from_fd`]** is a descriptor that you provide. It can't be a
  directory, as [A stream that is a directory](#a-stream-that-is-a-directory)
  explains.

```rust,no_run
# use ferroday_cage::{Cage, Stdio};
# fn main() -> ferroday_cage::Result<()> {
let cage = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .stdin(Stdio::Null)
    .stderr(Stdio::Null)
    .command("/usr/bin/build")
    .build()?;
# Ok(())
# }
```

A launch that captures output needs to connect standard output and standard
error to pipes of its own. It can do that if they're set to `Inherit`, which
means you haven't chosen anywhere for them to go. If you set either one to
`Null` or `from_fd`, a capturing launch is refused, because the library can't
tell which of the two you meant.

### Closed streams

A program can run with a standard stream closed, as a daemon does after it
detaches from its terminal. Under `Inherit`, the command then finds that stream
closed too. `Null`, `from_fd`, a capturing launch and a terminal launch all
connect it as usual.

The launch keeps its own descriptors above the numbers of the standard streams,
in your program and in the sandbox. None of them takes a closed stream's place,
and the closed numbers stay free for your program to use.

### The dispositions and the caller's terminal

The streams also decide what the sandbox can do to your terminal. Namespaces and
the new root filesystem make no difference here. A command gets at your terminal
through the standard streams you give it, or through the session it shares with
your program. To keep it away from the terminal completely, change all three.

**Standard input decides the session.** Under `Stdio::Inherit`, the command
stays in your program's session. It can use the terminal as file descriptor 0 or
as `/dev/tty`, which is the same terminal under another name. `/dev/tty` works
even if your own standard input is redirected. With a PID namespace, the command
is in a process group of its own, so signals it sends to its group stay in the
sandbox. [Signals and the caller](process-model.md#signals-and-the-caller) has
more on that.

Under `Stdio::Null` or `Stdio::from_fd`, the command gets a session of its own
with no controlling terminal. Opening `/dev/tty` fails with `ENXIO`. The kernel
also refuses `TIOCSTI` on every terminal, because it only allows that for a
process's own controlling terminal. `TIOCSTI` is the ioctl that puts characters
in a terminal's input queue, where your shell would later run them.

**Standard output and error need closing separately.** If you run a program from
a shell with no redirection, descriptors 1 and 2 are your terminal. They're open
for reading as well as writing. A new session doesn't take them away. A command
that has them can:

- Read what is typed at the terminal
- Turn off its echo with `tcsetattr`
- Resize it with `TIOCSWINSZ`, which sends `SIGWINCH` to your foreground process
  group

To prevent this, set `stdout` and `stderr`, or capture the output, which
replaces both with pipes.

`/dev/tty` is in the sandbox whichever setting you choose, and removing it
changes none of this. It isn't a terminal itself. It's the character device
`5:0`, and opening it opens the controlling terminal that the process already
has, if there is one. An inherited terminal descriptor works whether or not
`/dev/tty` exists.

### Job control

Job control can mean two things here. Your shell can manage the sandbox as one
of its jobs, with `^C`, `^Z` and `fg`. Or a shell inside the sandbox can run
jobs of its own, which needs a terminal that belongs to its session.

**With `Stdio::Inherit`**, the sandbox is in your program's session, so a shell
inside it can run jobs on your terminal. It competes with your own shell for it.
With a PID namespace, which is the default, the sandbox is a process group of
its own, and the first two cases below apply. What your shell can do depends on
the launch:

- **An interactive run.** Standard output is the same terminal, and your program
  is in its foreground. The sandbox has the foreground until a wait returns its
  outcome or you drop the handle. A `^C` goes to the sandbox, and a `^Z` does
  nothing.

  The kernel ignores a stop from the terminal if no member of the process group
  has a parent in another group of the session. That's true of the sandbox once
  the launch stage has exited. If your program's orphans go to a subreaper in
  the same session, the stop does reach the command, and the init continues it.
- **Output piped, redirected or captured, or your program in the background.**
  Your program doesn't lend the terminal, so the end of a pipeline can read it
  as usual. The sandbox is a background group that no shell manages, so its
  reads of the terminal fail. A `^C` or `^Z` goes to your program and not to the
  sandbox. `fcage` ends the sandbox when it exits, unless its command line or a
  trusted profile turns that off. In your own program, you decide what an
  interrupt does to the sandboxes you started.
- **No PID namespace.** The command is in your program's own process group, so
  your shell manages it like any other job.

**With `Stdio::Null` or `Stdio::from_fd`**, neither kind works. The sandbox is
outside your program's session, and its own session has no terminal. To stop
such a sandbox on an interrupt, call [`Running::terminate`] or
[`Running::kill`]. You can also tie the sandbox to your program with
[`stop_with_caller`](https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.stop_with_caller).

For a shell with working job control, give the sandbox [a terminal of its
own](terminal.md).

### A stream that is a file

If you give the command a file as a stream, it can open the file itself again.
`/proc/self/fd/N` reopens whatever a descriptor refers to. What the command can
then do depends on its own permissions, not on how you opened the descriptor.
Under the single-identity map, those are your permissions.

So the command gets the file, and not only the access you opened it with:

- If its standard input is a file, it can open `/proc/self/fd/0` for writing and
  change the file.
- If its standard output is a log opened for appending, it can read the log and
  truncate it.

This is true of both `Stdio::Inherit` and `Stdio::from_fd`, and namespaces and
the new root filesystem don't prevent it. You can prevent it in two ways:

- Use Landlock grants. If none of them covers the place where the file is, the
  kernel refuses to open it again.
- Give the command a pipe instead, and copy between the pipe and the file in
  your own program. `fcage` does this for a standard stream that is a regular
  file or a block device. It also puts unread input back, so the next program to
  read the file starts where the command stopped. If `fcage` itself is killed
  with `SIGKILL`, it can't do that. The next program then starts up to 128 KiB
  further on.

Pipes, sockets and `/dev/null` don't have this problem. Reopening a pipe gives
the same pipe, and a socket can't be reopened at all. For a terminal, see [The
dispositions and the caller's
terminal](#the-dispositions-and-the-callers-terminal).

### A stream that is a directory

An open directory gives access to more than that directory. From
`/proc/self/fd/N`, or with `openat(N, "..")`, a command could walk through the
host's filesystem, outside the sandbox's root. So every launch, of a sandbox or
a restriction, refuses a directory on any stream it passes on. It fails with
`Error::StreamIsDirectory`, which says which stream it was, before it creates
anything.

This applies to both `Stdio::Inherit` and `Stdio::from_fd`. Under `Inherit`, the
stream is whatever your program's descriptor refers to when the launch runs, so
the check happens then and not in `build`. Streams that the launch replaces
aren't checked. Those are `Stdio::Null`, standard output and error in a
capturing launch, and all three streams in a terminal launch.

### Feeding the command input

`Stdio::from_fd` accepts anything readable, such as an open file or the read end
of a pipe. The command gets it as file descriptor 0:

```rust,no_run
use std::io::Write;

use ferroday_cage::{Cage, Stdio};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (reader, mut writer) = std::io::pipe()?;
    let cage = Cage::builder()
        .rootfs("/srv/rootfs/alpine")
        .stdin(Stdio::from_fd(reader.into()))
        .command("/usr/bin/python3")
        .build()?;

    // Write the input and close the write end, so the command sees
    // end-of-file rather than waiting for more.
    writer.write_all(b"print(1 + 1)\n")?;
    drop(writer);

    let result = cage.output()?;
    assert_eq!(result.stdout, b"2\n");
    Ok(())
}
```

Two things can go wrong here:

- **Write, close, then wait.** A pipe holds 64 KiB by default. If you write more
  than that and then wait on the same thread, the program can deadlock. The
  write blocks until something reads the pipe, and in the meantime nothing reads
  the command's output. If the input fits in the pipe, write it and close the
  write end first, as in the example. If it doesn't fit, write it from another
  thread while the main thread waits.
- **Every launch uses the same descriptor.** You can launch a `Cage` more than
  once, and the second launch reads whatever the first one left. If each launch
  needs its own input, build a new `Cage` for each.

You can use `Stdio::from_fd` for standard output and error too, with anything
writable. Examples are a log file that each launch adds to, or a pipe that you
read yourself instead of using an observer:

```rust,no_run
# use ferroday_cage::{Cage, Stdio};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let log = std::fs::File::create("/var/log/build.log")?;
let cage = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .stdout(Stdio::from_fd(log.into()))
    .stderr(Stdio::Null)
    .command("/usr/bin/make")
    .build()?;
# Ok(())
# }
```

The library has no built-in way to hold a conversation with a running command,
where you write something, read the reply, and write again. You can build one
with two pipes and a thread.

Don't use a pseudoterminal that you opened yourself for this. If you pass its
replica as standard input, the sandbox gets a session of its own, but the
replica isn't that session's *controlling* terminal. A shell inside then prints
`cannot set terminal process group` and runs without job control. Use [a
terminal of the sandbox's own](terminal.md) instead. The library then creates
the pseudoterminal, connects it to all three streams, and makes it the sandbox's
controlling terminal.

[`Running::terminate`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.terminate
[`Running::kill`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.kill
[`kill`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.kill
[`output`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.output
[`ExitStatus`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.ExitStatus.html
[`Stdio::from_fd`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.Stdio.html#method.from_fd
