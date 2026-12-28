# A terminal of the sandbox's own

You can give a sandboxed command a pseudoterminal made just for it. All three of
its standard streams are then a terminal. Full-screen programs work, `/dev/tty`
works, and a shell in the sandbox can run its own jobs. The sandbox doesn't
share that terminal with your program.

Without one, you have the two choices in [Streaming output](streaming.md), and
each gives something up:

- If the command inherits your standard input, interactive programs work. They
  do so by using your session. The sandbox can then read what you type in your
  terminal, change its settings, and take over its foreground process group.
- If the command doesn't inherit it, your terminal is safe, but nothing that
  needs a terminal works.

With a terminal of the sandbox's own, interactive programs work and your
terminal stays yours.

## Starting one

You ask for a terminal when you launch, not on the builder. The launch returns
the terminal along with the running sandbox:

```rust,no_run
use ferroday_cage::{Cage, Terminal};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cage = Cage::builder()
        .rootfs("/srv/rootfs/alpine")
        .command("/bin/sh")
        .env("TERM", "xterm-256color")
        .build()?;

    let (mut running, mut pty) = cage.spawn_terminal(&Terminal::new())?;
    std::io::copy(&mut pty, &mut std::io::stdout())?;
    let status = running.wait()?;
    assert!(status.success());
    Ok(())
}
```

`Terminal` only sets the window size. `Terminal::new()` is always 80 columns by
24 rows, whatever the host's terminal is. Use `Terminal::new().size(rows, cols)`
for another size. A row or column count of zero leaves the default, because a
terminal reports zero when its size is unknown. You can therefore pass on what
your own terminal reports without checking it first.

A pseudoterminal has two ends. The command gets the *replica*, on file
descriptors 0, 1 and 2. It's also the controlling terminal of the sandbox's
session. Your program gets the *primary*, as a `Pty`. Read from it to get what
the sandbox wrote, and write to it to send typed input.

The library reads nothing from the host, so you need to supply three things:

- **`TERM`.** This is an environment variable, so set it with
  `.env("TERM", ...)`. Without it, `vim` fails as soon as you use it.
- **The size**, if 80 by 24 isn't right. A terminal's size can also change
  during a session, so keep it up to date. See [Resizing](#resizing).
- **Your own terminal.** An interactive session has to put it into raw mode, and
  restore it afterwards. `ferroday_cage::relay` does both when you ask it to.
  See [The relay](#the-relay).

## Draining, and the one order that deadlocks

The terminal's buffer is only a few kilobytes. A command that writes more than
that blocks until something reads it. If your program waits for the command
without reading, both wait forever. That's why `run` and `output` can't use a
terminal.

When you start a `wait()` with no time limit, the `Pty` is in one of three
states:

- **Read to end-of-file: safe.** End-of-file means that every replica is closed,
  so nothing can block on writing to the terminal. The command can still be
  running, if it closed its standard streams. The wait then lasts until it
  exits.
- **Dropped: safe.** The terminal is hung up, and the command's writes fail with
  `EIO` instead of blocking. You don't need to read anything.
- **Kept and not read: this can deadlock.**

The same is true of a pipe that you pass with `Stdio::from_fd`. If your program
has both ends, it has to do the reading and the writing. If a wait must not last
forever, give it a time limit.

### If you send no input

Read to end-of-file, and then wait, as in the example above. This can't
deadlock.

The read ends when the last process with the terminal open closes it. With the
default PID namespace, that's when the command exits. Without one, a process
that the command started can keep the terminal open after the command exits. The
read then lasts as long as that process does.

### If your session is interactive

You need to read and write at the same time. [The relay](#the-relay) does this
for you. It uses one poll loop that neither direction can hold up. It also
handles the signals and the raw mode that an interactive session needs.

### If you build something else

For a recorder, a test harness or another program that isn't a terminal session,
you can use the `Pty` directly. To send and receive at the same time, you need
two threads, or a poll loop like the relay's. Writes can block too, once the
terminal's input buffer is full. If one thread does both, a large paste into a
command that isn't reading stops it.

Use one thread to read, and wait on the main thread:

```rust,no_run
use std::io::Read as _;
use std::sync::Arc;

use ferroday_cage::{Cage, Terminal};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cage = Cage::builder()
        .rootfs("/srv/rootfs/alpine")
        .command("/bin/sh")
        .build()?;
    let (mut running, pty) = cage.spawn_terminal(&Terminal::new())?;
    let pty = Arc::new(pty);

    let reader = {
        let pty = Arc::clone(&pty);
        std::thread::spawn(move || {
            // `Read` is implemented for `&Pty`, so the thread borrows through
            // the `Arc` rather than taking the terminal away from the main
            // thread — which is what lets the size still be set from here.
            let mut out = std::io::stdout();
            std::io::copy(&mut &*pty, &mut out)
        })
    };

    // ... write to `&*pty`, resize it on SIGWINCH ...

    let status = running.wait()?;
    reader.join().expect("the reader thread completes")?;
    println!("exited with {status:?}");
    Ok(())
}
```

This works because `Read` and `Write` are implemented for `&Pty` as well as
`Pty`, and `resize` takes `&self`. Don't put the `Pty` in a mutex instead. The
reader would keep the lock while it waits for data, so a resize would only
happen the next time the sandbox writes something.

## Resizing

`Pty::resize` sets the window size and sends `SIGWINCH` to the sandbox's
foreground process group. That's how a full-screen program knows to redraw. In
an interactive program, call it each time you get a `SIGWINCH` of your own, with
the size that your terminal reports. A terminal that doesn't know its size
reports zero, and `resize` leaves a dimension of zero as it is.

`Pty::size` reads the size back.

## Closing input

You can't close only the input side of a pseudoterminal. To send end-of-file,
you write the `VEOF` character, which is `^D` with the [default
settings](#the-termios-baseline). The terminal treats it as end-of-file only
while it's in canonical mode, where it passes input on one line at a time:

- A program in raw mode gets it as an ordinary byte, `0x04`. Editors do this,
  and so do shells that read a line themselves.
- In canonical mode, `VEOF` after part of a line only sends that part. You need
  to write it twice to end the input.

If the end of the input must be clear, there are two better ways:

- **Drop the `Pty`.** This hangs up the terminal, which can't be mistaken for
  data.
- **Use a pipe instead of a terminal**, with `Stdio::from_fd`. You can really
  close a pipe.

Dropping the `Pty` is also how you end a session on purpose. The kernel then
sends `SIGHUP` to the sandbox's foreground process group. If you don't want the
session to end early, keep the `Pty` until the wait is over.

## The termios baseline

The library sets every terminal setting itself, so they're the same on every
host. They match the kernel's own defaults, `tty_std_termios`:

| Group | Flags |
| --- | --- |
| Input | `ICRNL`, `IXON` |
| Output | `OPOST`, `ONLCR` |
| Control | `B38400`, `CS8`, `CREAD`, `HUPCL` |
| Local | `ISIG`, `ICANON`, `ECHO`, `ECHOE`, `ECHOK`, `ECHOCTL`, `ECHOKE`, `IEXTEN` |
| Characters | `VINTR` `^C`, `VQUIT` `^\`, `VERASE` `DEL`, `VKILL` `^U`, `VEOF` `^D`, `VSTART` `^Q`, `VSTOP` `^S`, `VSUSP` `^Z`, `VREPRINT` `^R`, `VDISCARD` `^O`, `VWERASE` `^W`, `VLNEXT` `^V` |
| Reads | `VMIN` 1, `VTIME` 0, with `VEOL` and `VEOL2` unset |

These matter for programs that read a line at a time. A full-screen program
calls `tcsetattr` and chooses its own.

You'll notice one effect straight away. Because of `OPOST` and `ONLCR`, a `\n`
that the command writes reaches you as `\r\n`. **A terminal changes what the
sandbox wrote**, so don't use one for output that has to be reproducible. The
library's own captures can't use one: `output`, exports and provisioning never
run on a terminal.

## Where the terminal comes from

The sandbox makes its own terminal. When its root is ready, the first process in
the sandbox opens the same `/dev/ptmx` that the command will see. It makes the
terminal the controlling terminal of the sandbox's session, and sends the
primary back to your program. The replica stays in the sandbox for the command.
The sandbox never has a pseudoterminal of the host's.

The replica is in the sandbox's own `devpts` filesystem, so a program can find
it by its path. `ttyname` returns `/dev/pts/0`, and `tty(1)`, `who` and
`GPG_TTY` all work. For example, `GPG_TTY` is usually set from the output of
`tty`, and pinentry then opens that path.

If you [run as another
identity](identity-maps.md#running-as-a-non-root-identity), the replica belongs
to that identity. This is the same as a login, where the terminal belongs to the
user who logs in. The command can then open its terminal by its path, as well as
use the descriptors it was given.

`/dev/tty` always means the controlling terminal of the process that opens it.
Here, that's the sandbox's own terminal. A `TIOCSTI` there puts input only into
the sandbox's terminal, and only the command reads that.

`tmux`, `script`, `sshd` and Python's `pty` can make more terminals in the
sandbox. These come from the same private `devpts`, and they can't see any
pseudoterminal outside the sandbox.

### What the allocation needs

Making the terminal needs `/dev/ptmx` and the `devpts` behind it. The library
provides both in the `/dev` that it sets up. Either `mount_dev(false)` or
`managed_mounts(false)` removes them. If the root has no `/dev/ptmx` of its own,
the launch then fails with `SetupStep::AllocateTerminal`. If you set up `/dev`
yourself, mount a `devpts` with `newinstance`, and link `/dev/ptmx` to its
`ptmx`.

The sandbox's terminals count towards the host's limit on pseudoterminals. The
limit is `/proc/sys/kernel/pty/max`, minus `/proc/sys/kernel/pty/reserve`, which
is kept for the host itself. If none are left, you get
`Error::TerminalsExhausted`.

**A terminal launch doesn't report its progress.** Those reports go to an
observer, and the terminal methods don't take one. You don't see
`Progress::Launching`, `Supervised` or `Executing`. In an interactive session,
this seldom matters, because someone is watching the terminal.

## Refusals

The terminal is all three standard streams. If you send one of them somewhere
else, the launch is refused:

```rust,no_run
# use ferroday_cage::{Cage, ConfigError, Error, Stdio, Terminal};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let cage = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/bin/sh")
    .stdout(Stdio::Null)
    .build()?;

let refused = cage.spawn_terminal(&Terminal::new());
assert!(matches!(
    refused.err(),
    Some(Error::Config(ConfigError::StreamAttachmentConflict { .. })),
));
# Ok(())
# }
```

`Stdio::Inherit`, the default for all three, is fine, because it doesn't choose
a destination. Only `Stdio::Null` and `Stdio::from_fd` do.

You can't put a terminal in a profile, and `resolved_inputs()` doesn't record
one. Both describe the sandbox, which is the same for every launch. A terminal
belongs to one launch.

## With the network seam

For a shell with a network connection, use `Cage::spawn_pending_terminal`:

```rust,no_run
# use ferroday_cage::{Cage, Terminal};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# let cage = Cage::builder().rootfs("/r").command("/bin/sh").build()?;
let (pending, mut pty) = cage.spawn_pending_terminal(&Terminal::new())?;
// ... attach a stack to /proc/<pending.netns_pid()>/ns/net ...
let mut running = pending.proceed()?;
# let _ = (&mut pty, &mut running);
# Ok(())
# }
```

You get the primary together with the `Pending`, before you call `proceed`. The
sandbox makes the terminal before the point where it waits for you, and
`spawn_pending_terminal` returns once the primary arrives. If a setup step fails
before that, you get the error here instead of from `proceed`. Nothing writes to
the terminal while the launch is waiting, so you have time to attach the network
stack.

## A further command

[`Running::exec_terminal`] runs a [further
command](process-model.md#further-commands) in a running sandbox, on a terminal
of its own. It's `Running::exec` with a terminal like the one a first command
gets:

- The terminal comes from the sandbox's `/dev/ptmx`, so the command can find it
  by its path.
- The command leads its own session, and this is the session's controlling
  terminal.
- You can't set a stream on the `Exec`, because all three are the terminal.

```rust,no_run
# use ferroday_cage::{Cage, Exec, Terminal};
# fn main() -> Result<(), Box<dyn std::error::Error>> {
let sandbox = Cage::builder().host_rootfs().build()?.start()?;
let (mut shell, mut pty) = sandbox.exec_terminal(&Exec::new("/bin/sh"), &Terminal::new())?;
// ... relay `pty`, as for a first command ...
# let _ = (&mut pty, shell.wait()?);
# Ok(())
# }
```

You get back the handle for the further command, and the `Pty` for its terminal.
Everything in this chapter about a `Pty` is true of this one too, including the
relay.

## The restriction fallback

`Restriction::spawn_terminal` does the same for the [restriction
fallback](restriction-fallback.md). A restriction has no `/dev` of its own, so
its command uses the host's `/dev/ptmx`, and its terminal is in the host's
`/dev/pts`.

The command can see everything else in `/dev/pts` too, including your own
terminal, which your user owns. The command's streams and controlling terminal
are its own. But by default, it can still open your terminal by its path. To
prevent that, give the restriction Landlock filesystem grants that don't include
`/dev/pts`.

## At a shell prompt

`fcage --terminal` does all of this from the command line:

```sh
fcage --rootfs /srv/rootfs/alpine --terminal -- /bin/sh
```

It makes a terminal of the same size as yours, and relays between the two.
`TERM` is passed on, as in every `fcage` run, unless you use `--no-base-env`.
`--setenv TERM ...` changes it. You can use it with `--restrict` and with
`--netstack`. If you use it with `--stdin null`, `fcage` refuses to start and
names both flags.

In a script, the standard input of `fcage` often isn't a terminal. `fcage` then
passes the bytes through as they are. The sandbox still has a real terminal, of
80 by 24.

`fcage --exec SOCKET --terminal` does the same for a command in the sandbox of a
running [session](driving-fcage-from-a-program.md#a-session):

```sh
fcage --exec "$XDG_RUNTIME_DIR/build.sock" --terminal -- /bin/sh
```

The session's server makes the terminal, and the client relays yours to it. The
command gets the session's environment, so add `--setenv TERM "$TERM"` to pass
on your own `TERM`. [A command another process
holds](#a-command-another-process-holds) describes the relay it uses.

## The relay

`ferroday_cage::relay` is your side of an interactive session. One poll loop
handles the sandbox's terminal, your own terminal, and the signals that a
session needs. It also turns raw mode on, and turns it off again on every exit
that your program can still react to.

```rust,no_run
use std::os::fd::AsFd as _;
use std::time::Duration;

use ferroday_cage::relay::{Escalation, Relay, Signals, install_panic_restore};
use ferroday_cage::{Cage, Terminal};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // First of all: blocking the relayed signals is process-wide, and a thread
    // inherits the signal mask of the thread that created it. A failed install
    // leaves the mask as it found it, so a program that reports this and carries
    // on still answers a SIGINT.
    let signals = Signals::install()?;
    // Restores the terminal before a backtrace prints, which a guard cannot.
    install_panic_restore();

    let cage = Cage::builder()
        .rootfs("/srv/rootfs/alpine")
        .command("/bin/sh")
        .env("TERM", "xterm-256color")
        .build()?;
    let (mut running, pty) = cage.spawn_terminal(&Terminal::new().size(30, 100))?;

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let outcome = Relay::new(stdin.as_fd(), stdout.as_fd())
        .raw(true)
        .escalation(Escalation::new(
            Some(Duration::from_secs(3600)),
            Duration::from_secs(5),
        ))
        .run(&mut running, &pty, &signals)?;

    match outcome {
        Some(status) => println!("the session ended with {status:?}"),
        None => println!("the session ran out of time"),
    }
    Ok(())
}
```

### What stays yours

The relay doesn't change anything process-wide unless you ask, and it reads
nothing from the environment. You decide four things: the signals, raw mode, the
panic hook and the size of the sandbox's terminal.

**Install `Signals` early.** The relay reads eight signals from a descriptor
instead of handling them, so it has to block them for the whole process. Call
`Signals::install` on the main thread before you start any other thread. A new
thread copies the blocked signals of the thread that starts it.

The library itself starts threads in four places:

- Attaching the [native network stack](userspace-networking.md) starts one that
  runs for as long as the stack is attached. Install the signals first.
- A launch that reports seccomp refusals starts one that runs for as long as the
  command does. Before Linux 5.8, it runs until your program ends. Install the
  signals first.
- An `Interrupt` reads `SIGINT` on a thread of its own. Never have one at the
  same time as `Signals`, because each `SIGINT` would go to only one of them.
- `HttpFetch::fetch_all` downloads on several threads, and they all end before
  it returns. This matters only if you provision a root while you relay a
  session.

**Keep the `Signals` for as long as your program runs.** The relay doesn't
unblock the signals when it returns. If it did, one of them could end your
program before the next session starts. Dropping the handle doesn't unblock them
either. It only closes the descriptor that they're read from. Your program then
ignores `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT`, and only `SIGKILL` can end
it.

When you've finished relaying, call `Signals::release` on the thread that
installed them. It puts back the signal mask from before the install. `fcage`
does this as soon as its session ends, so `^C` still works while it cleans up.

If the install fails, it puts the old mask back before it returns the error.
This can happen if the process has no descriptors left, or if a seccomp policy
refuses `signalfd4`. You can report the error and carry on, and your program
still responds to `SIGINT`. A signal that you had blocked yourself stays
blocked.

**Turn on raw mode.** `Relay::raw` is off by default. Turn it on if your
standard input is a terminal. `fcage` calls `tcgetattr` to find out.

**Install the panic hook.** Call `install_panic_restore()`. If you have a panic
hook of your own, call `restore_terminal()` from it instead.

**Set the terminal's size.** To match your own window, read its size and pass it
to `Terminal`. See [Resizing](#resizing).

### What the loop does

The loop runs on one thread, with one `poll`. It watches four things: the
sandbox's terminal, the signals, the command's exit, and your input.

#### Input

Your input goes to the sandbox's terminal. Writes to it never block, so a large
paste can't hold up the loop. Bytes that don't fit yet wait in a buffer, and the
relay reads no more input until that buffer is empty.

When your input ends, the relay sends `VEOF`. It looks up the terminal's current
`VEOF` character first, because a program in the sandbox can change it. An
invalid input, as in `fcage --terminal ... 0<&-`, is treated the same way. After
that, the relay stops watching the input completely. A closed pipe would
otherwise wake the loop again and again, so `producer | fcage --terminal ...`
would use a whole CPU core once `producer` exits.

#### Output

The sandbox's output goes to yours with ordinary writes, which can block. If the
program reading your output stops, the whole loop stops with it, including the
signals. `ssh` works this way too, for the same reason. Not blocking would need
`O_NONBLOCK` on your output. That flag also changes the output of your shell,
and of every other process that shares it.

#### How it ends

There are two ways for the relaying to end:

- **The command exits.** The relay passes on what the terminal still has in it,
  which includes everything the command wrote, and stops. It reads at most 64
  KiB, so another process that keeps writing can't hold it up. Without a PID
  namespace, a process that the command started can keep the terminal open. The
  relay doesn't wait for it.
- **The sandbox's terminal reaches end-of-file.** Nothing has it open any more,
  but the command can still be running. The relay restores your terminal and
  waits for the command to exit. Time limits and signals still work while it
  waits.

A time limit doesn't end the relaying directly. You set one with an
`Escalation`, which has two durations. After the first, the relay asks the
command to end. If the command is still running after the second, the relay
kills it. The relaying ends when the command exits, and `run` returns `None`.

The relay checks the limit every time it wakes, so a sandbox that keeps printing
can't put it off.

#### Signals

The library installs no signal handlers. It reads the signals as data in the
loop:

| Signal | What the relay does |
| --- | --- |
| `SIGWINCH` | Resizes the sandbox's terminal |
| `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`, sent to your program from outside | Sends `SIGTERM` to the command, and kills the sandbox at the second one |
| `SIGTSTP` | Restores your terminal and stops, if there's a shell that can continue the process |
| `SIGCONT` | Goes back to raw mode, if you asked for it, and reads the size again |

Without a PID namespace or a cgroup, a kill only ends the command, and not the
processes that it started.

In raw mode, a `^C` that you type isn't a signal. It's a byte that goes to the
sandbox, and the sandbox's own terminal turns it into a signal there. The eighth
signal is `SIGTTOU`. The documentation of the `relay` module explains why it's
blocked, and why `SIGTTIN` never happens.

#### In the background

A session that you start in the background, as with `fcage --terminal ... &`,
doesn't change your terminal's settings and doesn't read what you type. Both
still belong to the shell. The session still passes on the sandbox's output, and
a time limit or a `SIGTERM` still ends it.

When you bring the session to the foreground, it turns on raw mode and starts to
read. It checks for this every quarter of a second, because a shell's `fg`
doesn't always tell it. For example, bash sends `SIGCONT` only to a job that it
has seen stop. After `bg`, the session stays in the background and nothing
changes.

### What restoration promises

The relay turns on raw mode last. If anything fails before the loop starts, your
terminal hasn't changed. Three things turn raw mode off again:

- **A guard in `run`.** It works when `run` returns, with or without an error,
  and when a panic passes through it.
- **The panic hook**, if you install it. It restores the terminal before the
  panic message prints. In raw mode, each line of a backtrace would start where
  the last one ended.
- **The stop path.** The relay restores the terminal before the process stops.
  It turns raw mode on again when the process continues in the foreground.

Nothing can catch `SIGKILL` or `SIGSTOP`. If one of these leaves your terminal
in raw mode, run `stty sane`.

Only the terminal's settings are restored. If the program in the sandbox hid the
cursor or left the alternate screen on, that stays, as it does with `ssh`.

#### Calling `restore_terminal()`

`restore_terminal()` restores the terminal of the session that's running now,
with the settings from before that session. It does nothing in two cases:

- **No session is running.** The settings belong to the shell again, and old
  ones could overwrite something the shell has set since.
- **The process is in the background.** The foreground job has the terminal. The
  guard in `run` restores it when the session ends.

During a panic, it only restores the terminal if the panic ends the session or
the process. These panics do:

- One on the thread that the session runs on
- One on the main thread
- Any panic, in a build that aborts on panic

A panic on another thread ends only that thread, and the session continues in
raw mode. The network stack's thread is an example. The library catches its
panic, and a `--terminal --netstack` session stays in raw mode.

Your program can also catch a panic after the terminal has been restored. If the
panic was on the main thread, or if you catch it before it leaves `run`, the
session continues. The relay turns raw mode on again the next time it wakes. In
between, the terminal handles keys in the normal way, so a `^C` typed then is a
real signal.

### What the sandbox's output reaches

The relay passes the sandbox's output to your terminal unchanged. Any escape
sequences in it therefore act on your terminal emulator. That's how a
full-screen program draws. It also lets the program set the window title, and
the clipboard if your emulator allows it. This is true of any command that
writes to your terminal, with or without the relay.

Some sequences ask the emulator a question, such as where the cursor is. The
emulator answers as if someone had typed the reply. During the session, that
reply goes to the sandbox. A reply that comes after the session goes to whatever
reads the terminal next, which is usually your shell. At the end of the session,
the relay discards the input that has already arrived. It can't stop a reply
that's still on its way.

A reply only says something about the emulator. It has no text that the program
chose. The exception is an emulator that's set up to report its window title,
because a program can set that title. Modern emulators turn that report off by
default for this reason. The relay filters nothing, and neither does `ssh`. If
you run commands you don't trust, keep that report turned off.

### A command another process holds

The process that has your terminal isn't always the one that runs the command.
One process can keep a sandbox and run commands in it for others. It passes the
primary of each command's terminal over a unix socket to the process that has
your terminal.

The process that receives the descriptor turns it into a `Pty` with
`Pty::try_from`. This only works for the primary of a pseudoterminal. A replica,
a pipe or your own terminal is refused with `Error::Terminal`.

[`Relay::run_remote`] then relays that `Pty`, with the same loop as `run`. Raw
mode, restoring the terminal, the window size, and stopping and continuing all
happen in the process that has your terminal. Your terminal is therefore
restored whatever happens to the process that runs the command.

`run` uses its `Running` to find out if the command has ended, and to pass on a
signal that should end it. `run_remote` uses a [`Remote`] for this. You
implement it for your connection to the other process:

- `as_fd` returns the descriptor to watch for messages from the other process.
  The relay polls it, but never reads from it.
- `ready` reads those messages without waiting. It returns `Break` once the
  command has ended or the other process has gone.
- `interrupt` passes on a `SIGINT`, `SIGTERM`, `SIGHUP` or `SIGQUIT` that was
  sent to your process.

```rust,no_run
use std::ops::ControlFlow;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;

use ferroday_cage::Pty;
use ferroday_cage::relay::{Relay, RelayError, Remote, Signals};

/// The connection to the process that runs the command.
struct Holder {
    connection: UnixStream,
    ended: bool,
}

impl AsFd for Holder {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.connection.as_fd()
    }
}

impl Remote for Holder {
    fn ready(&mut self) -> ControlFlow<()> {
        // Read the connection without waiting, in the protocol the two
        // processes speak, and note the message that reports the command's end.
        # self.ended = true;
        match self.ended {
            true => ControlFlow::Break(()),
            false => ControlFlow::Continue(()),
        }
    }

    fn interrupt(&mut self, signal: i32) {
        // Ask the holder to deliver the signal to the command.
        # let _ = signal;
    }
}

/// Relays the terminal whose `primary` arrived over `connection`.
fn relay(connection: UnixStream, primary: OwnedFd) -> Result<(), RelayError> {
    // First, before anything that starts a thread.
    let signals = Signals::install()?;
    let pty = Pty::try_from(primary)?;
    let mut holder = Holder { connection, ended: false };
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    Relay::new(stdin.as_fd(), stdout.as_fd())
        .raw(true)
        .run_remote(&mut holder, &pty, &signals)
}
# fn main() {
#     let _ = relay;
# }
```

The relay calls `ready` once before it starts to wait. After that, it calls it
each time the descriptor has input, a hangup or an error. The first call matters
because you've often read from the connection already, to receive the terminal.
If the message about the command's end came in the same read, the descriptor has
nothing more to report.

`run_remote` returns when `ready` returns `Break`, after it passes on what the
terminal still has in it. It also returns if the terminal reaches end-of-file,
which only means that nothing has it open. It returns its own errors, and says
nothing about how the command ended. Your `Remote` has to keep track of that.

The process that runs the command also handles time limits and repeated signals.
`run_remote` ignores any `Escalation`, and doesn't count the signals that it
passes on.

### The worked consumer

`fcage --terminal` uses the relay as this section describes. If its standard
input is a terminal, it reads the size and installs the panic hook. It then
gives the relay descriptors 0 and 1. All of `fcage`'s own part is in
[`crates/ferroday-cage-cli/src/terminal.rs`][fcage-relay], and the rest is
library calls.

`fcage --exec --terminal` uses `run_remote`. Its `Remote` is its connection to
the session. `ready` reads the session's messages, and `interrupt` sends a
`signal` request.

[fcage-relay]: https://github.com/gregordinary/ferroday-cage/blob/main/crates/ferroday-cage-cli/src/terminal.rs
[`Running::exec_terminal`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.exec_terminal
[`Relay::run_remote`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/relay/struct.Relay.html#method.run_remote
[`Remote`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/relay/trait.Remote.html
