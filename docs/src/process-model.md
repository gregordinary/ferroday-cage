# The process model

A sandbox is a small tree of processes. This chapter explains what runs where,
what happens when a command misbehaves, and what the library guarantees about
lifetimes and signals.

## The process tree

```text
caller
└── launch stage            resets signal state, unshares the namespaces,
    (exits immediately)     sweeps descriptors, replaces the session
                            keyring, establishes the identity map,
                            publishes the supervisor
    └── init  (PID 1)       leaves the caller's process group or
                            session, sets the sandbox up, then
                            supervises
        └── command (PID 2) execs the configured command
```

The guide and the library's errors use three terms for the processes around a
sandbox. *The caller* is the process that uses the library: your program, or
`fcage`.

A launch starts by forking a short-lived process, *the launch stage*. It creates
the namespaces, gives the caller a pidfd for the sandbox's supervisor, and
exits.

*The supervisor* is the process that your handle refers to. It's the one the
handle kills, and the one that reports the command's outcome. By default, the
supervisor is a minimal init that runs as PID 1 in the sandbox's PID namespace.
The command runs beneath it as PID 2.

The init has three jobs:

- It adopts processes orphaned inside the sandbox, and collects them when they
  exit.
- It forwards termination requests to the command.
- It reports the command's exit status to the caller, and then exits itself.

When the init exits, the kernel destroys the PID namespace and kills every
process left in it. So the sandbox lasts exactly as long as the command. A
process that the command leaves behind can't outlive the launch, and it can't
keep [`run`] from returning.

That's true even if one of them is tracing the command. A tracer can delay the
collection of a process that has exited. So as soon as the command exits, the
init ends the namespace's other processes, including the tracer.

You can also start a sandbox with no command of its own. It then runs until it's
ended, as [Further commands](#further-commands) explains.

### Without a PID namespace

[`pid_namespace(false)`] removes the init, and the command itself becomes the
supervisor. The launch stage doesn't exit early. It stays outside the sandbox as
the command's parent, collects the outcome, and watches the caller's handle as
the init would. Where this chapter says that the supervisor sends a signal,
reports the outcome or stops the sandbox, the launch stage does that here.

The command then shares the host's PID space, and the processes it starts are
ordinary host processes that can outlive it. If one of them is tracing the
command, the outcome isn't available until the tracer lets go.

## What the command starts with

Whatever state your program is in, the command starts with:

- **Default signal handling, with no signals blocked.** An ignored signal stays
  ignored across `execve`. Without this reset, the command would inherit the
  ignored `SIGPIPE` that every Rust program sets, and pipelines inside the
  sandbox would misbehave.
- **No open descriptors except its standard streams.** The launch closes every
  other inherited descriptor before it forks the command. None of yours leaks
  into the sandbox or is kept open by it. The usual close-on-exec convention is
  weaker, because it relies on every descriptor in the process having been
  opened with the flag.
- **The environment, standard streams and working directory you configured.**
  [How the sandbox is built](how-the-sandbox-is-built.md) describes them.

If your program has closed one of its own standard streams, the command finds it
closed too. The exception is a stream that the configuration or the launch
connects to something. The launch keeps its own descriptors above the numbers of
the standard streams, so none of them can take a closed stream's place.

## The handle

[`spawn`] starts the command and returns a `Running` handle. Setup errors are
returned by `spawn` itself, so once you have a handle, the command is running.
The handle has these methods:

- **`wait()`** waits until the command ends and returns its exit status.
- **`wait_deadline(instant)`** and **`wait_timeout(duration)`** also return when
  the time runs out, and tell you that the sandbox hasn't finished. They don't
  kill anything. What to do next is up to you.
- **`terminate()`** asks the command to stop. The supervisor sends it `SIGTERM`,
  and the command can catch it, clean up, or ignore it.
- **`signal(number)`** sends another signal the same way, such as a `SIGINT`
  that your program forwards from its own terminal. It accepts the standard
  signals and refuses real-time ones, because a C library keeps some of those
  for itself.
- **`kill()`** ends the sandbox. It sends `SIGKILL` to the supervisor through a
  pidfd, so it can't hit another process that reuses the PID. With a PID
  namespace, the supervisor is its init, so every process inside dies with it.
- **`pause()`** stops every process in the sandbox until you call
  **`resume()`**. See [Pausing a sandbox](#pausing-a-sandbox).
- **`kill_handle()`** returns a separate handle that can terminate, signal, kill
  or pause the sandbox from another thread, while the first thread is waiting.
- **`usage()`** returns the processor time and peak memory that the command and
  its descendants used. It's available once a wait has returned the outcome. See
  [Resource usage](#resource-usage).

### Stopping within a time limit

You can combine these calls to give a command a time limit, then a chance to
stop cleanly, and finally kill it:

```rust,no_run
# use std::time::Duration;
# fn main() -> ferroday_cage::Result<()> {
# let cage = ferroday_cage::Cage::builder().rootfs("/r").command("/c").build()?;
let mut running = cage.spawn()?;
let status = match running.wait_timeout(Duration::from_secs(60))? {
    Some(status) => status,
    None => {
        running.terminate()?;
        match running.wait_timeout(Duration::from_secs(10))? {
            Some(status) => status,
            None => {
                running.kill()?;
                running.wait()?
            }
        }
    }
};
# Ok(())
# }
```

The last `wait` ends soon after the kill if the kill ends every process in the
sandbox. That's the case with a PID namespace, which is the default. It's also
the case if the sandbox has a cgroup of its own, on Linux 5.14 or later. A
process stuck on a filesystem that doesn't respond can still delay it.

With neither, a process that the command left behind survives the kill. It runs
as your user, and so does the launch stage that collects the outcome from
outside. That process can suspend the launch stage and hold up the wait for as
long as it runs. Landlock's signal scope prevents this, because it keeps the
sandbox's processes from signaling the launch stage.

### When a debugger holds up a wait

A process that traces another with `ptrace`, as a debugger does, holds up its
exit. The traced command is gone, but its outcome can't be collected until the
tracer lets go.

For the sandbox's first command, the init ends the tracer along with the rest of
the namespace. A [further command](#further-commands), or a command without a
PID namespace, can be traced by a process that the launch doesn't control. A
wait on one of those lasts until the tracer lets go or you kill the handle. If
you kill it, the wait reports the kill.

### After the command ends

Once the outcome is known, every later wait returns it again. Killing or
terminating a sandbox that has already exited isn't an error. A wait returns
only after the supervisor has exited. With a PID namespace, that's after every
process in the namespace is gone.

### Dropping the handle

Dropping the handle without waiting doesn't kill the sandbox, unless the sandbox
is [tied to your program](#tying-the-sandbox-to-your-program). You don't get its
outcome. If the launch lent your terminal to the sandbox, dropping the handle
takes it back, as [The terminal](#the-terminal) explains.

It's better to wait, even after a kill. A wait after a kill also delivers any
output written before it.

Waiting first also lets the library clean up. If you bind a file at a path that
doesn't exist in the root, the launch creates an empty file there. It's removed
when you drop the handle, if the sandbox has ended by then. If the sandbox is
still running, the file stays, because removing it would unmount the bind the
sandbox is using.

## Pausing a sandbox

[`Running::pause`] stops every process in a sandbox, and returns once they have
all stopped. [`Running::resume`] lets them continue. You can use this while a
person decides something, or to free the host's processors for other work. A
paused sandbox uses no processor time, and it keeps its memory, open files and
connections.

The sandbox needs [a cgroup of its own](hardening.md#limits-on-the-whole-tree),
because the pause works through the cgroup's `cgroup.freeze` file (Linux 5.2).
Without one, the call fails with `ConfigError::PauseWithoutCgroup`. The file is
above the cgroup the sandbox runs in, so nothing inside can undo the pause.

```rust,no_run
# fn main() -> ferroday_cage::Result<()> {
use ferroday_cage::Cage;

let mut running = Cage::builder()
    .rootfs("/srv/rootfs/alpine")
    .command("/usr/bin/analyze")
    .cgroup_parent("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/sandboxes.scope")
    .build()?
    .spawn()?;
running.pause()?;
// Nothing in the sandbox runs here.
running.resume()?;
running.wait()?;
# Ok(())
# }
```

### What waits for the resume

The init is paused along with everything else, so some requests have to wait:

- A [`terminate`] or a [`signal`] for the sandbox's first command is delivered
  when the sandbox resumes. A [`kill`] ends a paused sandbox at once.
- A [further command](#further-commands) has a supervisor outside the sandbox,
  which isn't paused. A signal reaches that command at once, and ends it if the
  command doesn't handle the signal. If it does, the command reacts after the
  resume.
- Starting a further command fails with `Error::SandboxPaused`.

Time still passes during a pause. Timeouts keep running, and a server can close
a connection because the sandbox has stopped responding. A process that was
waiting in `epoll_wait` gets `EINTR` afterwards, as it would after `SIGSTOP` and
`SIGCONT`.

If a process is waiting on a filesystem that doesn't respond, it can't be
stopped until that wait ends. After five seconds, the pause gives up, lets the
sandbox continue, and fails with `ETIMEDOUT`.

If you call `pause` on a further command's handle, it pauses only that command
and what it started. The rest of the sandbox keeps running.

### If your program exits during a pause

Dropping the last handle resumes a paused sandbox, or ends it if it's [tied to
your program](#tying-the-sandbox-to-your-program).

If your program exits without dropping its handles, the paused sandbox is left
behind. That happens if the program is killed, or calls `std::process::exit`,
even with `stop_with_caller`. To resume it, write `0` to the `cgroup.freeze`
file of its `fcage-<unique>` cgroup. A sandbox that was tied to your program
then ends.

## Further commands

[`Running::exec`] runs another command in a sandbox that is already running. You
describe it with an [`Exec`]: the command and its arguments, variables to add to
the launch's environment, a working directory, and its standard streams. It uses
the same identity, resource limits and hardening as the launch.

```text
caller
├── launch stage ─ init (PID 1) ─ command (PID 2)
└── join stage                joins the sandbox's namespaces, forks the
    (supervises from outside) further command, reports its outcome
    └── further command       PID 3 or later, its parent shown as 0
```

The commands share the sandbox. They have the same root and mounts, processes,
network, hostname, IPC namespace, cgroup and limits, and the same network stack
if one is attached. Starting another command takes about a millisecond, a
fraction of the time of a launch.

```rust,no_run
# fn main() -> ferroday_cage::Result<()> {
use ferroday_cage::{Cage, Exec};

let sandbox = Cage::builder()
    .host_rootfs()
    .stop_with_caller(true)
    .build()?
    .start()?;
sandbox.exec(&Exec::new("/bin/sh").args(["-c", "python3 -m http.server 8000 &"]))?
    .wait()?;
let status = sandbox
    .exec(&Exec::new("/usr/bin/curl").arg("http://127.0.0.1:8000/"))?
    .wait()?;
# let _ = status;
# Ok(())
# }
```

The sandbox still ends with its first command. With a PID namespace, every
further command ends then too.

To run a further command on a terminal, use [`Running::exec_terminal`], which
gives it [a terminal of its own](terminal.md#a-further-command). `fcage --serve`
keeps a sandbox open and runs the commands that other programs ask for over a
socket. [Driving fcage from a
program](driving-fcage-from-a-program.md#a-session) explains how to use it.

### What commands can do to each other

Every command, including the first, runs in a nested user and mount namespace of
its own:

- It can't see a mount that another command makes in its own namespace.
- It can't `ptrace` another command, or read another's `/proc/<pid>/environ`,
  `fd` or `mem`.
- It can see the other commands in `/proc`. It can also send them signals,
  unless the hardening sets [`LandlockScope::Signal`].
- It shares `/dev/pts` with them, as two sessions of the same user do on any
  host. It can open another command's terminal, write to it, and read what is
  typed there.

Each command also gets a Landlock domain and a seccomp filter of its own, with
the launch's rules. The processes that a command starts share its domain.

The Landlock scopes and the unix-socket restriction only let a process reach its
own domain, so they also separate the commands from each other:

- Under the signal scope, one command can't signal another.
- Under the abstract-socket scope, it can't connect to an abstract socket that
  another command created.
- Under the unix-socket restriction, it can't connect to another's pathname
  socket, unless a grant of `FsAccess::RESOLVE_UNIX` covers the path.

None of them restricts TCP between commands, so one can reach another's port on
loopback.

### Ending a further command

The handle from `exec` controls that command and not the sandbox. Its [`kill`]
ends the command.

If the sandbox has a cgroup, each further command runs in a cgroup of its own
beneath it, under the sandbox's limits. On Linux 5.14 or later, a kill then ends
everything the command started. Without a cgroup, the processes it started keep
running until the sandbox ends.

Those processes also inherit the command's captured streams, but a wait doesn't
wait for them. Once the command's outcome is known, the wait delivers what the
streams still contain and closes them. [How delivery
works](streaming.md#how-delivery-works) has the details.

### How a command joins the sandbox

The library forks a *join stage*, which enters the sandbox's namespaces with one
`setns` call. It uses the pidfd in the handle, which belongs to the init, or to
the launch stage if there is no PID namespace. Before Linux 5.8, the kernel
can't join namespaces through a pidfd. The join stage then opens them through
`/proc/<pid>/ns` and enters them one at a time.

The join stage then forks the command into the sandbox and supervises it from
outside. The command enters its nested namespaces, copied from the sandbox's
setup, and applies the hardening.

If the sandbox has a cgroup, the join stage leaves the cgroup namespace for the
command to enter. The command moves into its own cgroup first. Under the
`nsdelegate` mount option, a kernel without the fix for CVE-2021-4197 requires
that order.

### A sandbox with no command of its own

A session often needs a sandbox that lasts as long as the session, not as long
as one command. [`Cage::start`] starts one and returns its handle. The init
keeps the sandbox open for further commands, so nothing in the root has to stay
running.

Build the `Cage` without a command. It can then only be started this way, and
the launches that run a command are refused. The sandbox needs a PID namespace,
and its init doesn't use any of your standard streams.

To end the sandbox:

- [`terminate`] sends `SIGTERM` to every process in it. The sandbox ends when
  none are left, and the wait reports exit code 0. If a process ignores the
  signal, the sandbox stays up until you [`kill`] it.
- Dropping the last handle ends it, and so does your program exiting. No command
  is going to finish and end this kind of sandbox, so it's tied to its handles
  unless you set `stop_with_caller(false)`.

A [`signal`] also goes to every process in the sandbox, but the sandbox stays up
even if they all exit.

To attach a network stack before you get the handle, use
[`Cage::start_pending`]. It holds the sandbox at the same point as a pending
launch does.

The `session-sandbox` example keeps one sandbox for a session, and runs each
line it reads as a further command.

## Signals and the caller

The library installs no signal handlers, because how your program responds to
signals is your decision. This section describes what happens to the sandbox and
to your terminal.

### Sessions and process groups

A command that inherits your program's standard input stays in the same session,
but in a process group of its own. The init moves the sandbox into that group
before the command exists. If the command signals its own group with
`kill(0, sig)`, the signal stays inside the sandbox. The command can't see any
of your process groups from its PID namespace.

With any other standard input, and in every terminal launch, the sandbox gets a
session of its own. See [Stream dispositions](streaming.md#stream-dispositions).

Without a PID namespace, a command that inherits your standard input shares your
program's process group too. It already shares the PID space, so it can signal
your processes directly, and a separate group wouldn't prevent that.
[`LandlockScope::Signal`] does. A `^C` typed at the terminal reaches both your
program and the command.

### The terminal

This section is about a sandbox with a PID namespace whose command inherits your
standard input.

If the run is interactive, the sandbox borrows your terminal. A run is
interactive if the command's standard input and output are both your program's
controlling terminal, and your program is in the terminal's foreground. The
sandbox's process group is moved to the foreground before the command runs. The
command can then read the terminal, and a `^C` goes to it. Your program is a
background job in the meantime. If a process in your group reads the terminal,
it stops until the shell resumes it.

If the output is piped, redirected or captured, you keep the terminal, so a
pager at the end of a pipeline can still read it. You also keep it if your
program is itself in the background. The sandbox is then a background group, and
its reads of the terminal fail. A capturing launch, such as `Cage::output`,
never takes the terminal.

A `^C` in such a run goes to your program and not to the sandbox. `fcage` ends
the sandbox when it exits, unless its command line or a trusted profile turns
that off. In your own program, you decide what happens.

A command that doesn't inherit your standard input is in a session of its own.
It can still use a terminal that you leave on its standard output or error. [The
dispositions and the caller's
terminal](streaming.md#the-dispositions-and-the-callers-terminal) explains how
to prevent that.

You get the foreground back from the wait that collects the outcome, or when you
drop the handle. This works even if a shell inside the sandbox has given the
foreground to one of its jobs.

If the sandbox is still running at that point, it's now in the background. A
read of the terminal fails or stops the process that tried it, and a `^C` goes
to your program again. However, a shell with job control that is still running
in the sandbox takes the terminal again whenever one of its jobs starts or ends.
Nothing outside the sandbox can prevent that. If you need the terminal
afterwards, end the sandbox instead of only dropping the handle.

A `^Z` typed while the sandbox has the terminal does nothing. [Job
control](streaming.md#job-control) explains why.

### Signals sent to your program

A signal sent only to your program doesn't affect the sandbox. To make a
`SIGTERM` to your program stop the sandbox too, call [`terminate`] or [`kill`]
when you handle it. [Stopping within a time
limit](#stopping-within-a-time-limit) shows the calls.

The library's own processes survive signals sent to your whole process group,
such as a `^C`, a hangup, or a shell's `kill %1`. The init is immune to them
because it's PID 1 of its namespace.

Without a PID namespace, the launch stage stays in your process group as the
command's parent. It ignores every signal it can except `SIGCHLD`, so it's still
there to collect the outcome and stop the sandbox if you asked for that. The
signals it ignores include the ones for faults, although the kernel still
delivers one for a fault of the launch stage's own. A `SIGKILL` to the group
does end it, and a command in a session of its own then keeps running. The same
is true of a further command's join stage, even with a PID namespace. The
command itself always starts with default signal handling.

### Tying the sandbox to your program

By default, a sandbox that runs a command keeps going if your program exits. It
stays supervised, and is cleaned up when the command ends.

**`stop_with_caller(true)`** changes that. The supervisor then stops the sandbox
when your program exits, or when you drop the last handle to the launch. It
doesn't matter whether the program exits normally, crashes, or is killed by a
signal, even `SIGKILL`. The tie is a descriptor that the handle keeps open, so
it works from any thread.

If your program forks, the new process has a copy of that descriptor until it
exits or runs another program. The sandbox doesn't stop until that copy is
closed too. If the sandbox has a cgroup, dropping the last handle ends its
processes at once, even if there is a copy.

A sandbox started with no command is tied by default. Use
`stop_with_caller(false)` to turn that off.

### Core dumps

Each process that the launch forks is a copy of your program's memory until it
executes something else. A process in the sandbox runs as the same user, so it
could send one of those copies a signal that makes it dump core. The library
prevents this at each step:

- **The command.** Every signal is blocked from its fork until its identity maps
  are written. From then until its exec, it can't be dumped. The exec makes it
  dumpable again, now as the command. A process in the sandbox can still suspend
  a further command before its exec. After ten seconds, the launch gives up,
  kills the command, and fails with `ETIMEDOUT`.
- **A launch stage that supervises from outside.** It ignores the signals that
  cause a dump. A further command's stage, and a restriction's, also can't be
  dumped once the command is forked. The launch stage of a sandbox that further
  commands can join has to stay dumpable, because the kernel requires that for a
  join.
- **The init.** It receives none of these signals from inside its namespace.

## Reaping and zombies

Inside the sandbox, orphaned processes become children of the init, which
collects each one as soon as it exits, however long the command runs. When the
command exits, everything left is cleaned up. Without a PID namespace, orphans
go to the host's init as usual.

In your own process, a launch never leaves a zombie if you wait for it. The
launch stage is collected during `spawn`, or by `wait` if there is no PID
namespace. A further command's join stage is collected by that command's `wait`.

If you drop a handle without waiting, a stage that supervises from outside
becomes a zombie when it exits. It stays one until your program exits. That
applies to every join stage, and to the launch stage without a PID namespace.

The init isn't a child of your program, with one exception. If your program is a
child subreaper (`PR_SET_CHILD_SUBREAPER`), the kernel makes the init its child
once the launch stage has exited. The wait then collects it too, after it exits.

The library works whatever your program does with its own children. It gives the
same results if your program ignores `SIGCHLD` so that the kernel reaps them, or
if a thread reaps every process that exits. That applies to launches, host
probes and the subordinate-id helpers.

## Resource usage

The library does the waiting, so it also reports the figures that a wait would
have given you. [`Running::usage`] returns a [`ResourceUsage`] with the user and
system processor time, and the largest peak resident set size that any one
process reached. [`Output`] has the same value. If the sandbox has a [cgroup of
its own](hardening.md#limits-on-the-whole-tree), you also get what its whole
tree used, read from the cgroup.

The supervisor reads the figures from the kernel right after it collects the
command's exit. They include every process collected by then:

- **With a PID namespace**, that's every process in the sandbox that had exited.
  The init collects orphans as well as the command, so a descendant counts even
  if the command didn't wait for it.
- **Without one**, or for a further command, a descendant counts only if its
  parent waited for it, and so on up to the command. An orphan isn't counted.

A process that is still running when the command exits isn't counted.

If you kill a sandbox that has a PID namespace, the init ends before it can
report, so these figures are missing. The cgroup's figures for the whole tree
are still available. If there's no cgroup either, `usage` returns `None`. A
killed sandbox with neither a PID namespace nor a cgroup reports its usage as
normal.

If something else kills the supervisor, a wait returns
`Error::SupervisorLost`, and you can't know how the command ended. The cgroup's
figures can tell you why. If `cgroup_oom_kills` is more than zero, the cgroup's
memory limit killed processes in the sandbox. Ask the handle for its `usage`
after the wait has failed.

### Why the peak memory can look too high

The peak resident set is never lower than the memory your own program was using
when it launched the sandbox, mostly its heap and stacks. A service that uses 2
GiB and runs `/bin/true` therefore reports about 2 GiB.

This is because the launch forks copies of your process, and each copy's
resident set counts the pages it shares with yours. When the command's `execve`
replaces the last copy, the kernel records that copy's peak as the command's.
Without privileges, there's no way to read a figure for one process that leaves
it out.

If the sandbox has a cgroup with the memory controller, use
`cgroup_peak_memory_bytes` instead (Linux 5.19). It doesn't include your
program's memory. It's the peak of the whole tree, not of one process.

[`run`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.run
[`spawn`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.spawn
[`terminate`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.terminate
[`signal`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.signal
[`kill`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.kill
[`Running::pause`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.pause
[`Running::resume`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.resume
[`Running::usage`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.usage
[`ResourceUsage`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.ResourceUsage.html
[`Output`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Output.html
[`pid_namespace(false)`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.pid_namespace
[`LandlockScope::Signal`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/enum.LandlockScope.html#variant.Signal
[`Running::exec`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.exec
[`Exec`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Exec.html
[`Running::exec_terminal`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.exec_terminal
[`Cage::start`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.start
[`Cage::start_pending`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.start_pending
