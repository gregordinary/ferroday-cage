# Embedding in a runtime

The library is synchronous. Launching a sandbox blocks the thread that does it,
and so does waiting for one. Captured output is also read on the thread that
waits, so waiting never starts another thread.

If your service uses a thread pool or an async runtime, launch from a thread
that's allowed to block. From there, you can wait on that thread, or give the
wait to your event loop with the handle's [readiness
descriptor](#waiting-without-a-thread). This chapter shows both.

A few features do start threads of their own:

- **The [native network stack](userspace-networking.md)** runs on its own thread
  for as long as it's attached.
- **[Reports of seccomp refusals](hardening.md#reporting-the-filters-refusals)**
  use one thread per launch, which handles the refused calls while the command
  runs.
- **An `Interrupt`** reads `SIGINT` on its own thread while your program holds
  it.
- **`HttpFetch::fetch_all`**, which the provisioners use for downloads, runs a
  batch on several threads. They have all ended when it returns.
- **A `Tarball`** decodes an xz archive of several blocks on up to eight
  threads, and reads it on one more. They have all ended when the run returns.
  The Gentoo provisioner unpacks its stage3 this way. [Decoding on several
  threads](provisioning.md#decoding-on-several-threads) says what that changes,
  and how a `Tarball` of your own turns it off.

## One configuration, many launches

A [`Cage`] is a finished configuration. It's `Clone`, `Send` and `Sync`, and it
doesn't hold any processes. The only open files it can hold are ones that you
gave it with `Stdio::from_fd`, and all of its launches share those. Every launch
method takes `&self`, so you can put one `Cage` in an `Arc` and launch it from
every worker in a pool:

```rust,no_run
use std::sync::Arc;

use ferroday_cage::Cage;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cage = Arc::new(
        Cage::builder()
            .rootfs("/srv/rootfs/alpine")
            .command("/bin/sh")
            .args(["-c", "echo from a worker"])
            .build()?,
    );

    std::thread::scope(|scope| {
        for _ in 0..8 {
            let cage = Arc::clone(&cage);
            scope.spawn(move || {
                let result = cage.output().expect("the sandbox launches");
                assert!(result.status.success());
            });
        }
    });
    Ok(())
}
```

Otherwise, the launches share nothing except the configuration. Each one gets
its own namespaces, supervisor and pipes.

Launching is cheap. On a 16-core x86_64 machine with a small Alpine root, a
launch of `/bin/true` takes about **1.7 ms**. About 0.3 ms of that is
[the network filter](how-the-sandbox-is-built.md#the-network-filter), which
closes the ways out that a network namespace doesn't cover. Eight launches at
once, from 8 threads sharing one `Arc<Cage>`, take 4.9 ms in total.

These are medians of 500 launches, from the repository's `launch` benchmark.
Your numbers depend on the mounts, the root filesystem and the host.

## Launching from an async runtime

A launch blocks, so run it on a blocking thread. In tokio, that means
`spawn_blocking`:

```rust,ignore
let cage = Arc::clone(&cage);
let status = tokio::task::spawn_blocking(move || cage.run()).await??;
```

Canceling takes more care, as [Canceling from async](#canceling-from-async)
explains.

## Waiting without a thread

A blocking wait uses a thread for as long as the sandbox runs. If your service
runs many sandboxes, that's one waiting thread for each of them.

An event loop can do the waiting instead. [`Running`] implements `AsFd`, and its
descriptor becomes readable when the handle has something to do. That could be
output to deliver, an exit status to read, or cleanup to finish.
[`Running::try_wait`] does that work without blocking, and returns the exit
status once it's known.

In tokio, wrap the descriptor in an `AsyncFd`, and call `try_wait` each time
it's readable:

```rust,ignore
use std::os::fd::AsFd;

use ferroday_cage::{Cage, ExitStatus};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use tokio::io::unix::AsyncFd;

async fn run(cage: &Cage) -> Result<ExitStatus, Box<dyn std::error::Error>> {
    // Blocks only until the command is executing.
    let mut running = cage.spawn()?;
    let fd = running.as_fd().try_clone_to_owned()?;
    // SAFETY: an `OwnedFd` stays open, as the same descriptor, until it is
    // dropped, and the `AsyncFd` owns this one.
    let ready = unsafe { AsyncFd::register(fd)? };
    loop {
        let mut guard = ready.readable().await?;
        if let Some(status) = running.try_wait()? {
            return Ok(status);
        }
        // An `AsyncFd` reports a change once. Its readiness is cleared only
        // when nothing is left to read, or the rest would wait for new output.
        let mut fds = [PollFd::new(&ready, PollFlags::IN)];
        if poll(&mut fds, Some(&Timespec::default()))? == 0 {
            guard.clear_ready();
        } else {
            tokio::task::yield_now().await;
        }
    }
}
```

A few things to know about this approach:

- The launch itself still blocks while the sandbox is set up.
- A handle isn't `Send`, so a future that holds one has to run on a `LocalSet`
  or a current-thread runtime. The next section explains why.
- If you pass an observer to `spawn_with`, `try_wait` calls it on the thread
  that called `try_wait`.
- Each call reads at most one chunk from each captured stream, so a command that
  writes nonstop can't block the task. The descriptor stays readable while
  there's more to read.
- An `AsyncFd` only reports changes. If you clear its readiness while there's
  more to read, the rest of the output waits until the command writes again. The
  example checks for that first.
- `AsyncFd::register` is new in tokio 1.53.3 and 1.51.6. In other versions, use
  `AsyncFd::new`, which doesn't need `unsafe`.

### Reports and requests

The [seccomp filter's reports](hardening.md#reporting-the-filters-refusals), the
[network stack's reports](userspace-networking.md#reports) and [its
requests](asking-before-a-refusal.md#in-the-library) each arrive on a queue.
Reading a queue with `recv` takes a thread as well, and an event loop can wait
for those too. [`Reports`] and [`NetStackRequests`] implement `AsFd`. The
descriptor is readable while something waits in the queue, and it stays readable
once the queue has ended.

When it's readable, take what waits with `try_recv`. This loop waits for a
sandbox and for its seccomp reports in one `poll`:

```rust,no_run
# use std::sync::mpsc::TryRecvError;
# use ferroday_cage::{ExitStatus, Reports, Running, SeccompReport};
use rustix::event::{PollFd, PollFlags};

# fn wait(
#     running: &mut Running<'_>,
#     reports: Reports<SeccompReport>,
# ) -> Result<ExitStatus, Box<dyn std::error::Error>> {
let mut reports = Some(reports);
let status = loop {
    if let Some(status) = running.try_wait()? {
        break status;
    }
    let mut ready = vec![PollFd::new(&*running, PollFlags::IN)];
    if let Some(reports) = &reports {
        ready.push(PollFd::new(reports, PollFlags::IN));
    }
    rustix::event::poll(&mut ready, None)?;
    loop {
        match reports.as_ref().map(Reports::try_recv) {
            Some(Ok(report)) => eprintln!("{report}"),
            // Nothing waits, and the descriptor is quiet until the next one.
            Some(Err(TryRecvError::Empty)) | None => break,
            // The reports have ended.
            Some(Err(TryRecvError::Disconnected)) => reports = None,
        }
    }
};
# Ok(status)
# }
```

A few things to know about this approach:

- Take with `try_recv`. The descriptor can stay readable after the last report
  is taken, until a `try_recv` finds nothing, and `recv` would wait there.
- Stop polling a queue that has ended. Its descriptor stays readable from then
  on, so a loop that keeps polling it never waits.
- The reports can go on after the command's exit status is known, until every
  process under the filter has gone. Read them to their end if you need all of
  them.
- Only poll the descriptor. Don't read from it or write to it.

## Canceling from async

[`Running`] and [`Pending`] are neither `Send` nor `Sync`. They borrow an
observer that isn't required to be thread-safe, and the library calls it on the
thread that waits. So a handle created inside a blocking task has to stay there.

To cancel from somewhere else, use a [`KillHandle`], which is `Send + Sync`. You
get it from the `Running`, which is now inside the blocking task. As soon as the
sandbox has started, wrap the kill handle in a guard that kills the sandbox when
it's dropped. Have the task send the guard back over a channel, and keep it on
the async side:

```rust,ignore
use std::sync::Arc;
use std::time::Duration;

use ferroday_cage::{Cage, KillHandle};

/// Kills the sandbox when the async side lets go of it, whether the future
/// ran to its end or was dropped part-way.
struct KillOnDrop(KillHandle);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        // Killing a sandbox that has already exited is not an error.
        let _ = self.0.kill();
    }
}

async fn run_bounded(cage: Arc<Cage>) -> Result<(), Box<dyn std::error::Error>>
{
    let (tx, rx) = tokio::sync::oneshot::channel::<KillOnDrop>();

    let task = tokio::task::spawn_blocking(move || {
        let mut running = cage.spawn()?;
        // Hand the guard to the runtime before blocking on the wait. If the
        // receiver is gone, nothing could ever cancel this sandbox, and
        // dropping the guard that comes back kills it.
        let _ = tx.send(KillOnDrop(running.kill_handle()?));
        running.wait()
    });

    let killer = rx.await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    killer.0.kill()?; // cancel from the async context

    let status = task.await??; // terminated by SIGKILL
    assert_eq!(status.signal(), Some(9));
    Ok(())
}
```

The task sends the guard before it starts waiting, so the async side has it for
nearly the whole life of the sandbox. If you need a second kill handle, call
`kill_handle` again from the blocking side. Each kill handle works independently
of the others.

The future can be dropped at any time, and that always kills the sandbox:

- **Before the task sends the guard,** the send fails and the task drops the
  guard.
- **After it's sent but before it's received,** the guard is dropped along with
  the channel.
- **After it's received,** the guard is dropped along with the future.

This is why the task sends the guard and not a bare [`KillHandle`]. Dropping a
bare one doesn't kill anything, so in the second case the sandbox would keep
running. Once the sandbox is killed, the wait in the blocking task returns, and
its thread is free again.

If the sandbox has a [cgroup](hardening.md#limits-on-the-whole-tree), its
`Running` and its kill handles share it. A wait that returns the exit status
removes the cgroup if it's empty. Otherwise, the last of them to be dropped
removes it. If processes are still running and nothing killed them, the cgroup
stays.

After a kill, that last drop first waits for the killed processes to exit. It
usually takes about a millisecond, or a fraction of a second if a process has
gigabytes of memory to release. It gives up after five seconds, in case a
process is stuck in an uninterruptible sleep. If the blocking task still has the
`Running`, dropping a kill handle on the async side doesn't wait.

For a graceful stop, `KillHandle::terminate` sends `SIGTERM` instead. You can
then follow the steps in [Stopping within a time
limit](process-model.md#stopping-within-a-time-limit). Run them on the blocking
side with `wait_deadline`, or on the async side with `tokio::time::timeout`,
calling the kill handle's `terminate` and then `kill`.

Two other options might be simpler:

- **A deadline inside the task.** If all you need is a time limit, call
  `wait_deadline` in the blocking task. The runtime isn't involved, and there's
  no channel.
- **[`stop_with_caller`].** This ties the sandbox to your process, so it ends
  when your service exits. It doesn't cancel individual tasks.

## Getting output back

An observer runs on the thread that waits, which here is inside the blocking
task. To get the output to the async side, have the observer send it over a
channel:

```rust,ignore
use ferroday_cage::Observer;

struct Forward(tokio::sync::mpsc::Sender<Vec<u8>>);

impl Observer for Forward {
    fn stdout(&mut self, chunk: &[u8]) {
        // The blocking task is not in the runtime, so the blocking send is
        // the correct one here.
        let _ = self.0.blocking_send(chunk.to_vec());
    }
}
```

Use `blocking_send` here, not `send`, because the task runs on a blocking thread
and can't await.

A bounded channel also slows the command down when it needs to. If your program
falls behind, the channel fills up and the observer blocks. The library then
stops reading the pipe, and the command waits when it tries to write more.
Memory use stays limited, just as in a shell pipeline.

If you only need all the output at the end, call [`output`] inside the blocking
task. It keeps everything in memory, so read the warning in [Streaming
output](streaming.md) first.

## What crosses a thread boundary

Types that own their contents can move between threads. Types that borrow
something from you for one call can't:

| Type | `Send` | `Sync` | Why |
| --- | --- | --- | --- |
| `Cage`, `CageBuilder` | yes | yes | Only configuration, plus any descriptor from `Stdio::from_fd` |
| `KillHandle` | yes | yes | Has its own descriptors, and is meant for use from other threads |
| `Error`, `ConfigError` | yes | yes | A worker thread can return one to the thread that started it |
| `Running`, `Pending` | no | no | Borrow a `&mut dyn Observer`, which is called on the waiting thread |
| `Provision`, `ProvisionRequest` | no | no | Borrow a `&mut dyn ProvisionObserver`, in the same way |

If you need one of the last two rows on another thread, move what it's made from
to that thread and create it there. The `Arc<Cage>` example above does this.

## Recording what a build ran under

A command's output depends on more than its input files. The environment, the
user it runs as, its privileges, its network access and the system calls it can
make all matter. If you publish what a build produces, you usually want to
record those too.

The library's version number isn't enough for that. The mount profile and the
base environment are [outside the compatibility
promise](stability.md#what-is-not-covered), and can change in a patch release.

[`resolved_inputs`] returns the real values as data. It works them out from the
built configuration when you call it, so launches don't get any slower:

```rust
use std::path::Path;

use ferroday_cage::{Cage, RawMount};

/// The provenance record of a build over `rootfs`, with `sources` at
/// `/usr/src`.
fn provenance(rootfs: &Path, sources: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let cage = Cage::builder()
        .rootfs(rootfs)
        .command("/usr/bin/make")
        // Prevention: the library contributes no mount and no variable of
        // its own, in this release or any later one.
        .managed_mounts(false)
        .base_env(false)
        // The one mount a container cannot do without: the procfs its nested
        // user namespace establishes an identity map through. The flags are
        // MS_NOSUID | MS_NODEV | MS_NOEXEC, as the managed procfs has them.
        .raw_mount(RawMount::new("/proc").fstype("proc").flags(0xe))
        .env("PATH", "/usr/bin:/bin")
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .bind_ro(sources, "/usr/src")
        .build()?;

    // Verification: what the sandbox will actually apply, ready to stamp
    // beside the consumer's own version pin.
    Ok(toml::to_string(&cage.resolved_inputs())?)
}
# fn main() -> Result<(), Box<dyn std::error::Error>> {
# // Directories every host has, so the recipe builds wherever it is tested.
# let record = provenance(&std::env::temp_dir(), Path::new("/etc"))?;
# assert!(record.contains("fstype = \"proc\""), "{record}");
# Ok(())
# }
```

`fcage --print-resolved` prints the same record as TOML and doesn't start
anything. It describes the sandbox that the other flags and any profile add up
to. With `--json`, it prints JSON on one line.

An `[fcage]` table at the end records what `fcage` adds around the sandbox:

- The terminal
- The timeout, and the time allowed between asking the command to stop and
  killing it
- The standard streams that `fcage` relays through a pipe of its own
- Each `--forward-loopback`
- The network stack's settings, in the format of a profile's `[netstack]` table,
  with its rules and published ports

The example turns the managed mounts off, so it mounts `/proc` itself. Every
sandbox puts its command in a nested user namespace, and setting that
namespace's identity map needs a procfs. If there isn't one, the build is
refused with `NestedUsernsNeedsProcfs`. [Identity maps](identity-maps.md)
describes the one configuration that doesn't need it.

The example uses two methods that work well together. Turning off the library's
own mounts and variables means that a library upgrade can't change them. The
record then shows what the sandbox really used, in case that differs from what
you intended.

It also has details you can't get any other way. For example, `get_mount_dev()`
only tells you whether `/dev` is set up. The record lists the six device nodes
and five symlinks that the managed profile puts there.

### What the record contains

`root` describes the command's root filesystem. It has a key of its own because
it isn't one of the `mounts`: those are placed on top of it. For a plain root
filesystem, it has the canonical path. For an overlay, it lists every lower
layer, the upper layer and the work directory. That's how you can tell a build
on a root filesystem from one on an overlay over the same base.

`env` has the full environment, and `mounts` has every mount in order. The
command, its arguments and its working directory aren't in the record.

The other keys are the conditions the command runs under. Each one can change
what a build produces:

- **`identity`** is the identity map, which says which IDs exist inside the
  sandbox. It decides the ownership recorded on files.
- **`run-as`** is the identity the command switches to, in the format of a
  profile's `[run-as]` table. If the key is missing, the command runs as UID 0,
  or as the identity in `present-as`. Debian's `Rules-Requires-Root` handling
  depends on it, for example. A command with a non-root ID also has no
  capabilities, unless the hardening settings keep some.
- **`present-as`** is the UID and GID that your own user appears as inside, if
  you set one with the single-identity map. `own` is recorded as the actual IDs.
  The command has no capabilities, unless the hardening settings keep some. On
  the host, it still runs as you.
- **`no-new-privileges`** says whether set-user-ID programs and file
  capabilities have no effect. A run-as identity turns it on, and so do a
  presented identity and any hardening setting. The command also inherits it
  from your program. The record checks for that on the thread that creates it.
- **`network`** is the kind of network namespace the sandbox gets. It can't show
  a network stack, because you attach one after the build.
- **`network-filter`** lists the system calls that [the network
  filter](how-the-sandbox-is-built.md#the-network-filter) refuses. For each one
  it gives the name, any argument values that matter, and the error the command
  gets. A configure script that checks for vsock, io_uring or Multipath TCP
  finds them missing. The key is absent if you allow vsock and don't have a
  Landlock network grant, because then there's no filter.
- **`process-filter`** lists what [the process
  filter](how-the-sandbox-is-built.md#the-process-filter) refuses, by name, with
  the arguments that matter and the error. It's only there if the command shares
  the host's PID namespace and has the Landlock signal scope.
- **`mount-filter`** lists what [the mount
  filter](how-the-sandbox-is-built.md#the-mount-filter) refuses, by name, with
  the error, and the flags that are still allowed if there are any. A build that
  creates its own sandbox fails under this filter. The key is absent if none of
  the mounts depend on a name that the command could change. It's also absent if
  you turned the filter off with `mount_filter(false)`. It's always there if
  `memfd-filter` is.
- **`memfd-filter`** describes the system call that [the memfd
  filter](how-the-sandbox-is-built.md#the-memfd-filter) refuses, the flag that
  makes it allowed, the argument that has the flag, and the error. It's there if
  [writable mounts can't run
  programs](how-the-sandbox-is-built.md#writable-mounts-that-run-nothing). A
  build that compiles a program and then runs it fails with that setting.
- **`pid-namespace`** says whether the command runs under the sandbox's own
  init. Without one, the command can see the host's processes, and the processes
  it starts can outlive it.
- **`hostname`** is the name the command sees. If you didn't set one, it's the
  host's name when the record is made, so two hosts give two different records.
- **`streams`** says where the three standard streams go: inherited,
  `/dev/null`, or a descriptor you supplied. Programs check whether a stream is
  a terminal, which affects debconf's prompts, compiler colors and progress
  bars.
- **`rlimits`** are the limits on each process. A build might choose how much to
  run in parallel from `RLIMIT_NOFILE`, or fail to link because of `RLIMIT_AS`.
- **`cgroup`** has the directory that each launch creates its cgroup in, and the
  limits on the whole process tree. If the limits aren't required and there's no
  directory, it has the limits that the launch runs without. A build can fail
  under `memory.max` or `pids.max` when it would finish without them. The key is
  absent if you set neither a parent nor a limit.
- **`hardening`** has the capability, Landlock and seccomp settings. A seccomp
  policy matters most here, because a configure script can take a refused system
  call to mean that a feature is missing. The Landlock grants are listed in
  full, by path and by port. The seccomp filter is only recorded as its number
  of instructions, because it can have thousands of them. If you asked for
  Landlock, the record also has the kernel's Landlock ABI, which decides which
  of the rights you asked for apply.

`hardening` is always there. If the library was built without the `hardening`
feature, its `kind` is `unavailable`. That's different from a record with no
hardening settings, which comes from a build that could have used them and
didn't.

The record's structure is part of the stable API, and so are the names of its
keys. The values follow the library's defaults and can change between versions,
which is the reason to record them.

[`Cage`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html
[`Running`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html
[`Running::try_wait`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Running.html#method.try_wait
[`Reports`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Reports.html
[`NetStackRequests`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.NetStackRequests.html
[`Pending`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Pending.html
[`KillHandle`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.KillHandle.html
[`output`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.output
[`resolved_inputs`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.Cage.html#method.resolved_inputs
[`stop_with_caller`]: https://docs.rs/ferroday-cage/latest/ferroday_cage/struct.CageBuilder.html#method.stop_with_caller
