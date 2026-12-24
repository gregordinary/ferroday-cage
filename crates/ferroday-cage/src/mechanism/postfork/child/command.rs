//! The command's own process, from its fork to its `execve`.
//!
//! [`exec_command`] is the tail every launch shape ends in: the standard
//! streams, the wait at the launch gate where the launch is held there, the
//! resource limits, the nested user namespace, the launch's own seccomp
//! filters, the hardening around the switch to the run-as identity, and the
//! exec, by path lookup where the plan names candidates ([`exec_search`]).
//! [`stage_command`] is the stage of a command supervised from outside, which
//! performs the sandbox setup itself first.

use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::io::Errno;
use rustix::process;

use super::super::{frame, process::STDERR_FILENO, sys};
use super::keyring::admit_filter_install;
use super::session::{open_terminal, start_own_session};
use super::setup::setup_sandbox;
use super::signals::withhold_image;
use super::userns::enter_nested_namespace;
use super::{Context, Failure, detail, fail};
use crate::error::SetupStep;
use crate::limits::Resource;
use crate::mechanism::protocol::report_held;
use crate::mechanism::{StdioPlan, seccomp};

/// Stage command, supervised from outside by the launch stage: setup and exec
/// in one process. In a container without a PID namespace the setup is the
/// full sandbox sequence. In a restriction there is nothing to build, and in a
/// launch that joins a running sandbox everything is built already, so only
/// the working directory changes.
pub(super) fn stage_command(context: &Context<'_>, nested_gate: Option<OwnedFd>) -> ! {
    let setup = start_own_session(context).and_then(|()| match context.plan.confinement {
        _ if context.joins() => enter_workdir(context),
        // The setup opens no procfs here: without a PID namespace the delegate
        // for the nested map is the launch stage, outside, which holds the
        // host's own.
        crate::mechanism::Confinement::Container => setup_sandbox(context).map(|_| ()),
        #[cfg(feature = "hardening")]
        crate::mechanism::Confinement::Restriction => enter_workdir(context),
    });
    let replica = setup
        .and_then(|()| open_terminal(context))
        .unwrap_or_else(|failure| fail(context, failure));
    exec_command(context, nested_gate, replica)
}

/// The setup of a command whose root is in place already: no namespaces to
/// configure and no root to swap, only the working directory to change,
/// before the hardening and the exec. A restriction's root is the host's, and
/// a joining command's is the running sandbox's, which the join made its root.
///
/// The root is the working directory a plan carrying none means, exactly as it
/// is for a cage: `validate_workdir` collapses `/` to no workdir at all, so an
/// absent one and an explicit `/` are the same request. A cage arrives there by
/// the unconditional `chdir` its pivot ends with, and a restriction pivots
/// nothing, so it says so here. Without it the command would inherit the
/// caller's own directory, which is a different command each time it is
/// launched from somewhere else.
fn enter_workdir(context: &Context<'_>) -> Result<(), Failure> {
    let workdir = match &context.plan.workdir {
        Some(workdir) => workdir.as_c_str(),
        None => c"/",
    };
    process::chdir(workdir).map_err(|errno| (SetupStep::ChdirWorkdir, errno, 0))?;
    Ok(())
}

/// Wires the command's standard streams and executes the command.
///
/// `nested_gate` is this process's end of the gate the sandbox's own delegate
/// established the nested identity map across, present only where a delegate
/// writes it; it is closed as the entry returns. `terminal` is the replica of a
/// terminal launch's pseudoterminal, wired onto all three standard streams.
///
/// Never returns: on success `execve` replaces the process image, and on
/// failure the step and errno are reported over the report pipe and the
/// process exits. The exit status of a failed stage is not meaningful to
/// the caller, which trusts the pipe record instead.
pub(super) fn exec_command(
    context: &Context<'_>,
    nested_gate: Option<OwnedFd>,
    terminal: Option<OwnedFd>,
) -> ! {
    wire_stdio(context, terminal.as_ref().map(AsFd::as_fd))
        .unwrap_or_else(|errno| fail(context, (SetupStep::WireStdio, errno, 0)));

    // The launch gate, when the caller requested one: block until the caller
    // releases the command. This is the seam at which a userspace network
    // stack is attached to the sandbox's network namespace — the caller holds
    // the command here, joins the namespace and brings up its tap, then
    // proceeds. The wait is before the hardening layer so a seccomp filter
    // cannot deny the read that releases it. The caller is told the command is
    // here first: every namespace and mount is in place by now, so the
    // process it attaches to is the one the sandbox will run in.
    if let Some(proceed) = context.proceed_fd {
        report_held(context.report_fd);
        await_proceed(proceed).unwrap_or_else(|failure| fail(context, failure));
    }

    // The resource limits, applied before the hardening layer, so no seccomp
    // filter is installed yet that could deny the call. A soft limit may move
    // anywhere up to its hard limit, and a hard limit may only come down:
    // raising one needs CAP_SYS_RESOURCE in the initial user namespace, which
    // no sandbox holds. Each limit is inherited across `execve` and by every
    // process the command starts. The limit on open files waits: it holds the
    // descriptors the steps below open as it holds the command's.
    apply_rlimits(context, |resource| resource != Resource::OpenFiles)
        .unwrap_or_else(|failure| fail(context, failure));

    // The nested user namespace, entered before anything below it and after
    // everything above it. Entering one has the kernel copy the mount tree and
    // lock every restriction it carries, which is what makes a read-only bind a
    // boundary rather than a default the command could remount away.
    //
    // The position is forced, not preferred. The kernel re-derives the whole
    // credential for the new namespace: securebits go back to the default with
    // the locked bit among them, the bounding set is refilled, and the
    // inheritable and ambient sets are cleared. Every restriction below is
    // therefore applied to the credential this call produces, and any applied
    // above it would be silently undone. The launch gate stays above so a
    // caller attaches its network stack against the namespaces it already
    // knows, and the resource limits with it: raising a hard limit needs
    // CAP_SYS_RESOURCE in the initial user namespace, which no sandbox holds at
    // any depth.
    enter_nested_namespace(context, nested_gate).unwrap_or_else(|failure| fail(context, failure));

    // Every identity map that needed this process dumpable is written, so it
    // is made not dumpable, and only then are its signals unblocked.
    withhold_image().unwrap_or_else(|failure| fail(context, failure));

    // The launch's own filters, each where a boundary the configuration sets
    // leaves a reach open that a filter closes. The network filter, wherever
    // the sandbox has a network namespace of its own or the command is held to
    // Landlock's network rights: it refuses the routes out that the namespace
    // or the rights do not cover. The process filter, wherever the signal
    // scope holds a command sharing the PID namespace of processes outside the
    // sandbox: it refuses changing their limits and scheduling, which the
    // scope does not cover. The mount filter, wherever the sandbox's mounts
    // rest on a name in a tree the command can write: it refuses leaving the
    // mount namespace the name is held in. Wherever no writable mount runs a
    // program, that filter again, since a mount of the command's own would, and
    // the memfd filter, since a file in memory would. None is opt-in, since
    // without it the boundary is not what the configuration says it is. See
    // `seccomp::NetworkFilter`, `seccomp::PROCESS_FILTER`,
    // `seccomp::MOUNT_FILTER` and `seccomp::MEMFD_FILTER`.
    //
    // Installed here, after the nested user namespace is entered: creating one
    // grants the CAP_SYS_ADMIN that an install without no-new-privileges
    // requires, and nothing has set no-new-privileges yet. The hardening layer
    // and the identity switch set it below, and only where a hardening
    // control, a run-as identity, or a presented identity asks for it. A
    // restriction enters no namespace, and `admit_filter_install` sets the
    // flag it always runs under first. A filter survives every step below,
    // including the identity switch and the exec. Installed before the
    // hardening layer, so a caller's own policy stacks on top of it and, where
    // both answer a syscall with an errno, answers with its own.
    let filters = [
        seccomp::NetworkFilter::of(context.plan)
            .map(|filter| (filter.program(), SetupStep::InstallNetworkFilter)),
        seccomp::installs_process_filter(context.plan)
            .then_some((seccomp::PROCESS_FILTER, SetupStep::InstallProcessFilter)),
        seccomp::installs_mount_filter(context.plan)
            .then_some((seccomp::MOUNT_FILTER, SetupStep::InstallMountFilter)),
        seccomp::installs_memfd_filter(context.plan)
            .then_some((seccomp::MEMFD_FILTER, SetupStep::InstallMemfdFilter)),
    ];
    for (program, step) in filters.into_iter().flatten() {
        admit_filter_install(context.plan)
            .and_then(|()| seccomp::install(program))
            .unwrap_or_else(|errno| fail(context, (step, errno, 0)));
    }

    // The opt-in hardening layer and the identity switch, applied last so
    // their restrictions bind the command and its descendants and nothing
    // else. The hardening wraps the switch: securebits, no-new-privileges,
    // and Landlock apply first (their syscalls and grant-path opens need the
    // root-inside credentials), then the switch itself, then the capability
    // drop and the seccomp filter — so the filter never governs the switch,
    // and the drop's bounding-set edit relies on the securebits having
    // preserved CAP_SETPCAP. Without the `hardening` feature only the
    // switch exists.
    #[cfg(feature = "hardening")]
    crate::mechanism::postfork::harden::apply_pre_switch(&context.plan.hardening)
        .unwrap_or_else(|failure| fail(context, failure));

    switch_identity(context).unwrap_or_else(|failure| fail(context, failure));

    // The limit on open files, once this process opens nothing more: the nested
    // namespace's map files and Landlock's grants are behind it. The one
    // descriptor still to come is a reporting filter's listener, which the build
    // holds the limit to have room for, since the filter could refuse the call
    // after it.
    apply_rlimits(context, |resource| resource == Resource::OpenFiles)
        .unwrap_or_else(|failure| fail(context, failure));

    #[cfg(feature = "hardening")]
    crate::mechanism::postfork::harden::apply_post_switch(
        &context.plan.hardening,
        context.listener_channel_fd,
    )
    .unwrap_or_else(|failure| fail(context, failure));

    // `execve` returns only on failure; on success it replaces the process
    // image and never comes back. With a path-lookup search list the candidates
    // are tried in turn; with no search list (the ordinary case) the single
    // program path is executed directly.
    let errno = if context.plan.program_search.is_empty() {
        // SAFETY: `argv` and `envp` are NUL-terminated pointer arrays whose
        // entries point into CStrings owned by the launch plan and the launch
        // frame, all of which outlive this call.
        unsafe {
            sys::execve(
                &context.plan.program,
                context.argv.as_ptr(),
                context.envp.as_ptr(),
            )
        }
    } else {
        exec_search(context)
    };
    fail(context, (SetupStep::Exec, errno, 0))
}

/// Executes the path-lookup candidates in order, returning the errno to report
/// when none of them replaced the process image.
///
/// This is `execvp`'s discipline. `argv[0]` stays the bare command name while
/// the path argument varies, so the command sees the name it was invoked by. A
/// candidate that is merely absent — `ENOENT`, or one of the idiosyncratic ways
/// a network filesystem says the same thing — moves on to the next. `EACCES`
/// also moves on, but is remembered and outranks a later `ENOENT` in the report:
/// "found it, may not run it" is the more useful diagnosis than "not found".
///
/// Any other errno means a candidate was found and its execution failed on its
/// own terms (`ELOOP`, `ENOEXEC`, `ETXTBSY`), so it is reported at once rather
/// than masked by whatever the remaining candidates return. Unlike a shell, the
/// search does not retry an `ENOEXEC` candidate through an interpreter.
fn exec_search(context: &Context<'_>) -> Errno {
    let mut denied = false;
    let mut last = Errno::NOENT;
    for candidate in &context.plan.program_search {
        // SAFETY: `argv` and `envp` are NUL-terminated pointer arrays whose
        // entries point into CStrings owned by the launch plan and the launch
        // frame, all of which outlive this call; `candidate` is a CString in
        // the plan's own search list.
        last = unsafe { sys::execve(candidate, context.argv.as_ptr(), context.envp.as_ptr()) };
        match last {
            Errno::ACCESS => denied = true,
            // Not here, or a filesystem's roundabout way of saying so.
            Errno::NOENT | Errno::STALE | Errno::NOTDIR | Errno::NODEV | Errno::TIMEDOUT => {}
            // A candidate that exists and could not be run.
            _ => return last,
        }
    }
    if denied { Errno::ACCESS } else { last }
}

/// Applies the plan's frozen resource limits `takes` admits to this process, in
/// order.
///
/// `prlimit64` against pid 0 is one raw syscall over values marshaled at build
/// time, so this respects the no-allocation discipline of the post-fork
/// stages. A failure names the 1-based index of the limit that failed, which
/// the caller resolves to the limit's label.
fn apply_rlimits(context: &Context<'_>, takes: impl Fn(Resource) -> bool) -> Result<(), Failure> {
    for (index, entry) in context.plan.rlimits.iter().enumerate() {
        if !takes(entry.resource) {
            continue;
        }
        process::setrlimit(entry.kernel, entry.limit)
            .map_err(|errno| (SetupStep::SetRlimit, errno, detail(index)))?;
    }
    Ok(())
}

/// Redirects the command's standard streams per the plan: `/dev/null` for a
/// null disposition, a caller-supplied descriptor for a descriptor one, and the
/// capture pipes on the output pair when observing.
///
/// A capture pipe wins over the plan's own output disposition because the two
/// never coexist: the launch refuses an observer against a disposition that
/// names a destination of its own, so a plan reaching this point with a capture
/// pipe present carries `Inherit`, which names none.
///
/// `dup2` clears close-on-exec on its target as a side effect, which is what
/// lets the redirected stream survive `execve` while every original copy still
/// closes. A caller-supplied source is the one copy the sweep had to keep, so
/// it is marked close-on-exec here once it has been copied — see the end of the
/// body.
///
/// Every source is moved above the standard-stream numbers first, so no source
/// is ever also a target. Only a caller-supplied [`StdioPlan::Fd`] can be low.
/// The launch keeps its own channels above them, the null descriptor and the
/// capture pipes among them (see
/// [`above_stdio`](crate::mechanism::above_stdio)), and the terminal replica is
/// opened once [`hold_closed_streams`] holds every standard number the caller
/// left closed, so it cannot land on one either. With three streams to wire, a
/// low source is not merely the `dup2(fd, fd)` no-op that leaves close-on-exec
/// set: wiring one stream would *destroy* the source another had not been
/// copied from yet. With standard input on the caller's descriptor 1 and
/// standard output somewhere else, the `dup2` onto 1 would take standard
/// input's source with it.
///
/// A stream the plan leaves inherited is not touched. Where the caller had
/// closed it, its number holds the launch stage's close-on-exec placeholder,
/// and the exec closes it: the command finds the stream closed, as the caller
/// had it, and no channel of the launch's in its place.
///
/// [`hold_closed_streams`]: crate::mechanism::postfork::child::descriptors::hold_closed_streams
fn wire_stdio(context: &Context<'_>, terminal: Option<BorrowedFd<'_>>) -> Result<(), Errno> {
    /// The descriptor a stream's plan names, or `None` where it names no
    /// destination and the launch leaves the inherited one in place.
    fn wired<'fd>(
        plan: &StdioPlan,
        caller: Option<BorrowedFd<'fd>>,
        null: BorrowedFd<'fd>,
    ) -> Option<BorrowedFd<'fd>> {
        match plan {
            StdioPlan::Inherit => None,
            StdioPlan::Null => Some(null),
            // The caller's descriptor, kept through the sweep and carried here.
            StdioPlan::Fd(_) => caller,
        }
    }
    // A terminal launch wires the replica onto all three: a terminal is one
    // stream, and saying so here is more honest than saying it in the observer
    // contract. Nothing contradicts it — the launch refuses a terminal against
    // any stated disposition, and the terminal entry points take no observer —
    // so this is a substitution rather than a precedence rule.
    let (stdin, stdout, stderr) = match terminal {
        Some(replica) => (Some(replica), Some(replica), Some(replica)),
        None => (
            wired(&context.plan.stdin, context.stdin_fd, context.null_fd),
            context
                .capture_stdout_fd
                .or_else(|| wired(&context.plan.stdout, context.stdout_fd, context.null_fd)),
            context
                .capture_stderr_fd
                .or_else(|| wired(&context.plan.stderr, context.stderr_fd, context.null_fd)),
        ),
    };
    // Move any source that sits on a standard-stream number above them, and wire
    // from the relocation instead. The copies are close-on-exec and are closed
    // as this function returns, which is after every `dup2` has taken what it
    // needs; the wired streams are separate descriptors and keep what they were
    // given.
    let mut moved: [Option<OwnedFd>; 3] = [None, None, None];
    for (slot, source) in moved.iter_mut().zip([stdin, stdout, stderr]) {
        if let Some(source) = source
            && source.as_raw_fd() <= STDERR_FILENO
        {
            *slot = Some(rustix::io::fcntl_dupfd_cloexec(source, STDERR_FILENO + 1)?);
        }
    }
    let stdin = moved[0].as_ref().map(AsFd::as_fd).or(stdin);
    let stdout = moved[1].as_ref().map(AsFd::as_fd).or(stdout);
    let stderr = moved[2].as_ref().map(AsFd::as_fd).or(stderr);

    if let Some(stdin) = stdin {
        rustix::stdio::dup2_stdin(stdin)?;
    }
    if let Some(stdout) = stdout {
        rustix::stdio::dup2_stdout(stdout)?;
    }
    if let Some(stderr) = stderr {
        rustix::stdio::dup2_stderr(stderr)?;
    }

    // The sweep kept the caller's own descriptors so the `dup2`s above had
    // something to copy from, and a caller holds one at whatever number it
    // happened to get — 21, say, well clear of the standard streams the sweep
    // also keeps. Copied onto 0, 1 or 2 and left otherwise alone, the original
    // would survive the exec at that number: the command would start holding a
    // second handle to the caller's file, one it keeps after closing and
    // reopening its standard output, and one neither the crate's "a descriptor
    // table holding only its standard streams" nor `sweep_fds_keeping`'s own
    // contract admits. Marking it close-on-exec closes it, and only it: the
    // `dup2` targets were cleared of the flag by the copy, and descriptor flags
    // are per-descriptor and this process's own since the fork, so the caller's
    // copy is untouched.
    for caller in [context.stdin_fd, context.stdout_fd, context.stderr_fd] {
        if let Some(caller) = caller
            && caller.as_raw_fd() > STDERR_FILENO
        {
            rustix::io::fcntl_setfd(caller, rustix::io::FdFlags::CLOEXEC)?;
        }
    }
    Ok(())
}

/// Switches to the configured run-as identity, immediately before the
/// capability drop and `execve`.
///
/// The order is forced by the kernel: supplementary groups and the gid
/// first, while `CAP_SETGID` is effective, and the uid last, because after
/// it the gid is no longer settable. The groups call sets the run-as
/// identity's supplementary groups wherever the build froze a list. It froze
/// none where the gid map is the caller's own gid alone, the single-identity
/// map's gid map: the kernel and shadow's `newgidmap` both deny `setgroups`
/// when they write that map, and the build rejects a run-as identity that
/// names groups. The command then keeps the process's inherited
/// supplementary group list. That list grants nothing beyond what the caller
/// has on the host: the namespace's single-entry gid map presents every other
/// gid as the overflow gid, which is what bounds group membership there, not a
/// clearing call here.
///
/// All three calls are the thread-scoped raw syscalls: this process is
/// single-threaded, so no cross-thread broadcast is needed and none of
/// libc's setxid machinery is involved.
///
/// # No-new-privileges
///
/// Set here rather than only in the hardening layer, because it is what makes
/// the switch a boundary at all. Dropping to a non-zero uid clears the
/// command's capabilities, but on its own it leaves the privilege-raising path
/// through `execve` open. The provisioners apply a tree's permission bits
/// verbatim, so a Debian or Alpine tree ships set-user-ID binaries owned by
/// in-namespace uid 0 and file capabilities to match. The root carries `nosuid`
/// (see `nosuid_root`), but a caller's bind or raw mount keeps its source's
/// flags, and below Linux 5.12 so does every mount the rootfs bind carried
/// along. Without the flag, the non-root command executes such a binary on one
/// of them and is root inside again.
///
/// It costs one `prctl`, needs no privilege, and is inherited across `execve`
/// and by every descendant. The hardening layer sets it too, before Landlock
/// and the seccomp install, which both require it; setting it twice is
/// idempotent, and doing it here is what covers a build without that feature
/// and a launch that asks for a non-root identity and nothing else.
///
/// A presented identity sets it too, and has no switch to make: the nested map
/// already gave the command that identity. There is no uid 0 inside for it to
/// return to, and the flag keeps a file capability from granting it anything
/// across `execve` either.
///
/// `LaunchPlan::sets_no_new_privileges` states every place a launch sets it.
fn switch_identity(context: &Context<'_>) -> Result<(), Failure> {
    if context.plan.run_as.is_none() && context.plan.present_as.is_none() {
        return Ok(());
    }
    rustix::thread::set_no_new_privs(true).map_err(|errno| (SetupStep::SetNoNewPrivs, errno, 0))?;
    let Some(run_as) = &context.plan.run_as else {
        return Ok(());
    };
    if let Some(groups) = &run_as.groups {
        rustix::thread::set_thread_groups(groups)
            .map_err(|errno| (SetupStep::SetGroups, errno, 0))?;
    }
    rustix::thread::set_thread_res_gid(Some(run_as.gid), Some(run_as.gid), Some(run_as.gid))
        .map_err(|errno| (SetupStep::SetGid, errno, 0))?;
    rustix::thread::set_thread_res_uid(Some(run_as.uid), Some(run_as.uid), Some(run_as.uid))
        .map_err(|errno| (SetupStep::SetUid, errno, 0))?;
    Ok(())
}

/// Blocks at the launch gate until the caller releases the command.
///
/// The caller sends one byte to proceed, or drops its end to abandon
/// the launch. A byte is the go signal; end-of-file means the caller left
/// without proceeding, which is reported as a gate failure so the command
/// never runs unreleased.
pub(super) fn await_proceed(fd: BorrowedFd<'_>) -> Result<(), Failure> {
    let mut byte = [0u8; 1];
    match frame::retry_on_intr!(rustix::io::read(fd, &mut byte)) {
        Ok(0) => Err((SetupStep::AwaitNetworkStack, Errno::CANCELED, 0)),
        Ok(_) => Ok(()),
        Err(errno) => Err((SetupStep::AwaitNetworkStack, errno, 0)),
    }
}
