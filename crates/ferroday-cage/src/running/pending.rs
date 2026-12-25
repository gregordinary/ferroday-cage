//! A sandbox built and held before its command runs, for what must stand in
//! its namespaces first.

use std::fmt;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

use rustix::io::Errno;

use super::join::Sandbox;
use super::{
    Readiness, Running, check_capture_composes, check_terminal_composes, progress_to, start,
};
use crate::Network;
use crate::cgroup::Cgroup;
use crate::error::{Error, ListenRefusal};
use crate::mechanism::netns::{self, ListenFailure, Namespaces};
use crate::mechanism::{self, LaunchPlan, launch_channel_error};
use crate::observer::Observer;
use crate::placeholder::PlaceholderGuard;
use crate::terminal::{Pty, Terminal};

/// A launched sandbox held before its command runs — the userspace-network
/// seam.
///
/// Returned by [`Cage::spawn_pending`] and [`Cage::spawn_pending_with`]. The
/// sandbox's namespaces and mounts are in place and its supervisor is
/// published, but the command is held at a gate before its own confinement and
/// its `execve`. [`netns_pid`](Self::netns_pid) is a
/// host pid of a process in the sandbox's network namespace, the target a
/// userspace network stack (`pasta`, `slirp4netns`) joins through
/// `/proc/<pid>/ns/net`; the process is alive until the handle is consumed or
/// dropped. Once the stack is attached and ready,
/// [`proceed`](Self::proceed) releases the command and returns the running
/// handle.
///
/// Dropping a `Pending` without proceeding tears the launch down: the
/// supervisor is killed and the launch stage reaped, so no sandbox is left
/// running. The drop returns once the supervisor has exited.
///
/// ```no_run
/// # fn main() -> ferroday_cage::Result<()> {
/// # let cage = ferroday_cage::Cage::builder().rootfs("/r").command("/bin/x").build()?;
/// let pending = cage.spawn_pending()?;
/// let pid = pending.netns_pid();
/// // ... attach a userspace network stack to /proc/<pid>/ns/net and wait
/// //     for it to report ready ...
/// let mut running = pending.proceed()?;
/// let status = running.wait()?;
/// # let _ = (pid, status);
/// # Ok(())
/// # }
/// ```
///
/// [`Cage::spawn_pending`]: crate::Cage::spawn_pending
/// [`Cage::spawn_pending_with`]: crate::Cage::spawn_pending_with
pub struct Pending<'obs> {
    /// The mechanism-level pending launch; `None` only after it is consumed
    /// by [`proceed`](Self::proceed).
    inner: Option<mechanism::PendingLaunch>,
    /// The observer bound at spawn, carried into the [`Running`] handle.
    observer: Option<&'obs mut dyn Observer>,
    /// The mount targets the launch created in the root, handed to the
    /// [`Running`] this becomes, or removed here once a launch that never
    /// proceeds is gone.
    placeholders: PlaceholderGuard,
    /// The sandbox's cgroup, handed to the [`Running`] this becomes.
    cgroup: Option<Cgroup>,
    /// What a further command joins the sandbox through, handed to the
    /// [`Running`] this becomes.
    sandbox: Option<Sandbox>,
}

impl<'obs> Pending<'obs> {
    /// Launches the plan in the gated shape and wraps it.
    pub(crate) fn launch(
        plan: &Arc<LaunchPlan>,
        mut observer: Option<&'obs mut dyn Observer>,
    ) -> Result<Pending<'obs>, Error> {
        let observe = observer.is_some();
        if observe {
            check_capture_composes(plan)?;
        }
        let started = start(
            plan,
            |procs, created| {
                mechanism::spawn_pending(
                    plan,
                    observe,
                    None,
                    procs,
                    &mut progress_to(&mut observer),
                    created,
                )
            },
            mechanism::PendingLaunch::supervisor,
        )?;
        debug_assert!(
            started.primary.is_none(),
            "a launch with no terminal returns none"
        );
        Ok(Pending {
            inner: Some(started.launched),
            observer,
            placeholders: started.placeholders,
            cgroup: started.cgroup,
            sandbox: Sandbox::of(plan),
        })
    }

    /// Launches the plan gated and on a pseudoterminal of its own.
    ///
    /// The primary comes back beside the handle rather than out of
    /// [`proceed`](Self::proceed): the pseudoterminal is allocated before the
    /// fork, the gate sits after the controlling terminal is established, and
    /// nothing writes to the terminal while the launch is held, so the caller
    /// attaches its network stack and proceeds with the primary already in hand.
    pub(crate) fn launch_terminal(
        plan: &Arc<LaunchPlan>,
        terminal: &Terminal,
    ) -> Result<(Pending<'static>, Pty), Error> {
        check_terminal_composes(plan)?;
        let started = start(
            plan,
            |procs, created| {
                mechanism::spawn_pending(plan, false, Some(terminal), procs, &mut |_| {}, created)
            },
            mechanism::PendingLaunch::supervisor,
        )?;
        let primary = started
            .primary
            .ok_or_else(|| launch_channel_error(Errno::PROTO))?;
        Ok((
            Pending {
                inner: Some(started.launched),
                observer: None,
                placeholders: started.placeholders,
                cgroup: started.cgroup,
                sandbox: Sandbox::of(plan),
            },
            Pty::new(primary),
        ))
    }

    /// A host pid of a process in the sandbox's network namespace.
    ///
    /// The target for `/proc/<pid>/ns/net`: a userspace network stack joins
    /// that namespace to give the sandbox connectivity. Under
    /// [`Network::Isolated`] (the default) or [`Network::None`] it names the
    /// sandbox's private network namespace; under [`Network::Host`] there is no
    /// private namespace and this is the host's, where attaching a stack is not
    /// meaningful.
    ///
    /// The process is one the launch holds at its gate until this handle is
    /// consumed by [`proceed`](Self::proceed) or dropped, and a kill from
    /// outside the library can end it sooner. A pid can then name another
    /// process, so a caller opens `/proc/<pid>/ns/net` once and keeps that
    /// descriptor, rather than resolving the path again later.
    pub fn netns_pid(&self) -> u32 {
        self.inner
            .as_ref()
            .expect("a Pending holds its launch until proceed consumes it")
            .netns_pid()
    }

    /// Makes a TCP listener at `address` on the sandbox's loopback, for the
    /// caller to accept the connections the command makes there.
    ///
    /// The command connects to `address` as to any server on its own loopback,
    /// and each connection arrives at the returned listener, in the caller's
    /// process. Nothing of the caller's runs inside the sandbox, and the
    /// command is the sandbox's only program: a
    /// [`terminate`](Running::terminate) reaches it rather than a relay
    /// standing in front of it. Made before [`proceed`](Self::proceed), the
    /// listener is in place before the command's first connection.
    ///
    /// ```no_run
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// # let cage = ferroday_cage::Cage::builder().rootfs("/r").command("/bin/x").build()?;
    /// use std::io::Read;
    ///
    /// let pending = cage.spawn_pending()?;
    /// let listener = pending.listen("127.0.0.1:4100".parse()?)?;
    /// let mut running = pending.proceed()?;
    /// let (mut connection, _) = listener.accept()?;
    /// let mut request = Vec::new();
    /// connection.read_to_end(&mut request)?;
    /// let status = running.wait()?;
    /// drop(listener);
    /// # let _ = status;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// `address` is a loopback address, in `127.0.0.0/8` or `::1`, and any
    /// port, a privileged one included: a helper process makes the listener
    /// inside the sandbox's user namespace, where it holds
    /// `CAP_NET_BIND_SERVICE`. Port 0 has the kernel choose one, which
    /// [`local_addr`](TcpListener::local_addr) reports. The sandbox has a
    /// loopback of its own only under [`Network::Isolated`], the default, so a
    /// sandbox under [`Network::None`] or [`Network::Host`] is refused with
    /// [`Error::ListenRefused`], as is an address that is not a loopback one. A
    /// failure to make the listener is [`Error::Listen`], whose `EADDRINUSE`
    /// means an earlier listener already holds the address.
    ///
    /// # Lifetime
    ///
    /// A socket keeps its network namespace alive, so the listener keeps the
    /// sandbox's namespace in being until the caller closes it, whatever has
    /// become of the sandbox. Once the sandbox has exited no connection can
    /// arrive, and a blocking `accept` waits forever. The caller drops the
    /// listener once its wait returns.
    ///
    /// A thread blocked in `accept` is not released by another thread dropping
    /// the listener, and the caller cannot connect to it to wake it, since the
    /// address is the sandbox's. Two shapes stop such a thread:
    ///
    /// - **Accepting only when a poll reports a connection.** The listener is
    ///   made non-blocking, with
    ///   [`set_nonblocking`](TcpListener::set_nonblocking), and polled beside a
    ///   descriptor the caller makes readable to stop, such as a pipe, or this
    ///   handle's own readiness descriptor, which [`Running`] implements
    ///   [`AsFd`] for.
    /// - **Shutting the socket down for reading.** `shutdown(2)` with
    ///   `SHUT_RD` on the listener's descriptor makes a blocked `accept` fail
    ///   with `EINVAL`. The standard library's `TcpListener` has no method for
    ///   it; rustix spells it `rustix::net::shutdown(&listener,
    ///   rustix::net::Shutdown::Read)`.
    ///
    /// # What serving costs
    ///
    /// A connection the command opens is served in the caller's process. What
    /// serving it holds, a thread, a buffer, and the time it takes, counts
    /// against the caller and against none of the sandbox's limits, its cgroup
    /// and its resource limits included. A service the command can reach
    /// bounds those itself: how many connections it serves at once, how much
    /// it reads of each, and how long each may take in all.
    ///
    /// # Landlock
    ///
    /// A Landlock network grant governs `connect` to every TCP port, loopback
    /// included. A sandbox carrying one, from the hardening layer's
    /// `CageBuilder::landlock_net`, grants `NetAccess::CONNECT` on the
    /// listener's port, or the command's connection is refused.
    ///
    /// [`AsFd`]: std::os::fd::AsFd
    pub fn listen(&self, address: SocketAddr) -> Result<TcpListener, Error> {
        let refused = |reason| Error::ListenRefused { address, reason };
        if !address.ip().is_loopback() {
            return Err(refused(ListenRefusal::NotLoopback));
        }
        match self.network() {
            Network::Isolated => {}
            Network::None => return Err(refused(ListenRefusal::LoopbackDown)),
            Network::Host => return Err(refused(ListenRefusal::SharedNamespace)),
        }
        let failed = |op, source| Error::Listen {
            address,
            op,
            source,
        };
        let namespaces = self
            .namespaces()
            .map_err(|(which, errno)| failed(which, Some(errno.into())))?;
        let listener = netns::listen(&namespaces, address).map_err(|failure| match failure {
            ListenFailure::Spawn(errno) => {
                failed("starting the listener's helper", Some(errno.into()))
            }
            ListenFailure::Step(step, errno) => failed(step.describe(), Some(errno.into())),
            ListenFailure::Lost => failed("receiving the listener from its helper", None),
        })?;
        Ok(TcpListener::from(listener))
    }

    /// The network the sandbox was built with.
    pub(crate) fn network(&self) -> Network {
        self.inner
            .as_ref()
            .expect("a Pending holds its launch until proceed consumes it")
            .network()
    }

    /// Opens the sandbox's user and network namespaces, for a helper to join.
    ///
    /// The pid they are opened through is held to the supervisor's pidfd, as
    /// [`Namespaces::of`] states, since holding the launch does not keep a pid
    /// from being taken by another process once the supervisor is gone.
    pub(crate) fn namespaces(&self) -> Result<Namespaces, (&'static str, Errno)> {
        let inner = self
            .inner
            .as_ref()
            .expect("a Pending holds its launch until proceed consumes it");
        Namespaces::of(inner.netns_pid(), inner.supervisor())
    }

    /// A pidfd of the init of the sandbox's PID namespace, whose exit means that
    /// no process of the sandbox is left. `None` where the sandbox has no PID
    /// namespace of its own, or where no descriptor is left to hold one.
    #[cfg(feature = "netstack")]
    pub(crate) fn init(&self) -> Option<std::os::fd::OwnedFd> {
        self.inner
            .as_ref()
            .expect("a Pending holds its launch until proceed consumes it")
            .init()?
            .try_clone_to_owned()
            .ok()
    }

    /// The handled mask of the sandbox's Landlock network grants, zero where
    /// it has none: what a network stack attaching here checks the kernel can
    /// enforce.
    #[cfg(all(feature = "hardening", feature = "netstack"))]
    pub(crate) fn landlock_net_handled(&self) -> u64 {
        self.inner
            .as_ref()
            .expect("a Pending holds its launch until proceed consumes it")
            .landlock_net_handled()
    }

    /// Releases the gated command and returns a handle to it.
    ///
    /// Blocks until the command is executing, so a setup failure past the gate
    /// — the identity switch, the hardening, the exec — is reported here as
    /// the same typed [`Error`] a direct [`spawn`](crate::Cage::spawn) would
    /// return. A failure before the gate was the pending launch's own. The
    /// command runs with the standard streams the pending launch was
    /// configured for; the returned [`Running`] waits for, signals, or kills
    /// it.
    ///
    /// A sandbox that ended while it was held, killed from outside the library
    /// or by the kernel's out-of-memory killer, is
    /// [`Error::SupervisorLost`].
    pub fn proceed(mut self) -> Result<Running<'obs>, Error> {
        // Before the gate opens: a failure here drops the pending launch,
        // which tears it down.
        let ready = Readiness::new()?;
        let inner = self
            .inner
            .take()
            .expect("a Pending holds its launch until proceed consumes it");
        let mut observer = self.observer.take();
        let launched = inner.proceed(&mut progress_to(&mut observer))?;
        Running::from_launched(
            launched,
            observer,
            std::mem::take(&mut self.placeholders),
            ready,
            self.cgroup.take().map(Arc::new),
            self.sandbox.take(),
        )
    }
}

impl fmt::Debug for Pending<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field(
                "netns_pid",
                &self.inner.as_ref().map(|inner| inner.netns_pid()),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        // A pending launch dropped without proceeding must not leak the
        // sandbox; tear it down.
        if let Some(inner) = self.inner.take() {
            inner.abandon();
        }
        // The guard field removes the placeholders as this drops.
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// Set in the rerun of the test below, which takes `SIGPIPE` at its default
    /// action, as a caller may.
    const SIGPIPE_DEFAULT: &str = "FERRODAY_CAGE_TEST_PENDING_SIGPIPE_DEFAULT";

    #[test]
    fn releasing_a_sandbox_that_has_gone_is_an_error_and_no_signal() {
        // Rust ignores `SIGPIPE`, and a caller of the library need not, so the
        // release runs in a process of its own at the signal's default action,
        // where a write to a sandbox that has gone could end it.
        if std::env::var_os(SIGPIPE_DEFAULT).is_some() {
            mechanism::sys::set_disposition(
                rustix::process::Signal::PIPE,
                mechanism::sys::Disposition::Default,
            )
            .expect("SIGPIPE takes its default action");
            for pid_namespace in [true, false] {
                let pending = crate::Cage::builder()
                    .host_rootfs()
                    .pid_namespace(pid_namespace)
                    .command("/bin/true")
                    .build()
                    .expect("a valid configuration")
                    .spawn_pending()
                    .expect("the launch is held");
                let inner = pending.inner.as_ref().expect("the launch is in hand");
                // Every process that holds the gate, as a kill from outside
                // ends them: the supervisor, and without a PID namespace the
                // stage beside it.
                inner.kill_outright();
                assert!(
                    matches!(pending.proceed(), Err(Error::SupervisorLost)),
                    "pid_namespace = {pid_namespace}"
                );
            }
            return;
        }
        if !ferroday_cage_testkit::require::userns() {
            return;
        }
        let output = ferroday_cage_testkit::process::run_bounded(
            ferroday_cage_testkit::process::rerun(&ferroday_cage_testkit::test_name!(
                releasing_a_sandbox_that_has_gone_is_an_error_and_no_signal
            ))
            .env(SIGPIPE_DEFAULT, "1"),
            Duration::from_secs(60),
        );
        assert!(
            output.status.success(),
            "the rerun failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}
