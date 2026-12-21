//! The builder's hardening layer: Landlock grants and scopes, the seccomp
//! policy, and the capability posture.

use std::path::Path;

use super::CageBuilder;

/// Builder methods for the opt-in hardening layer: Landlock filesystem and
/// network rules and scopes, seccomp syscall filters, and capability drops. See
/// [`crate::FsAccess`], [`crate::NetAccess`], [`crate::LandlockScope`],
/// [`crate::SeccompPolicy`], and [`crate::Capability`].
impl CageBuilder {
    /// Grants `access` beneath `path` under a Landlock ruleset.
    ///
    /// Configuring a grant of reading, writing or executing enrolls the
    /// sandbox's filesystem in Landlock: the command may then read, write, and
    /// execute files, and list, create, remove, and rename entries, only where
    /// a filesystem grant allows it. Each kind of grant restricts its own kind,
    /// so TCP binds and connects stay as open as before unless a
    /// [`landlock_net`](Self::landlock_net) grant governs them. `path` is a
    /// sandbox path (absolute, resolved after the pivot), so grants describe
    /// the mounted view — the rootfs, the binds, and the `/proc`, `/dev`, and
    /// `/tmp` mounts alike. A grant may name a single file or device node as
    /// well as a directory; there it allows only the rights that act on a file,
    /// since there are no entries to list, create, or remove.
    ///
    /// Landlock does not govern a file's metadata. `chmod`, `chown`, extended
    /// attributes, timestamps, `stat`, and `chdir` reach any path the command
    /// can name, so a read-only grant over a writable bind still lets the
    /// command change the modes and owners beneath it. Truncation is governed
    /// from Landlock ABI 3 and device `ioctl` from ABI 5; an older kernel
    /// leaves them unrestricted.
    ///
    /// The path names its target itself, without a symbolic link at any
    /// component, the last included. A link in a root that is not fully trusted
    /// could point anywhere in the sandbox, and a grant resolved through it
    /// would cover wherever it pointed. A path that crosses one fails the
    /// launch with `ELOOP`, reported against the grant. On a root whose `/lib`
    /// is a link to `usr/lib`, grant `/usr/lib`, or `/usr` for both.
    ///
    /// The ruleset is enforced on a kernel that offers Landlock, best-effort
    /// down to the kernel's supported ABI; a kernel without the Landlock LSM
    /// is a setup error, so a requested restriction never silently fails to
    /// apply.
    ///
    /// An empty `access` is refused at build with
    /// [`ConfigError::LandlockGrantEmpty`](crate::ConfigError::LandlockGrantEmpty):
    /// it reads as "grant nothing here" and would behave as "deny the whole
    /// filesystem", the command's own binary included.
    pub fn landlock_fs(
        mut self,
        access: crate::hardening::FsAccess,
        path: impl AsRef<Path>,
    ) -> Self {
        self.hardening.grant_fs(access, path.as_ref());
        self
    }

    /// Grants network `access` on the TCP `port` under a Landlock ruleset.
    ///
    /// Configuring a network grant enrolls the sandbox's TCP sockets in
    /// Landlock, and governs both TCP bind and connect: the
    /// command may bind a TCP socket only to ports granted [`NetAccess::BIND`]
    /// and connect one only to ports granted [`NetAccess::CONNECT`], and every
    /// other TCP bind and connect is denied. Each kind of grant restricts its
    /// own kind, so a network grant leaves the filesystem as open as before
    /// unless a [`landlock_fs`](Self::landlock_fs) grant governs it. A grant of
    /// `port` `0` for
    /// [`NetAccess::BIND`] permits binding to a kernel-assigned ephemeral port.
    ///
    /// Landlock's network rights govern TCP sockets and no other. Two other
    /// kinds of socket reach a TCP service, since each falls back to plain TCP
    /// with a peer that does not speak it: Multipath TCP, and SMC. Wherever a
    /// network grant applies, the command therefore runs under the [network
    /// filter](https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#the-network-filter),
    /// which refuses creating either, as a kernel without them would, and
    /// refuses the two routes that create a socket out of a filter's sight:
    /// `io_uring_setup`, and on x86 `socketcall`. UDP and every other family
    /// stay outside a grant's reach, and so does `AF_UNIX`. A host that
    /// cannot install the filter fails the launch at
    /// [`SetupStep::InstallNetworkFilter`](crate::SetupStep::InstallNetworkFilter).
    ///
    /// Network rights require Landlock ABI 4. On an older kernel that offers
    /// Landlock they are narrowed away best-effort, exactly as an unsupported
    /// filesystem right is;
    /// [`host::landlock_enforces_net`](crate::host::landlock_enforces_net)
    /// reports whether the running kernel enforces them.
    ///
    /// # Where the downgrade is refused, and where it is silent
    ///
    /// Under [`Network::Host`] a network grant is the sandbox's only network
    /// boundary, so a kernel that cannot enforce it is a build error rather than
    /// a downgrade.
    ///
    /// Under [`Network::Isolated`] and [`Network::None`] the network namespace
    /// is the boundary and the grant is additive hardening, so the downgrade is
    /// silent. That includes the case where the grant is the *only* Landlock
    /// request made: with every network right masked away and no filesystem
    /// grant to carry, no ruleset is built at all, and the command runs with the
    /// namespace as its sole network confinement. Check
    /// [`host::landlock_enforces_net`](crate::host::landlock_enforces_net)
    /// before the build where that matters.
    ///
    /// A network stack attached to such a sandbox gives its namespace outbound
    /// TCP, after which the grant is the only bound on the ports the command
    /// reaches. The build cannot see a stack, which attaches at the pending
    /// seam, so the attachment refuses a kernel that cannot enforce the grant:
    /// `NetStack::attach` answers `NetStackError::LandlockNetUnenforceable`.
    ///
    /// An empty `access` is refused at build with
    /// [`ConfigError::LandlockGrantEmpty`](crate::ConfigError::LandlockGrantEmpty):
    /// a network grant denies every TCP bind and connect no grant allows, and
    /// the kernel skips a rule that permits nothing, so it would deny all TCP
    /// rather than nothing.
    ///
    /// [`NetAccess::BIND`]: crate::NetAccess::BIND
    /// [`NetAccess::CONNECT`]: crate::NetAccess::CONNECT
    /// [`Network::Host`]: crate::spec::network::Network::Host
    /// [`Network::Isolated`]: crate::spec::network::Network::Isolated
    /// [`Network::None`]: crate::spec::network::Network::None
    pub fn landlock_net(mut self, access: crate::hardening::NetAccess, port: u16) -> Self {
        self.hardening.grant_net(access, port);
        self
    }

    /// Confines the command's reach to processes outside its Landlock domain,
    /// for each of `scopes`, replacing any scopes set before.
    ///
    /// A scope denies an interaction with a process the sandbox did not start,
    /// and leaves it open between the command and its own descendants:
    /// [`LandlockScope::Signal`] denies sending a signal, and
    /// [`LandlockScope::AbstractUnixSocket`] denies connecting to an abstract
    /// socket. A default sandbox needs neither, because its PID and network
    /// namespaces already hide those processes. They matter under
    /// [`pid_namespace(false)`](Self::pid_namespace), where the command can see
    /// and signal the calling user's other processes, and under
    /// [`Network::Host`], where it can reach the host's abstract sockets. The
    /// default is no scope.
    ///
    /// A scope needs Landlock ABI 6 (Linux 6.12). What an older kernel does with
    /// one depends on whether a namespace also bounds its reach:
    ///
    /// - Where one does, the scope is additive. A kernel that offers Landlock
    ///   below ABI 6 narrows it away best-effort, as an unsupported filesystem
    ///   right. A kernel without the Landlock LSM fails the launch with a setup
    ///   error, as it does a grant.
    /// - Where none does, the scope is the boundary: `Signal` without a PID
    ///   namespace, and `AbstractUnixSocket` under [`Network::Host`]. Either
    ///   kernel refuses the build with
    ///   [`ConfigError::LandlockScopeUnenforceable`](crate::ConfigError::LandlockScopeUnenforceable),
    ///   rather than run the command with that reach open.
    ///
    /// [`host::landlock_enforces_scope`](crate::host::landlock_enforces_scope)
    /// reports whether the running kernel enforces a scope.
    ///
    /// A scope is not a grant: it enrolls no path and no port, so the
    /// filesystem and the network stay as open as the grants leave them.
    ///
    /// [`LandlockScope::Signal`]: crate::LandlockScope::Signal
    /// [`LandlockScope::AbstractUnixSocket`]: crate::LandlockScope::AbstractUnixSocket
    /// [`Network::Host`]: crate::spec::network::Network::Host
    pub fn landlock_scope<I>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = crate::hardening::LandlockScope>,
    {
        self.hardening.set_scope(scopes);
        self
    }

    /// Refuses the command a connection to a pathname unix socket created
    /// outside its Landlock domain, except beneath a path granted
    /// [`FsAccess::RESOLVE_UNIX`](crate::FsAccess::RESOLVE_UNIX) (default:
    /// on under the [host's own root](Self::host_rootfs), off otherwise).
    ///
    /// A read-only mount does not stop a `connect`, and a hidden path covers
    /// only the places it names, so a socket anywhere else in the command's
    /// view accepts its connection: inside a bound working tree, or an agent's
    /// socket at an unexpected path. This is Landlock's
    /// `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` right, which governs `connect`, and
    /// `sendmsg` with an explicit address, to such a socket, and answers
    /// `EACCES`. A socket the command or a process it started created stays
    /// reachable, as an abstract socket does under
    /// [`LandlockScope::AbstractUnixSocket`](crate::LandlockScope::AbstractUnixSocket).
    ///
    /// ```no_run
    /// use ferroday_cage::{Cage, FsAccess};
    ///
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .bind("/run/egress", "/run/egress")
    ///     .landlock_resolve_unix(true)
    ///     .landlock_fs(FsAccess::RESOLVE_UNIX, "/run/egress")
    ///     .command("/usr/bin/agent")
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// It enrolls no other right, so a grant of `RESOLVE_UNIX` alone opens one
    /// socket directory without closing the rest of the filesystem. A grant of
    /// it where the restriction is off allows nothing, and is refused at build
    /// with [`ConfigError::ResolveUnixUnhandled`](crate::ConfigError::ResolveUnixUnhandled).
    ///
    /// A rename or a link from one directory into another stays allowed as
    /// well. The kernel refuses both under a domain that governs any
    /// filesystem right unless a rule grants them, so where this restriction
    /// is the only filesystem right in force, the domain grants them on the
    /// root. One case is still refused, with `EXDEV`: moving or linking an
    /// entry beneath a grant of `RESOLVE_UNIX` from outside it, which is what
    /// keeps a socket outside a grant from being carried under one.
    ///
    /// The right needs Landlock ABI 9. A restriction asked for here is refused
    /// at build on an older kernel, or one without the Landlock LSM, with
    /// [`ConfigError::LandlockResolveUnixUnenforceable`](crate::ConfigError::LandlockResolveUnixUnenforceable),
    /// since it is the only bound on the sockets a mount does not hide.
    /// [`host::landlock_enforces_fs`](crate::host::landlock_enforces_fs) with
    /// [`FsAccess::RESOLVE_UNIX`](crate::FsAccess::RESOLVE_UNIX) reports whether
    /// the running kernel enforces it. The host root's default is dropped on
    /// such a kernel instead, and
    /// [`resolved_inputs`](crate::spec::Cage::resolved_inputs) reports whether
    /// it applies.
    pub fn landlock_resolve_unix(mut self, restrict: bool) -> Self {
        self.hardening.set_resolve_unix(restrict);
        self
    }

    /// Applies a seccomp syscall filter to the command.
    ///
    /// See [`SeccompPolicy`](crate::SeccompPolicy) for rule sets, the
    /// [curated roster](crate::SeccompRules::curated) among them, and the
    /// pre-compiled escape hatch. The filter binds the command and its
    /// descendants.
    pub fn seccomp(mut self, policy: crate::hardening::SeccompPolicy) -> Self {
        self.hardening.set_seccomp(policy);
        self
    }

    /// Reports each call the [seccomp](Self::seccomp) filter refuses the
    /// command. Off by default.
    ///
    /// The filter holds each call its policy answers with an errno, and a
    /// thread of the caller's answers it with that errno and reports it, so
    /// the command sees what it would without the reports.
    /// [`Running::take_seccomp_reports`](crate::Running::take_seccomp_reports)
    /// hands the reports over, each a
    /// [`SeccompReport`](crate::SeccompReport). A call answered `ENOSYS` is
    /// answered at once and not reported: the answer tells the command the
    /// call does not exist, so that it falls back.
    ///
    /// What the reports cost and change:
    ///
    /// - **Time.** A refused call takes about 4 µs rather than 1. The thread
    ///   answers a burst of a thousand at once and then a thousand a second,
    ///   so a command spinning on a refused call slows itself rather than
    ///   costing the caller a processor.
    /// - **The policy must allow `sendmsg`.** The command's stage hands the
    ///   filter's listener to the caller with one, under the filter it has
    ///   just installed. A policy that refuses it, or decides it by the
    ///   message's address, is refused at build with
    ///   [`ConfigError::SeccompReportsUndelivered`](crate::ConfigError::SeccompReportsUndelivered).
    ///   The curated roster allows it, and an allowlist names it.
    /// - **A caller that exits.** Its thread ends with it, and every call the
    ///   filter refuses after that fails with `ENOSYS` instead of the
    ///   policy's errno: still refused.
    /// - **The launch's own filters.** A call the sandbox's network filter
    ///   also refuses gets that filter's errno and no report, since the kernel
    ///   ranks an errno above a held call: under the curated roster,
    ///   `io_uring_setup` fails with `ENOSYS` rather than `EPERM`.
    /// - **One listener a process.** A launch whose caller already runs under
    ///   a filter with a listener, as a runtime that intercepts syscalls
    ///   installs, fails with
    ///   [`Error::SeccompListenerHeld`](crate::Error::SeccompListenerHeld).
    ///
    /// A pre-compiled [`Program`](crate::SeccompPolicy::Program) is reported
    /// as rules are, except one that returns a computed value, which is
    /// refused with
    /// [`ConfigError::SeccompReportsUnrewritable`](crate::ConfigError::SeccompReportsUnrewritable).
    /// Reports without a policy are refused with
    /// [`ConfigError::SeccompReportsUnfiltered`](crate::ConfigError::SeccompReportsUnfiltered).
    pub fn seccomp_reports(mut self, report: bool) -> Self {
        self.hardening.set_seccomp_reports(report);
        self
    }

    /// Drops every capability from the command.
    ///
    /// The command runs mapped to root inside the user namespace but holds no
    /// capabilities, so operations gated on one are refused. The bounding and
    /// ambient sets are cleared too, so no capability can be regained across
    /// `execve`.
    ///
    /// A command that creates a user namespace of its own still holds every
    /// capability inside it, as any process does, over what that namespace
    /// owns: the namespaces it creates beside it, and none of the sandbox's.
    /// The [curated seccomp roster](crate::SeccompRules::curated) refuses
    /// creating one, which closes that too.
    pub fn drop_all_capabilities(mut self) -> Self {
        self.hardening.drop_all_capabilities();
        self
    }

    /// Drops every capability except those named.
    ///
    /// Like [`drop_all_capabilities`](Self::drop_all_capabilities), but the
    /// listed capabilities are retained in the permitted, effective,
    /// inheritable, bounding, and ambient sets.
    pub fn keep_capabilities<I>(mut self, caps: I) -> Self
    where
        I: IntoIterator<Item = crate::hardening::Capability>,
    {
        self.hardening.keep_capabilities(caps);
        self
    }

    /// The Landlock filesystem grants, in the order they were configured: each
    /// access set with the sandbox path it is granted beneath.
    pub fn get_landlock_fs(&self) -> impl Iterator<Item = (crate::hardening::FsAccess, &Path)> {
        self.hardening.fs_grants()
    }

    /// The Landlock network grants, in the order they were configured: each
    /// access set with the TCP port it governs.
    pub fn get_landlock_net(&self) -> impl Iterator<Item = (crate::hardening::NetAccess, u16)> {
        self.hardening.net_grants()
    }

    /// The Landlock scopes requested, in the order
    /// [`LandlockScope::ALL`](crate::LandlockScope::ALL) lists them; none by
    /// default.
    pub fn get_landlock_scope(&self) -> impl Iterator<Item = crate::hardening::LandlockScope> {
        self.hardening.scopes()
    }

    /// Whether the command is held to the unix-socket restriction: the
    /// [`landlock_resolve_unix`](Self::landlock_resolve_unix) setting, or the
    /// root's default where it is unset. What a kernel too old for the
    /// default does with it is
    /// [`resolved_inputs`](crate::spec::Cage::resolved_inputs)'s to report.
    pub fn get_landlock_resolve_unix(&self) -> bool {
        self.hardening.resolve_unix().unwrap_or(self.host_rootfs)
    }

    /// The seccomp policy applied to the command, or `None` for no filter.
    ///
    /// What a caller reads to extend a policy a profile set rather than replace
    /// it: [`SeccompRules`](crate::SeccompRules) is a value, so the rules come
    /// back out, take another entry, and go back in through
    /// [`seccomp`](Self::seccomp).
    pub fn get_seccomp(&self) -> Option<&crate::hardening::SeccompPolicy> {
        self.hardening.seccomp()
    }

    /// Whether the seccomp policy's refusals are reported to the caller; see
    /// [`seccomp_reports`](Self::seccomp_reports). Off by default.
    pub fn get_seccomp_reports(&self) -> bool {
        self.hardening.seccomp_reports()
    }

    /// The capabilities the command keeps, or `None` where the capability sets
    /// are left as the identity switch leaves them, which is the default.
    ///
    /// The reading of both capability setters: an empty list is
    /// [`drop_all_capabilities`](Self::drop_all_capabilities), and a list of
    /// names is [`keep_capabilities`](Self::keep_capabilities).
    pub fn get_keep_capabilities(&self) -> Option<&[crate::hardening::Capability]> {
        self.hardening.kept_capabilities()
    }
}
