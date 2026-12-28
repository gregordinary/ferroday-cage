//! The builder's methods: what a sandbox is configured with, and what a
//! configuration holds.

use std::ffi::{OsStr, OsString};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::CageBuilder;
use super::lowering::claims_resolv_conf;
use super::mount::{
    Bind, Hide, HideMatching, Mount, Overlay, OverlayMount, RawMount, ReadOnly, Symlink,
};
use super::network::Network;
use super::stdio::Stdio;
use crate::cgroup::CgroupLimit;
use crate::idmap::{IdMapper, Identity, IdentityMap, PresentedIdentity};
use crate::limits::{Limit, Resource};

/// The configuration's setters and getters.
impl CageBuilder {
    /// Sets the directory that becomes the sandbox's root filesystem.
    ///
    /// The path is resolved and opened by [`build`](Self::build); it must
    /// exist, be a directory, and not be the host root. Setting a plain rootfs
    /// supersedes an [`overlay_rootfs`](Self::overlay_rootfs), an
    /// [`empty_rootfs`](Self::empty_rootfs), or a
    /// [`host_rootfs`](Self::host_rootfs) call, and each of those supersedes
    /// it; the last call wins. A consumer overriding an untrusted profile's
    /// rootfs therefore clears any other root it configured along with it.
    ///
    /// The rootfs must live under a directory the calling user controls, not a
    /// world-writable one. The launch resolves the path a second time inside the
    /// new mount namespace — a descriptor opened beforehand cannot anchor a
    /// mount there — so a local user who can replace a component of the path
    /// between the two resolutions could redirect the new root. This is the same
    /// requirement [`provision::ensure`](crate::provision::ensure) states for
    /// its destination.
    pub fn rootfs(mut self, path: impl AsRef<Path>) -> Self {
        self.clear_root();
        self.rootfs = Some(path.as_ref().to_path_buf());
        self
    }

    /// Roots the sandbox on an empty filesystem of its own, which the mount
    /// profile populates.
    ///
    /// The root is a tmpfs the sandbox mounts inside its own mount namespace,
    /// so no directory on the host is needed for it and nothing is written
    /// there. It holds only what the launch makes in it: the managed `/proc`,
    /// `/dev` and `/tmp`, the targets of the caller's mounts, and the caller's
    /// [`symlink`](Self::symlink)s. Once those are in place the root itself is
    /// made read-only, so the command writes only where a mount lets it: a
    /// writable bind, the managed `/tmp`, or a tmpfs added with
    /// [`raw_mount`](Self::raw_mount).
    ///
    /// A command typically runs from the host's own userland, bound in
    /// read-only, with the links a merged `/usr` layout expects:
    ///
    /// ```no_run
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = ferroday_cage::Cage::builder()
    ///     .empty_rootfs()
    ///     .bind_ro("/usr", "/usr")
    ///     .symlink("usr/bin", "/bin")
    ///     .symlink("usr/lib", "/lib")
    ///     .symlink("usr/lib64", "/lib64")
    ///     .bind("/srv/work", "/work")
    ///     .command("/bin/sh")
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Setting an empty root supersedes a plain [`rootfs`](Self::rootfs), an
    /// [`overlay`](Self::overlay), or a [`host_rootfs`](Self::host_rootfs),
    /// and each of those supersedes it; the last call wins.
    pub fn empty_rootfs(mut self) -> Self {
        self.clear_root();
        self.empty_rootfs = true;
        self
    }

    /// Roots the sandbox on the host's own filesystem, read-only throughout.
    ///
    /// The command sees the host's tree as the host does, every mount in it
    /// included, and can write nowhere in it: the launch clones the host's
    /// mount tree inside the sandbox's own mount namespace and makes every
    /// mount of the clone read-only, `nosuid` and `nodev`. The managed
    /// `/proc`, `/dev` and `/tmp` are mounted over the host's, and the caller's
    /// mounts go on top: a working tree bound writable is where the command
    /// writes. A device node of the host's opens only where a bind names it,
    /// as the managed `/dev`'s binds do, so with
    /// [`managed_mounts(false)`](Self::managed_mounts) the host's `/dev` is in
    /// view and none of its devices opens until a bind of the caller's names
    /// one.
    ///
    /// The host's tree holds the user's credentials and live sockets, and a
    /// read-only mount does not stop a `connect`. So this root
    /// [hides](Self::hide) `/home`, `/root`, `/run`, `/var/run`, and
    /// `/var/tmp` by default, and a working tree beneath one of them is bound
    /// back in. The host's own `/proc`, `/dev` or `/tmp` is hidden too where
    /// [`mount_proc`](Self::mount_proc), [`mount_dev`](Self::mount_dev) or
    /// [`mount_tmp`](Self::mount_tmp) turns the sandbox's own off. Each default
    /// hide is listed in
    /// [`resolved_inputs`](crate::spec::Cage::resolved_inputs),
    /// [`reveal`](Self::reveal) takes one back, and
    /// [`managed_mounts(false)`](Self::managed_mounts) takes them all with the
    /// rest of the managed profile. `/sys` is the host's, read-only.
    ///
    /// ```no_run
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = ferroday_cage::Cage::builder()
    ///     .host_rootfs()
    ///     .bind("/home/user/project", "/home/user/project")
    ///     .read_only("/home/user/project/.git")
    ///     .current_dir("/home/user/project")
    ///     .command("/usr/bin/make")
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Nothing is created on the host. A mount target must already exist,
    /// unless it lies inside a filesystem the sandbox mounts itself, such as a
    /// hidden directory or the managed `/tmp`. [`build`](Self::build) refuses
    /// one missing from the host with [`ConfigError::MountTargetMissing`],
    /// and a target that disappears before the launch fails it at
    /// [`SetupStep::OpenMountTarget`](crate::SetupStep::OpenMountTarget). A
    /// symbolic link of the caller's must likewise be made inside such a
    /// filesystem, and `build` refuses one outside with
    /// [`ConfigError::SymlinkInHostRoot`] unless the host's tree already holds
    /// that link. With [`Network::Host`] the host's own `/etc/resolv.conf` is
    /// the sandbox's, so no `resolv.conf` is bound; one that links into
    /// `/run` reads through the hidden `/run`, and is reached by binding the
    /// file it links to at its own path.
    ///
    /// With the `hardening` feature the command also runs under Landlock's
    /// unix-socket restriction by default, which refuses a connection to a
    /// socket the hides left in view; see `landlock_resolve_unix`.
    ///
    /// The clone and its read-only marking need `mount_setattr`, Linux 5.12;
    /// an older kernel fails the launch at
    /// [`SetupStep::MountHostRoot`](crate::SetupStep::MountHostRoot) rather
    /// than leave a mount of the host writable.
    ///
    /// Setting the host's root supersedes a plain [`rootfs`](Self::rootfs), an
    /// [`overlay`](Self::overlay), or an [`empty_rootfs`](Self::empty_rootfs),
    /// and each of those supersedes it; the last call wins.
    ///
    /// [`ConfigError::MountTargetMissing`]: crate::error::ConfigError::MountTargetMissing
    /// [`ConfigError::SymlinkInHostRoot`]: crate::error::ConfigError::SymlinkInHostRoot
    pub fn host_rootfs(mut self) -> Self {
        self.clear_root();
        self.host_rootfs = true;
        self
    }

    /// Takes back one of the paths [`host_rootfs`](Self::host_rootfs) hides by
    /// default, so the command sees the host's own there, read-only.
    ///
    /// `path` is one of `/home`, `/root`, `/run`, `/var/run`, and `/var/tmp`,
    /// or `/proc`, `/dev` or `/tmp` where the managed profile mounts none of
    /// the sandbox's own there. [`build`](Self::build) refuses any other, and
    /// any at all for another
    /// kind of root, with [`ConfigError::RevealUnhidden`], since a path taken
    /// back from nothing is most likely a misspelling. A hidden path is
    /// followed where it is a symbolic link, so on a host where `/var/run`
    /// links to `/run`, the host's `/run` is shown only with both taken back.
    ///
    /// [`ConfigError::RevealUnhidden`]: crate::error::ConfigError::RevealUnhidden
    pub fn reveal(mut self, path: impl AsRef<Path>) -> Self {
        self.reveal.push(path.as_ref().to_path_buf());
        self
    }

    /// Roots the sandbox on an overlay of `lower`, with writes landing in
    /// `upper`.
    ///
    /// The command sees a merged view of the two: `lower` is read-only and stays
    /// pristine, while every create, modify, and delete the sandbox performs
    /// lands in `upper`. Discarding `upper` afterward reverts the sandbox's
    /// changes and leaves `lower` untouched — the "run against a base, discard
    /// the changes" model, and the basis for staging a build root of `base +
    /// increment` over a shared, unmodified base.
    ///
    /// `lower` must exist and be a directory, exactly as [`rootfs`](Self::rootfs)
    /// requires, and `upper` must lie outside it, as
    /// [Disjoint layers](Overlay#disjoint-layers) sets out. `upper` is created
    /// if absent, along with a sibling work directory the overlay requires on
    /// the same filesystem; both persist on the host after the sandbox exits
    /// and are the caller's to keep or discard, and both should live under a
    /// directory the calling user controls rather than a world-writable one,
    /// for the reason `rootfs` gives and for the one in
    /// [Where the upper lives](Overlay#where-the-upper-lives). The
    /// overlay's work area holds a directory the kernel creates mode `0`, which
    /// the calling user cannot read into: discard the upper and its work
    /// directory together with
    /// [`provision::Remove::overlay_upper`](crate::provision::Remove::overlay_upper),
    /// under the map the sandbox ran under.
    ///
    /// This is an unprivileged overlay mounted from inside the sandbox's user
    /// namespace, which the host must support: [`build`](Self::build) refuses a
    /// host that cannot establish one, and
    /// [`host::overlay_blocker`](crate::host::overlay_blocker) reports what is
    /// missing. The upper's filesystem must record `user.*` extended attributes,
    /// so an on-disk filesystem (ext4, xfs, btrfs) works on Linux 5.11 and later,
    /// while a tmpfs upper needs Linux 6.6. Setting an overlay root supersedes a
    /// plain [`rootfs`](Self::rootfs), an [`empty_rootfs`](Self::empty_rootfs)
    /// or the [host's own root](Self::host_rootfs), and the reverse; the last
    /// call wins.
    ///
    /// The shorthand for [`overlay`](Self::overlay), carrying the one lower and
    /// one upper an overlay always needs. Reach for the value form to stack
    /// several lowers or to name the work directory.
    pub fn overlay_rootfs(self, lower: impl AsRef<Path>, upper: impl AsRef<Path>) -> Self {
        self.overlay(Overlay::new().lower(lower).upper(upper))
    }

    /// Roots the sandbox on an [`Overlay`].
    ///
    /// The extensible form of [`overlay_rootfs`](Self::overlay_rootfs): it takes
    /// the whole overlay as a value, so a stack of several lowers or a
    /// caller-named work directory is expressible, and further axes arrive as
    /// methods on [`Overlay`].
    ///
    /// Setting an overlay root supersedes a plain [`rootfs`](Self::rootfs), an
    /// [`empty_rootfs`](Self::empty_rootfs) or the [host's own
    /// root](Self::host_rootfs), and the reverse; the last call wins.
    ///
    /// This is an unprivileged overlay mounted from inside the sandbox's user
    /// namespace, which the host must support: [`build`](Self::build) refuses a
    /// host that cannot establish one, and
    /// [`host::overlay_blocker`](crate::host::overlay_blocker) reports what is
    /// missing. The upper and work directories should live under a directory the
    /// calling user controls; see
    /// [Where the upper lives](Overlay#where-the-upper-lives). No layer may lie
    /// within another; see [Disjoint layers](Overlay#disjoint-layers).
    pub fn overlay(mut self, overlay: Overlay) -> Self {
        self.clear_root();
        self.overlay = Some(overlay);
        self
    }

    /// Makes the sandbox's root read-only to its command (default `false`).
    ///
    /// The command, a non-root one as much as root, can write nowhere in the
    /// root: a write fails with `EROFS`, and the nested user namespace the command
    /// runs in holds the mount so. What is mounted over the root keeps its own
    /// answer. The managed `/tmp` and `/dev/shm` stay writable, and so does a
    /// [bind](Self::bind) made writable, which is where such a command writes.
    ///
    /// ```no_run
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = ferroday_cage::Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .read_only_rootfs(true)
    ///     .bind("/home/user/project", "/work")
    ///     .current_dir("/work")
    ///     .command("/usr/bin/make")
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The root becomes read-only once every mount of the profile is in place, so
    /// the launch still makes the mount points that are missing in it, on the host
    /// for a plain [`rootfs`](Self::rootfs) and in the upper for an
    /// [overlay](Self::overlay). Each mount a plain rootfs carries beneath it is
    /// read-only before that, so a mount point missing there fails the launch at
    /// [`SetupStep::CreateMountTarget`](crate::SetupStep::CreateMountTarget). Below
    /// Linux 5.12 the kernel makes only the root's own mount read-only, and those
    /// keep the flags they have on the host.
    ///
    /// It holds the root and not the files: another process of the host writes the
    /// tree as before, and so does the command where a writable bind shows it the
    /// same directory. It applies to whichever of the two roots the builder ends
    /// with. An [empty root](Self::empty_rootfs) and the
    /// [host's own](Self::host_rootfs) are read-only with it or without.
    ///
    /// ```toml
    /// read-only-rootfs = true
    /// ```
    pub fn read_only_rootfs(mut self, read_only: bool) -> Self {
        self.read_only_rootfs = read_only;
        self
    }

    /// Makes every mount the command can write one that runs no program (default
    /// `false`).
    ///
    /// The command then runs what the sandbox was given, and not a file it writes
    /// itself: executing one, or mapping it executable, fails with `EACCES` or
    /// `EPERM`. It takes in the managed `/tmp` and `/dev/shm`, each writable
    /// [bind](Self::bind) with every mount beneath it, and each
    /// [overlay](Self::overlay_at). A read-only bind and the root run programs as
    /// before; [`Bind::noexec`] has one bind run none.
    ///
    /// ```no_run
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = ferroday_cage::Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .read_only_rootfs(true)
    ///     .noexec_writable(true)
    ///     .bind("/home/user/project", "/work")
    ///     .current_dir("/work")
    ///     .command("/usr/bin/python3")
    ///     .arg("report.py")
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// The launch closes the ways around the flag that the kernel leaves open. It
    /// installs the [mount filter](Self::mount_filter), so that the command mounts
    /// no filesystem of its own, and the *memfd filter*, which refuses
    /// `memfd_create` with `EACCES` unless the call seals the file against being
    /// executed. A further command run in the sandbox carries both.
    ///
    /// [`build`](Self::build) refuses a configuration that leaves another way:
    ///
    /// - a plain or an overlay root without
    ///   [`read_only_rootfs(true)`](Self::read_only_rootfs), or
    ///   [`mount_filter(false)`](Self::mount_filter), with
    ///   [`ConfigError::NoexecWritableContradiction`];
    /// - a [raw mount](Self::raw_mount) that binds or moves a tree, that
    ///   remounts one without `MS_NOEXEC`, or that mounts a filesystem with
    ///   neither `MS_NOEXEC` nor `MS_RDONLY`, with
    ///   [`ConfigError::NoexecWritableRawMount`];
    /// - a host directory the command could write at one path and run programs
    ///   from at another, with [`ConfigError::NoexecWritableAliased`].
    ///
    /// It holds what the kernel executes, and not what a program of the sandbox's
    /// reads. An interpreter runs a script the command wrote, and a program can
    /// put machine code in its own memory. The guide's [Writable mounts that run
    /// nothing] lists what else it leaves. It needs Linux 5.12: below it, a launch
    /// fails at [`SetupStep::NoexecMount`](crate::SetupStep::NoexecMount) or
    /// [`SetupStep::RemountReadOnly`](crate::SetupStep::RemountReadOnly).
    ///
    /// ```toml
    /// noexec-writable = true
    /// ```
    ///
    /// [`ConfigError::NoexecWritableContradiction`]: crate::ConfigError::NoexecWritableContradiction
    /// [`ConfigError::NoexecWritableRawMount`]: crate::ConfigError::NoexecWritableRawMount
    /// [`ConfigError::NoexecWritableAliased`]: crate::ConfigError::NoexecWritableAliased
    /// [Writable mounts that run nothing]: https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#writable-mounts-that-run-nothing
    pub fn noexec_writable(mut self, noexec: bool) -> Self {
        self.noexec_writable = noexec;
        self
    }

    /// Forgets whichever root the builder was given, so that the one a root
    /// setter then records is the only one.
    fn clear_root(&mut self) {
        self.rootfs = None;
        self.overlay = None;
        self.empty_rootfs = false;
        self.host_rootfs = false;
    }

    /// Sets the command to execute inside the sandbox.
    ///
    /// The path is interpreted inside the sandbox's root filesystem and must
    /// be absolute, unless [`path_lookup`](Self::path_lookup) is enabled and
    /// the command is a bare name, in which case it is resolved against the
    /// sandbox's `PATH`.
    ///
    /// A cage built without one is a sandbox to
    /// [`start`](crate::spec::Cage::start) and run further commands in; the
    /// launches that run the cage's own command refuse it with
    /// [`ConfigError::CommandMissing`].
    ///
    /// [`ConfigError::CommandMissing`]: crate::error::ConfigError::CommandMissing
    pub fn command(mut self, program: impl AsRef<Path>) -> Self {
        self.command = Some(program.as_ref().to_path_buf());
        self
    }

    /// Resolves a command with no slash against the sandbox's `PATH`, like a
    /// shell.
    ///
    /// Off by default: a command must be an absolute path, executed directly.
    /// With path lookup on, a command that contains no slash — a bare name such
    /// as `dpkg-buildpackage` — is searched for in each directory of the
    /// command's effective `PATH` (the deterministic base `PATH`, or a `PATH`
    /// the caller set through [`env`](Self::env)), running the first match. The
    /// search happens inside the sandbox against its own filesystem, after the
    /// root swap, so it finds the sandbox's executables rather than the host's.
    /// A command that contains a slash is still required to be absolute; path
    /// lookup never resolves a relative path. Nor does it take `.` or `..` for a
    /// name: each is a relative path, and is refused as one.
    ///
    /// Only absolute `PATH` entries are searched — an empty or relative entry is
    /// skipped rather than resolved against the working directory. A `PATH` with
    /// no absolute entry therefore leaves nothing to search, and
    /// [`build`](Self::build) refuses it with
    /// [`ConfigError::SearchPathUnusable`] rather than fall back to a relative
    /// execution.
    ///
    /// [`ConfigError::SearchPathUnusable`]: crate::error::ConfigError::SearchPathUnusable
    pub fn path_lookup(mut self, enabled: bool) -> Self {
        self.path_lookup = enabled;
        self
    }

    /// Appends one argument to the command's argument list.
    pub fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    /// Appends arguments to the command's argument list.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|arg| arg.as_ref().to_os_string()));
        self
    }

    /// Clears the command's argument list.
    ///
    /// [`command`](Self::command) replaces the program but leaves the
    /// arguments in place, and [`arg`](Self::arg) and [`args`](Self::args)
    /// append to whatever is already configured. A consumer composing over a
    /// profile that carries its own arguments calls this before setting a new
    /// command, so the command is replaced as a unit rather than the new
    /// command inheriting the profile's arguments.
    pub fn clear_args(mut self) -> Self {
        self.args.clear();
        self
    }

    /// Bind-mounts a host path read-write into the sandbox.
    ///
    /// `source` is a host path and must exist at build time; `target` is an
    /// absolute path inside the sandbox. Mounts are applied in the order they
    /// are configured — binds and raw mounts in one sequence — after the
    /// managed mount profile, save the managed `resolv.conf`, which comes after
    /// them, ahead only of a path made [read-only](Self::read_only) at it or
    /// above it. Submounts of the source are included.
    ///
    /// A missing target is created inside the rootfs, including missing parent
    /// directories. Those directories are created mode `0755` and persist in
    /// the rootfs directory on the host after the sandbox exits, as a mount
    /// point directory of the managed profile does. A missing *file* target is
    /// created as an empty mode-`0644` file and does not persist: it is content
    /// the rootfs never had, present only for the mount to cover, and it is
    /// removed once the sandbox handle is dropped. A target the rootfs already
    /// ships is left untouched — the mount covers it for the sandbox's life and
    /// reveals it again afterwards — and so is one created inside another mount
    /// rather than in the rootfs itself.
    pub fn bind(self, source: impl AsRef<Path>, target: impl AsRef<Path>) -> Self {
        self.mount(Mount::Bind(Bind::new(source, target)))
    }

    /// Bind-mounts a host path read-only into the sandbox.
    ///
    /// Like [`bind`](Self::bind), but the mount is made read-only,
    /// recursively: submounts of the source are included in the bind and are
    /// made read-only along with it, so a read-only bind of a tree that
    /// carries nested mounts does not leave those nested mounts writable. On a
    /// kernel that predates `mount_setattr` (before Linux 5.12) only the top
    /// mount is made read-only and any submounts keep their own flags. A later
    /// kernel always has the call, so an `ENOSYS` from it there, a seccomp
    /// policy's answer, fails the launch at
    /// [`SetupStep::RemountReadOnly`](crate::SetupStep::RemountReadOnly).
    ///
    /// # What read-only means here
    ///
    /// A boundary, not merely a view. The command cannot remount the bind
    /// read-write, and a write to it answers `EROFS`.
    ///
    /// The kernel locks a mount's flags when it copies a mount tree *into* a
    /// new user namespace, and the command enters one of its own between the
    /// resource limits and the hardening layer. The lock holds against a
    /// command that is root of that namespace with `CAP_SYS_ADMIN` and an
    /// unfiltered `mount` syscall, so nothing else has to be configured for a
    /// `bind_ro` to mean what it says: no capability drop, no seccomp filter,
    /// and no non-root [`run_as`](Self::run_as) identity. The same lock covers
    /// unmounting, so the bind cannot be detached to reveal the target
    /// underneath it either.
    pub fn bind_ro(self, source: impl AsRef<Path>, target: impl AsRef<Path>) -> Self {
        self.mount(Mount::Bind(Bind::new(source, target).read_only(true)))
    }

    /// Sets an environment variable for the command.
    ///
    /// The command's environment is built from scratch: the deterministic
    /// base plus the variables set here, which override the base on
    /// collision. Nothing is inherited from the host. The base is `PATH`, and
    /// `HOME=/root` where the command runs as uid 0 of its namespace; a
    /// [presented](Self::present_as) or non-root [run-as](Self::run_as)
    /// identity gets no `HOME` from the library, and a caller that knows where
    /// that identity's home is sets it here.
    pub fn env(mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.env.push(name, value);
        self
    }

    /// Sets environment variables for the command.
    ///
    /// Equivalent to calling [`env`](Self::env) for each pair.
    pub fn envs<I, K, V>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.env.extend(vars);
        self
    }

    /// Selects the sandbox's network posture.
    ///
    /// The default is [`Network::Isolated`]: a new network namespace whose
    /// only interface is loopback, and a filter refusing the routes out that a
    /// network namespace does not cover. [`Network`] lists them.
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Sets the hostname inside the sandbox.
    ///
    /// The sandbox always runs in its own UTS namespace; without this call
    /// it keeps the host's hostname. The name must be non-empty and at most
    /// 64 bytes.
    pub fn hostname(mut self, name: impl AsRef<OsStr>) -> Self {
        self.hostname = Some(name.as_ref().to_os_string());
        self
    }

    /// Sets the command's working directory inside the sandbox.
    ///
    /// The path must be absolute, with no `..` component, and must exist
    /// inside the sandbox at launch; a missing directory is a setup error, not
    /// a fallback. The default is `/`.
    pub fn current_dir(mut self, path: impl AsRef<Path>) -> Self {
        self.workdir = Some(path.as_ref().to_path_buf());
        self
    }

    /// Selects the disposition of the command's standard input.
    ///
    /// The default is [`Stdio::Inherit`], which also keeps the command in the
    /// caller's session; see [`Stdio`] for the whole rule.
    pub fn stdin(mut self, stdin: Stdio) -> Self {
        self.stdin = stdin;
        self
    }

    /// Selects the disposition of the command's standard output.
    ///
    /// The default is [`Stdio::Inherit`], under which the command writes
    /// wherever the caller's own standard output goes — which at a shell
    /// prompt is the caller's terminal, readable and writable both.
    /// [`Stdio::Null`] discards the output, and [`Stdio::from_fd`] sends it to
    /// a descriptor the caller supplies.
    ///
    /// A launch that captures — [`Cage::run_with`], [`Cage::output`],
    /// [`Cage::spawn_with`] — supplies its own pipe for this stream, so it
    /// composes with [`Stdio::Inherit`] alone and is refused against a
    /// disposition that names a different destination.
    ///
    /// [`Cage::output`]: crate::spec::Cage::output
    /// [`Cage::run_with`]: crate::spec::Cage::run_with
    /// [`Cage::spawn_with`]: crate::spec::Cage::spawn_with
    pub fn stdout(mut self, stdout: Stdio) -> Self {
        self.stdout = stdout;
        self
    }

    /// Selects the disposition of the command's standard error.
    ///
    /// The counterpart of [`stdout`](Self::stdout), with the same default and
    /// the same interaction with a capturing launch.
    pub fn stderr(mut self, stderr: Stdio) -> Self {
        self.stderr = stderr;
        self
    }

    /// Controls whether the sandbox gets its own PID namespace (default
    /// `true`).
    ///
    /// With a PID namespace, the command runs as PID 2 under a minimal init
    /// provided by the library, which collects orphaned descendants; when
    /// the command exits, the namespace is torn down and any processes it
    /// left running are terminated. Without one, the sandbox shares the
    /// host's PID namespace, `/proc` becomes a bind of the host's procfs,
    /// the command's descendants can outlive it, and
    /// [`kill`](crate::Running::kill) reaches only the command process
    /// itself.
    ///
    /// Without one the command can also signal every process of the calling
    /// user's, the caller among them: it names them in the PID namespace they
    /// share, and it is in the caller's process group when it inherits the
    /// caller's standard input. The `hardening` feature's
    /// `LandlockScope::Signal` is the bound on that reach. It can change their
    /// resource limits, scheduling and I/O priority too, through `prlimit64`,
    /// `setpriority`, the `sched_set*` calls and `ioprio_set`, which the kernel
    /// allows against any process of the same user and no Landlock scope
    /// governs: lowering the caller's `RLIMIT_CPU` ends it. Under the signal
    /// scope the launch also installs the process filter, which refuses each
    /// where it names a process other than the command's own. It can write
    /// the files of their `/proc/<pid>` that the kernel lets their user write
    /// without a ptrace check as well, `oom_score_adj` and `autogroup` among
    /// them, which no scope or filter governs, and which a Landlock domain
    /// governing file writes refuses where it grants no write beneath `/proc`.
    /// With one, a sandbox that keeps the caller's session runs in a process
    /// group of its own, and the caller's processes are out of its sight.
    ///
    /// When output is captured, those surviving descendants also govern
    /// capture's endpoint: a descendant holding the command's streams keeps
    /// an unbounded wait blocked after the command exits; see
    /// [`Running::wait`](crate::Running::wait).
    ///
    /// A PID namespace of the sandbox's own needs a fresh procfs, which the
    /// kernel refuses inside a container whose runtime masks entries of the
    /// container's procfs. A launch there fails with
    /// [`Error::ProcfsRefused`](crate::Error::ProcfsRefused), and sharing the
    /// caller's PID namespace is one of its remedies; see
    /// [`host::procfs_blocker`](crate::host::procfs_blocker).
    pub fn pid_namespace(mut self, isolate: bool) -> Self {
        self.pid_namespace = isolate;
        self
    }

    /// Ties the sandbox's lifetime to the caller's (default `false`, and
    /// `true` for a sandbox [`Cage::start`] starts with no command).
    ///
    /// When enabled, the sandbox is stopped as soon as the calling process
    /// exits — however it exits — or the last handle to the launch (the
    /// [`Running`] and any [`KillHandle`]s) is dropped. The tie is the launch's
    /// control socket: the handle holds its caller end, and the supervisor
    /// stops the sandbox when that end hangs up. It is not a signal
    /// arrangement in the caller, so it works from any thread and involves no
    /// signal handlers.
    ///
    /// The hangup comes when the last copy of the caller end closes, and a
    /// process the caller forks without executing holds a copy until it exits
    /// or executes; the sandbox runs on until then. Without a PID namespace
    /// the supervisor outside the sandbox is a member of the caller's process
    /// group. It ignores every signal but `SIGCHLD`, so only a `SIGKILL` sent
    /// to the whole group ends it as it ends the caller, and the command then
    /// runs on unsupervised.
    ///
    /// With a [`cgroup_parent`](Self::cgroup_parent), dropping the last handle
    /// also ends every process of the cgroup's tree, as
    /// [`Running::kill`](crate::Running::kill) does, without waiting for the
    /// supervisor, and removes the cgroup once they have exited. That reaches a
    /// descendant that left the command's process tree without a PID
    /// namespace, and does not wait for a forked copy of the caller's end.
    ///
    /// [`KillHandle`]: crate::KillHandle
    /// [`Cage::start`]: crate::spec::Cage::start
    /// [`Running`]: crate::running::Running
    pub fn stop_with_caller(mut self, tie: bool) -> Self {
        self.stop_with_caller = Some(tie);
        self
    }

    /// Selects how the sandbox's user namespace maps identities to the
    /// host's.
    ///
    /// The default is [`IdentityMap::Single`]: root inside is the calling
    /// user outside, and no other id exists. A range map gives the sandbox
    /// more ids — so `chown` to a non-root id succeeds, packaging tools can
    /// drop privileges, and [`run_as`](Self::run_as) has identities to run
    /// as — but must be established from outside the new namespace:
    /// [`build`](Self::build) resolves the request through the configured
    /// [`id_mapper`](Self::id_mapper), or through the bundled delegates
    /// ([`DirectMapper`](crate::DirectMapper) first, then the shadow
    /// suite's helpers with the `subid` feature). A request no delegate can
    /// satisfy is rejected by `build` — never silently downgraded to the
    /// single-identity map.
    pub fn identity_map(mut self, map: IdentityMap) -> Self {
        self.identity_map = map;
        self
    }

    /// Supplies the delegate that establishes a range identity map,
    /// replacing the bundled fallback chain.
    ///
    /// The delegate's [`resolve`](IdMapper::resolve) runs at
    /// [`build`](Self::build) and its [`apply`](IdMapper::apply) runs
    /// during each launch, against the launch stage held at an internal
    /// gate. [`IdentityMap::Single`] needs no delegate and never consults
    /// one. The delegate holds the outside ids a map names to the caller's
    /// own authority, as [`IdMapper`]'s authority section sets out, since a
    /// profile can name them.
    ///
    /// The delegate is taken by value and kept, as every builder that takes
    /// one keeps it: the [`Cage`] this builds applies it at each launch, long
    /// after the call that configured it, and may be moved to another thread
    /// with it. A caller naming one delegate instance to several builders, such
    /// as a sandbox and the export of the tree it wrote, passes each an
    /// [`Arc`] of it, which is a delegate too; a `Box<dyn IdMapper>` chosen at
    /// run time is one as well.
    ///
    /// [`Cage`]: crate::spec::Cage
    pub fn id_mapper(mut self, mapper: impl IdMapper + 'static) -> Self {
        self.id_mapper = Some(Arc::new(mapper));
        self
    }

    /// Runs the command as a non-root identity inside the sandbox.
    ///
    /// The switch sits within the hardening layer, after securebits,
    /// no-new-privileges, and Landlock and before the capability drop and the
    /// seccomp filter, so the command holds the identity from its first
    /// instruction and its descendants inherit it. Every id must be contained
    /// in the [`identity_map`](Self::identity_map); supplementary groups
    /// additionally require a gid map wider than the caller's own gid,
    /// because a gid map of that gid alone, the single-identity map's, denies
    /// `setgroups`. The command then keeps the group list it inherited.
    /// Without a keep-capabilities request the kernel clears the command's
    /// capabilities across the switch, which is the boundary a non-root
    /// identity exists to draw; a kept capability set survives it, and
    /// retaining `CAP_SETUID`, `CAP_SETGID`, or `CAP_SETPCAP` alongside a
    /// non-root identity is rejected at build time.
    ///
    /// The launch sets no-new-privileges whenever a run-as identity is
    /// configured, in every build of the library and whatever else the sandbox
    /// requests, because the cleared capability set is only half of the
    /// boundary. The provisioners apply a tree's permission bits verbatim, so a
    /// tree ships set-user-ID binaries and file capabilities owned by
    /// in-namespace uid 0. The root is mounted `nosuid`, which disarms those in
    /// the rootfs. A [`bind`](Self::bind) or a [`raw_mount`](Self::raw_mount)
    /// keeps its own flags, though, and below Linux 5.12 so does every mount the
    /// rootfs bind carried along beneath the root. Without the flag the non-root
    /// command executes such a binary there and is root inside again. The flag
    /// closes that path for the command and everything it starts.
    ///
    /// The single-identity map holds one id, the caller, which the command
    /// sees as uid 0, or as the identity [`present_as`](Self::present_as)
    /// names. A run-as identity there may name that id and no other, and
    /// switches nothing. Running the command as a non-root id under that map
    /// is a presentation, which `present_as` configures.
    pub fn run_as(mut self, identity: Identity) -> Self {
        self.run_as = Some(identity);
        self
    }

    /// Presents the caller to the command as another identity, under the
    /// single-identity map.
    ///
    /// That map holds one id, the caller, which the command otherwise sees as
    /// uid and gid 0. With a presented identity the command sees the caller as
    /// the given uid and gid, or, with [`PresentedIdentity::Own`], as the ids
    /// the host knows the caller by. It runs as that identity from its first
    /// instruction, without an identity switch: `id` reports it, files the
    /// caller owns read as its own, and it holds no capability across its
    /// `execve` beyond those a keep set carries. Nothing maps uid 0, so it
    /// cannot become root inside. The sandbox is still built as root inside;
    /// only the nested user namespace the command runs in changes its map.
    ///
    /// It is a presentation, not a boundary. On the host the command is still
    /// the caller, so it owns every file the caller owns, a rootfs the caller
    /// provisioned among them. A command that must not write a plain rootfs is
    /// kept from it by one of these:
    ///
    /// - [`read_only_rootfs`](Self::read_only_rootfs), which makes the whole
    ///   root read-only and leaves the mounts over it as they are;
    /// - a root composed with [`empty_rootfs`](Self::empty_rootfs) from
    ///   read-only binds;
    /// - a [`bind_ro`](Self::bind_ro) of each part of the rootfs it must not
    ///   write, at that part's own path;
    /// - a read-only Landlock grant, `landlock_fs` with the `hardening`
    ///   feature;
    /// - a range [`identity_map`](Self::identity_map) and a
    ///   [`run_as`](Self::run_as) identity, a second id the rootfs does not
    ///   belong to.
    ///
    /// A presented identity sets no-new-privileges, as a run-as identity does.
    /// A run-as identity may name the presented identity, which the command
    /// already holds, and no other. A range map refuses a presented identity
    /// at build time. So does a uid of 0, with
    /// [`ConfigError::PresentAsRoot`](crate::ConfigError::PresentAsRoot): the
    /// command would be root inside, with every capability. That includes
    /// [`PresentedIdentity::Own`] for a caller that is the host's root. A uid or
    /// gid of `u32::MAX`, which no identity map can carry, is refused too.
    ///
    /// # Example
    ///
    /// ```no_run
    /// use ferroday_cage::{Cage, PresentedIdentity};
    ///
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = Cage::builder()
    ///     .rootfs("/srv/rootfs")
    ///     .command("/usr/bin/id")
    ///     .present_as(PresentedIdentity::Own)
    ///     .build()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn present_as(mut self, identity: PresentedIdentity) -> Self {
        self.present_as = Some(identity);
        self
    }

    /// Adds a raw mount, applied in declaration order alongside the binds.
    ///
    /// See [`RawMount`]. The escape hatch for mounts the typed profile does
    /// not model; everything but the target goes to the kernel verbatim.
    ///
    /// Order matters here more than anywhere else on the builder: a raw mount
    /// establishing a filesystem over a path hides whatever was mounted there
    /// before it. Declaring a tmpfs and then the binds that populate it is the
    /// way to build a directory the sandbox owns outright.
    pub fn raw_mount(mut self, mount: RawMount) -> Self {
        self.mounts.push(Mount::Raw(mount));
        self
    }

    /// Creates a symbolic link at `path` inside the sandbox, pointing at
    /// `target`, in its place in the mount sequence.
    ///
    /// The arguments come in the order `ln -s` takes them. See [`Symlink`] for
    /// where the link is made and what an entry already at its path does.
    pub fn symlink(mut self, target: impl AsRef<Path>, path: impl AsRef<Path>) -> Self {
        self.mounts.push(Mount::Symlink(Symlink::new(target, path)));
        self
    }

    /// Hides `path`, an absolute path inside the sandbox, in its place in the
    /// mount sequence: the command finds an empty directory or an empty file
    /// there, on a read-only mount.
    ///
    /// See [`Hide`] for what hides each kind of entry, and for a path with
    /// nothing at it, which hides nothing. A mount declared after the hide can
    /// still land beneath a hidden directory:
    ///
    /// ```no_run
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = ferroday_cage::Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .bind("/home/user", "/home/user")
    ///     .hide("/home/user/.ssh")
    ///     .hide("/home/user/.env")
    ///     .command("/bin/sh")
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    pub fn hide(mut self, path: impl AsRef<Path>) -> Self {
        self.mounts.push(Mount::Hide(Hide::new(path)));
        self
    }

    /// Hides every entry beneath `directory`, an absolute path inside the
    /// sandbox, whose name matches one of `names`, each as [`hide`](Self::hide)
    /// hides a path, in its place in the mount sequence.
    ///
    /// [`build`](Self::build) finds them, so an entry made later is not hidden.
    /// See [`HideMatching`] for the patterns, and for what the build cannot read.
    ///
    /// ```no_run
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = ferroday_cage::Cage::builder()
    ///     .host_rootfs()
    ///     .bind("/home/user/project", "/home/user/project")
    ///     .hide_matching(
    ///         "/home/user/project",
    ///         [".env*", ".npmrc", ".pypirc", ".netrc", "*.pem"],
    ///     )
    ///     .command("/bin/sh")
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    pub fn hide_matching(
        mut self,
        directory: impl AsRef<Path>,
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.mounts
            .push(Mount::HideMatching(HideMatching::new(directory, names)));
        self
    }

    /// Makes `path`, an absolute path inside the sandbox, read-only where it
    /// stands, in its place in the mount sequence.
    ///
    /// The tree at the path is bound onto itself read-only, mounts beneath it
    /// included, so a path inside a writable bind is protected without naming
    /// the host path the bind came from. On a kernel that predates
    /// `mount_setattr` (before Linux 5.12) only the top mount is made
    /// read-only, and a mount beneath the path keeps its own flags; on a later
    /// one an `ENOSYS` from the call fails the launch, as for
    /// [`bind_ro`](Self::bind_ro). The
    /// directories above it, up to the nearest mount, are held in place, so
    /// the name stays the path's. See [`ReadOnly`]. The path must exist when
    /// the sequence reaches it.
    pub fn read_only(mut self, path: impl AsRef<Path>) -> Self {
        self.mounts.push(Mount::ReadOnly(ReadOnly::new(path)));
        self
    }

    /// Mounts `overlay` at `target`, an absolute path inside the sandbox, in its
    /// place in the mount sequence: the command sees the lowers merged there,
    /// and its writes land in the upper.
    ///
    /// See [`OverlayMount`]. In a root of any kind, the
    /// [host's own](Self::host_rootfs) included; the target must exist when the
    /// sequence reaches it, and in the host's root, which the launch creates
    /// nothing in, it must exist on the host. The host must support an
    /// unprivileged overlay, which [`build`](Self::build) checks as it does for
    /// an [overlay root](Self::overlay), and it creates the upper and its work
    /// directory as that root's are created.
    pub fn overlay_at(mut self, target: impl AsRef<Path>, overlay: Overlay) -> Self {
        self.mounts
            .push(Mount::Overlay(OverlayMount::new(target, overlay)));
        self
    }

    /// Adds a mount of any kind, applied in declaration order with the rest.
    ///
    /// The counterpart of [`get_mounts`](Self::get_mounts), for a caller that
    /// holds a [`Mount`] rather than its parts: one read back from another
    /// builder, or one assembled with [`Bind::new`]. A [`Mount::Bind`] is the
    /// [`bind`](Self::bind) or [`bind_ro`](Self::bind_ro) its read-only flag
    /// names, and runs no program where [`Bind::noexec`] says so, a [`Mount::Raw`] is a [`raw_mount`](Self::raw_mount), a
    /// [`Mount::Symlink`] is a [`symlink`](Self::symlink), a [`Mount::Hide`] is
    /// a [`hide`](Self::hide), a [`Mount::ReadOnly`] is a
    /// [`read_only`](Self::read_only), a [`Mount::Overlay`] is an
    /// [`overlay_at`](Self::overlay_at), and a [`Mount::HideMatching`] is a
    /// [`hide_matching`](Self::hide_matching).
    pub fn mount(mut self, mount: Mount) -> Self {
        self.mounts.push(mount);
        self
    }

    /// Adds mounts of any kind, in iteration order, after those already
    /// configured.
    ///
    /// Repeated [`mount`](Self::mount) calls, so a sequence read back through
    /// [`get_mounts`](Self::get_mounts) carries over whole, its order intact.
    pub fn mounts<I>(mut self, mounts: I) -> Self
    where
        I: IntoIterator<Item = Mount>,
    {
        self.mounts.extend(mounts);
        self
    }

    /// Sets a resource limit on the command.
    ///
    /// The namespaces bound what the command can reach; a limit bounds what it
    /// can consume. Without one the command inherits the caller's limits,
    /// which on a typical host are generous enough to permit a fork bomb,
    /// unbounded memory growth, and filling the filesystem — none of which the
    /// isolation or the hardening layer addresses. See [`limits`](crate::limits)
    /// for what each [`Resource`] governs and the two whose kernel semantics
    /// need care inside a sandbox.
    ///
    /// The limit is applied to the command process before a seccomp policy is
    /// installed, so the command and every process it starts inherit it. The one
    /// on open files is applied last, once the launch has opened its own. Where
    /// a policy's refusals are reported, the launch opens one more descriptor
    /// after it, and `build` refuses a limit with no room for that one, with
    /// [`ConfigError::SeccompReportsDescriptorLimit`](crate::ConfigError::SeccompReportsDescriptorLimit).
    /// Repeating a resource replaces the earlier setting; the limits are then
    /// applied in a fixed order that does not depend on the order they were
    /// configured. `soft` must not exceed `hard`, which [`build`](Self::build)
    /// checks.
    ///
    /// The command can raise its own soft limit as far as `hard`, and lower
    /// `hard` but never raise it, so `hard` is what holds a command that does
    /// not cooperate, and a limit meant to hold sets the two alike. A lower
    /// `soft` serves a command that watches for it: a CPU-time limit sends
    /// `SIGXCPU` at `soft`, which a command can catch or ignore, and `SIGKILL`
    /// at `hard`.
    ///
    /// ```no_run
    /// use ferroday_cage::{Cage, Resource};
    ///
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .command("/usr/bin/analyze")
    ///     // 64 processes, 512 MiB of address space, 64 MiB of file, and ten
    ///     // seconds of CPU.
    ///     .rlimit(Resource::Processes, 64, 64)
    ///     .rlimit(Resource::AddressSpace, 512 << 20, 512 << 20)
    ///     .rlimit(Resource::FileSize, 64 << 20, 64 << 20)
    ///     .rlimit(Resource::CpuTime, 10, 10)
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// With the `serde` feature the limits are part of the profile format, as
    /// an `[rlimit]` table keyed by the resource's kebab-case name. One value
    /// sets the soft and hard limits alike; a `{ soft, hard }` table sets them
    /// apart. Either position takes an amount or `"unlimited"`.
    ///
    /// ```toml
    /// [rlimit]
    /// processes = 64
    /// address-space = 536870912
    /// cpu-time = { soft = 10, hard = 11 }
    /// ```
    pub fn rlimit(
        mut self,
        resource: Resource,
        soft: impl Into<Limit>,
        hard: impl Into<Limit>,
    ) -> Self {
        self.rlimits.insert(resource, (soft.into(), hard.into()));
        self
    }

    /// Places each launch in a cgroup of its own beneath `parent` (default:
    /// none).
    ///
    /// `parent` is a directory of a cgroup v2 hierarchy in which the caller may
    /// create cgroups: a delegated subtree, such as systemd's `Delegate=yes`
    /// gives a service or a scope, or a container's own cgroup where its
    /// runtime delegates it. The library creates no hierarchy, configures no
    /// service manager, and needs no privilege. Each launch creates
    /// `<parent>/fcage-<unique>`, enables the controllers its
    /// [`cgroup_limit`](Self::cgroup_limit)s need in the parent's
    /// `cgroup.subtree_control`, and writes them, and creates the leaf
    /// `<parent>/fcage-<unique>/sandbox` beneath it. The launch stage then
    /// moves itself into the leaf before it creates any namespace, so
    /// everything the sandbox runs is charged to the cgroup and held to its
    /// limits, and the sandbox's cgroup namespace is rooted at the leaf, below
    /// them. A command that mounts the cgroup filesystem in its own namespace
    /// finds neither the limits nor the parent there, whatever the host's mount
    /// options, unless the cgroup filesystem is bound into the sandbox
    /// writable. It can create cgroups beneath the leaf, which
    /// `fcage-<unique>` holds to 512 beneath it and 16 levels deep, through
    /// `cgroup.max.descendants` and `cgroup.max.depth`.
    ///
    /// The cgroup is what [`Running::kill`](crate::Running::kill) ends the
    /// whole tree through, descendants that left the command's process tree
    /// included, where the kernel has `cgroup.kill` (Linux 5.14).
    /// [`ResourceUsage`](crate::ResourceUsage) reports what the whole tree
    /// used, read from it. The handle removes the cgroup once the outcome is
    /// known and no process is left in it. A sandbox without a PID namespace
    /// can leave processes running past the outcome, and the handle then keeps
    /// the cgroup: a kill ends them, and the handle's drop removes it once
    /// they have exited. Without a kill, a cgroup still holding them when the
    /// handle drops stays beneath the parent; [`Running`](crate::Running)
    /// states the detail.
    ///
    /// A cgroup with processes of its own cannot enable controllers for its
    /// children, so a caller that runs inside `parent` moves itself into a
    /// leaf cgroup beside the sandboxes' first;
    /// [`host::own_cgroup`](crate::host::own_cgroup) names the cgroup it runs
    /// in. The launch fails with
    /// [`Error::CgroupRefused`](crate::Error::CgroupRefused), and a
    /// [`CgroupRefusal`](crate::CgroupRefusal) saying why, where the parent
    /// cannot hold the sandbox's cgroup: one that is missing, outside a cgroup
    /// v2 hierarchy, read-only, not delegated to the caller, lacking a
    /// controller a limit needs, or holding processes, a kernel without a
    /// limit's file, and a caller that runs where the launch cannot move into
    /// the parent's subtree from. A launch does not run without the limits it
    /// was given. [`host::cgroup_blocker`](crate::host::cgroup_blocker) gives
    /// the same answer before a launch.
    ///
    /// [`build`](Self::build) refuses a sandbox with a cgroup that shows its
    /// command the host's cgroup v2 hierarchy, through the
    /// [host's own root](Self::host_rootfs) or a bind at, above or beneath a
    /// mount of it, where the host does not mount the hierarchy `nsdelegate`
    /// and the seccomp policy lets `clone3` run, with
    /// [`ConfigError::CgroupHierarchyInView`](crate::ConfigError::CgroupHierarchyInView),
    /// which says why.
    ///
    /// ```no_run
    /// use ferroday_cage::{Cage, CgroupLimit};
    ///
    /// # fn main() -> ferroday_cage::Result<()> {
    /// let cage = Cage::builder()
    ///     .rootfs("/srv/rootfs/alpine")
    ///     .command("/usr/bin/analyze")
    ///     .cgroup_parent("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/sandboxes.scope")
    ///     .cgroup_limit(CgroupLimit::MemoryMax(512 << 20))
    ///     .cgroup_limit(CgroupLimit::PidsMax(64))
    ///     .cgroup_limit(CgroupLimit::cpu_max(50_000, 100_000))
    ///     .build()?;
    /// # let _ = cage;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// With the `serde` feature the settings are part of the profile format, as
    /// a `[cgroup]` table:
    ///
    /// ```toml
    /// [cgroup]
    /// parent = "/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/sandboxes.scope"
    /// memory-max = 536870912
    /// pids-max = 64
    /// cpu-max = { quota = 50000, period = 100000 }
    /// ```
    pub fn cgroup_parent(mut self, parent: impl AsRef<Path>) -> Self {
        self.cgroup.parent = Some(parent.as_ref().to_path_buf());
        self
    }

    /// Holds the sandbox's whole process tree to `limit`, through its cgroup.
    ///
    /// Needs [`cgroup_parent`](Self::cgroup_parent), which
    /// [`build`](Self::build) checks unless the limits are not
    /// [required](Self::cgroup_required), and holds the limit's value to what
    /// the kernel takes either way. Repeating a kind of limit replaces the
    /// earlier one. Where
    /// [`rlimit`](Self::rlimit) bounds each process alone, this bounds the tree
    /// together: its memory, its count of processes, and its processor time.
    pub fn cgroup_limit(mut self, limit: CgroupLimit) -> Self {
        self.cgroup.set(limit);
        self
    }

    /// Whether the [`cgroup_limit`](Self::cgroup_limit)s need a
    /// [`cgroup_parent`](Self::cgroup_parent) (default `true`).
    ///
    /// Required, a limit without a parent is refused at [`build`](Self::build),
    /// since it would hold nothing. Not required, a sandbox without a parent
    /// runs without its cgroup limits, and
    /// [`resolved_inputs`](crate::spec::Cage::resolved_inputs) reports them as
    /// [`ResolvedCgroup::NotApplied`](crate::ResolvedCgroup::NotApplied), so
    /// nothing drops silently. That suits a profile that holds a command to
    /// limits where its caller can delegate a cgroup and runs it elsewhere,
    /// with [`rlimit`](Self::rlimit)s as the floor that applies everywhere.
    ///
    /// It decides only what a missing parent means. A parent that is named and
    /// cannot hold the sandbox's cgroup is refused at launch either way.
    ///
    /// ```toml
    /// [cgroup]
    /// required = false
    /// memory-max = 4294967296
    /// pids-max = 1024
    /// ```
    pub fn cgroup_required(mut self, required: bool) -> Self {
        self.cgroup.required = Some(required);
        self
    }

    /// Controls whether `/proc` is mounted (default `true`).
    ///
    /// With the default PID namespace, `/proc` is a fresh procfs instance
    /// showing only the sandbox's processes. With
    /// [`pid_namespace(false)`](Self::pid_namespace) the sandbox shares the
    /// host PID namespace and `/proc` is the host's procfs, bind-mounted.
    /// Either way, `/proc/net` and `/proc/sys/net` resolve through the
    /// sandbox's own network namespace.
    ///
    /// A container usually needs a procfs from somewhere: the nested user
    /// namespace the command enters — which is what locks the sandbox's mount
    /// flags — establishes its identity map through one, by path. Setting this
    /// to `false` therefore obliges the profile to mount a writable procfs of
    /// its own, and [`build`](Self::build) refuses one that does not with
    /// [`ConfigError::NestedUsernsNeedsProcfs`](crate::ConfigError::NestedUsernsNeedsProcfs).
    /// The exception is a range
    /// [`identity_map`](Self::identity_map) with
    /// [`pid_namespace(false)`](Self::pid_namespace), whose nested map is
    /// written from outside the sandbox through the host's own `/proc`: that
    /// combination reads no procfs of the profile's and needs none.
    ///
    /// On the [host's own root](Self::host_rootfs), turning it off hides the
    /// host's `/proc`, as the root's other default hides are hidden.
    pub fn mount_proc(mut self, mount: bool) -> Self {
        self.mount_proc = Some(mount);
        self
    }

    /// Controls whether a minimal `/dev` is assembled (default `true`).
    ///
    /// The minimal `/dev` is a tmpfs holding the host's `null`, `zero`,
    /// `full`, `random`, `urandom`, and `tty` devices, the standard-stream
    /// and `fd` symlinks, a fresh `devpts` instance on `/dev/pts`, and a
    /// tmpfs on `/dev/shm`. The `/dev` tmpfs itself is `noexec` and holds 1 MiB,
    /// which leaves the devices, and the mounts beneath it, as they are.
    ///
    /// `/dev/tty` is not an ordinary device node. It is the character device
    /// `5:0`, whose open returns *the opening process's controlling terminal*,
    /// whatever that happens to be — so what the sandbox reaches through it is
    /// decided by the sandbox's session, not by the bind. With the default
    /// [`Stdio::Inherit`] that is the caller's terminal, which the command was
    /// handed anyway as file descriptor 0; with any other standard-input
    /// disposition the sandbox has a session of its own and `/dev/tty` fails
    /// with `ENXIO`. See [`Stdio`] for the whole rule. Dropping this mount does
    /// not change any of that: it removes `/dev/tty` as a *name*, while an
    /// inherited terminal descriptor is still an inherited terminal.
    ///
    /// On the [host's own root](Self::host_rootfs), turning it off hides the
    /// host's `/dev`, its devices and `/dev/shm` with it, as the root's other
    /// default hides are hidden.
    pub fn mount_dev(mut self, mount: bool) -> Self {
        self.mount_dev = Some(mount);
        self
    }

    /// Controls whether a tmpfs is mounted on `/tmp` (default `true`).
    ///
    /// The tmpfs is `mode=1777`, and a `/tmp` the sandbox has to create to
    /// mount it on is created the same way, so the mount point a rootfs is left
    /// with is the directory it stands for.
    ///
    /// On the [host's own root](Self::host_rootfs), turning it off hides the
    /// host's `/tmp`, and the sockets a desktop session keeps there, as the
    /// root's other default hides are hidden.
    pub fn mount_tmp(mut self, mount: bool) -> Self {
        self.mount_tmp = Some(mount);
        self
    }

    /// Holds the managed `/tmp` to `bytes` (default: the kernel's own limit,
    /// half the machine's memory). A write past it fails with `ENOSPC`.
    ///
    /// The kernel counts in pages, rounding up. The entries `/tmp` can hold are
    /// held too, to one for each 4 KiB of the size and 1,024 more, since a file
    /// with nothing in it takes the kernel's memory and none of the size.
    ///
    /// It bounds this one mount, and not the memory the command can take, which
    /// it can fill by other means, a tmpfs it mounts itself among them. The
    /// [cgroup's `memory-max`](Self::cgroup_limit) bounds that, and counts what
    /// `/tmp` holds.
    ///
    /// [`build`](Self::build) refuses a size of zero, which the kernel reads as
    /// no limit, with
    /// [`ConfigError::TmpfsSizeInvalid`](crate::ConfigError::TmpfsSizeInvalid),
    /// and any size alongside [`mount_tmp(false)`](Self::mount_tmp), with
    /// [`ConfigError::TmpfsSizeContradiction`](crate::ConfigError::TmpfsSizeContradiction).
    ///
    /// ```toml
    /// tmp-size = 268435456
    /// ```
    pub fn tmp_size(mut self, bytes: u64) -> Self {
        self.tmp_size = Some(bytes);
        self
    }

    /// Holds the managed `/dev/shm`, where POSIX shared memory and semaphores
    /// live, to `bytes`, as [`tmp_size`](Self::tmp_size) holds `/tmp`. The mount
    /// is the managed `/dev`'s, so [`mount_dev(false)`](Self::mount_dev)
    /// contradicts it.
    pub fn shm_size(mut self, bytes: u64) -> Self {
        self.shm_size = Some(bytes);
        self
    }

    /// Controls whether the library places a `resolv.conf` in the sandbox
    /// (default `true`): the file [`nameservers`](Self::nameservers) composes
    /// where it names some, and otherwise the host's own, bound in.
    ///
    /// A [`bind`](Self::bind) of the caller's own onto `/etc/resolv.conf`
    /// replaces the managed bind rather than sitting under it, so a caller who
    /// composes their own resolver configuration need not also decline this
    /// one. So does a bind of a host directory over `/etc`: that directory is
    /// the caller's, and the managed bind would otherwise create its target
    /// there. A tmpfs over `/etc` is the sandbox's own, and the managed bind
    /// lands in it.
    ///
    /// The bind only happens with [`Network::Host`], where host DNS
    /// configuration is meaningful: the host's `/etc/resolv.conf` is
    /// resolved to its real file and bound read-only onto
    /// `/etc/resolv.conf` in the rootfs. When the host has no usable
    /// `resolv.conf` the bind is omitted. An isolated network never binds
    /// it.
    ///
    /// A rootfs that ships no `/etc/resolv.conf` gets an empty one created to
    /// mount onto, and it is removed once the sandbox is gone: the tree is left
    /// as it was, rather than carrying a resolver configuration it never had
    /// into whatever is made of it. A rootfs that does ship the file keeps it,
    /// untouched — the bind covers it for the sandbox's life and reveals it
    /// again afterwards. An overlay root's created file lands in the upper,
    /// which is where the merged view's writes go, and is removed from there.
    /// A file bind a caller configures is treated the same way; see
    /// [`bind`](Self::bind).
    pub fn resolv_conf(mut self, bind: bool) -> Self {
        self.resolv_conf = Some(bind);
        self
    }

    /// Names the sandbox's nameservers: its `/etc/resolv.conf` is a read-only
    /// file of the launch's own holding a `nameserver` line for each, in the
    /// order given, in place of the root's own and of the host's
    /// [bind](Self::resolv_conf). It applies under every [`Network`]. Each call
    /// replaces the list before it, and an empty list names none, which is the
    /// default.
    ///
    /// It is the managed `resolv.conf` in another form, so it yields as the
    /// host's bind does: a mount of the caller's own at `/etc/resolv.conf`, or a
    /// tree of theirs over `/etc`, replaces it. A path made
    /// [read-only](Self::read_only) there replaces nothing, and takes the file
    /// in. A root that ships no `/etc/resolv.conf` gets an empty one created to
    /// mount onto, removed once the sandbox is gone. Under the [host's own
    /// root](Self::host_rootfs) the file is placed where the host's
    /// `/etc/resolv.conf` leads, whether or not the host holds a file there, so
    /// a link into the hidden `/run` reads it. [`build`](Self::build) refuses
    /// one that leads to a missing file in the host's own tree, a host without
    /// `/etc/resolv.conf` among them, with [`ConfigError::MountTargetMissing`].
    ///
    /// `build` refuses a list alongside [`resolv_conf(false)`](Self::resolv_conf)
    /// with [`ConfigError::ResolvConfContradiction`], and alongside
    /// [`managed_mounts(false)`](Self::managed_mounts) with
    /// [`ConfigError::ManagedMountsContradiction`]. The C libraries read three
    /// nameservers at most, so it refuses a fourth with
    /// [`ConfigError::TooManyNameservers`], and an unspecified address, which
    /// names no server, with [`ConfigError::NameserverInvalid`].
    ///
    /// [`ConfigError::ManagedMountsContradiction`]: crate::error::ConfigError::ManagedMountsContradiction
    /// [`ConfigError::MountTargetMissing`]: crate::error::ConfigError::MountTargetMissing
    /// [`ConfigError::NameserverInvalid`]: crate::error::ConfigError::NameserverInvalid
    /// [`ConfigError::ResolvConfContradiction`]: crate::error::ConfigError::ResolvConfContradiction
    /// [`ConfigError::TooManyNameservers`]: crate::error::ConfigError::TooManyNameservers
    #[cfg_attr(
        feature = "netstack",
        doc = "",
        doc = "A sandbox on the native network stack names the stack's own nameserver, \
               which [`NetStack::nameservers`](crate::NetStack::nameservers) returns."
    )]
    pub fn nameservers(mut self, nameservers: impl IntoIterator<Item = IpAddr>) -> Self {
        self.nameservers = nameservers.into_iter().collect();
        self
    }

    /// Has the sandbox's resolver wait at least `wait` for the
    /// [`nameservers`](Self::nameservers) to answer, or as long as it can where
    /// that is less. `None`, the default, leaves each resolver its own time.
    ///
    /// The managed `/etc/resolv.conf` then carries an `options` line beside the
    /// nameservers, with a `timeout` of `wait` in seconds, from 5 to 60, and four
    /// `attempts`. Left alone, a resolver commonly gives up within ten seconds.
    /// Each reads the two values its own way: with a `wait` of a minute or more,
    /// glibc and Go go on for two minutes and longer, and musl for one. A program
    /// can give up sooner than its resolver.
    ///
    /// `wait` is kept in whole seconds, rounded up. A mount of the caller's own
    /// that replaces the managed file replaces the line with it. Otherwise
    /// [`build`](Self::build) refuses a wait where no nameserver is named with
    /// [`ConfigError::ResolverWaitWithoutNameservers`], since the line would have
    /// no file to go in.
    ///
    /// [`ConfigError::ResolverWaitWithoutNameservers`]: crate::error::ConfigError::ResolverWaitWithoutNameservers
    #[cfg_attr(
        feature = "netstack",
        doc = "",
        doc = "A sandbox on a native network stack that asks its caller about a name before \
               answering takes the wait \
               [`NetStack::resolver_wait`](crate::NetStack::resolver_wait) returns."
    )]
    pub fn resolver_wait(mut self, wait: impl Into<Option<Duration>>) -> Self {
        self.resolver_wait = wait.into().map(|wait| {
            let partial = u64::from(wait.subsec_nanos() > 0);
            wait.as_secs().saturating_add(partial)
        });
        self
    }

    /// Controls whether the library contributes any mount of its own
    /// (default `true`).
    ///
    /// Set to `false`, the sandbox carries exactly the mounts the caller
    /// declared through [`bind`](Self::bind), [`bind_ro`](Self::bind_ro),
    /// [`raw_mount`](Self::raw_mount), and [`mount`](Self::mount), and nothing
    /// else — no `/proc`, no `/dev`, no `/tmp`, no `resolv.conf`. **A managed
    /// mount introduced in a later release is suppressed too**, which is the
    /// point: the individual toggles can only turn off the mounts that exist
    /// today, so they cannot protect a consumer from one added tomorrow.
    ///
    /// That makes this the mount-side counterpart of
    /// [`base_env`](Self::base_env), and the setting for a consumer whose
    /// output depends on the exact filesystem the command sees.
    ///
    /// Combining it with an explicit `mount_*(true)` is a contradiction and
    /// is refused by [`build`](Self::build) rather than resolved silently.
    /// Leaving those toggles alone is not a contradiction, so
    /// `managed_mounts(false)` on its own is all it takes.
    ///
    /// One mount the profile must then declare for itself is a procfs; see
    /// [`mount_proc`](Self::mount_proc) for why, and for the error a profile
    /// that declares none is refused with. On the [host's
    /// root](Self::host_rootfs), the host's `/dev` is then in view, and none
    /// of its devices opens: a device the command needs is one the caller
    /// binds.
    pub fn managed_mounts(mut self, managed: bool) -> Self {
        self.managed_mounts = Some(managed);
        self
    }

    /// Allows the command vsock (default `false`).
    ///
    /// Vsock passes through no network namespace. From any, it reaches the
    /// hypervisor's host from a virtual machine guest, and the host's own
    /// services where the host runs vsock loopback. What answers there runs
    /// outside the sandbox: under WSL2, it starts a Windows program as the
    /// Windows user. The launch therefore refuses it under every
    /// [network](Self::network), [`Network::Host`] included, through the filter
    /// that type's documentation describes. The filter also refuses
    /// `io_uring_setup` and x86's `socketcall`, which create a socket out of its
    /// sight, so no 32-bit glibc program creates a socket under it.
    ///
    /// Set to `true`, the filter refuses none of these, and is installed only
    /// where a Landlock network grant needs it. Allow it for a command that uses
    /// vsock, and beside [`Network::Host`] for one that needs io_uring or a
    /// 32-bit glibc program's sockets.
    /// [`resolved_inputs`](crate::spec::Cage::resolved_inputs) reports what the
    /// filter refuses as [`network_filter`](crate::ResolvedInputs::network_filter).
    ///
    /// ```toml
    /// allow-vsock = true
    /// ```
    pub fn allow_vsock(mut self, allow: bool) -> Self {
        self.allow_vsock = Some(allow);
        self
    }

    /// Controls whether the command is kept in the mount namespace it was given
    /// where the sandbox's mounts rest on a name (default `true`).
    ///
    /// A mount inside a tree the command can write stands at an entry of that
    /// tree. The kernel refuses renaming or removing the entry, and only to a
    /// process of the mount namespace the mount is in. A command that leaves the
    /// namespace can put an entry of its own there, for the host's tools and the
    /// next sandbox to read in its place, and can move a hidden one to a name
    /// the hide does not cover. What each mount covers stays covered either way.
    ///
    /// So the launch installs the *mount filter* where the profile holds one of
    /// these: a path made [read-only](Self::read_only); a
    /// [hidden](Self::hide) path in a tree the command can write, the root
    /// included; or any other mount inside a writable [bind](Self::bind), an
    /// [overlay](Self::overlay_at), or a tree a
    /// [raw mount](Self::raw_mount) brought. It installs it wherever
    /// [no writable mount runs a program](Self::noexec_writable) too, since one
    /// the command mounts itself would. The filter refuses the command, and
    /// everything it runs, changing the sandbox's mounts and creating or entering
    /// another mount namespace, and answers `clone3` as a kernel without it does.
    /// User namespaces, and every other kind, are left to the command.
    ///
    /// Under the filter a command cannot build a sandbox of its own, as `bwrap`
    /// does, nor mount a filesystem. Set to `false`, the filter is never
    /// installed, and the command can replace the names the profile rests on,
    /// which suits a profile whose trees the command is trusted with.
    /// [`resolved_inputs`](crate::spec::Cage::resolved_inputs) reports the filter
    /// as [`mount_filter`](crate::ResolvedInputs::mount_filter), and `None` where
    /// a launch installs none.
    ///
    /// ```toml
    /// mount-filter = false
    /// ```
    pub fn mount_filter(mut self, filter: bool) -> Self {
        self.mount_filter = Some(filter);
        self
    }

    /// Controls whether the library's deterministic base environment is
    /// composed under the caller's variables (default `true`).
    ///
    /// Set to `false`, the command's environment is exactly the pairs given
    /// to [`env`](Self::env) and [`envs`](Self::envs) — neither `PATH` nor
    /// `HOME` is supplied, and **no variable the library may add to its base in a
    /// later release is supplied either**. That is what this exists for: a
    /// caller can override base variables it knows the names of, but only an
    /// exact environment excludes one it cannot yet name.
    ///
    /// A command resolved through [`path_lookup`](Self::path_lookup) needs a
    /// `PATH` to search. With no base and no `PATH` of the caller's own there
    /// is nothing to search, and [`build`](Self::build) says so rather than
    /// searching a `PATH` the command will not have.
    pub fn base_env(mut self, base: bool) -> Self {
        self.base_env = Some(base);
        self
    }

    /// The configured rootfs, when a plain one is set.
    ///
    /// `None` for an overlay-rooted cage, whose base is the first lower of
    /// [`get_overlay`](Self::get_overlay), for an
    /// [empty root](Self::get_empty_rootfs), and for a builder with no root at
    /// all — which [`build`](Self::build) rejects.
    pub fn get_rootfs(&self) -> Option<&Path> {
        self.rootfs.as_deref()
    }

    /// Whether the sandbox is rooted on an [empty root](Self::empty_rootfs).
    pub fn get_empty_rootfs(&self) -> bool {
        self.empty_rootfs
    }

    /// The configured overlay root, when one is set.
    pub fn get_overlay(&self) -> Option<&Overlay> {
        self.overlay.as_ref()
    }

    /// Whether the sandbox is rooted on the [host's own root](Self::host_rootfs).
    pub fn get_host_rootfs(&self) -> bool {
        self.host_rootfs
    }

    /// Whether a plain or an overlay root is [made
    /// read-only](Self::read_only_rootfs) to the command. An empty root and the
    /// host's own are read-only whatever this says.
    pub fn get_read_only_rootfs(&self) -> bool {
        self.read_only_rootfs
    }

    /// Whether every mount the command can write [runs no
    /// program](Self::noexec_writable).
    pub fn get_noexec_writable(&self) -> bool {
        self.noexec_writable
    }

    /// The default hides of the host's root taken back with
    /// [`reveal`](Self::reveal), in the order they were named.
    pub fn get_reveal(&self) -> &[PathBuf] {
        &self.reveal
    }

    /// The configured command path.
    pub fn get_command(&self) -> Option<&Path> {
        self.command.as_deref()
    }

    /// The command's arguments, excluding the conventional `argv[0]`.
    pub fn get_args(&self) -> &[OsString] {
        &self.args
    }

    /// Whether a bare command name is resolved against the sandbox's `PATH`.
    pub fn get_path_lookup(&self) -> bool {
        self.path_lookup
    }

    /// The caller-set environment variables, in the order they were set.
    ///
    /// These are the caller's additions; the command's full environment is
    /// these composed over the library's deterministic base.
    pub fn get_envs(&self) -> impl Iterator<Item = (&OsStr, &OsStr)> {
        self.env
            .iter()
            .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
    }

    /// Every mount the caller added, in the order they were added and the
    /// order they are applied.
    ///
    /// This is the whole picture. [`get_binds`](Self::get_binds) and
    /// [`get_raw_mounts`](Self::get_raw_mounts) narrow it to one kind, at the
    /// cost of the relative order between the kinds.
    pub fn get_mounts(&self) -> &[Mount] {
        &self.mounts
    }

    /// The bind mounts the sandbox carries, in the order they were added.
    pub fn get_binds(&self) -> impl Iterator<Item = &Bind> {
        self.mounts.iter().filter_map(|mount| match mount {
            Mount::Bind(bind) => Some(bind),
            Mount::Raw(_)
            | Mount::Symlink(_)
            | Mount::Hide(_)
            | Mount::ReadOnly(_)
            | Mount::Overlay(_)
            | Mount::HideMatching(_) => None,
        })
    }

    /// The raw mounts the sandbox carries, in the order they were added.
    pub fn get_raw_mounts(&self) -> impl Iterator<Item = &RawMount> {
        self.mounts.iter().filter_map(|mount| match mount {
            Mount::Raw(raw) => Some(raw),
            Mount::Bind(_)
            | Mount::Symlink(_)
            | Mount::Hide(_)
            | Mount::ReadOnly(_)
            | Mount::Overlay(_)
            | Mount::HideMatching(_) => None,
        })
    }

    /// The sandbox's network posture.
    pub fn get_network(&self) -> Network {
        self.network
    }

    /// Whether the managed `resolv.conf` is wanted: the
    /// [`resolv_conf`](Self::resolv_conf) setting, with the managed-mount
    /// master switch folded in, and with the caller's own claim on the target.
    ///
    /// A mount or a symlink of the caller's at `/etc/resolv.conf`, a host tree
    /// bound or moved over a directory above it, an overlay mounted there, or a
    /// symlink at such a directory, replaces the managed file, so this answers
    /// `false` for a sandbox carrying one. A path made
    /// [read-only](Self::read_only) there brings no tree of its own and replaces
    /// nothing: the managed file is placed first, and is read-only with the
    /// rest.
    ///
    /// The library places the file [`nameservers`](Self::nameservers) composes
    /// where it names some, under any network. Otherwise it binds the host's own
    /// under [`Network::Host`], except under the [host's own
    /// root](Self::host_rootfs), whose `/etc` is the host's already. A caller
    /// deciding whether to name nameservers, as `fcage` does for a native-stack
    /// run, reads this to honor the same opt-outs and to yield to the same
    /// mounts.
    pub fn get_resolv_conf(&self) -> bool {
        self.managed(self.resolv_conf) && !self.mounts.iter().any(claims_resolv_conf)
    }

    /// The nameservers the sandbox's `resolv.conf` names; see
    /// [`nameservers`](Self::nameservers).
    pub fn get_nameservers(&self) -> &[IpAddr] {
        &self.nameservers
    }

    /// How long the sandbox's resolver is to wait for an answer, in whole
    /// seconds, or `None` where it keeps its own time; see
    /// [`resolver_wait`](Self::resolver_wait).
    pub fn get_resolver_wait(&self) -> Option<Duration> {
        self.resolver_wait.map(Duration::from_secs)
    }

    /// Whether the sandbox gets its own PID namespace.
    pub fn get_pid_namespace(&self) -> bool {
        self.pid_namespace
    }

    /// Whether `/proc` is mounted: the [`mount_proc`](Self::mount_proc)
    /// setting, with the [`managed_mounts`](Self::managed_mounts) master switch
    /// folded in.
    pub fn get_mount_proc(&self) -> bool {
        self.managed(self.mount_proc)
    }

    /// Whether the minimal `/dev` is assembled: the
    /// [`mount_dev`](Self::mount_dev) setting, with the
    /// [`managed_mounts`](Self::managed_mounts) master switch folded in.
    pub fn get_mount_dev(&self) -> bool {
        self.managed(self.mount_dev)
    }

    /// Whether a tmpfs is mounted on `/tmp`: the
    /// [`mount_tmp`](Self::mount_tmp) setting, with the
    /// [`managed_mounts`](Self::managed_mounts) master switch folded in.
    pub fn get_mount_tmp(&self) -> bool {
        self.managed(self.mount_tmp)
    }

    /// The size the managed `/tmp` is held to, in bytes, when one is set; see
    /// [`tmp_size`](Self::tmp_size).
    pub fn get_tmp_size(&self) -> Option<u64> {
        self.tmp_size
    }

    /// The size the managed `/dev/shm` is held to, in bytes, when one is set;
    /// see [`shm_size`](Self::shm_size).
    pub fn get_shm_size(&self) -> Option<u64> {
        self.shm_size
    }

    /// Whether the library contributes any mount of its own.
    pub fn get_managed_mounts(&self) -> bool {
        self.managed_mounts.unwrap_or(true)
    }

    /// Whether the command can use vsock; see [`allow_vsock`](Self::allow_vsock).
    pub fn get_allow_vsock(&self) -> bool {
        self.allow_vsock.unwrap_or(false)
    }

    /// Whether the command is kept in the mount namespace it was given where the
    /// sandbox's mounts rest on a name; see
    /// [`mount_filter`](Self::mount_filter).
    pub fn get_mount_filter(&self) -> bool {
        self.mount_filter.unwrap_or(true)
    }

    /// Whether the library's deterministic base environment is composed under
    /// the caller's variables.
    pub fn get_base_env(&self) -> bool {
        self.base_env.unwrap_or(true)
    }

    /// Resolves one managed-mount toggle: the caller's explicit choice or the
    /// default, and never established when the managed profile as a whole is
    /// opted out of.
    ///
    /// The master switch wins here rather than being a contradiction, because
    /// [`build`](Self::build) has already refused the only combination where
    /// the two genuinely disagree — an explicit `true` under
    /// `managed_mounts(false)`.
    fn managed(&self, toggle: Option<bool>) -> bool {
        self.get_managed_mounts() && toggle.unwrap_or(true)
    }

    /// The sandbox's hostname, when one is set.
    pub fn get_hostname(&self) -> Option<&OsStr> {
        self.hostname.as_deref()
    }

    /// The command's working directory inside the sandbox, when one is set.
    pub fn get_current_dir(&self) -> Option<&Path> {
        self.workdir.as_deref()
    }

    /// The command's standard-input disposition.
    pub fn get_stdin(&self) -> &Stdio {
        &self.stdin
    }

    /// The command's standard-output disposition.
    pub fn get_stdout(&self) -> &Stdio {
        &self.stdout
    }

    /// The command's standard-error disposition.
    pub fn get_stderr(&self) -> &Stdio {
        &self.stderr
    }

    /// The tie to the caller's lifetime as stated: `Some` where
    /// [`stop_with_caller`](Self::stop_with_caller) or a profile's
    /// `stop-with-caller` set it, and `None` where nothing did, which a launch
    /// that runs the command reads as no tie, and [`Cage::start`] as a tie.
    ///
    /// A consumer whose own default differs, as `fcage`'s does, applies it
    /// where this is `None`.
    ///
    /// [`Cage::start`]: crate::spec::Cage::start
    pub fn get_stop_with_caller(&self) -> Option<bool> {
        self.stop_with_caller
    }

    /// The requested identity map.
    pub fn get_identity_map(&self) -> &IdentityMap {
        &self.identity_map
    }

    /// The identity the command runs as inside the sandbox, when one is set.
    pub fn get_run_as(&self) -> Option<&Identity> {
        self.run_as.as_ref()
    }

    /// The identity the single-identity map presents the caller to the
    /// command as, when one is set.
    pub fn get_present_as(&self) -> Option<PresentedIdentity> {
        self.present_as
    }

    /// The configured resource limits, ordered by resource.
    pub fn get_rlimits(&self) -> impl Iterator<Item = (Resource, Limit, Limit)> {
        self.rlimits
            .iter()
            .map(|(resource, (soft, hard))| (*resource, *soft, *hard))
    }

    /// The directory each launch's cgroup is created beneath, if one is set.
    pub fn get_cgroup_parent(&self) -> Option<&Path> {
        self.cgroup.parent.as_deref()
    }

    /// The configured cgroup limits, one of each kind, in a fixed order.
    pub fn get_cgroup_limits(&self) -> Vec<CgroupLimit> {
        self.cgroup.limits()
    }

    /// Whether the cgroup limits need a cgroup parent; see
    /// [`cgroup_required`](Self::cgroup_required).
    pub fn get_cgroup_required(&self) -> bool {
        self.cgroup.required()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::Cage;

    #[test]
    fn the_last_root_call_wins_among_all_three() {
        let empty = Cage::builder()
            .rootfs("/srv/rootfs")
            .overlay_rootfs("/srv/base", "/tmp/upper")
            .empty_rootfs();
        assert!(empty.get_empty_rootfs());
        assert!(empty.get_rootfs().is_none() && empty.get_overlay().is_none());

        let plain = empty.clone().rootfs("/srv/rootfs");
        assert!(!plain.get_empty_rootfs());
        let overlaid = empty.overlay_rootfs("/srv/base", "/tmp/upper");
        assert!(!overlaid.get_empty_rootfs());
    }

    /// Every root setter forgets the root any other gave, the host's own among
    /// them, so after any two calls the second is the only root.
    #[test]
    fn each_root_call_forgets_the_root_before_it() {
        type Setter = fn(CageBuilder) -> CageBuilder;
        let roots: [(&str, Setter); 4] = [
            ("rootfs", |builder| builder.rootfs("/srv/rootfs")),
            ("overlay", |builder| {
                builder.overlay_rootfs("/srv/base", "/tmp/upper")
            }),
            ("empty_rootfs", CageBuilder::empty_rootfs),
            ("host_rootfs", CageBuilder::host_rootfs),
        ];
        for (first, set_first) in roots {
            for (last, set_last) in roots {
                let builder = set_last(set_first(Cage::builder()));
                for (root, held) in [
                    ("rootfs", builder.get_rootfs().is_some()),
                    ("overlay", builder.get_overlay().is_some()),
                    ("empty_rootfs", builder.get_empty_rootfs()),
                    ("host_rootfs", builder.get_host_rootfs()),
                ] {
                    assert_eq!(held, root == last, "{first} then {last}: {root}");
                }
            }
        }
    }

    #[test]
    fn a_symlink_at_or_above_resolv_conf_claims_it() {
        let host = Cage::builder().rootfs("/tmp").network(Network::Host);
        assert!(host.get_resolv_conf());
        for path in ["/etc/resolv.conf", "/etc"] {
            let linked = host.clone().symlink("/run/resolver", path);
            assert!(!linked.get_resolv_conf(), "{path}");
        }
        assert!(host.symlink("/run/x", "/etc/hosts").get_resolv_conf());
    }

    /// The same signal answers for the caller's own claim on the target, so a
    /// consumer composing its own bind yields to exactly the mounts the
    /// library's bind yields to.
    #[test]
    fn a_callers_claim_on_the_target_turns_the_resolv_conf_bind_off() {
        for claimed in [
            Cage::builder().bind_ro("/etc/hosts", "/etc/resolv.conf"),
            Cage::builder().bind_ro("/etc/hosts", "/etc/./resolv.conf"),
            Cage::builder().raw_mount(
                RawMount::new("/etc/resolv.conf")
                    .source("/etc/hosts")
                    .flags(0x1000), // MS_BIND
            ),
            // Any kind of mount at the target itself claims it.
            Cage::builder().raw_mount(RawMount::new("/etc/resolv.conf").fstype("tmpfs")),
            // A host tree over a directory above it: a bind, a raw bind, a move.
            Cage::builder().bind("/srv/etc", "/etc"),
            Cage::builder().bind_ro("/srv/etc", "/etc"),
            Cage::builder().raw_mount(RawMount::new("/etc").source("/srv/etc").flags(0x1000)),
            Cage::builder().raw_mount(RawMount::new("/etc").source("/srv/etc").flags(0x2000)),
        ] {
            assert!(!claimed.get_resolv_conf(), "{:?}", claimed.get_mounts());
        }

        for unclaimed in [
            Cage::builder(),
            Cage::builder().bind_ro("/etc/hosts", "/etc/hosts"),
            // A fresh filesystem above the target is the sandbox's own.
            Cage::builder().raw_mount(RawMount::new("/etc").fstype("tmpfs")),
            // A remount and a propagation change bring no mount at all.
            Cage::builder().raw_mount(RawMount::new("/etc/resolv.conf").flags(0x20)),
            Cage::builder().raw_mount(RawMount::new("/etc").flags(1 << 18)),
            // A target the build refuses names nothing.
            Cage::builder().bind_ro("/etc/hosts", "etc/resolv.conf"),
        ] {
            assert!(unclaimed.get_resolv_conf(), "{:?}", unclaimed.get_mounts());
        }
    }

    #[test]
    fn overriding_the_rootfs_clears_an_overlay() {
        // A consumer overriding an untrusted profile's rootfs must not be left
        // with the overlay that profile configured; the last root call wins.
        let builder = Cage::builder()
            .overlay_rootfs("/srv/base", "/tmp/upper")
            .rootfs("/srv/rootfs/alpine");
        assert_eq!(builder.overlay, None);
        assert_eq!(
            builder.rootfs.as_deref(),
            Some(Path::new("/srv/rootfs/alpine"))
        );
    }
}
