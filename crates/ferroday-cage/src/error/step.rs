//! The steps of a sandbox's setup, as a failure names them and as the setup's
//! error pipe carries them.

use crate::wire::wire_enum;

wire_enum! {
    /// A step of the sandbox setup sequence, performed in the child process.
    ///
    /// When a setup step fails inside the sandbox process, the failure is
    /// reported to the caller as [`Error::Setup`], naming the step and the
    /// `errno` the kernel returned.
    ///
    /// The explicit discriminants are the wire encoding of the setup-error
    /// pipe, which both ends of a single build write and read. They are an
    /// implementation detail: a step inserted in a later release renumbers the
    /// ones after it, and no discriminant is guaranteed to denote the same step
    /// across versions. Do not persist, transmit, or compare them — match on
    /// the variant, and use [`Display`](std::fmt::Display) for a human-readable
    /// name.
    ///
    /// [`Error::Setup`]: crate::error::Error::Setup
    #[non_exhaustive]
    pub enum SetupStep {
        /// Unshare into the new namespaces.
        Unshare = 1 => "unsharing the namespaces",
        /// Write `deny` to `/proc/self/setgroups`.
        DenySetgroups = 2 => "denying setgroups",
        /// Write the single-identity gid map.
        WriteGidMap = 3 => "writing the gid map",
        /// Write the single-identity uid map.
        WriteUidMap = 4 => "writing the uid map",
        /// Set the sandbox hostname.
        SetHostname = 5 => "setting the hostname",
        /// Bring up the loopback interface in the isolated network namespace.
        ConfigureLoopback = 6 => "bringing up the loopback interface",
        /// Make mount propagation recursively private.
        PrivatizeMounts = 7 => "making mount propagation private",
        /// Bind the rootfs onto itself so it becomes a mount point.
        BindRootfs = 8 => "binding the rootfs onto itself",
        /// Enter the rootfs mount point.
        EnterRootfs = 9 => "entering the rootfs mount point",
        /// Create a missing mount target inside the rootfs.
        CreateMountTarget = 10 => "creating a mount target",
        /// Open a mount target inside the rootfs.
        OpenMountTarget = 11 => "opening a mount target",
        /// Mount a tmpfs.
        MountTmpfs = 12 => "mounting a tmpfs",
        /// Mount a devpts instance.
        MountDevpts = 13 => "mounting devpts",
        /// Bind-mount a host path into the rootfs.
        BindMount = 14 => "bind-mounting",
        /// Remount a bind mount read-only.
        RemountReadOnly = 15 => "remounting a bind mount read-only",
        /// Create a symlink inside the rootfs.
        CreateSymlink = 16 => "creating a symlink",
        /// Pivot the root into the rootfs.
        PivotRoot = 17 => "pivoting into the rootfs",
        /// Lazily detach the old root mount.
        DetachOldRoot = 18 => "detaching the old root",
        /// Change directory to the new root.
        ChdirNewRoot = 19 => "changing to the new root directory",
        /// Change to the configured working directory.
        ChdirWorkdir = 20 => "changing to the working directory",
        /// Execute the command.
        Exec = 21 => "executing the command",
        /// Reset the inherited signal dispositions and mask.
        ResetSignals = 22 => "resetting the inherited signal state",
        /// Fork the sandbox init process.
        ForkInit = 23 => "forking the sandbox init process",
        /// Send the supervisor's pidfd back to the caller.
        SendPidfd = 24 => "publishing the supervisor pidfd",
        /// Mount a fresh procfs instance.
        MountProc = 25 => "mounting a fresh procfs",
        /// Perform a raw mount.
        MountRaw = 26 => "performing a raw mount",
        /// Sweep inherited file descriptors, having first held each standard
        /// stream number the caller left closed.
        SweepFds = 27 => "sweeping inherited file descriptors",
        /// Fork the command process.
        ForkCommand = 28 => "forking the command process",
        /// Open the descriptors the supervisor watches the command through: a
        /// pidfd for the command, and the descriptor its children's `SIGCHLD`
        /// arrives on.
        WatchCommand = 29 => "opening the descriptors the supervisor watches the command through",
        /// Wire the command's standard streams.
        WireStdio = 30 => "wiring the command's standard streams",
        /// Drop or reduce the command's capabilities.
        DropCapabilities = 31 => "dropping capabilities",
        /// Set the no-new-privileges flag before restricting the command.
        SetNoNewPrivs = 32 => "setting the no-new-privileges flag",
        /// Create the Landlock ruleset.
        LandlockCreateRuleset = 33 => "creating the Landlock ruleset",
        /// Add a rule to the Landlock ruleset.
        LandlockAddRule = 34 => "adding a Landlock rule",
        /// Enforce the Landlock ruleset on the command.
        LandlockRestrictSelf = 35 => "enforcing the Landlock ruleset",
        /// Install the seccomp filter.
        InstallSeccomp = 36 => "installing the seccomp filter",
        /// Wait at the launch gate for the caller to attach a network stack and
        /// release the command.
        AwaitNetworkStack = 37 => "waiting for the network stack to attach",
        /// Wait for the caller's delegate to establish the identity map.
        AwaitIdentityMap = 38 => "waiting for the identity map to be established",
        /// Lock the securebits that preserve capabilities across the identity
        /// switch.
        SetSecurebits = 39 => "locking the securebits for the identity switch",
        /// Set the command's supplementary groups.
        SetGroups = 40 => "setting the supplementary groups",
        /// Switch to the command's gid.
        SetGid = 41 => "switching to the command gid",
        /// Switch to the command's uid.
        SetUid = 42 => "switching to the command uid",
        /// Mount the overlay that roots an overlay-rooted cage.
        MountOverlayRoot = 43 => "mounting the overlay root",
        /// Apply a resource limit to the command.
        SetRlimit = 44 => "applying a resource limit",
        /// Start the sandbox's own session, detaching it from the caller's
        /// controlling terminal.
        NewSession = 45 => "starting the sandbox's own session",
        /// Make the launch's pseudoterminal the controlling terminal of the
        /// sandbox's session.
        SetControllingTerminal = 46 => "making the sandbox's pseudoterminal its controlling terminal",
        /// Enter the nested user namespace that locks the sandbox's mount flags.
        NestedUnshare = 47 => "entering the nested user namespace",
        /// Write `deny` to the nested user namespace's `setgroups`.
        NestedDenySetgroups = 48 => "denying setgroups in the nested user namespace",
        /// Write the nested user namespace's gid map.
        NestedWriteGidMap = 49 => "writing the nested user namespace's gid map",
        /// Write the nested user namespace's uid map.
        NestedWriteUidMap = 50 => "writing the nested user namespace's uid map",
        /// Wait for the sandbox's own delegate to establish the nested user
        /// namespace's identity map.
        AwaitNestedIdentityMap = 51 => "waiting for the nested identity map to be established",
        /// Open the procfs the nested user namespace's identity map is
        /// established through.
        OpenSandboxProcfs = 52 => "opening the procfs the nested identity map is established through",
        /// Create or operate the gate the nested identity map is established
        /// across.
        NestedMapGate = 53 => "operating the nested identity-map gate",
        /// Mark the sandbox's root mount `nosuid`.
        NosuidRootfs = 54 => "marking the root mount nosuid",
        /// Give the sandbox a session keyring of its own, in place of the one
        /// the caller's session carries, or, where the kernel refuses that,
        /// install the filter that refuses the sandbox the key syscalls.
        ReplaceSessionKeyring = 55 => "replacing the inherited session keyring",
        /// Allocate the sandbox's pseudoterminal from the `/dev/ptmx` the
        /// sandbox sees, and establish its size and line discipline.
        AllocateTerminal = 56 => "allocating the sandbox's pseudoterminal",
        /// Hand the primary of the sandbox's pseudoterminal back to the caller.
        SendTerminal = 57 => "handing the sandbox's pseudoterminal to the caller",
        /// Install the network filter, the seccomp filter a command carries
        /// where its sandbox has a network namespace of its own or it is held
        /// to Landlock's network rights, which refuses the routes out that the
        /// namespace or the rights do not cover. See
        /// [`Network::Isolated`](crate::Network::Isolated).
        InstallNetworkFilter = 58 => "installing the network filter",
        /// Mount the tmpfs an empty root is made of, on top of the sandbox's
        /// inherited root. See [`CageBuilder::empty_rootfs`](crate::CageBuilder::empty_rootfs).
        MountEmptyRoot = 59 => "mounting the empty root",
        /// Make an empty root read-only once the mount profile is in place.
        ReadOnlyEmptyRoot = 60 => "making the empty root read-only",
        /// Move a sandbox that keeps the caller's session into a process group
        /// of its own, out of the caller's.
        NewProcessGroup = 61 => "moving the sandbox into a process group of its own",
        /// Make the sandbox's process group the foreground of the caller's
        /// terminal, which the caller lends it for the launch.
        TakeForeground = 62 => "giving the sandbox's process group the terminal's foreground",
        /// Wait for the launch stage to exit before the command is forked,
        /// where the sandbox has a process group of its own in the caller's
        /// session.
        AwaitLaunchStage = 63 => "waiting for the launch stage to exit",
        /// Clone the host's mount tree as the sandbox's root and make every
        /// mount of it read-only; see
        /// [`CageBuilder::host_rootfs`](crate::CageBuilder::host_rootfs).
        MountHostRoot = 64 => "mounting the host's root, read-only",
        /// Hide a path; see [`CageBuilder::hide`](crate::CageBuilder::hide).
        HidePath = 65 => "hiding a path",
        /// Make a path read-only where it stands; see
        /// [`CageBuilder::read_only`](crate::CageBuilder::read_only).
        ReadOnlyPath = 66 => "making a path read-only",
        /// Move the launch stage into the sandbox's cgroup, through the
        /// `cgroup.procs` the caller opened, before any namespace is created.
        JoinCgroup = 67 => "joining the sandbox's cgroup",
        /// Place a read-only file of the launch's own over its target; see
        /// [`CageBuilder::nameservers`](crate::CageBuilder::nameservers).
        PlaceFile = 68 => "placing a file of the sandbox's own",
        /// Hold the name of a path made read-only, binding each directory
        /// between it and the nearest mount above it onto itself; see
        /// [`ReadOnly`](crate::ReadOnly).
        HoldReadOnlyName = 69 => "holding the name of a read-only path",
        /// Install the seccomp filter with the listener its reports are made
        /// through; see
        /// `CageBuilder::seccomp_reports`.
        InstallSeccompListener = 70 => "installing the seccomp filter with its listener",
        /// Hand the seccomp filter's listener to the caller, on a channel of
        /// the launch's own. `EDEADLK` where the filter would refuse the hand-over
        /// itself, which the stage checks before installing it.
        HandOverSeccompListener = 71 => "handing the seccomp filter's listener to the caller",
        /// Join a running sandbox's namespaces, for a further command run in
        /// it; see `Running::exec`. `ETIMEDOUT` where the further command did
        /// not reach its exec within the bound that call states, as where
        /// another process of the sandbox stopped it.
        JoinSandbox = 72 => "joining the running sandbox's namespaces",
        /// Mount an overlay at a path inside the sandbox; see
        /// `CageBuilder::overlay_at`.
        MountOverlay = 73 => "mounting an overlay",
        /// Make a process of the launch not dumpable, which holds a copy of the
        /// caller's address space: the command's before its exec, and a launch
        /// stage that supervises from outside.
        SetNotDumpable = 74 => "making a process of the launch not dumpable",
        /// Install the process filter, the seccomp filter a command carries
        /// where the Landlock signal scope holds it and it shares the PID
        /// namespace of processes outside the sandbox, which refuses changing
        /// their resource limits and scheduling. See the `hardening` feature's
        /// `LandlockScope::Signal`.
        InstallProcessFilter = 75 => "installing the process filter",
        /// Install the mount filter, the seccomp filter a command carries where
        /// the sandbox's mounts rest on a name in a tree the command can write,
        /// or where no writable mount runs a program, which keeps it in the mount
        /// namespace it was given. See `CageBuilder::mount_filter`.
        InstallMountFilter = 76 => "installing the mount filter",
        /// Follow a mount target that a symbolic link leads into a procfs,
        /// which is refused: a procfs resolves such a link, `/proc/self` above
        /// all, for the process that reads it, so the sandbox's setup would
        /// mount over its own entry and the command would find another. Always
        /// `ELOOP`. See
        /// [`ConfigError::MountTargetOwnProcess`](crate::ConfigError::MountTargetOwnProcess).
        FollowMountTargetIntoProc = 77 => "following a mount target's link into /proc, where the command could find another process's entry than the one covered",
        /// Make a sandbox's own root read-only, the mounts its tree carries before
        /// the profile is mounted and the root itself once it is. See
        /// `CageBuilder::read_only_rootfs`.
        ReadOnlyRoot = 78 => "making the root read-only",
        /// Make a bind or an overlay the command can write `noexec`, every mount
        /// beneath it included. `ENOSYS` below Linux 5.12, which cannot. See
        /// `CageBuilder::noexec_writable`.
        NoexecMount = 79 => "making a writable mount noexec",
        /// Install the memfd filter, the seccomp filter a command carries where
        /// no writable mount runs a program, which refuses it an executable file
        /// in memory. See `CageBuilder::noexec_writable`.
        InstallMemfdFilter = 80 => "installing the memfd filter",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every step decodes back to itself, and every step names itself in prose.
    ///
    /// The round trip is structural now — the decoder's match arms are the same
    /// literals the variants are declared with, so a value used twice is a
    /// duplicate discriminant and a duplicate pattern, both of which the
    /// compiler refuses. What this still checks is that the list of steps and
    /// the encoding agree about which values exist, and that no step was left
    /// without a description.
    #[test]
    fn setup_step_wire_round_trip() {
        for &step in SetupStep::ALL {
            assert_eq!(SetupStep::from_wire(step.wire()), Some(step));
            assert!(!step.describe().is_empty(), "{step:?} describes itself");
        }
    }

    #[test]
    fn setup_step_unknown_wire_value_is_rejected() {
        assert_eq!(SetupStep::from_wire(0), None);
        assert_eq!(SetupStep::from_wire(SetupStep::past_the_last()), None);
        assert_eq!(SetupStep::from_wire(u32::MAX), None);
    }
}
