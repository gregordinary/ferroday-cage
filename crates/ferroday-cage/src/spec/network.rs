//! The sandbox's network posture: the host's network, a namespace of its own
//! with loopback alone, or one with no interface at all.

/// The sandbox's network posture.
///
/// [`Isolated`](Self::Isolated) and [`None`](Self::None) give the sandbox a
/// network namespace of its own. Vsock passes through no network namespace, so
/// a sandbox under any posture, [`Host`](Self::Host) included, also carries a
/// seccomp filter that refuses it and the routes by which a socket is created
/// out of a filter's sight, unless
/// [`CageBuilder::allow_vsock`](crate::CageBuilder::allow_vsock) allows vsock:
///
/// - An `AF_VSOCK` socket is refused with `EAFNOSUPPORT`. From any network
///   namespace, vsock reaches the hypervisor's host from a virtual machine
///   guest, and the host's own services where the host runs vsock loopback.
/// - `ioctl` with `VHOST_VSOCK_SET_GUEST_CID` or `VHOST_VSOCK_SET_RUNNING` is
///   refused with `ENOTTY`. A process that opens the host's
///   `/dev/vhost-vsock`, where a bind brings it into view, plays a virtual
///   machine's driver, and the device carries the connections its queues hold
///   to the host's vsock services. Without its guest's context id and its
///   start, it carries none.
/// - `io_uring_setup` is refused with `ENOSYS`. A ring creates sockets of its
///   own, which no syscall filter sees.
/// - On x86, socket creation through `socketcall` is refused with
///   `EAFNOSUPPORT`, whatever the family. `socketcall` passes the address
///   family by pointer, where a filter cannot read it, and 64-bit code reaches
///   it through `int 0x80`. A 32-bit glibc program creates every socket that
///   way, so it creates none in such a sandbox, and reads each family as one
///   the kernel does not offer. A musl program tries the direct call first,
///   and a 64-bit program always makes it, so both create sockets as usual.
///
/// Each answer is the one a kernel without the facility gives, so a program
/// that probes for one reads it as absent. Every other address family is the
/// namespace's to govern, or, as Bluetooth and NFC are, one the kernel refuses
/// in any network namespace but the host's. A seccomp policy of the hardening layer is installed
/// after the filter. Where both refuse a syscall with an errno, the command
/// sees the policy's. [`ResolvedInputs::network_filter`](crate::ResolvedInputs::network_filter)
/// records the refusals.
///
/// A host that cannot install the filter fails the launch at
/// [`SetupStep::InstallNetworkFilter`](crate::SetupStep::InstallNetworkFilter).
/// [`host::seccomp_available`](crate::host::seccomp_available) reports whether
/// this process can install one. Under any posture, a Landlock network grant of
/// the hardening layer has the filter refuse the sockets the grant does not
/// govern that reach a TCP service, as [the network
/// filter](https://gregordinary.github.io/ferroday-cage/how-the-sandbox-is-built.html#the-network-filter)
/// sets out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum Network {
    /// A new network namespace whose only interface is loopback, brought up
    /// during setup, and the filter the type's documentation describes. The
    /// sandbox has no external connectivity. This is the default.
    #[default]
    Isolated,
    /// Share the host's network namespace. The sandbox sees the host's
    /// interfaces, and the host's `resolv.conf` is bound read-only into the
    /// rootfs unless disabled with [`CageBuilder::resolv_conf`]. The filter the
    /// type's documentation describes is installed here too: the host's network
    /// does not include its vsock.
    ///
    /// [`CageBuilder::resolv_conf`]: crate::spec::CageBuilder::resolv_conf
    Host,
    /// A new network namespace with no interface brought up, not even
    /// loopback, and the same filter. The sandbox has no connectivity at all. Unlike `Isolated`, it cannot even
    /// reach `127.0.0.1`.
    None,
}
