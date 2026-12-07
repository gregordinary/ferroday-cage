//! The capabilities a request can keep, each by the kernel's name for it.

use std::fmt;
use std::str::FromStr;

use rustix::thread::CapabilitySet;

use crate::roster::roster_enum;

roster_enum! {
    /// A named capability, for [`CageBuilder::keep_capabilities`].
    ///
    /// In a fresh user namespace the command is mapped to root and holds every
    /// capability *within that namespace* — none of which confers authority over
    /// the host, but which do grant power inside the sandbox.
    /// [`drop_all_capabilities`](crate::CageBuilder::drop_all_capabilities) sheds
    /// them; a keep-list retains the named few.
    ///
    /// Each capability has a canonical kebab-case name (`net-bind-service`),
    /// printed by [`Display`](std::fmt::Display) and parsed by
    /// [`FromStr`](std::str::FromStr). Parsing also accepts the snake-case form
    /// and an optional `cap-`/`cap_` prefix, and is case-insensitive, so
    /// `CAP_SYS_ADMIN`, `sys_admin`, and `sys-admin` all parse to
    /// [`SysAdmin`](Self::SysAdmin). [`ALL`](Self::ALL) lists every variant.
    ///
    /// [`CageBuilder::keep_capabilities`]: crate::CageBuilder::keep_capabilities
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum Capability {
        /// The single-bit capability set naming this capability.
        pub(super) fn to_set -> CapabilitySet;
        /// The canonical kebab-case name, without the `cap-` prefix.
        fn as_str;

        /// `CAP_CHOWN`.
        Chown = CapabilitySet::CHOWN => "chown",
        /// `CAP_DAC_OVERRIDE`.
        DacOverride = CapabilitySet::DAC_OVERRIDE => "dac-override",
        /// `CAP_DAC_READ_SEARCH`.
        DacReadSearch = CapabilitySet::DAC_READ_SEARCH => "dac-read-search",
        /// `CAP_FOWNER`.
        Fowner = CapabilitySet::FOWNER => "fowner",
        /// `CAP_FSETID`.
        Fsetid = CapabilitySet::FSETID => "fsetid",
        /// `CAP_KILL`.
        Kill = CapabilitySet::KILL => "kill",
        /// `CAP_SETGID`.
        Setgid = CapabilitySet::SETGID => "setgid",
        /// `CAP_SETUID`.
        Setuid = CapabilitySet::SETUID => "setuid",
        /// `CAP_SETPCAP`.
        Setpcap = CapabilitySet::SETPCAP => "setpcap",
        /// `CAP_LINUX_IMMUTABLE`.
        LinuxImmutable = CapabilitySet::LINUX_IMMUTABLE => "linux-immutable",
        /// `CAP_NET_BIND_SERVICE`.
        NetBindService = CapabilitySet::NET_BIND_SERVICE => "net-bind-service",
        /// `CAP_NET_BROADCAST`.
        NetBroadcast = CapabilitySet::NET_BROADCAST => "net-broadcast",
        /// `CAP_NET_ADMIN`.
        NetAdmin = CapabilitySet::NET_ADMIN => "net-admin",
        /// `CAP_NET_RAW`.
        NetRaw = CapabilitySet::NET_RAW => "net-raw",
        /// `CAP_IPC_LOCK`.
        IpcLock = CapabilitySet::IPC_LOCK => "ipc-lock",
        /// `CAP_IPC_OWNER`.
        IpcOwner = CapabilitySet::IPC_OWNER => "ipc-owner",
        /// `CAP_SYS_MODULE`.
        SysModule = CapabilitySet::SYS_MODULE => "sys-module",
        /// `CAP_SYS_RAWIO`.
        SysRawio = CapabilitySet::SYS_RAWIO => "sys-rawio",
        /// `CAP_SYS_CHROOT`.
        SysChroot = CapabilitySet::SYS_CHROOT => "sys-chroot",
        /// `CAP_SYS_PTRACE`.
        SysPtrace = CapabilitySet::SYS_PTRACE => "sys-ptrace",
        /// `CAP_SYS_PACCT`.
        SysPacct = CapabilitySet::SYS_PACCT => "sys-pacct",
        /// `CAP_SYS_ADMIN`.
        SysAdmin = CapabilitySet::SYS_ADMIN => "sys-admin",
        /// `CAP_SYS_BOOT`.
        SysBoot = CapabilitySet::SYS_BOOT => "sys-boot",
        /// `CAP_SYS_NICE`.
        SysNice = CapabilitySet::SYS_NICE => "sys-nice",
        /// `CAP_SYS_RESOURCE`.
        SysResource = CapabilitySet::SYS_RESOURCE => "sys-resource",
        /// `CAP_SYS_TIME`.
        SysTime = CapabilitySet::SYS_TIME => "sys-time",
        /// `CAP_SYS_TTY_CONFIG`.
        SysTtyConfig = CapabilitySet::SYS_TTY_CONFIG => "sys-tty-config",
        /// `CAP_MKNOD`.
        Mknod = CapabilitySet::MKNOD => "mknod",
        /// `CAP_LEASE`.
        Lease = CapabilitySet::LEASE => "lease",
        /// `CAP_AUDIT_WRITE`.
        AuditWrite = CapabilitySet::AUDIT_WRITE => "audit-write",
        /// `CAP_AUDIT_CONTROL`.
        AuditControl = CapabilitySet::AUDIT_CONTROL => "audit-control",
        /// `CAP_SETFCAP`.
        Setfcap = CapabilitySet::SETFCAP => "setfcap",
        /// `CAP_MAC_OVERRIDE`.
        MacOverride = CapabilitySet::MAC_OVERRIDE => "mac-override",
        /// `CAP_MAC_ADMIN`.
        MacAdmin = CapabilitySet::MAC_ADMIN => "mac-admin",
        /// `CAP_SYSLOG`.
        Syslog = CapabilitySet::SYSLOG => "syslog",
        /// `CAP_WAKE_ALARM`.
        WakeAlarm = CapabilitySet::WAKE_ALARM => "wake-alarm",
        /// `CAP_BLOCK_SUSPEND`.
        BlockSuspend = CapabilitySet::BLOCK_SUSPEND => "block-suspend",
        /// `CAP_AUDIT_READ`.
        AuditRead = CapabilitySet::AUDIT_READ => "audit-read",
        /// `CAP_PERFMON`.
        Perfmon = CapabilitySet::PERFMON => "perfmon",
        /// `CAP_BPF`.
        Bpf = CapabilitySet::BPF => "bpf",
        /// `CAP_CHECKPOINT_RESTORE`.
        CheckpointRestore = CapabilitySet::CHECKPOINT_RESTORE => "checkpoint-restore",
    }
}

impl fmt::Display for Capability {
    /// Writes the canonical kebab-case name, such as `net-bind-service`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Capability {
    type Err = ParseCapabilityError;

    /// Parses a capability name, accepting the kebab or snake form, an
    /// optional `cap-`/`cap_` prefix, and any letter case.
    fn from_str(s: &str) -> Result<Capability, ParseCapabilityError> {
        let lowered = s.to_ascii_lowercase().replace('_', "-");
        let normalized = lowered.strip_prefix("cap-").unwrap_or(&lowered);
        Capability::ALL
            .iter()
            .copied()
            .find(|cap| cap.as_str() == normalized)
            .ok_or_else(|| ParseCapabilityError {
                text: s.to_string(),
            })
    }
}

/// The error from parsing an unrecognized [`Capability`] name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseCapabilityError {
    text: String,
}

impl ParseCapabilityError {
    /// The unrecognized name, as it was given.
    ///
    /// Named `text` on every parse error in this crate, so a caller moving
    /// between them does not have to check.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for ParseCapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown capability {:?}", self.text)
    }
}

impl std::error::Error for ParseCapabilityError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_names_round_trip() {
        for &cap in Capability::ALL {
            // Display produces the canonical name, which parses back.
            let name = cap.to_string();
            assert_eq!(name.parse::<Capability>(), Ok(cap));
            // The snake form, the cap- prefix, and upper case all parse too.
            let snake = name.replace('-', "_");
            assert_eq!(snake.parse::<Capability>(), Ok(cap));
            assert_eq!(format!("CAP_{snake}").parse::<Capability>(), Ok(cap));
            assert_eq!(name.to_uppercase().parse::<Capability>(), Ok(cap));
        }
    }

    #[test]
    fn unknown_capability_name_is_rejected() {
        let err = "not-a-cap".parse::<Capability>().unwrap_err();
        assert_eq!(err.text(), "not-a-cap");
        assert!(err.to_string().contains("not-a-cap"));
    }

    #[test]
    fn capability_all_has_no_duplicates() {
        let mut names: Vec<&str> = Capability::ALL.iter().map(|cap| cap.as_str()).collect();
        names.sort_unstable();
        let count = names.len();
        names.dedup();
        assert_eq!(names.len(), count, "capability names must be unique");
    }

    /// The roster names every capability bit the kernel defines.
    ///
    /// `ALL` is derived from the declaration, so a variant cannot be missing
    /// from it; what this catches is the other direction, which nothing else
    /// can. A capability the kernel gained and this enum has not is one a
    /// keep-list cannot name, and it shows up here as a bit no variant claims.
    ///
    /// Asked against the bits `rustix` gives a name, rather than against every
    /// bit of the word: the set is a bitflags type with a catch-all, so its
    /// `all()` holds the reserved high bits too, and `iter_names` is the set
    /// the kernel actually defines.
    #[test]
    fn every_capability_bit_has_a_variant() {
        let claimed = Capability::ALL
            .iter()
            .fold(CapabilitySet::empty(), |set, cap| set | cap.to_set());
        let unclaimed: Vec<&str> = CapabilitySet::all()
            .iter_names()
            .filter(|(_, bit)| !claimed.contains(*bit))
            .map(|(name, _)| name)
            .collect();
        assert!(
            unclaimed.is_empty(),
            "capabilities the kernel defines and this enum does not name: {unclaimed:?}",
        );
    }
}
