//! Landlock's kernel interface: the access rights and the scopes a ruleset can
//! handle, and which of them each ABI version defines.
//!
//! As [`seccomp`](crate::mechanism::seccomp) is for the filters, this is the vocabulary
//! the rulesets are written in, named here rather than taken from a binding.
//! The hardening layer lowers a request to these bits, and the command stage
//! masks them to the running kernel's ABI before it builds a ruleset from them.

/// Kernel `LANDLOCK_ACCESS_FS_*` rights. Named here rather than pulled from a
/// binding so the ABI contract is visible in one place; re-verify against the
/// kernel uapi when the Landlock ABI grows.
pub(crate) mod fs_access {
    pub(crate) const EXECUTE: u64 = 1 << 0;
    pub(crate) const WRITE_FILE: u64 = 1 << 1;
    pub(crate) const READ_FILE: u64 = 1 << 2;
    pub(crate) const READ_DIR: u64 = 1 << 3;
    pub(crate) const REMOVE_DIR: u64 = 1 << 4;
    pub(crate) const REMOVE_FILE: u64 = 1 << 5;
    pub(crate) const MAKE_CHAR: u64 = 1 << 6;
    pub(crate) const MAKE_DIR: u64 = 1 << 7;
    pub(crate) const MAKE_REG: u64 = 1 << 8;
    pub(crate) const MAKE_SOCK: u64 = 1 << 9;
    pub(crate) const MAKE_FIFO: u64 = 1 << 10;
    pub(crate) const MAKE_BLOCK: u64 = 1 << 11;
    pub(crate) const MAKE_SYM: u64 = 1 << 12;
    pub(crate) const REFER: u64 = 1 << 13;
    pub(crate) const TRUNCATE: u64 = 1 << 14;
    pub(crate) const IOCTL_DEV: u64 = 1 << 15;
    pub(crate) const RESOLVE_UNIX: u64 = 1 << 16;

    /// Every filesystem right a grant handles — the ABI 5 set. The command
    /// stage masks this down to the running kernel's supported ABI.
    ///
    /// [`RESOLVE_UNIX`] is not here. It restricts connections rather than
    /// files, and is handled only where the unix-socket restriction is on, so
    /// a grant made without it leaves sockets as they were.
    pub(crate) const ALL: u64 = EXECUTE
        | WRITE_FILE
        | READ_FILE
        | READ_DIR
        | REMOVE_DIR
        | REMOVE_FILE
        | MAKE_CHAR
        | MAKE_DIR
        | MAKE_REG
        | MAKE_SOCK
        | MAKE_FIFO
        | MAKE_BLOCK
        | MAKE_SYM
        | REFER
        | TRUNCATE
        | IOCTL_DEV;

    /// The rights that act on a file itself rather than on the entries of a
    /// directory: the kernel's `ACCESS_FILE`.
    ///
    /// A rule whose target is not a directory may allow these and nothing else.
    /// The kernel refuses the rule with `EINVAL` otherwise, so the command stage
    /// narrows a grant on a file or a device node to this set before adding it.
    pub(crate) const FILE: u64 =
        EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV | RESOLVE_UNIX;
}

/// Kernel `LANDLOCK_SCOPE_*` flags: the IPC reaches a ruleset can confine to
/// its own domain. Named here beside the access rights so the ABI contract
/// lives in one place; re-verify against the kernel uapi when the Landlock ABI
/// grows.
pub(crate) mod scope {
    pub(crate) const ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
    pub(crate) const SIGNAL: u64 = 1 << 1;
}

/// Kernel `LANDLOCK_ACCESS_NET_*` rights, keyed by TCP port rather than by
/// path. Named here alongside the filesystem rights so the ABI contract lives
/// in one place; re-verify against the kernel uapi when the Landlock ABI grows.
pub(crate) mod net_access {
    pub(crate) const BIND_TCP: u64 = 1 << 0;
    pub(crate) const CONNECT_TCP: u64 = 1 << 1;

    /// Every network right this crate models — the ABI 4 set. The command
    /// stage masks this down to the running kernel's supported ABI.
    pub(crate) const ALL: u64 = BIND_TCP | CONNECT_TCP;
}

/// Masks a filesystem access set down to the rights a Landlock ABI version
/// defines, so a ruleset built for a newer ABI still enforces on an older
/// kernel — narrowing what is enforced, never widening it.
///
/// A right absent from the running ABI cannot be part of a ruleset that
/// ABI's kernel will accept; dropping it leaves the access unrestricted for
/// that right, the same best-effort downgrade the reference library performs.
pub(crate) fn fs_access_for_abi(abi: i32) -> u64 {
    use fs_access::*;
    // v1: EXECUTE through MAKE_SYM. Each later version adds the rights below.
    let mut mask = EXECUTE
        | WRITE_FILE
        | READ_FILE
        | READ_DIR
        | REMOVE_DIR
        | REMOVE_FILE
        | MAKE_CHAR
        | MAKE_DIR
        | MAKE_REG
        | MAKE_SOCK
        | MAKE_FIFO
        | MAKE_BLOCK
        | MAKE_SYM;
    if abi >= 2 {
        mask |= REFER;
    }
    if abi >= 3 {
        mask |= TRUNCATE;
    }
    // ABI 4 adds only network rights, masked separately by net_access_for_abi.
    if abi >= 5 {
        mask |= IOCTL_DEV;
    }
    // ABIs 6 to 8 add scopes and logging flags, and no filesystem right.
    if abi >= 9 {
        mask |= RESOLVE_UNIX;
    }
    mask
}

/// Masks a network access set down to the rights a Landlock ABI version
/// defines, so a ruleset built for a newer ABI still enforces on an older
/// kernel — narrowing what is enforced, never widening it.
///
/// The TCP bind and connect rights are the whole modeled set and arrive
/// together in ABI 4; a kernel older than that defines no network rights, so
/// the mask is empty and network access is left unrestricted, the same
/// best-effort downgrade [`fs_access_for_abi`] performs for filesystem rights.
pub(crate) fn net_access_for_abi(abi: i32) -> u64 {
    // ABI 4 introduced BIND_TCP and CONNECT_TCP together. Later network rights
    // (the UDP rights of ABI 10) become additional gated additions here.
    if abi >= 4 { net_access::ALL } else { 0 }
}

/// Masks a scope set down to the scopes a Landlock ABI version defines, so a
/// ruleset built for a newer ABI still enforces on an older kernel, narrowing
/// what is enforced and never widening it.
///
/// Both scopes arrive together in ABI 6 (Linux 6.12). Below it the kernel
/// defines no scope, and a ruleset carrying one is refused outright, so the
/// command stage drops them there: the same best-effort downgrade
/// [`fs_access_for_abi`] performs for a filesystem right. A scope that is the
/// only bound on its reach never gets that far, since
/// [`ensure_scopes_enforceable`] refuses it at build.
///
/// [`ensure_scopes_enforceable`]: crate::hardening::ensure_scopes_enforceable
pub(crate) fn scope_for_abi(abi: i32) -> u64 {
    if abi >= 6 {
        scope::ABSTRACT_UNIX_SOCKET | scope::SIGNAL
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardening::{FsAccess, LandlockScope};

    #[test]
    fn net_abi_mask_narrows_by_version() {
        // Network rights arrive together in ABI 4; nothing below it.
        assert_eq!(net_access_for_abi(1), 0);
        assert_eq!(net_access_for_abi(3), 0);
        assert_eq!(net_access_for_abi(4), net_access::ALL);
        assert_eq!(net_access_for_abi(5), net_access::ALL);
    }

    #[test]
    fn abi_mask_narrows_by_version() {
        // v1 excludes REFER, TRUNCATE, and IOCTL_DEV.
        let v1 = fs_access_for_abi(1);
        assert_eq!(v1 & fs_access::REFER, 0);
        assert_eq!(v1 & fs_access::TRUNCATE, 0);
        assert_eq!(v1 & fs_access::IOCTL_DEV, 0);
        // v3 gains REFER and TRUNCATE but not IOCTL_DEV.
        let v3 = fs_access_for_abi(3);
        assert_ne!(v3 & fs_access::REFER, 0);
        assert_ne!(v3 & fs_access::TRUNCATE, 0);
        assert_eq!(v3 & fs_access::IOCTL_DEV, 0);
        // v5 is the full set.
        assert_eq!(fs_access_for_abi(5), fs_access::ALL);
    }

    #[test]
    fn the_file_rights_are_the_kernels_access_file() {
        // The kernel accepts these, and only these, on a rule whose target is
        // not a directory. Every right besides them acts on a directory's
        // entries.
        // `RESOLVE_UNIX` among them: a grant on one socket allows that socket,
        // measured on Linux 7.1.
        assert_eq!(
            fs_access::FILE,
            fs_access::EXECUTE
                | fs_access::WRITE_FILE
                | fs_access::READ_FILE
                | fs_access::TRUNCATE
                | fs_access::IOCTL_DEV
                | fs_access::RESOLVE_UNIX,
        );
        // Every grant keeps something on a file, so narrowing one never leaves
        // a rule that permits nothing.
        for access in [FsAccess::READ, FsAccess::WRITE, FsAccess::EXECUTE] {
            assert_ne!(
                access.to_landlock() & fs_access::FILE & fs_access_for_abi(1),
                0
            );
        }
    }

    #[test]
    fn scopes_arrive_together_in_abi_6() {
        assert_eq!(scope_for_abi(5), 0);
        assert_eq!(
            scope_for_abi(6),
            LandlockScope::bits_of(LandlockScope::ALL.iter().copied()),
        );
        assert_eq!(scope_for_abi(9), scope_for_abi(6));
    }
}
