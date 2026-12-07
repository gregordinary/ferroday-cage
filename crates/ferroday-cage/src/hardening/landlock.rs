//! What a Landlock grant names: the rights on a path ([`FsAccess`]) and on a
//! TCP port ([`NetAccess`]), and the scopes that confine a reach to the sandbox
//! ([`LandlockScope`]), each with its text form.
//!
//! The kernel bits each lowers to are [`mechanism::landlock`]'s.
//!
//! [`mechanism::landlock`]: crate::mechanism::landlock

use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};
use std::str::FromStr;

use crate::mechanism::landlock::{fs_access, net_access, scope};
use crate::roster::roster_enum;

/// Declares the text side of a letter-set access type: its
/// [`Display`](fmt::Display), its [`FromStr`], the parse error it produces, and
/// the serde adapters that go through both.
///
/// [`FsAccess`] and [`NetAccess`] are the same type twice — a bitflag newtype
/// whose textual form is an unordered set of single letters — differing only in
/// the letters, the flags, and their names. Everything that follows from the
/// letter table is generated from the table.
///
/// Letters are declared in the order [`Display`](fmt::Display) writes them, and
/// parsing accepts them in any order and any case. A letter outside the table,
/// or a letter given twice, is a parse error; the empty string is the empty
/// set.
macro_rules! letter_set_text {
    (
        $set:ident, $expected:literal,
        $( $letter:literal => $flag:ident, )+
        $(#[$error_meta:meta])*
        $error:ident
    ) => {
        impl $set {
            /// Each modeled right on its own, in the order of its letter.
            pub(crate) const EACH: &'static [$set] = &[$( $set::$flag ),+];
        }

        impl fmt::Display for $set {
            #[doc = concat!("Writes the rights as the letters ", $expected, ", in that order; the empty set writes nothing.")]
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                $(
                    if self.contains($set::$flag) {
                        write!(f, "{}", $letter)?;
                    }
                )+
                Ok(())
            }
        }

        impl FromStr for $set {
            type Err = $error;

            #[doc = concat!("Parses an access set from the letters ", $expected, ", in any order and any case. A letter outside that set, or a letter given twice, is an error; the empty string is the empty set.")]
            fn from_str(s: &str) -> Result<$set, $error> {
                let mut access = $set::empty();
                for ch in s.chars() {
                    let right = match ch.to_ascii_lowercase() {
                        $( $letter => $set::$flag, )+
                        _ => return Err($error { text: s.to_string() }),
                    };
                    if access.contains(right) {
                        return Err($error { text: s.to_string() });
                    }
                    access |= right;
                }
                Ok(access)
            }
        }

        $(#[$error_meta])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $error {
            text: String,
        }

        impl $error {
            /// The access string that failed to parse, as it was given.
            ///
            /// Named `text` on every parse error in this crate, so a caller
            /// moving between them does not have to check.
            pub fn text(&self) -> &str {
                &self.text
            }
        }

        impl fmt::Display for $error {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    concat!("invalid access set {:?}: expected some combination of the letters ", $expected),
                    self.text,
                )
            }
        }

        impl std::error::Error for $error {}

        #[cfg(feature = "serde")]
        impl serde::Serialize for $set {
            /// Serializes as the letter string, through [`Display`](fmt::Display).
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(self)
            }
        }

        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $set {
            /// Deserializes from the letter string, through [`FromStr`]; a
            /// value of another type is refused naming the letters.
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<$set, D::Error> {
                /// Reads the letter string.
                struct Letters;

                impl serde::de::Visitor<'_> for Letters {
                    type Value = $set;

                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str(concat!("an access set: some combination of the letters ", $expected))
                    }

                    fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<$set, E> {
                        text.parse().map_err(E::custom)
                    }
                }

                deserializer.deserialize_str(Letters)
            }
        }
    };
}

/// Declares the bitwise operators of a bitflag newtype over an integer.
///
/// `!` complements within `MASK`, so a bit outside the modeled set is never
/// produced.
macro_rules! bitflag_ops {
    ($set:ident) => {
        impl BitOr for $set {
            type Output = $set;

            fn bitor(self, rhs: $set) -> $set {
                $set(self.0 | rhs.0)
            }
        }

        impl BitOrAssign for $set {
            fn bitor_assign(&mut self, rhs: $set) {
                self.0 |= rhs.0;
            }
        }

        impl BitAnd for $set {
            type Output = $set;

            fn bitand(self, rhs: $set) -> $set {
                $set(self.0 & rhs.0)
            }
        }

        impl BitAndAssign for $set {
            fn bitand_assign(&mut self, rhs: $set) {
                self.0 &= rhs.0;
            }
        }

        impl Not for $set {
            type Output = $set;

            /// The modeled rights this set does not hold; bits outside the
            /// modeled set are never produced.
            fn not(self) -> $set {
                $set(!self.0 & $set::MASK)
            }
        }
    };
}

/// A set of filesystem access rights, granted on a path by
/// [`CageBuilder::landlock_fs`].
///
/// The four primitives — [`READ`](Self::READ), [`WRITE`](Self::WRITE),
/// [`EXECUTE`](Self::EXECUTE), and [`RESOLVE_UNIX`](Self::RESOLVE_UNIX) —
/// combine with `|`, mask with `&`, and complement with `!` (within the
/// modeled rights):
///
/// ```
/// use ferroday_cage::FsAccess;
///
/// let read_execute = FsAccess::READ | FsAccess::EXECUTE;
/// assert!(read_execute.contains(FsAccess::READ));
/// assert_eq!(read_execute & FsAccess::WRITE, FsAccess::empty());
/// assert_eq!(
///     !FsAccess::WRITE,
///     FsAccess::READ | FsAccess::EXECUTE | FsAccess::RESOLVE_UNIX
/// );
/// ```
///
/// [`CageBuilder::landlock_fs`]: crate::CageBuilder::landlock_fs
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct FsAccess(u8);

impl FsAccess {
    /// Read files and list directories beneath the path.
    pub const READ: FsAccess = FsAccess(0b001);
    /// Write files, and create, remove, and rename entries beneath the path.
    pub const WRITE: FsAccess = FsAccess(0b010);
    /// Execute files beneath the path.
    pub const EXECUTE: FsAccess = FsAccess(0b100);
    /// Connect to a pathname unix socket beneath the path, or send a datagram
    /// to one, where the unix-socket restriction applies
    /// (`LANDLOCK_ACCESS_FS_RESOLVE_UNIX`, Landlock ABI 9).
    ///
    /// The restriction is
    /// [`CageBuilder::landlock_resolve_unix`](crate::CageBuilder::landlock_resolve_unix):
    /// it refuses the command a connection to a socket created outside its
    /// Landlock domain, except beneath a path granted this right. Without the
    /// restriction this right grants nothing, since nothing is refused. A grant
    /// of it alone enrolls no other filesystem right, so it opens one socket
    /// directory without closing the rest of the filesystem.
    pub const RESOLVE_UNIX: FsAccess = FsAccess(0b1000);

    /// The bits every modeled right occupies, for masking a complement.
    const MASK: u8 = 0b1111;

    /// The empty access set — no rights. Equivalent to [`FsAccess::default`].
    pub const fn empty() -> FsAccess {
        FsAccess(0)
    }

    /// Every modeled right: [`READ`](Self::READ), [`WRITE`](Self::WRITE),
    /// [`EXECUTE`](Self::EXECUTE), and [`RESOLVE_UNIX`](Self::RESOLVE_UNIX).
    pub const fn all() -> FsAccess {
        FsAccess(FsAccess::MASK)
    }

    /// Returns `true` if no right is present.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if every right in `other` is present.
    pub const fn contains(self, other: FsAccess) -> bool {
        self.0 & other.0 == other.0
    }

    /// The kernel `LANDLOCK_ACCESS_FS_*` rights this access set grants.
    ///
    /// `WRITE` maps to the full set of content and directory-mutation rights
    /// so a read-write grant behaves as a caller expects; rights the mount
    /// makes impossible anyway (device-node creation) are harmless to grant.
    ///
    /// `IOCTL_DEV` (device-specific `ioctl`, an ABI-5 right) is granted with
    /// either `READ` or `WRITE`: a caller who can read or write a device file
    /// expects its ioctls to work, and the right has no effect on a regular
    /// file or directory. Because it is in the handled set, a grant that omits
    /// both — an `EXECUTE`-only grant — still denies device ioctls. Were it not
    /// granted here at all, every filesystem grant would deny device ioctls on
    /// an ABI-5 kernel, since a handled right absent from a path's allowed set
    /// is denied there.
    pub(crate) fn to_landlock(self) -> u64 {
        use fs_access::*;
        let mut bits = 0;
        if self.contains(FsAccess::READ) {
            bits |= READ_FILE | READ_DIR;
        }
        if self.contains(FsAccess::EXECUTE) {
            bits |= EXECUTE;
        }
        if self.contains(FsAccess::WRITE) {
            bits |= WRITE_FILE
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
                | TRUNCATE;
        }
        if self.contains(FsAccess::READ) || self.contains(FsAccess::WRITE) {
            bits |= IOCTL_DEV;
        }
        if self.contains(FsAccess::RESOLVE_UNIX) {
            bits |= RESOLVE_UNIX;
        }
        bits
    }
}

bitflag_ops!(FsAccess);

letter_set_text! {
    FsAccess, "r, w, x, and u",
    'r' => READ,
    'w' => WRITE,
    'x' => EXECUTE,
    'u' => RESOLVE_UNIX,
    /// The error from parsing an [`FsAccess`] from an invalid access string.
    ///
    /// Produced when the string holds a character other than `r`, `w`, `x`,
    /// or `u`, or repeats one of them.
    ParseFsAccessError
}

/// A set of Landlock network access rights, granted on a TCP port by
/// [`CageBuilder::landlock_net`].
///
/// Landlock's network rights cover TCP sockets alone: these govern a TCP
/// socket's bind and connect and nothing else. A Multipath TCP or an SMC
/// socket is not a TCP socket, though it falls back to TCP and so reaches
/// every TCP service; wherever a network grant applies, the launch's network
/// filter refuses creating one, with `io_uring_setup` and x86's `socketcall`,
/// which create sockets out of a filter's sight. UDP, raw sockets, and other
/// socket families are outside a network grant's reach, and so is `AF_UNIX`.
/// A connection to an abstract socket outside the sandbox is confined by
/// [`LandlockScope::AbstractUnixSocket`] instead, or by a sandbox's network
/// namespace.
///
/// The kernel keys network rights by port, so these are the network
/// counterpart of [`FsAccess`]: the two primitives — [`BIND`](Self::BIND) and
/// [`CONNECT`](Self::CONNECT) — combine with `|`, mask with `&`, and complement
/// with `!` (within the modeled rights):
///
/// ```
/// use ferroday_cage::NetAccess;
///
/// let bind_connect = NetAccess::BIND | NetAccess::CONNECT;
/// assert!(bind_connect.contains(NetAccess::BIND));
/// assert_eq!(bind_connect & NetAccess::CONNECT, NetAccess::CONNECT);
/// assert_eq!(!NetAccess::BIND, NetAccess::CONNECT);
/// ```
///
/// [`CageBuilder::landlock_net`]: crate::CageBuilder::landlock_net
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct NetAccess(u8);

impl NetAccess {
    /// Bind a TCP socket to the port (`LANDLOCK_ACCESS_NET_BIND_TCP`).
    pub const BIND: NetAccess = NetAccess(0b01);
    /// Connect a TCP socket to the port (`LANDLOCK_ACCESS_NET_CONNECT_TCP`).
    pub const CONNECT: NetAccess = NetAccess(0b10);

    /// The bits every modeled right occupies, for masking a complement.
    const MASK: u8 = 0b11;

    /// The empty access set — no rights. Equivalent to [`NetAccess::default`].
    pub const fn empty() -> NetAccess {
        NetAccess(0)
    }

    /// Every modeled right: [`BIND`](Self::BIND) and [`CONNECT`](Self::CONNECT).
    pub const fn all() -> NetAccess {
        NetAccess(NetAccess::MASK)
    }

    /// Returns `true` if no right is present.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if every right in `other` is present.
    pub const fn contains(self, other: NetAccess) -> bool {
        self.0 & other.0 == other.0
    }

    /// The kernel `LANDLOCK_ACCESS_NET_*` rights this access set grants.
    pub(crate) fn to_landlock(self) -> u64 {
        use net_access::*;
        let mut bits = 0;
        if self.contains(NetAccess::BIND) {
            bits |= BIND_TCP;
        }
        if self.contains(NetAccess::CONNECT) {
            bits |= CONNECT_TCP;
        }
        bits
    }
}

bitflag_ops!(NetAccess);

letter_set_text! {
    NetAccess, "b and c",
    'b' => BIND,
    'c' => CONNECT,
    /// The error from parsing a [`NetAccess`] from an invalid access string.
    ///
    /// Produced when the string holds a character other than `b` or `c`, or
    /// repeats one of them.
    ParseNetAccessError
}

roster_enum! {
    /// A Landlock scope, for [`CageBuilder::landlock_scope`]: a reach the
    /// kernel confines to the command's own Landlock domain.
    ///
    /// A scope is not a grant. It names an interaction with processes outside
    /// the domain and denies it, while the same interaction between the
    /// command and the processes it starts stays open. A scope needs Landlock
    /// ABI 6 (Linux 6.12). On an older kernel it narrows away best-effort where
    /// a namespace also bounds its reach, and is refused at build where nothing
    /// else does; [`CageBuilder::landlock_scope`] says which is which.
    ///
    /// Each scope has a canonical kebab-case name (`abstract-unix-socket`),
    /// printed by [`Display`](std::fmt::Display) and parsed by
    /// [`FromStr`](std::str::FromStr), which also accepts the snake-case form in
    /// any letter case. [`ALL`](Self::ALL) lists every variant.
    ///
    /// [`CageBuilder::landlock_scope`]: crate::CageBuilder::landlock_scope
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum LandlockScope {
        /// The kernel `LANDLOCK_SCOPE_*` flag this scope sets.
        pub(crate) fn to_landlock -> u64;
        /// The canonical kebab-case name.
        pub(super) fn as_str;

        /// `LANDLOCK_SCOPE_SIGNAL`: the command cannot signal a process outside
        /// its domain.
        ///
        /// Without it, a command that can see the calling user's other
        /// processes can signal every one of them. A sandbox sees them under
        /// [`pid_namespace(false)`](crate::CageBuilder::pid_namespace), and a
        /// restriction always does.
        ///
        /// No Landlock scope governs changing another process's resource
        /// limits, scheduling, or I/O priority, which the kernel allows against
        /// any process of the same user: lowering its `RLIMIT_CPU` ends it as a
        /// signal would. Wherever this scope holds a command that sees those
        /// processes, the launch therefore also installs the process filter,
        /// which refuses `prlimit64`, `sched_setaffinity`, `sched_setscheduler`,
        /// `sched_setparam`, `sched_setattr`, `setpriority` and `ioprio_set`
        /// with `EPERM` wherever they name any process but the caller, which
        /// they name with an id of 0. A thread's id is refused as well, so
        /// `pthread_setaffinity_np`, `pthread_setschedparam` and
        /// `pthread_setschedprio` fail there; a command that needs them runs
        /// without this scope.
        /// [`ResolvedInputs::process_filter`](crate::ResolvedInputs::process_filter)
        /// records the filter.
        Signal = scope::SIGNAL => "signal",
        /// `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET`: the command cannot connect to
        /// an abstract `AF_UNIX` socket that a process outside its domain
        /// created.
        ///
        /// Abstract sockets belong to a network namespace rather than to the
        /// filesystem, so a Landlock filesystem grant does not reach them, and
        /// seccomp cannot read the address a connect names. A sandbox reaches the
        /// host's under [`Network::Host`](crate::Network::Host), and a
        /// restriction always does: the session bus and the X server listen on
        /// them.
        AbstractUnixSocket = scope::ABSTRACT_UNIX_SOCKET => "abstract-unix-socket",
    }
}

impl LandlockScope {
    /// The kernel flags of a set of scopes, joined.
    pub(crate) fn bits_of<I: IntoIterator<Item = LandlockScope>>(scopes: I) -> u64 {
        scopes
            .into_iter()
            .fold(0, |bits, scope| bits | scope.to_landlock())
    }
}

impl fmt::Display for LandlockScope {
    /// Writes the canonical kebab-case name, such as `abstract-unix-socket`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LandlockScope {
    type Err = ParseLandlockScopeError;

    /// Parses a scope name, accepting the kebab or snake form in any letter
    /// case.
    fn from_str(s: &str) -> Result<LandlockScope, ParseLandlockScopeError> {
        let normalized = s.to_ascii_lowercase().replace('_', "-");
        LandlockScope::ALL
            .iter()
            .copied()
            .find(|scope| scope.as_str() == normalized)
            .ok_or_else(|| ParseLandlockScopeError {
                text: s.to_string(),
            })
    }
}

/// The error from parsing an unrecognized [`LandlockScope`] name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseLandlockScopeError {
    text: String,
}

impl ParseLandlockScopeError {
    /// The unrecognized name, as it was given.
    ///
    /// Named `text` on every parse error in this crate, so a caller moving
    /// between them does not have to check.
    pub fn text(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for ParseLandlockScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown Landlock scope {:?}, expected one of ",
            self.text
        )?;
        for (index, scope) in LandlockScope::ALL.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            f.write_str(scope.as_str())?;
        }
        Ok(())
    }
}

impl std::error::Error for ParseLandlockScopeError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fs_access_composes_and_contains() {
        let rx = FsAccess::READ | FsAccess::EXECUTE;
        assert!(rx.contains(FsAccess::READ));
        assert!(rx.contains(FsAccess::EXECUTE));
        assert!(!rx.contains(FsAccess::WRITE));
    }

    #[test]
    fn fs_access_bit_operations() {
        assert!(FsAccess::empty().is_empty());
        assert_eq!(FsAccess::default(), FsAccess::empty());
        assert_eq!(
            FsAccess::all(),
            FsAccess::READ | FsAccess::WRITE | FsAccess::EXECUTE | FsAccess::RESOLVE_UNIX
        );

        let mut set = FsAccess::READ;
        set |= FsAccess::WRITE;
        assert!(set.contains(FsAccess::WRITE));

        // Masking keeps only the shared rights.
        assert_eq!(set & FsAccess::EXECUTE, FsAccess::empty());
        assert_eq!(set & FsAccess::READ, FsAccess::READ);
        set &= FsAccess::READ;
        assert_eq!(set, FsAccess::READ);

        // Complement stays within the modeled rights.
        assert_eq!(
            !FsAccess::WRITE,
            FsAccess::READ | FsAccess::EXECUTE | FsAccess::RESOLVE_UNIX
        );
        assert_eq!(!FsAccess::all(), FsAccess::empty());
        assert_eq!(!FsAccess::empty(), FsAccess::all());
    }

    #[test]
    fn read_lowers_to_file_and_dir_reads() {
        let bits = FsAccess::READ.to_landlock();
        // Read maps to the file and directory read rights, plus device ioctls
        // (see `a_read_or_write_grant_allows_device_ioctls`).
        assert_eq!(
            bits,
            fs_access::READ_FILE | fs_access::READ_DIR | fs_access::IOCTL_DEV
        );
    }

    #[test]
    fn fs_access_displays_and_parses_in_rwx_order() {
        assert_eq!(FsAccess::empty().to_string(), "");
        assert_eq!(FsAccess::READ.to_string(), "r");
        assert_eq!((FsAccess::READ | FsAccess::EXECUTE).to_string(), "rx");
        assert_eq!(FsAccess::all().to_string(), "rwxu");
        assert_eq!(FsAccess::RESOLVE_UNIX.to_string(), "u");
        // Display and FromStr round-trip across every subset.
        for bits in 0..=0b1111u8 {
            let access = [
                FsAccess::READ,
                FsAccess::WRITE,
                FsAccess::EXECUTE,
                FsAccess::RESOLVE_UNIX,
            ]
            .into_iter()
            .enumerate()
            .filter(|(at, _)| bits & (1 << at) != 0)
            .fold(FsAccess::empty(), |set, (_, right)| set | right);
            assert_eq!(access.to_string().parse::<FsAccess>(), Ok(access));
        }
    }

    #[test]
    fn fs_access_parse_is_order_and_case_insensitive() {
        let rwx = FsAccess::READ | FsAccess::WRITE | FsAccess::EXECUTE;
        assert_eq!("xwr".parse::<FsAccess>(), Ok(rwx));
        assert_eq!("RWX".parse::<FsAccess>(), Ok(rwx));
        assert_eq!("UXWR".parse::<FsAccess>(), Ok(FsAccess::all()));
    }

    #[test]
    fn fs_access_parse_rejects_unknown_and_repeated_letters() {
        let err = "rq".parse::<FsAccess>().unwrap_err();
        assert_eq!(err.text(), "rq");
        assert!(err.to_string().contains("r, w, x, and u"));
        assert!("rr".parse::<FsAccess>().is_err());
    }

    #[test]
    fn net_access_composes_and_contains() {
        let bc = NetAccess::BIND | NetAccess::CONNECT;
        assert!(bc.contains(NetAccess::BIND));
        assert!(bc.contains(NetAccess::CONNECT));
        assert_eq!(NetAccess::all(), bc);

        let mut set = NetAccess::BIND;
        set |= NetAccess::CONNECT;
        assert!(set.contains(NetAccess::CONNECT));

        // Masking keeps only the shared rights; complement stays in the set.
        assert_eq!(set & NetAccess::BIND, NetAccess::BIND);
        set &= NetAccess::BIND;
        assert_eq!(set, NetAccess::BIND);
        assert_eq!(!NetAccess::BIND, NetAccess::CONNECT);
        assert_eq!(!NetAccess::all(), NetAccess::empty());
        assert_eq!(!NetAccess::empty(), NetAccess::all());
        assert!(NetAccess::empty().is_empty());
        assert_eq!(NetAccess::default(), NetAccess::empty());
    }

    #[test]
    fn net_access_lowers_to_kernel_rights() {
        assert_eq!(NetAccess::BIND.to_landlock(), net_access::BIND_TCP);
        assert_eq!(NetAccess::CONNECT.to_landlock(), net_access::CONNECT_TCP);
        assert_eq!(NetAccess::all().to_landlock(), net_access::ALL);
    }

    #[test]
    fn net_access_displays_and_parses_in_bc_order() {
        assert_eq!(NetAccess::empty().to_string(), "");
        assert_eq!(NetAccess::BIND.to_string(), "b");
        assert_eq!(NetAccess::CONNECT.to_string(), "c");
        assert_eq!(NetAccess::all().to_string(), "bc");
        // Display and FromStr round-trip across every subset.
        for access in [
            NetAccess::empty(),
            NetAccess::BIND,
            NetAccess::CONNECT,
            NetAccess::all(),
        ] {
            assert_eq!(access.to_string().parse::<NetAccess>(), Ok(access));
        }
        // Order- and case-insensitive, like FsAccess.
        assert_eq!("cb".parse::<NetAccess>(), Ok(NetAccess::all()));
        assert_eq!("BC".parse::<NetAccess>(), Ok(NetAccess::all()));
    }

    #[test]
    fn net_access_parse_rejects_unknown_and_repeated_letters() {
        let err = "bz".parse::<NetAccess>().unwrap_err();
        assert_eq!(err.text(), "bz");
        assert!(err.to_string().contains("b and c"));
        assert!("bb".parse::<NetAccess>().is_err());
    }

    #[test]
    fn a_read_or_write_grant_allows_device_ioctls() {
        // IOCTL_DEV is in the handled set, so it must be granted with read or
        // write access or a granted device path would deny all driver ioctls.
        assert_ne!(FsAccess::READ.to_landlock() & fs_access::IOCTL_DEV, 0);
        assert_ne!(FsAccess::WRITE.to_landlock() & fs_access::IOCTL_DEV, 0);
        // An execute-only grant does not, so device ioctls stay denied there.
        assert_eq!(FsAccess::EXECUTE.to_landlock() & fs_access::IOCTL_DEV, 0);
    }

    #[test]
    fn landlock_scopes_round_trip_by_name() {
        for &scope in LandlockScope::ALL {
            assert_eq!(scope.to_string().parse::<LandlockScope>(), Ok(scope));
        }
        assert_eq!(
            "ABSTRACT_UNIX_SOCKET".parse::<LandlockScope>(),
            Ok(LandlockScope::AbstractUnixSocket),
        );
        let err = "signals".parse::<LandlockScope>().unwrap_err();
        assert_eq!(err.text(), "signals");
        assert!(
            err.to_string().contains("signal, abstract-unix-socket"),
            "{err}"
        );
        // The kernel's own bits, distinct from each other.
        assert_eq!(LandlockScope::AbstractUnixSocket.to_landlock(), 1);
        assert_eq!(LandlockScope::Signal.to_landlock(), 2);
        assert_eq!(
            LandlockScope::bits_of([LandlockScope::Signal, LandlockScope::Signal]),
            scope::SIGNAL,
        );
    }
}
