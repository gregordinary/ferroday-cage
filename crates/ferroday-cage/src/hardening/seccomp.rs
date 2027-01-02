//! The seccomp policy of a hardening request: the rules written by syscall, or
//! a precompiled program.

mod compile;
mod curated;

pub(super) use compile::{compile_seccomp, reporting};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use crate::error::ConfigError;
use crate::explain::SettingKind;
use crate::mechanism::SockFilter;
use crate::mechanism::seccomp::{EPERM, errno_name, syscall_number};
use crate::roster::{parse_error, write_names};
use curated::{curated_errnos, curated_rules};

/// The action a seccomp filter takes for a syscall.
///
/// Mirrors the kernel's seccomp return actions. `Errno` is the gentlest —
/// the syscall fails with the given error number and the command continues;
/// `KillProcess` is the strictest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SeccompAction {
    /// Allow the syscall.
    Allow,
    /// Fail the syscall with this error number, without running it.
    ///
    /// The number is one through 4095, the range the C library reads a failed
    /// syscall's result as. Zero would report a success the syscall never
    /// performed, and a larger number would read as the value it returned, so
    /// the build refuses either with [`ConfigError::SeccompInvalid`].
    Errno(u16),
    /// Log the syscall (audit), then allow it.
    Log,
    /// Kill the calling thread.
    KillThread,
    /// Kill the whole process.
    KillProcess,
}

impl SeccompAction {
    fn to_seccompiler(self) -> seccompiler::SeccompAction {
        match self {
            SeccompAction::Allow => seccompiler::SeccompAction::Allow,
            SeccompAction::Errno(errno) => seccompiler::SeccompAction::Errno(u32::from(errno)),
            SeccompAction::Log => seccompiler::SeccompAction::Log,
            SeccompAction::KillThread => seccompiler::SeccompAction::KillThread,
            SeccompAction::KillProcess => seccompiler::SeccompAction::KillProcess,
        }
    }

    /// Whether the action lets the syscall run. `Allow` runs it and `Log` runs
    /// it after auditing. The rest refuse it without running it: `Errno` fails
    /// it, and `KillThread` and `KillProcess` end the thread or the process
    /// that made it. Decides whether a policy restricts anything at all, and
    /// whether it lets a syscall run.
    fn is_permissive(self) -> bool {
        matches!(self, SeccompAction::Allow | SeccompAction::Log)
    }
}

/// The largest errno a syscall can fail with. The C library reads a raw result
/// in `-4095..=-1` as a failure with that errno, and any other as a value.
const MAX_ERRNO: u16 = 4095;

/// Whether a filter answering a syscall with `errno` makes it fail: one through
/// [`MAX_ERRNO`].
///
/// Zero answers a call with a success it never performed, so `getpid` reports
/// pid 0 and a `clone3` caller takes itself for the new child process. A larger
/// number reads as the value the syscall returned. [`SeccompRules::errno`]
/// reads a spelling through this, and the build holds every errno a policy
/// answers with to it.
fn is_failure_errno(errno: u16) -> bool {
    (1..=MAX_ERRNO).contains(&errno)
}

/// Refuses an errno a policy answers with that no failed syscall reports; see
/// [`is_failure_errno`]. `answering` is the clause naming what answers with it,
/// a syscall or one of a rule set's two actions, up to the errno itself.
fn check_errno(answering: &str, errno: u16) -> Result<(), ConfigError> {
    if is_failure_errno(errno) {
        return Ok(());
    }
    let read_as = if errno == 0 {
        "a success the syscall never performed"
    } else {
        "the value the syscall returned"
    };
    Err(ConfigError::SeccompInvalid {
        reason: format!(
            "{answering} errno {errno}, which the C library reads as {read_as}; a filter \
             answers with an errno from 1 through {MAX_ERRNO}"
        ),
    })
}

/// The errno a name such as `ENOSYS` spells, in any letter case, or `None` for
/// a name no errno has: [`errno_name`] the other way.
pub(super) fn errno_named(name: &str) -> Option<u16> {
    let wanted = name.to_ascii_uppercase();
    (1..=i32::from(MAX_ERRNO))
        .find(|errno| errno_name(*errno) == Some(wanted.as_str()))
        .and_then(|errno| u16::try_from(errno).ok())
}

/// The width of a syscall argument to compare: the low 32 bits (`Dword`) or
/// all 64 (`Qword`).
///
/// The kernel presents every syscall argument to a seccomp filter as a 64-bit
/// value, whatever the argument's declared type. The width is a deliberate
/// choice with a security edge: comparing only the low 32 bits of an argument
/// that is really 64 bits lets a value hide in the high bits, and comparing
/// all 64 bits of an argument the kernel treats as a 32-bit `int` lets a value
/// hide there instead. Match the width to the argument's kernel type — `Dword`
/// for an `int`, `unsigned int`, or a 32-bit flag set; `Qword` for a pointer,
/// an `unsigned long`, or any 64-bit value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SeccompArgLen {
    /// The low 32 bits of the argument.
    ///
    /// The reference value, and a [`MaskedEq`](SeccompCompare::MaskedEq) mask,
    /// must fit in 32 bits as well: a wider one is refused at build with
    /// [`ConfigError::SeccompInvalid`], since its high bits could take no part
    /// in the comparison. A negative `int` is written as its 32-bit two's
    /// complement, `(-1i32) as u32`.
    Dword,
    /// All 64 bits of the argument.
    Qword,
}

impl FromStr for SeccompArgLen {
    type Err = ParseSeccompArgLenError;

    /// Reads a width by its name, `dword` or `qword`, exactly as a profile's
    /// condition names it.
    fn from_str(name: &str) -> Result<SeccompArgLen, ParseSeccompArgLenError> {
        match name {
            "dword" => Ok(SeccompArgLen::Dword),
            "qword" => Ok(SeccompArgLen::Qword),
            _ => Err(ParseSeccompArgLenError {
                text: name.to_string(),
            }),
        }
    }
}

parse_error! {
    /// The error from parsing an unrecognized [`SeccompArgLen`] name.
    pub struct ParseSeccompArgLenError;
    /// The unrecognized name, as it was given.
    fn text;
    |text, f| write!(f, "unknown argument width {text:?}, expected one of dword, qword")
}

/// The comparison a [`SeccompArg`] applies between a syscall argument and a
/// reference value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SeccompCompare {
    /// The argument equals the value.
    Eq,
    /// The argument does not equal the value.
    Ne,
    /// The argument is greater than or equal to the value.
    Ge,
    /// The argument is greater than the value.
    Gt,
    /// The argument is less than or equal to the value.
    Le,
    /// The argument is less than the value.
    Lt,
    /// The argument, masked with the carried bits, equals the value masked
    /// with the same bits: `(arg & mask) == (value & mask)`. Tests individual
    /// flag bits — for example, that `CLONE_NEWUSER` is clear in a `clone`
    /// flags argument, with `MaskedEq(CLONE_NEWUSER)` against a value of `0`.
    ///
    /// A filter sees a syscall's registers and nothing they point at. `clone3`
    /// takes its flags in a structure in memory, so a condition on `clone`'s
    /// flags says nothing about it, and a policy that gates on them has to
    /// deny `clone3` outright. Denied with `EPERM`, `clone3` breaks thread
    /// creation in glibc 2.34 and later. Answered `ENOSYS` instead, through
    /// [`SeccompRules::errno_for`], the C library falls back to `clone`, which
    /// the condition does see.
    MaskedEq(u64),
}

/// The names [`SeccompCompare::named`] reads, in the order its refusal lists
/// them.
const COMPARISON_NAMES: &[&str] = &["eq", "ne", "ge", "gt", "le", "lt", "masked-eq"];

impl SeccompCompare {
    /// The comparison a name gives, with the mask
    /// [`MaskedEq`](Self::MaskedEq) carries: `eq`, `ne`, `ge`, `gt`, `le`,
    /// `lt`, or `masked-eq`, exactly as a profile's condition names them.
    ///
    /// The name is read first, and then the mask: `masked-eq` needs one, and
    /// every other comparison refuses one, which it would take no part in.
    ///
    /// # Errors
    ///
    /// A [`SeccompCompareError`] saying which of the three was wrong.
    pub fn named(op: &str, mask: Option<u64>) -> Result<SeccompCompare, SeccompCompareError> {
        let compare = match op {
            "eq" => SeccompCompare::Eq,
            "ne" => SeccompCompare::Ne,
            "ge" => SeccompCompare::Ge,
            "gt" => SeccompCompare::Gt,
            "le" => SeccompCompare::Le,
            "lt" => SeccompCompare::Lt,
            "masked-eq" => {
                return mask
                    .map(SeccompCompare::MaskedEq)
                    .ok_or(SeccompCompareError::MaskMissing);
            }
            _ => {
                return Err(SeccompCompareError::Unknown {
                    text: op.to_string(),
                });
            }
        };
        match mask {
            Some(_) => Err(SeccompCompareError::MaskUnwanted),
            None => Ok(compare),
        }
    }
}

/// Why [`SeccompCompare::named`] makes no comparison of a name and a mask.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SeccompCompareError {
    /// No comparison has the name.
    #[non_exhaustive]
    Unknown {
        /// The name, as it was given.
        text: String,
    },
    /// `masked-eq` was named without a mask.
    MaskMissing,
    /// A comparison other than `masked-eq` was given a mask.
    MaskUnwanted,
}

impl fmt::Display for SeccompCompareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SeccompCompareError::Unknown { text } => {
                write!(f, "unknown comparison {text:?}, expected one of ")?;
                write_names(f, COMPARISON_NAMES.iter().copied())
            }
            SeccompCompareError::MaskMissing => f.write_str("masked-eq needs a mask"),
            SeccompCompareError::MaskUnwanted => f.write_str("only masked-eq takes a mask"),
        }
    }
}

impl std::error::Error for SeccompCompareError {}

/// A condition on one argument of a syscall.
///
/// A condition names an argument by index (0 through 5, the six syscall
/// registers), a [width](SeccompArgLen) to compare, a [comparison](SeccompCompare),
/// and a reference value. It narrows which invocations of a listed syscall a
/// [`SeccompRules`] rule matches — "`ioctl` only when its request equals
/// `TIOCGWINSZ`," "`socket` only when its domain equals `AF_INET`."
///
/// The width-named constructors ([`eq_dword`](Self::eq_dword),
/// [`eq_qword`](Self::eq_qword), and the rest) are the usual way to build one;
/// they make the [`Dword`](SeccompArgLen::Dword)/[`Qword`](SeccompArgLen::Qword)
/// choice explicit at the call site, since it has no safe default. [`new`](Self::new)
/// takes the parts directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompArg {
    pub(super) index: u8,
    pub(super) len: SeccompArgLen,
    pub(super) compare: SeccompCompare,
    pub(super) value: u64,
}

impl SeccompArg {
    /// A condition from its parts: the argument `index` (0 through 5), the
    /// `len` to compare, the `compare` operation, and the reference `value`.
    pub fn new(index: u8, len: SeccompArgLen, compare: SeccompCompare, value: u64) -> SeccompArg {
        SeccompArg {
            index,
            len,
            compare,
            value,
        }
    }

    /// The low 32 bits of argument `index` equal `value`.
    pub fn eq_dword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Dword, SeccompCompare::Eq, value)
    }

    /// All 64 bits of argument `index` equal `value`.
    pub fn eq_qword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Qword, SeccompCompare::Eq, value)
    }

    /// The low 32 bits of argument `index` do not equal `value`.
    pub fn ne_dword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Dword, SeccompCompare::Ne, value)
    }

    /// All 64 bits of argument `index` do not equal `value`.
    pub fn ne_qword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Qword, SeccompCompare::Ne, value)
    }

    /// The low 32 bits of argument `index` are greater than or equal to
    /// `value`.
    pub fn ge_dword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Dword, SeccompCompare::Ge, value)
    }

    /// All 64 bits of argument `index` are greater than or equal to `value`.
    pub fn ge_qword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Qword, SeccompCompare::Ge, value)
    }

    /// The low 32 bits of argument `index` are greater than `value`.
    pub fn gt_dword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Dword, SeccompCompare::Gt, value)
    }

    /// All 64 bits of argument `index` are greater than `value`.
    pub fn gt_qword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Qword, SeccompCompare::Gt, value)
    }

    /// The low 32 bits of argument `index` are less than or equal to `value`.
    pub fn le_dword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Dword, SeccompCompare::Le, value)
    }

    /// All 64 bits of argument `index` are less than or equal to `value`.
    pub fn le_qword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Qword, SeccompCompare::Le, value)
    }

    /// The low 32 bits of argument `index` are less than `value`.
    pub fn lt_dword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Dword, SeccompCompare::Lt, value)
    }

    /// All 64 bits of argument `index` are less than `value`.
    pub fn lt_qword(index: u8, value: u64) -> SeccompArg {
        SeccompArg::new(index, SeccompArgLen::Qword, SeccompCompare::Lt, value)
    }

    /// The low 32 bits of argument `index`, masked with `mask`, equal `value`
    /// masked with `mask`.
    pub fn masked_eq_dword(index: u8, mask: u64, value: u64) -> SeccompArg {
        SeccompArg::new(
            index,
            SeccompArgLen::Dword,
            SeccompCompare::MaskedEq(mask),
            value,
        )
    }

    /// All 64 bits of argument `index`, masked with `mask`, equal `value`
    /// masked with `mask`.
    pub fn masked_eq_qword(index: u8, mask: u64, value: u64) -> SeccompArg {
        SeccompArg::new(
            index,
            SeccompArgLen::Qword,
            SeccompCompare::MaskedEq(mask),
            value,
        )
    }

    /// Lowers the condition to the compiler backend's representation, mapping a
    /// rejected argument index, and a `Dword` value or mask wider than the 32
    /// bits it compares, to a [`ConfigError`].
    fn to_seccompiler(self) -> Result<seccompiler::SeccompCondition, ConfigError> {
        if matches!(self.len, SeccompArgLen::Dword) {
            let mask = match self.compare {
                SeccompCompare::MaskedEq(mask) => mask,
                _ => 0,
            };
            // The backend compares the low half and drops the rest, so a wider
            // operand would be silently truncated: `masked_eq_dword(0, 1 << 32,
            // 0)` would mask with zero and match every call.
            if u32::try_from(self.value).is_err() || u32::try_from(mask).is_err() {
                return Err(ConfigError::SeccompInvalid {
                    reason: format!(
                        "a dword condition on argument {} compares 32 bits, but its value \
                         {:#x} or mask {mask:#x} is wider",
                        self.index, self.value,
                    ),
                });
            }
        }
        let len = match self.len {
            SeccompArgLen::Dword => seccompiler::SeccompCmpArgLen::Dword,
            SeccompArgLen::Qword => seccompiler::SeccompCmpArgLen::Qword,
        };
        let op = match self.compare {
            SeccompCompare::Eq => seccompiler::SeccompCmpOp::Eq,
            SeccompCompare::Ne => seccompiler::SeccompCmpOp::Ne,
            SeccompCompare::Ge => seccompiler::SeccompCmpOp::Ge,
            SeccompCompare::Gt => seccompiler::SeccompCmpOp::Gt,
            SeccompCompare::Le => seccompiler::SeccompCmpOp::Le,
            SeccompCompare::Lt => seccompiler::SeccompCmpOp::Lt,
            SeccompCompare::MaskedEq(mask) => seccompiler::SeccompCmpOp::MaskedEq(mask),
        };
        seccompiler::SeccompCondition::new(self.index, len, op, self.value).map_err(|err| {
            ConfigError::SeccompInvalid {
                reason: err.to_string(),
            }
        })
    }
}

/// A listed syscall and the argument conditions, if any, that narrow which of
/// its invocations the rule matches. Empty conditions match the syscall
/// regardless of its arguments.
#[derive(Debug, Clone)]
pub(super) struct SyscallRule {
    pub(super) syscall: i64,
    /// Conditions that all must hold (an AND) for the rule to match.
    pub(super) conditions: Vec<SeccompArg>,
}

impl SyscallRule {
    /// A rule that matches `syscall` regardless of its arguments.
    fn unconditional(syscall: i64) -> SyscallRule {
        SyscallRule {
            syscall,
            conditions: Vec::new(),
        }
    }
}

/// A caller-authored seccomp policy: a default action for unlisted syscalls,
/// and the opposite action for a named list.
///
/// The two shapes cover the common cases. An allowlist names the syscalls the
/// command may make and denies the rest — the strict posture, which must
/// include every syscall the command needs (`execve` among them, since it is
/// the first syscall the filter governs). A denylist names the syscalls to
/// refuse and allows the rest.
///
/// Syscalls are named by their kernel number for the host architecture: `libc`
/// provides them as constants, and [`syscall`](Self::syscall) reads one from
/// its name.
///
/// A listed syscall may carry [argument conditions](SeccompArg) through
/// [`rule`](Self::rule), so the listed action applies only to invocations
/// whose arguments match — an allowlist that permits `ioctl` only for a
/// specific request, a denylist that refuses `socket` only for `AF_INET`. A
/// syscall listed both plainly and with conditions matches unconditionally:
/// the broader listing wins.
///
/// A seccomp filter governs syscalls, not the operations an asynchronous
/// submission interface performs on their behalf. An allowlist that permits
/// `io_uring_enter` therefore permits the file opens, connects, and reads
/// submitted through the ring, even where it denies `openat`, `connect`, or
/// `read` directly. Do not allowlist the io_uring syscalls unless the command
/// genuinely needs them; the [curated roster](Self::curated) denies them for
/// this reason.
#[derive(Debug, Clone)]
pub struct SeccompRules {
    pub(super) default_action: SeccompAction,
    pub(super) listed_action: SeccompAction,
    pub(super) rules: Vec<SyscallRule>,
    /// The syscalls answered with an errno of their own, ahead of the listed
    /// and default actions.
    pub(super) errnos: BTreeMap<i64, u16>,
    /// Whether the rules start from the curated roster, which the program is
    /// compiled with rather than this holding a copy of it: a profile then
    /// records the roster by name, and a later release's additions reach it.
    pub(super) curated: bool,
    /// The syscalls whose entries the roster's rules leave out.
    pub(super) relaxed: BTreeSet<i64>,
}

impl SeccompRules {
    /// The curated denylist: dangerous and rarely-legitimate syscalls fail with
    /// `EPERM`, and everything else is allowed. A convenience posture, not a
    /// boundary claim. Its exact roster is documented and grows only
    /// additively. That promise is the roster's: a caller who
    /// [relaxes](Self::relax) an entry takes it out of the caller's own policy,
    /// and the roster keeps it.
    ///
    /// The roster covers mounting, creating or entering a namespace, kernel
    /// modules, the keyring, tracing, setting the time, reading the kernel's
    /// log, and similar administrative surfaces. `/dev/kmsg` reads the same log
    /// as `syslog`: a sandbox's managed `/dev` holds none, and a restriction,
    /// which sees the host's, needs a Landlock domain that grants no read over
    /// it as well. Some entries are conditioned on an argument
    /// rather than naming a whole syscall. `ioctl` is denied for the `TIOCSTI`
    /// and `TIOCLINUX` requests, which write to a terminal's input queue, and
    /// allowed for everything else. `clone` is denied whenever its flags
    /// create a namespace, and `unshare` unless every flag it is given is one
    /// that creates none, so a flag a newer kernel adds to create a namespace,
    /// such as `UNSHARE_EMPTY_MNTNS`, is refused too. Processes and threads
    /// start as usual. `clone3` takes its flags in memory a filter cannot read,
    /// so it is answered `ENOSYS`, and the C library falls back to `clone`.
    ///
    /// Denying namespace creation means a command that builds a sandbox of its
    /// own, such as a browser or a container runtime, does not run under this
    /// policy as it does elsewhere.
    ///
    /// The rules are a denylist like any other, so a caller extends the roster
    /// with [`rule`](Self::rule) and [`errno_for`](Self::errno_for). An errno
    /// given for a syscall the roster lists answers that syscall in place of
    /// the roster's entry for it:
    ///
    /// ```
    /// use ferroday_cage::{SeccompArg, SeccompPolicy, SeccompRules};
    ///
    /// const AF_INET: u64 = 2;
    /// // The roster, plus IPv4 sockets refused, with io_uring answered as a
    /// // kernel without it would answer.
    /// let rules = SeccompRules::curated()
    ///     .rule(libc::SYS_socket, [SeccompArg::eq_dword(0, AF_INET)])
    ///     .errno_for(libc::SYS_io_uring_setup, libc::ENOSYS as u16);
    /// # let _ = SeccompPolicy::Rules(rules);
    /// ```
    pub fn curated() -> SeccompRules {
        SeccompRules {
            curated: true,
            ..SeccompRules::denying([])
        }
    }

    /// A denylist: `syscalls` fail with `EPERM`, everything else is allowed.
    pub fn denying<I: IntoIterator<Item = i64>>(syscalls: I) -> SeccompRules {
        SeccompRules {
            default_action: SeccompAction::Allow,
            listed_action: SeccompAction::Errno(EPERM),
            rules: syscalls
                .into_iter()
                .map(SyscallRule::unconditional)
                .collect(),
            errnos: BTreeMap::new(),
            curated: false,
            relaxed: BTreeSet::new(),
        }
    }

    /// An allowlist: `syscalls` are allowed, everything else fails with
    /// `EPERM`.
    pub fn allowing<I: IntoIterator<Item = i64>>(syscalls: I) -> SeccompRules {
        SeccompRules {
            default_action: SeccompAction::Errno(EPERM),
            listed_action: SeccompAction::Allow,
            rules: syscalls
                .into_iter()
                .map(SyscallRule::unconditional)
                .collect(),
            errnos: BTreeMap::new(),
            curated: false,
            relaxed: BTreeSet::new(),
        }
    }

    /// Lists `syscall` with argument conditions: the listed action applies
    /// only when every condition in `conditions` holds (an AND). Call this
    /// more than once for the same syscall to accept any of several condition
    /// sets (an OR).
    ///
    /// Passing no conditions lists the syscall unconditionally, the same as
    /// naming it in [`denying`](Self::denying) or [`allowing`](Self::allowing).
    /// If a syscall is listed both unconditionally and with conditions, the
    /// unconditional listing wins.
    pub fn rule<I: IntoIterator<Item = SeccompArg>>(
        mut self,
        syscall: i64,
        conditions: I,
    ) -> SeccompRules {
        self.rules.push(SyscallRule {
            syscall,
            conditions: conditions.into_iter().collect(),
        });
        self
    }

    /// Answers every call of `syscall` with `errno`, whatever the listed and
    /// default actions say, replacing an errno given for it before.
    ///
    /// The listed action is one action for every listed syscall, and some
    /// callers tell refusals apart by their errno. The case this exists for is
    /// `clone3`: the C library takes `ENOSYS` from it to mean an older kernel
    /// and falls back to `clone`, while any other refusal fails the thread or
    /// process it was creating. A policy that conditions `clone`'s flags has
    /// to answer `clone3` this way, since a filter cannot read the structure
    /// `clone3` takes its flags in:
    ///
    /// ```
    /// use ferroday_cage::{SeccompArg, SeccompRules};
    ///
    /// const CLONE_NEWUSER: u64 = 0x1000_0000;
    /// // Refuse a new user namespace through clone, and send clone3's callers
    /// // to clone.
    /// let rules = SeccompRules::denying([])
    ///     .rule(libc::SYS_clone, [SeccompArg::masked_eq_qword(0, CLONE_NEWUSER, CLONE_NEWUSER)])
    ///     .errno_for(libc::SYS_clone3, libc::ENOSYS as u16);
    /// # let _ = rules;
    /// ```
    ///
    /// A syscall answered this way must not also be listed, with or without
    /// conditions: one of the two would silently lose, so the build refuses
    /// the policy with [`ConfigError::SeccompInvalid`]. The build refuses an
    /// `errno` outside one through 4095 the same way, for the reason
    /// [`SeccompAction::Errno`] gives; [`errno`](Self::errno) reads a name or a
    /// number into that range.
    pub fn errno_for(mut self, syscall: i64, errno: u16) -> SeccompRules {
        self.errnos.insert(syscall, errno);
        self
    }

    /// Leaves the [curated roster](Self::curated)'s entries for `syscall` out,
    /// so a call of it runs, unless a rule or an errno of the caller's own
    /// refuses it.
    ///
    /// This is how a policy widens past the roster for a command that needs
    /// something it refuses: a browser or a container runtime that builds a
    /// sandbox of its own needs `unshare` and `clone` to create namespaces, a
    /// debugger needs `ptrace`. Every entry the roster holds for the syscall
    /// goes, its conditions on arguments with it: relaxing `ioctl` admits
    /// `TIOCSTI`, and relaxing `clone3` admits it in place of the `ENOSYS`
    /// that sends the C library to `clone`, which then creates namespaces too,
    /// since `clone3` takes its flags where no filter reads them. A
    /// [report](crate::SeccompReport) of a refusal names the syscall to relax.
    ///
    /// ```
    /// use ferroday_cage::{SeccompPolicy, SeccompRules};
    ///
    /// // The roster, less the entries that refuse a namespace of its own.
    /// let rules = SeccompRules::curated()
    ///     .relax(libc::SYS_unshare)
    ///     .relax(libc::SYS_clone);
    /// # let _ = SeccompPolicy::Rules(rules);
    /// ```
    ///
    /// The build refuses, with [`ConfigError::SeccompInvalid`], a relaxation of
    /// rules that do not start from the roster, and one of a syscall the roster
    /// holds no entry for, which would relax nothing.
    pub fn relax(mut self, syscall: i64) -> SeccompRules {
        self.relaxed.insert(syscall);
        self
    }

    /// The syscall number `name` spells on the host architecture, as
    /// [`denying`](Self::denying), [`allowing`](Self::allowing),
    /// [`rule`](Self::rule) and [`errno_for`](Self::errno_for) take it, or
    /// `None` where the host has no syscall of that name.
    ///
    /// The name is the kernel's, spelled exactly, and resolves through the
    /// table a profile's syscall names resolve through. A syscall another
    /// architecture has and this one lacks, such as `open` on aarch64, has no
    /// number here.
    ///
    /// ```
    /// use ferroday_cage::SeccompRules;
    ///
    /// assert_eq!(SeccompRules::syscall("clone3"), Some(libc::SYS_clone3));
    /// assert_eq!(SeccompRules::syscall("CLONE3"), None);
    /// assert_eq!(SeccompRules::syscall("nosuchcall"), None);
    /// ```
    pub fn syscall(name: &str) -> Option<i64> {
        syscall_number(name)
    }

    /// The errno `spelling` names, as [`errno_for`](Self::errno_for) takes it,
    /// or `None` where it names none a syscall can fail with.
    ///
    /// A name such as `ENOSYS` resolves in any letter case, through the table
    /// a profile's `errno` entries resolve through. A number is taken as it
    /// stands when it is one through 4095, the errnos the C library reads a
    /// failed syscall's result as. Zero is refused, since a filter answering
    /// with it reports a success the syscall never performed, and so is
    /// anything larger, which the caller would read as a returned value.
    ///
    /// ```
    /// use ferroday_cage::SeccompRules;
    ///
    /// assert_eq!(SeccompRules::errno("ENOSYS"), Some(libc::ENOSYS as u16));
    /// assert_eq!(SeccompRules::errno("enosys"), Some(libc::ENOSYS as u16));
    /// assert_eq!(SeccompRules::errno("38"), Some(38));
    /// assert_eq!(SeccompRules::errno("+38"), None);
    /// assert_eq!(SeccompRules::errno("0"), None);
    /// assert_eq!(SeccompRules::errno("4096"), None);
    /// ```
    pub fn errno(spelling: &str) -> Option<u16> {
        match crate::number::digits::<u16>(spelling) {
            Some(number) => is_failure_errno(number).then_some(number),
            None => errno_named(spelling),
        }
    }

    /// Sets the action for unlisted syscalls (the default is `Allow` for a
    /// denylist, `Errno(EPERM)` for an allowlist).
    pub fn default_action(mut self, action: SeccompAction) -> SeccompRules {
        self.default_action = action;
        self
    }

    /// Sets the action for the listed syscalls.
    pub fn listed_action(mut self, action: SeccompAction) -> SeccompRules {
        self.listed_action = action;
        self
    }

    /// Whether the policy denies any syscall. A default-deny (allowlist)
    /// posture always restricts, since it denies every unlisted syscall; a
    /// default-allow (denylist) posture restricts only when it lists at least
    /// one syscall under a denying action, or answers one with an errno of its
    /// own. An empty `denying([])` restricts nothing, and the curated roster
    /// always restricts, since it answers `clone3` with an errno of its own.
    fn restricts(&self) -> bool {
        !self.default_action.is_permissive()
            || !self.errnos.is_empty()
            || self.roster_errnos().next().is_some()
            || (!self.listed_action.is_permissive()
                && (!self.rules.is_empty() || self.roster_rules().next().is_some()))
    }

    /// The curated roster's rules the caller's own are laid over: none where
    /// these do not start from the roster, and otherwise those of a syscall
    /// the caller neither relaxes nor answers with an errno, so the caller's
    /// answer is the one it gets.
    fn roster_rules(&self) -> impl Iterator<Item = SyscallRule> + '_ {
        self.curated
            .then(curated_rules)
            .into_iter()
            .flatten()
            .filter(|rule| {
                !self.errnos.contains_key(&rule.syscall) && !self.relaxed.contains(&rule.syscall)
            })
    }

    /// The curated roster's errnos the caller's own are laid over: none where
    /// these do not start from the roster, and otherwise those of a syscall
    /// the caller does not relax.
    fn roster_errnos(&self) -> impl Iterator<Item = (i64, u16)> + '_ {
        self.curated
            .then(curated_errnos)
            .into_iter()
            .flatten()
            .filter(|(syscall, _)| !self.relaxed.contains(syscall))
    }

    /// The listed rules and the errnos the program is compiled from: the
    /// caller's own, laid over the curated roster where the rules start from
    /// it.
    ///
    /// The caller's own listings stay as given, and one the caller also
    /// answers with an errno is still refused when the program is compiled, as
    /// every rule set's is.
    fn lowered(&self) -> (Vec<SyscallRule>, BTreeMap<i64, u16>) {
        let mut errnos: BTreeMap<i64, u16> = self.roster_errnos().collect();
        errnos.extend(&self.errnos);
        let rules = self
            .roster_rules()
            .chain(self.rules.iter().cloned())
            .collect();
        (rules, errnos)
    }

    /// Refuses a relaxation that relaxes nothing: one of rules that do not
    /// start from the roster, or of a syscall the roster holds no entry for.
    fn check_relaxed(&self) -> Result<(), ConfigError> {
        let Some(&first) = self.relaxed.first() else {
            return Ok(());
        };
        if !self.curated {
            return Err(ConfigError::SeccompInvalid {
                reason: format!(
                    "syscall number {first} is relaxed, and only the curated roster's \
                     entries can be: these rules do not start from it"
                ),
            });
        }
        let held: BTreeSet<i64> = curated_rules()
            .map(|rule| rule.syscall)
            .chain(curated_errnos().map(|(syscall, _)| syscall))
            .collect();
        match self.relaxed.iter().find(|syscall| !held.contains(syscall)) {
            Some(unheld) => Err(ConfigError::SeccompInvalid {
                reason: format!(
                    "syscall number {unheld} is relaxed, and the curated roster holds no \
                     entry for it"
                ),
            }),
            None => Ok(()),
        }
    }

    /// Whether no call of `syscall` runs, whatever its arguments.
    ///
    /// An errno given for it refuses it so. Otherwise a listing without
    /// conditions takes the listed action, no listing takes the default
    /// action, and a listing with conditions only takes either by the
    /// arguments, so both must refuse it.
    fn never_runs(&self, syscall: i64) -> bool {
        if self.errnos.contains_key(&syscall)
            || self
                .roster_errnos()
                .any(|(answered, _)| answered == syscall)
        {
            return true;
        }
        // Whether each of its listings is without conditions.
        let listed: Vec<bool> = self
            .roster_rules()
            .filter(|rule| rule.syscall == syscall)
            .map(|rule| rule.conditions.is_empty())
            .chain(
                self.rules
                    .iter()
                    .filter(|rule| rule.syscall == syscall)
                    .map(|rule| rule.conditions.is_empty()),
            )
            .collect();
        (listed.is_empty() || !self.listed_action.is_permissive())
            && (listed.contains(&true) || !self.default_action.is_permissive())
    }

    /// The parts of the rules that have a say over `syscall`, each as the kind
    /// of setting it is: an errno of the caller's own, or else the curated
    /// roster's entry, a relaxation of it and a rule of the caller's own, and
    /// the default action where nothing lists the call.
    ///
    /// By the call alone, whatever its arguments: a part named here may be a
    /// rule whose conditions a given call does not meet.
    pub(crate) fn parts_for(&self, syscall: i64) -> Vec<SettingKind> {
        if self.errnos.contains_key(&syscall) {
            return vec![SettingKind::SeccompErrno];
        }
        let mut parts = Vec::new();
        if self.curated && self.relaxed.contains(&syscall) {
            parts.push(SettingKind::SeccompRelax);
        }
        let in_roster = self
            .roster_errnos()
            .map(|(listed, _)| listed)
            .chain(self.roster_rules().map(|rule| rule.syscall))
            .any(|listed| listed == syscall);
        if in_roster {
            parts.push(SettingKind::SeccompRoster);
        }
        let listed = self.rules.iter().any(|rule| rule.syscall == syscall);
        if listed {
            parts.push(SettingKind::SeccompRule);
        }
        if !in_roster && !listed {
            parts.push(SettingKind::SeccompDefault);
        }
        parts
    }

    /// Whether these are the curated roster with nothing added: what a profile
    /// spells as the string `"curated"`.
    #[cfg(feature = "serde")]
    pub(super) fn is_plain_curated(&self) -> bool {
        self.curated
            && self.relaxed.is_empty()
            && self.rules.is_empty()
            && self.errnos.is_empty()
            && self.default_action == SeccompAction::Allow
            && self.listed_action == SeccompAction::Errno(EPERM)
    }
}

/// A seccomp syscall-filtering policy for the sandboxed command.
#[derive(Clone)]
#[non_exhaustive]
pub enum SeccompPolicy {
    /// An allow- or denylist, the [curated roster](SeccompRules::curated) or
    /// one of the caller's own.
    Rules(SeccompRules),
    /// An already-compiled BPF program, installed verbatim — the escape hatch
    /// for a policy an external compiler produced.
    Program(Vec<SockFilter>),
}

impl SeccompPolicy {
    /// Whether the policy denies any syscall. The curated roster and any
    /// non-empty caller policy restrict; an empty `denying([])` does not. Used
    /// to decide whether a restriction confines anything through seccomp, so a
    /// no-op policy does not pass the empty-restriction guard.
    pub(crate) fn restricts(&self) -> bool {
        match self {
            SeccompPolicy::Rules(rules) => rules.restricts(),
            // The escape hatch is opaque; a non-empty program is assumed to
            // restrict, an empty one (which the kernel would reject anyway)
            // does not.
            SeccompPolicy::Program(program) => !program.is_empty(),
        }
    }

    /// Whether the policy lets no call of `syscall` run, whatever its
    /// arguments: each is failed with an errno, or ends the thread or the
    /// process that made it.
    ///
    /// Every action a [`SeccompAction`] names either runs the syscall or does
    /// not; none hands it to a tracer or a supervisor that could run it. A
    /// filter installed beside this one cannot run it either, since the kernel
    /// takes the most restrictive answer of all a process's filters, and every
    /// answer that hands a syscall on ranks below an errno. A precompiled
    /// [`Program`](Self::Program) is not read, so as far as the crate can tell
    /// it lets every syscall run.
    pub(crate) fn never_runs(&self, syscall: i64) -> bool {
        match self {
            SeccompPolicy::Rules(rules) => rules.never_runs(syscall),
            SeccompPolicy::Program(_) => false,
        }
    }
}

// A hand-written Debug so the escape-hatch program prints its length, not
// every instruction. `Clone` is derived on the type, being structural.
impl std::fmt::Debug for SeccompPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SeccompPolicy::Rules(rules) => f.debug_tuple("Rules").field(rules).finish(),
            SeccompPolicy::Program(program) => f
                .debug_tuple("Program")
                .field(&format_args!("{} instructions", program.len()))
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eperm_is_the_kernels() {
        assert_eq!(i32::from(EPERM), libc::EPERM);
    }

    #[test]
    fn an_errno_is_spelled_by_its_name_or_in_digits() {
        assert_eq!(SeccompRules::errno("38"), Some(38));
        assert_eq!(SeccompRules::errno("ENOSYS"), errno_named("ENOSYS"));
        for refused in ["+38", " 38", "38 ", "0", "4096", "-1", ""] {
            assert_eq!(SeccompRules::errno(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_width_reads_by_its_name_alone() {
        assert_eq!("dword".parse(), Ok(SeccompArgLen::Dword));
        assert_eq!("qword".parse(), Ok(SeccompArgLen::Qword));
        for name in ["Dword", "QWORD", " dword", "word", ""] {
            let refused = name.parse::<SeccompArgLen>().unwrap_err();
            assert_eq!(refused.text(), name);
        }
        assert_eq!(
            "word".parse::<SeccompArgLen>().unwrap_err().to_string(),
            "unknown argument width \"word\", expected one of dword, qword"
        );
    }

    #[test]
    fn a_comparison_reads_its_name_and_then_its_mask() {
        for (op, compare) in [
            ("eq", SeccompCompare::Eq),
            ("ne", SeccompCompare::Ne),
            ("ge", SeccompCompare::Ge),
            ("gt", SeccompCompare::Gt),
            ("le", SeccompCompare::Le),
            ("lt", SeccompCompare::Lt),
        ] {
            assert_eq!(SeccompCompare::named(op, None), Ok(compare));
            assert_eq!(
                SeccompCompare::named(op, Some(3)),
                Err(SeccompCompareError::MaskUnwanted)
            );
        }
        assert_eq!(
            SeccompCompare::named("masked-eq", Some(3)),
            Ok(SeccompCompare::MaskedEq(3))
        );
        assert_eq!(
            SeccompCompare::named("masked-eq", None),
            Err(SeccompCompareError::MaskMissing)
        );
        for mask in [None, Some(3)] {
            assert_eq!(
                SeccompCompare::named("EQ", mask),
                Err(SeccompCompareError::Unknown {
                    text: "EQ".to_string()
                })
            );
        }
        // Every name the refusal lists is read, with the mask it takes.
        for name in COMPARISON_NAMES {
            let mask = (*name == "masked-eq").then_some(3);
            assert!(SeccompCompare::named(name, mask).is_ok(), "{name}");
        }
        assert_eq!(
            SeccompCompare::named("EQ", None).unwrap_err().to_string(),
            "unknown comparison \"EQ\", expected one of eq, ne, ge, gt, le, lt, masked-eq"
        );
        assert_eq!(
            SeccompCompareError::MaskMissing.to_string(),
            "masked-eq needs a mask"
        );
        assert_eq!(
            SeccompCompareError::MaskUnwanted.to_string(),
            "only masked-eq takes a mask"
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn seccomp_policies_report_whether_they_restrict() {
        assert!(SeccompPolicy::Rules(SeccompRules::curated()).restricts());
        assert!(SeccompPolicy::Rules(SeccompRules::denying([libc::SYS_ptrace])).restricts());
        // An allowlist denies every unlisted syscall, so it restricts even when
        // it lists nothing.
        assert!(SeccompPolicy::Rules(SeccompRules::allowing([])).restricts());
        // An empty denylist denies nothing.
        assert!(!SeccompPolicy::Rules(SeccompRules::denying([])).restricts());
        // A denylist whose listed action still allows denies nothing.
        assert!(
            !SeccompPolicy::Rules(
                SeccompRules::denying([libc::SYS_ptrace]).listed_action(SeccompAction::Allow)
            )
            .restricts()
        );
    }

    /// `SeccompPolicy` is `Clone`, and stays so.
    ///
    /// It was a hand-written impl and is now a derive, which the committed API
    /// snapshot omits as noise along with every other derived impl in the
    /// crate. Losing the trait would therefore no longer show up in that diff,
    /// so it is pinned here instead — where the type is, rather than in the
    /// snapshot the change moved it out of.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn a_seccomp_policy_clones() {
        let program = compile_seccomp(&SeccompPolicy::Rules(SeccompRules::curated()))
            .expect("the curated policy compiles");
        for policy in [
            SeccompPolicy::Rules(SeccompRules::curated()),
            SeccompPolicy::Rules(SeccompRules::denying([libc::SYS_ptrace])),
            SeccompPolicy::Program(program),
        ] {
            let copy = policy.clone();
            assert_eq!(format!("{policy:?}"), format!("{copy:?}"));
        }
    }
}
