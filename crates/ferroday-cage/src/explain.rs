//! What a launch would decide about one thing its command could do, and which
//! setting decides it.
//!
//! A query names a subject, such as a system call, and is answered before
//! anything is launched. The answer is an [`Explanation`]: one [`Finding`] for
//! each mechanism of the launch that has a say, in the order the launch
//! establishes them, and a [`Verdict`] over them.
//!
//! Every mechanism here can only take away, so one refusal is the answer
//! whatever the others say. Where none refuses, the verdict says so, and where
//! the answer rests on something the query did not state, or on something only
//! a launch finds out, the verdict names what.
//!
//! An explanation is worked out from the same frozen plan a launch executes,
//! by the launch's own code wherever that can run before a launch: a system
//! call is run through the very filter programs the launch installs.

#[cfg(feature = "netstack")]
mod destination;
mod path;
mod syscall;

use std::fmt;

use crate::roster::write_series;

#[cfg(feature = "netstack")]
pub(crate) use destination::explain as destination;
#[cfg(feature = "netstack")]
pub use destination::{
    FlowDecision, FlowTo, NetworkReach, PortDecision, QuestionDecision, StackAnswer,
};
pub(crate) use path::explain as path;
pub use path::{
    AccessRefusal, FileFacts, FileKind, LandingKind, LandlockDecision, LandlockState,
    MountDecision, ParsePathQueryError, PathAccess, PathLanding, PathQuery,
};
pub(crate) use syscall::explain as syscall;
pub use syscall::{FilterAnswer, ParseSyscallQueryError, SyscallDecision, SyscallQuery};

/// What a launch would decide about one subject.
///
/// Obtained from [`Cage::explain_syscall`](crate::Cage::explain_syscall) and
/// its counterparts. Its `Display` writes the answer for a person, a line for
/// each finding and one for the verdict. With the `serde` feature it
/// serializes, for a program to read.
///
/// # Stability
///
/// The type's shape and the keys it serializes to follow the compatibility
/// promise. The words its `Display` writes do not, and neither do the findings
/// themselves: they report what the launch's mechanisms decide, and a release
/// that adds a mechanism adds a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct Explanation {
    /// What was asked about.
    pub subject: Subject,
    /// What each mechanism with a say decides, in the order the launch
    /// establishes them.
    pub findings: Vec<Finding>,
    /// What the findings come to.
    pub verdict: Verdict,
}

/// What an [`Explanation`] is about.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum Subject {
    /// A system call the command could make.
    Syscall(SyscallQuery),
    /// A network destination the command could reach for.
    #[cfg(feature = "netstack")]
    Destination(crate::DestinationQuery),
    /// A path the command could open.
    Path(PathQuery),
}

/// What one mechanism of a launch decides about the subject.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct Finding {
    /// The mechanism.
    pub mechanism: Mechanism,
    /// What it decides.
    pub decision: Decision,
    /// The settings that have the mechanism decide so, each with the value
    /// that does. Where there are several, each has a part in it, so changing
    /// one may not change the decision. Empty where no setting does: the
    /// launch establishes the mechanism whatever its configuration.
    pub settings: Vec<Setting>,
    /// What the launch must find for the mechanism to be there at all, or
    /// `None` where every launch of the configuration has it.
    pub only_where: Option<DependsOn>,
}

/// A mechanism of a launch that has a say over what its command does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum Mechanism {
    /// The seccomp filter a launch installs where it cannot give its command
    /// a session keyring of its own, which refuses the keyring's calls.
    KeyringFilter,
    /// The seccomp filter a launch installs unless its caller allowed vsock,
    /// and wherever Landlock's network rights hold its command. It refuses the
    /// sockets neither a network namespace nor those rights cover.
    NetworkFilter,
    /// The seccomp filter a launch installs where Landlock's signal scope
    /// holds a command that shares a PID namespace with processes outside the
    /// sandbox. It refuses changing another process's limits and scheduling.
    ProcessFilter,
    /// The seccomp filter a launch installs where its mounts rest on a name in
    /// a tree its command can write, or where no writable mount runs a
    /// program. It refuses the calls that leave or reshape the mount
    /// namespace.
    MountFilter,
    /// The seccomp filter a launch installs where no writable mount runs a
    /// program. It refuses a file in memory that could be executed.
    MemfdFilter,
    /// The seccomp policy the caller set.
    SeccompPolicy,
    /// The network the launch gives its command: none, the sandbox's own, or
    /// the host's.
    #[cfg(feature = "netstack")]
    Network,
    /// Landlock's network rights, which govern the TCP ports the command
    /// connects on where the launch grants any.
    #[cfg(feature = "netstack")]
    LandlockNet,
    /// The nameserver of the network stack attached to the launch.
    #[cfg(feature = "netstack")]
    Nameserver,
    /// The network stack attached to the launch, which carries or refuses
    /// each flow.
    #[cfg(feature = "netstack")]
    NetStack,
    /// The launch's mounts, read for where a path leads.
    Landing,
    /// The mount a path ends in, and the flags it carries.
    Mount,
    /// Landlock's filesystem rights, which govern the paths the command opens
    /// where the launch grants any.
    LandlockFs,
    /// The entry a path leads to: its own mode and owner.
    File,
}

impl Mechanism {
    /// The mechanism's name as an explanation writes it, with its article.
    fn name(self) -> &'static str {
        match self {
            Mechanism::KeyringFilter => "the keyring filter",
            Mechanism::NetworkFilter => "the network filter",
            Mechanism::ProcessFilter => "the process filter",
            Mechanism::MountFilter => "the mount filter",
            Mechanism::MemfdFilter => "the memfd filter",
            Mechanism::SeccompPolicy => "the seccomp policy",
            #[cfg(feature = "netstack")]
            Mechanism::Network => "the network",
            #[cfg(feature = "netstack")]
            Mechanism::LandlockNet => "Landlock",
            #[cfg(feature = "netstack")]
            Mechanism::Nameserver => "the nameserver",
            #[cfg(feature = "netstack")]
            Mechanism::NetStack => "the stack",
            Mechanism::Landing => "leads to",
            Mechanism::Mount => "the mount",
            Mechanism::LandlockFs => "Landlock",
            Mechanism::File => "the file",
        }
    }
}

impl fmt::Display for Mechanism {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.name())
    }
}

/// What a mechanism decides, in the terms of the subject it was asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum Decision {
    /// What a seccomp filter answers a system call.
    Syscall(SyscallDecision),
    /// What the launch's network reaches.
    #[cfg(feature = "netstack")]
    Network(NetworkReach),
    /// Whether Landlock's network rights let the command connect on a port.
    #[cfg(feature = "netstack")]
    Port(PortDecision),
    /// What a network stack's nameserver does with a question for a name.
    #[cfg(feature = "netstack")]
    Question(QuestionDecision),
    /// What a network stack does with a flow.
    #[cfg(feature = "netstack")]
    Flow(FlowDecision),
    /// Where a path leads.
    Leads(PathLanding),
    /// What the mount a path ends in allows.
    Mount(MountDecision),
    /// What Landlock allows at a path.
    Landlock(LandlockDecision),
    /// The permissions of the entry a path leads to.
    File(FileFacts),
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Decision::Syscall(decision) => decision.fmt(f),
            #[cfg(feature = "netstack")]
            Decision::Network(reach) => reach.fmt(f),
            #[cfg(feature = "netstack")]
            Decision::Port(decision) => decision.fmt(f),
            #[cfg(feature = "netstack")]
            Decision::Question(decision) => decision.fmt(f),
            #[cfg(feature = "netstack")]
            Decision::Flow(decision) => decision.fmt(f),
            Decision::Leads(landing) => landing.fmt(f),
            Decision::Mount(decision) => decision.fmt(f),
            Decision::Landlock(decision) => decision.fmt(f),
            Decision::File(facts) => facts.fmt(f),
        }
    }
}

/// A setting of a builder, and the value of it that has a mechanism decide as
/// it does.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub struct Setting {
    /// Which setting.
    pub kind: SettingKind,
    /// Its value, or the part of its value that matters here, as text: `false`
    /// for a switch that is off, a system call's name for a rule about it, a
    /// destination rule as it is written. Empty where the setting is a list
    /// and no one item of it decides, as where no allow rule admits a
    /// destination.
    pub value: String,
}

impl Setting {
    /// The setting `kind` at `value`. An explanation makes its own, and a
    /// caller that names settings its own way makes one to try the naming on.
    pub fn new(kind: SettingKind, value: impl Into<String>) -> Setting {
        Setting {
            kind,
            value: value.into(),
        }
    }
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let method = self.kind.method();
        match (self.kind.part(), self.value.is_empty()) {
            (Some(part), true) => write!(f, "{method}: {part}"),
            (Some(part), false) => write!(f, "{method}: {part} {}", self.value),
            (None, true) => f.write_str(method),
            (None, false) => write!(f, "{method}: {}", self.value),
        }
    }
}

/// Which setting a [`Setting`] is.
///
/// Each is a method of a builder, which [`method`](Self::method) names:
/// [`CageBuilder`](crate::CageBuilder)'s, or for a network stack's settings
/// its own builder's. A seccomp policy is one setting with several parts, and
/// each part is a kind of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum SettingKind {
    /// `allow_vsock`.
    AllowVsock,
    /// `landlock_net`: one network grant.
    LandlockNet,
    /// `landlock_scope`: one scope.
    LandlockScope,
    /// `pid_namespace`.
    PidNamespace,
    /// `mount_filter`.
    MountFilter,
    /// `noexec_writable`.
    NoexecWritable,
    /// `seccomp`: the curated roster's entry for a system call.
    SeccompRoster,
    /// `seccomp`: a rule of the caller's own that lists a system call.
    SeccompRule,
    /// `seccomp`: an errno the caller gave a system call.
    SeccompErrno,
    /// `seccomp`: a system call the caller relaxed out of the curated roster.
    SeccompRelax,
    /// `seccomp`: the action the rules take for a system call they do not
    /// list.
    SeccompDefault,
    /// `seccomp`: a precompiled program.
    SeccompProgram,
    /// `mount_proc`: the managed `/proc`.
    MountProc,
    /// `mount_dev`: the managed `/dev`, and what it holds.
    MountDev,
    /// `mount_tmp`: the managed `/tmp`.
    MountTmp,
    /// `bind` or `bind_ro`: one bind, by its target.
    Bind,
    /// `overlay_at`: one overlay mounted at a path, by that path.
    OverlayAt,
    /// `raw_mount`: one raw mount, by its target.
    RawMount,
    /// `hide`: one hidden path.
    Hide,
    /// `hide_matching`: one hide by pattern, by the directory it names.
    HideMatching,
    /// `read_only`: one path made read-only.
    ReadOnly,
    /// `symlink`: one link, by its path.
    Symlink,
    /// `nameservers`: the `resolv.conf` the launch writes.
    Nameservers,
    /// `resolv_conf`: the host's `resolv.conf`, bound in.
    ResolvConf,
    /// `rootfs`: a directory as the root.
    Rootfs,
    /// `empty_rootfs`: a root of the sandbox's own, holding what the profile
    /// mounts.
    EmptyRootfs,
    /// `host_rootfs`: the host's own root, read-only, and for a hidden path
    /// one of the paths such a root hides by default.
    HostRootfs,
    /// `overlay`: an overlay as the root.
    Overlay,
    /// `read_only_rootfs`.
    ReadOnlyRootfs,
    /// `landlock_fs`: one filesystem grant.
    LandlockFs,
    /// `network`.
    #[cfg(feature = "netstack")]
    Network,
    /// A network stack's `allow`: one rule, or the rules as a whole where
    /// none of them admits a destination.
    #[cfg(feature = "netstack")]
    Allow,
    /// A network stack's `deny`: one rule.
    #[cfg(feature = "netstack")]
    Deny,
    /// A network stack's `ask`.
    #[cfg(feature = "netstack")]
    Ask,
    /// A network stack's `host_loopback` and `host_loopback_port`.
    #[cfg(feature = "netstack")]
    HostLoopback,
    /// A network stack's `nameserver`.
    #[cfg(feature = "netstack")]
    Nameserver,
}

impl SettingKind {
    /// The builder method that makes the setting, by its name.
    pub fn method(self) -> &'static str {
        match self {
            SettingKind::AllowVsock => "allow_vsock",
            SettingKind::LandlockNet => "landlock_net",
            SettingKind::LandlockScope => "landlock_scope",
            SettingKind::PidNamespace => "pid_namespace",
            SettingKind::MountFilter => "mount_filter",
            SettingKind::NoexecWritable => "noexec_writable",
            SettingKind::SeccompRoster
            | SettingKind::SeccompRule
            | SettingKind::SeccompErrno
            | SettingKind::SeccompRelax
            | SettingKind::SeccompDefault
            | SettingKind::SeccompProgram => "seccomp",
            SettingKind::MountProc => "mount_proc",
            SettingKind::MountDev => "mount_dev",
            SettingKind::MountTmp => "mount_tmp",
            SettingKind::Bind => "bind",
            SettingKind::OverlayAt => "overlay_at",
            SettingKind::RawMount => "raw_mount",
            SettingKind::Hide => "hide",
            SettingKind::HideMatching => "hide_matching",
            SettingKind::ReadOnly => "read_only",
            SettingKind::Symlink => "symlink",
            SettingKind::Nameservers => "nameservers",
            SettingKind::ResolvConf => "resolv_conf",
            SettingKind::Rootfs => "rootfs",
            SettingKind::EmptyRootfs => "empty_rootfs",
            SettingKind::HostRootfs => "host_rootfs",
            SettingKind::Overlay => "overlay",
            SettingKind::ReadOnlyRootfs => "read_only_rootfs",
            SettingKind::LandlockFs => "landlock_fs",
            #[cfg(feature = "netstack")]
            SettingKind::Network => "network",
            #[cfg(feature = "netstack")]
            SettingKind::Allow => "allow",
            #[cfg(feature = "netstack")]
            SettingKind::Deny => "deny",
            #[cfg(feature = "netstack")]
            SettingKind::Ask => "ask",
            #[cfg(feature = "netstack")]
            SettingKind::HostLoopback => "host_loopback",
            #[cfg(feature = "netstack")]
            SettingKind::Nameserver => "nameserver",
        }
    }

    /// Which part of its setting the kind is, in words, where the setting has
    /// parts.
    fn part(self) -> Option<&'static str> {
        match self {
            SettingKind::SeccompRoster => Some("the curated roster's entry for"),
            SettingKind::SeccompRule => Some("a rule for"),
            SettingKind::SeccompErrno => Some("an errno for"),
            SettingKind::SeccompRelax => Some("a relaxation of"),
            SettingKind::SeccompDefault => Some("the default action"),
            SettingKind::SeccompProgram => Some("a precompiled program"),
            SettingKind::AllowVsock
            | SettingKind::LandlockNet
            | SettingKind::LandlockScope
            | SettingKind::PidNamespace
            | SettingKind::MountFilter
            | SettingKind::NoexecWritable
            | SettingKind::MountProc
            | SettingKind::MountDev
            | SettingKind::MountTmp
            | SettingKind::Bind
            | SettingKind::OverlayAt
            | SettingKind::RawMount
            | SettingKind::Hide
            | SettingKind::HideMatching
            | SettingKind::ReadOnly
            | SettingKind::Symlink
            | SettingKind::Nameservers
            | SettingKind::ResolvConf
            | SettingKind::Rootfs
            | SettingKind::EmptyRootfs
            | SettingKind::HostRootfs
            | SettingKind::Overlay
            | SettingKind::ReadOnlyRootfs
            | SettingKind::LandlockFs => None,
            #[cfg(feature = "netstack")]
            SettingKind::Network
            | SettingKind::Allow
            | SettingKind::Deny
            | SettingKind::Ask
            | SettingKind::HostLoopback
            | SettingKind::Nameserver => None,
        }
    }
}

/// What an explanation's findings come to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum Verdict {
    /// Refused, whatever the query left unstated.
    #[non_exhaustive]
    Refused {
        /// The finding that refuses it, by its place in
        /// [`findings`](Explanation::findings). Where every finding is
        /// settled, it is the one whose answer the command gets.
        by: usize,
    },
    /// No mechanism refuses it.
    NotRefused,
    /// The findings do not settle it.
    #[non_exhaustive]
    Depends {
        /// What it rests on.
        on: Vec<DependsOn>,
    },
    /// Some ways of opening a path are refused, and the others are not.
    #[non_exhaustive]
    Partly {
        /// Each way that is refused, with the finding that refuses it.
        refused: Vec<AccessRefusal>,
    },
    /// The launch fails before the command runs.
    #[non_exhaustive]
    FailsLaunch {
        /// The finding that says why, by its place in
        /// [`findings`](Explanation::findings).
        by: usize,
    },
}

/// Something an answer rests on that the query did not state, or that only a
/// launch finds out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "kebab-case")
)]
pub enum DependsOn {
    /// An argument of the system call that the query did not state, numbered
    /// from 0.
    Argument(u8),
    /// The address the system call is made from.
    CallSite,
    /// Whether the kernel gives the launch a session keyring of its own. Where
    /// it refuses one, the launch installs the keyring filter.
    SessionKeyring,
    /// What a tracer or a seccomp listener that the call is handed to does
    /// with it.
    Supervisor,
    /// Which addresses a name resolves to during the run.
    #[cfg(feature = "netstack")]
    Resolution,
    /// What the network stack's caller answers where the stack asks about a
    /// destination no rule decides.
    #[cfg(feature = "netstack")]
    Answer,
    /// Which server a flow asks for, in a TLS handshake or an HTTP request.
    #[cfg(feature = "netstack")]
    ServerName,
    /// What a filesystem holds that cannot be read before a launch.
    Contents,
}

impl fmt::Display for DependsOn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DependsOn::Argument(index) => write!(f, "argument {index}"),
            DependsOn::CallSite => f.write_str("the address the call is made from"),
            DependsOn::SessionKeyring => {
                f.write_str("whether the kernel gives the launch a session keyring of its own")
            }
            DependsOn::Supervisor => {
                f.write_str("what the tracer or the listener it is handed to does with it")
            }
            #[cfg(feature = "netstack")]
            DependsOn::Resolution => f.write_str("what the name resolves to"),
            #[cfg(feature = "netstack")]
            DependsOn::Answer => f.write_str("what the stack's caller answers when it asks"),
            #[cfg(feature = "netstack")]
            DependsOn::ServerName => f.write_str("the server the flow asks for"),
            DependsOn::Contents => f.write_str("what the filesystem there holds"),
        }
    }
}

/// The readers of a query's text, for the fuzz harness.
#[cfg(any(test, fuzzing))]
pub(crate) mod fuzzing {
    /// Reads `text` as each kind of query a caller asks an explanation of, a
    /// system call, a destination and a path, and writes back the one it is.
    pub fn explain_query(text: &[u8]) {
        super::syscall::exercise(text);
        super::path::exercise(text);
        #[cfg(feature = "netstack")]
        crate::netstack::fuzzing::destination_query(text);
    }
}

impl Explanation {
    /// Writes the verdict as a sentence without its full stop, naming the
    /// finding it points at by its mechanism.
    fn write_verdict(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.subject {
            Subject::Syscall(_) => syscall::write_verdict(self, f),
            #[cfg(feature = "netstack")]
            Subject::Destination(_) => destination::write_verdict(self, f),
            Subject::Path(_) => path::write_verdict(self, f),
        }
    }

    /// The finding a verdict points at.
    fn finding(&self, at: usize) -> Option<&Finding> {
        self.findings.get(at)
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Subject::Syscall(query) => write!(f, "syscall {query}"),
            #[cfg(feature = "netstack")]
            Subject::Destination(query) => write!(f, "destination {query}"),
            Subject::Path(query) => write!(f, "path {query}"),
        }
    }
}

impl Explanation {
    /// The explanation as its `Display` writes it, with each setting written
    /// as `name` names it rather than by its builder method.
    ///
    /// For a caller whose settings have names of their own: a command line
    /// names the flag behind a setting, or the file and key it was read from.
    ///
    /// ```
    /// # fn main() -> ferroday_cage::Result<()> {
    /// use ferroday_cage::{Cage, PathQuery};
    ///
    /// let cage = Cage::builder().empty_rootfs().command("/bin/true").build()?;
    /// let explanation = cage.explain_path(&PathQuery::new("/tmp").unwrap());
    /// let named = explanation.display_with(&|setting| format!("--{}", setting.kind.method()));
    /// assert!(named.to_string().contains("[--mount_tmp]"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn display_with<'a>(
        &'a self,
        name: &'a dyn Fn(&Setting) -> String,
    ) -> impl fmt::Display + 'a {
        Written {
            explanation: self,
            name,
        }
    }
}

/// An explanation with its settings named by a caller.
struct Written<'a> {
    explanation: &'a Explanation,
    name: &'a dyn Fn(&Setting) -> String,
}

impl fmt::Display for Explanation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.display_with(&|setting| setting.to_string()).fmt(f)
    }
}

impl fmt::Display for Written<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// What the verdict's line is labelled.
        const VERDICT: &str = "verdict";
        let explanation = self.explanation;
        writeln!(f, "{}", explanation.subject)?;
        // Every label is ASCII, so its length is its width.
        let width = explanation
            .findings
            .iter()
            .map(|finding| finding.mechanism.name().len())
            .chain([VERDICT.len()])
            .max()
            .unwrap_or(0);
        for finding in &explanation.findings {
            write!(f, "  {:width$}  {}", finding.mechanism, finding.decision)?;
            if let Some(condition) = &finding.only_where {
                write!(f, ", installed depending on {condition}")?;
            }
            if !finding.settings.is_empty() {
                let named: Vec<String> = finding.settings.iter().map(self.name).collect();
                f.write_str(" [")?;
                write_series(f, &named, " and ")?;
                f.write_str("]")?;
            }
            writeln!(f)?;
        }
        write!(f, "  {VERDICT:width$}  ")?;
        explanation.write_verdict(f)
    }
}
