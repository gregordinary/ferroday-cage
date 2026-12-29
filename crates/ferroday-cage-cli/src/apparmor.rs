//! The AppArmor profile `fcage` ships, and what `fcage` can tell of its
//! install: whether it runs under the profile, whether the installed file is
//! the one this binary ships, and the host settings on which the profile keeps
//! other programs off its grant.
//!
//! `fcage` cannot list the profiles the kernel holds, which only root may
//! read, so what it says rests on its own label, the file the install steps
//! write, and the binaries at the paths the profile attaches to.

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use ferroday_cage::host::{self, Confinement, SysctlReading, UsernsBlocker};
use ferroday_cage::{Error, ResolvedHardening};

/// The profile, as the repository holds it.
///
/// It is compiled in so that the profile a host loads is the one its `fcage`
/// was built with: `cargo install` installs a binary and nothing beside it.
pub(crate) const PROFILE: &str = include_str!("../apparmor/fcage");

/// The profile's name, which is the label `fcage` runs under where the
/// profile attaches to it.
const NAME: &str = "fcage";

/// The child profile every command runs under, stacked on [`NAME`].
const COMMAND: &str = "fcage//command";

/// Where the guide's chapter on the profile installs it.
const INSTALLED_FILE: &str = "/etc/apparmor.d/fcage";

/// The guide's chapter on the profile, as a failure names it.
const CHAPTER: &str = "the guide's chapter \"An AppArmor profile for fcage\"";

/// The paths the profile attaches to, as its `@{fcage_paths}` line names
/// them. A site adds a path in a file of its own, which this does not read.
fn attached_paths() -> impl Iterator<Item = &'static str> {
    PROFILE
        .lines()
        .find_map(|line| line.trim().strip_prefix("@{fcage_paths} = "))
        .into_iter()
        .flat_map(str::split_whitespace)
}

/// What the file at [`INSTALLED_FILE`] holds, against the profile this
/// binary ships.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstalledFile {
    /// The profile this binary ships, to the byte.
    Current,
    /// Something else: the profile of another release, or one changed in
    /// place, where a site's changes belong in files of their own.
    Differs,
    /// No file is there.
    Missing,
    /// A file is there that this process may not read.
    Unreadable,
}

impl InstalledFile {
    /// The file the install steps wrote, compared with [`PROFILE`].
    fn read() -> InstalledFile {
        match std::fs::read(INSTALLED_FILE) {
            Ok(held) if held == PROFILE.as_bytes() => InstalledFile::Current,
            Ok(_) => InstalledFile::Differs,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => InstalledFile::Missing,
            Err(_) => InstalledFile::Unreadable,
        }
    }

    /// The word the host report gives it.
    fn word(self) -> &'static str {
        match self {
            InstalledFile::Current => "current",
            InstalledFile::Differs => "differs",
            InstalledFile::Missing => "missing",
            InstalledFile::Unreadable => "unreadable",
        }
    }
}

/// What a statement the profile makes comes to on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// It holds.
    Holds,
    /// It does not, for the reasons given, and these include any setting
    /// that could not be weighed.
    Fails(Vec<String>),
    /// Nothing that could be weighed fails it, and the settings given could
    /// not be.
    Unknown(Vec<String>),
}

impl Verdict {
    /// The verdict over `failures` and `unweighed`, each a reason.
    fn of(mut failures: Vec<String>, unweighed: Vec<String>) -> Verdict {
        if !failures.is_empty() {
            failures.extend(unweighed);
            Verdict::Fails(failures)
        } else if !unweighed.is_empty() {
            Verdict::Unknown(unweighed)
        } else {
            Verdict::Holds
        }
    }

    /// The word the host report gives it, and its reasons.
    pub(crate) fn parts(&self) -> (&'static str, &[String]) {
        match self {
            Verdict::Holds => ("holds", &[]),
            Verdict::Fails(reasons) => ("fails", reasons),
            Verdict::Unknown(reasons) => ("unknown", reasons),
        }
    }
}

/// What `fcage` can tell of the profile's install on this host.
pub(crate) struct Install {
    /// The binary this process runs, as the kernel names it.
    pub(crate) binary: Option<PathBuf>,
    /// Whether this process runs under the profile, in enforce mode.
    pub(crate) in_force: bool,
    /// The policy confining this process where it is not the profile, as
    /// [`host::confinement`] describes it, where one confines it in a mode
    /// that refuses.
    confined_by: Option<String>,
    /// What the installed file holds.
    file: InstalledFile,
    /// Whether this process was started without an ELF interpreter, so that
    /// the loader's variables brought no code into it.
    pub(crate) statically_linked: Option<bool>,
    /// The C library this binary is built against, as [`C_LIBRARY`] names it.
    pub(crate) c_library: &'static str,
    /// The path the profile attaches to at which this process's binary stands,
    /// where one does.
    installed_at: Option<PathBuf>,
    /// The binaries at the paths the profile attaches to that are not this
    /// process's.
    pub(crate) other_installed: Vec<PathBuf>,
    /// The paths the profile attaches to, and the directories above them, that
    /// a user other than root can write, as [`writable_by_others`] finds them.
    pub(crate) writable_by_others: Vec<PathBuf>,
    /// `kernel.apparmor_restrict_unprivileged_unconfined`.
    unconfined_restriction: SysctlReading,
    /// `kernel.yama.ptrace_scope`.
    ptrace_scope: SysctlReading,
}

impl Install {
    /// Reads what this process can of the install.
    pub(crate) fn read() -> Install {
        let confinement = host::confinement();
        let (installed_at, other_installed) = installed_binaries();
        Install {
            binary: std::env::current_exe().ok(),
            in_force: is_the_profile(confinement.as_ref()),
            confined_by: confinement.map(|confinement| confinement.to_string()),
            file: InstalledFile::read(),
            statically_linked: std::fs::read("/proc/self/auxv")
                .ok()
                .and_then(|auxv| loader_base(&auxv))
                .map(|base| base == 0),
            c_library: C_LIBRARY,
            installed_at,
            other_installed,
            writable_by_others: writable_by_others(attached_paths().map(Path::new)),
            unconfined_restriction: host::apparmor_unconfined_restriction(),
            ptrace_scope: host::ptrace_scope(),
        }
    }

    /// The word the host report gives the installed file.
    pub(crate) fn installed_file(&self) -> &'static str {
        self.file.word()
    }

    /// The two settings by name, with what each reads as.
    pub(crate) fn settings(&self) -> [(&'static str, SysctlReading); 2] {
        [
            (
                "apparmor-restrict-unprivileged-unconfined",
                self.unconfined_restriction,
            ),
            ("ptrace-scope", self.ptrace_scope),
        ]
    }

    /// Why each setting that was not read was not, by its sysctl's name.
    pub(crate) fn unread(&self) -> Vec<String> {
        [
            (UNCONFINED, self.unconfined_restriction),
            (PTRACE_SCOPE, self.ptrace_scope),
        ]
        .into_iter()
        .filter_map(|(name, reading)| match reading {
            SysctlReading::Value(_) => None,
            SysctlReading::Absent => Some(format!("{name}: the kernel has no such sysctl")),
            _ => Some(format!("{name}: this process may not read it")),
        })
        .collect()
    }

    /// Whether the commands `fcage` runs are held to the child profile: the
    /// first of the statements the guide's chapter makes of the profile.
    pub(crate) fn commands_held(&self) -> Verdict {
        if self.in_force {
            return Verdict::Holds;
        }
        let reason = match &self.confined_by {
            None => format!(
                "fcage runs under no AppArmor profile that refuses; {}",
                self.remedy()
            ),
            Some(confinement) => {
                format!("fcage runs under {confinement}, not under the profile {NAME:?}")
            }
        };
        Verdict::Fails(vec![reason])
    }

    /// Whether a user's other programs are kept off the profile's grant: the
    /// second statement, which holds only where the profile is in force, the
    /// paths it attaches to are root's alone to write, and three settings hold
    /// besides.
    pub(crate) fn other_code_kept_off(&self) -> Verdict {
        if !self.in_force {
            return Verdict::Unknown(vec![format!(
                "fcage does not run under the profile {NAME:?}, so the install it would hold is \
                 not this binary's to weigh"
            )]);
        }
        let mut failures = Vec::new();
        let mut unweighed = Vec::new();
        if !self.writable_by_others.is_empty() {
            let paths: Vec<String> = self
                .writable_by_others
                .iter()
                .map(|path| path.display().to_string())
                .collect();
            failures.push(format!(
                "a user other than root can write {}, and so put a program of their own at a \
                 path the profile attaches to; make each root's alone to write",
                paths.join(", ")
            ));
        }
        match self.unconfined_restriction {
            SysctlReading::Value(value) if value >= 1 => {}
            SysctlReading::Value(value) => failures.push(format!(
                "{UNCONFINED} is {value}, so any user's program enters the profile through \
                 aa-exec -p {NAME}; at 1 it is given the profile on the unconfined label, which \
                 the restriction governs"
            )),
            SysctlReading::Absent => failures.push(format!(
                "the kernel has no {UNCONFINED}, so any user's program enters the profile \
                 through aa-exec -p {NAME}"
            )),
            _ => unweighed.push(format!(
                "this process may not read {UNCONFINED}; run this report as root to weigh it"
            )),
        }
        match self.ptrace_scope {
            SysctlReading::Value(value) if value >= 2 => {}
            SysctlReading::Value(value) => failures.push(format!(
                "{PTRACE_SCOPE} is {value}, so a user's tracer brings a program it starts \
                 under the profile; at 2 or higher it cannot"
            )),
            SysctlReading::Absent => failures.push(format!(
                "the kernel has no {PTRACE_SCOPE}, so a user's tracer brings a program it \
                 starts under the profile"
            )),
            _ => unweighed.push(format!("{PTRACE_SCOPE} could not be read")),
        }
        match (self.statically_linked, self.c_library) {
            (Some(true), "musl") => {}
            (Some(true), "glibc") => failures.push(
                "fcage is linked statically against glibc, which still loads the name \
                 service's modules at a name lookup and finds them through LD_LIBRARY_PATH, so \
                 that variable brings a user's code under the profile; install an fcage built \
                 for musl"
                    .to_string(),
            ),
            (Some(true), _) => failures.push(
                "fcage is linked statically against a C library other than musl, which this \
                 report cannot hold to loading no code at run time; install an fcage built for \
                 musl"
                    .to_string(),
            ),
            (Some(false), _) => failures.push(
                "fcage is dynamically linked, so the loader's variables bring a user's code \
                 under the profile; install a statically linked fcage built for musl"
                    .to_string(),
            ),
            (None, _) => unweighed.push(
                "whether fcage is statically linked could not be read from /proc/self/auxv"
                    .to_string(),
            ),
        }
        Verdict::of(failures, unweighed)
    }

    /// What to do where this binary runs under no profile: run the installed
    /// one, load the profile for this one where it is the installed one, or
    /// install the profile.
    fn remedy(&self) -> String {
        if let Some(path) = &self.installed_at {
            return format!(
                "the profile, which attaches to {}, is not loaded for it: load it as {CHAPTER} \
                 says",
                path.display()
            );
        }
        if !self.other_installed.is_empty() {
            let paths: Vec<String> = self
                .other_installed
                .iter()
                .map(|path| path.display().to_string())
                .collect();
            return format!(
                "the fcage at {} is the one the profile attaches to: run that one",
                paths.join(" or ")
            );
        }
        format!("fcage --apparmor-profile prints the profile it ships, and {CHAPTER} installs it")
    }
}

/// Whether this process runs under the profile, in enforce mode.
pub(crate) fn in_force() -> bool {
    is_the_profile(host::confinement().as_ref())
}

/// Whether `confinement` is the profile, alone and in enforce mode.
fn is_the_profile(confinement: Option<&Confinement>) -> bool {
    matches!(
        confinement,
        Some(Confinement::AppArmor { profile, mode, .. }) if profile == NAME && mode == "enforce"
    )
}

/// Why a restriction is refused under the profile, where it gives its command
/// no Landlock domain, as `hardening`, what its build resolved, records.
///
/// A restricted command runs as the calling user in the host's user
/// namespace, beside the user's other `fcage` processes: their launches, their
/// sessions and their clients. Those run under the profile, which grants them
/// a user namespace and every capability in it. Where the command could trace
/// one, or write its memory through `/proc`, it would run code under that
/// grant, and where it could read one's entries in `/proc`, it would reopen
/// the files that one holds. Yama's `ptrace_scope`, at 1 or higher, refuses
/// the first against a process that is not the command's descendant, and
/// nothing on the host refuses the second. A Landlock domain refuses both
/// against every process outside it, whatever it grants, so `fcage` runs a
/// restriction under the profile only with one.
pub(crate) fn restriction_refusal(hardening: &ResolvedHardening) -> Option<String> {
    // The record names the kernel's ABI only where the restriction asked
    // something of Landlock, and any request makes a domain.
    let domain = matches!(
        hardening,
        ResolvedHardening::Applied {
            landlock_abi: Some(_),
            ..
        }
    );
    (!domain).then(|| {
        let remedy = if host::landlock_abi().is_none() {
            "this kernel offers no Landlock, so no restriction runs under the profile"
        } else {
            "give the restriction a Landlock grant, or leave the Landlock scopes and the \
             unix-socket restriction at their defaults"
        };
        format!(
            "under the AppArmor profile {NAME:?}, a restriction needs a Landlock domain, which \
             keeps its command from tracing the user's other fcage processes and reading their \
             files, and this one has none: {remedy}"
        )
    })
}

/// `kernel.apparmor_restrict_unprivileged_unconfined`, as a reason names it.
const UNCONFINED: &str = "kernel.apparmor_restrict_unprivileged_unconfined";

/// Yama's `kernel.yama.ptrace_scope`, as a reason names it.
const PTRACE_SCOPE: &str = "kernel.yama.ptrace_scope";

/// The C library this binary is built against: `musl`, `glibc`, or `other`.
///
/// It decides whether a statically linked `fcage` loads code at run time. musl
/// linked statically loads none. glibc linked statically still loads the
/// modules `nsswitch.conf` names at a name lookup, as `fcage` makes to reach a
/// mirror, and searches `LD_LIBRARY_PATH` for them: the exec into an attached
/// profile sets no secure-execution mode, so the variable is honoured.
pub(crate) const C_LIBRARY: &str = if cfg!(target_env = "musl") {
    "musl"
} else if cfg!(target_env = "gnu") {
    "glibc"
} else {
    "other"
};

/// The entries among `paths`, and the directories above each, that a user
/// other than root can write: one root does not own, or one whose mode lets its
/// group or others write. Any of them lets that user put a program of their own
/// at the path, which then runs under the profile.
///
/// A path that does not exist is judged by the directories above it, in which
/// it could be created. A symbolic link is judged by the directory that holds
/// it, since its own mode grants nothing and AppArmor attaches a profile to
/// the path a link leads to, not to the link. An entry this process cannot
/// examine is left out.
fn writable_by_others<'a>(paths: impl Iterator<Item = &'a Path>) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = Vec::new();
    for path in paths {
        for entry in path
            .ancestors()
            .filter(|entry| !entry.as_os_str().is_empty())
        {
            let Ok(meta) = std::fs::symlink_metadata(entry) else {
                continue;
            };
            let writable =
                !meta.file_type().is_symlink() && (meta.uid() != 0 || meta.mode() & 0o022 != 0);
            if writable && !found.iter().any(|seen| seen == entry) {
                found.push(entry.to_path_buf());
            }
        }
    }
    found
}

/// The device and inode of the file at `path`, links followed, which are the
/// same for one file by any of its names.
fn identity(path: &Path) -> Option<(u64, u64)> {
    let found = std::fs::metadata(path).ok()?;
    found.is_file().then(|| (found.dev(), found.ino()))
}

/// The identity of the binary this process runs, from the kernel's own link to
/// it rather than by its path, at which another file may stand by now.
fn running_identity() -> Option<(u64, u64)> {
    identity(Path::new("/proc/self/exe"))
}

/// The path the profile attaches to at which the binary this process runs
/// stands, where one does, and the paths at which another binary does.
fn installed_binaries() -> (Option<PathBuf>, Vec<PathBuf>) {
    let running = running_identity();
    let (own, others): (Vec<_>, Vec<_>) = attached_paths()
        .map(PathBuf::from)
        .filter_map(|path| identity(&path).map(|found| (path, found)))
        .partition(|(_, found)| Some(*found) == running);
    let path = |(path, _)| path;
    (
        own.into_iter().map(path).next(),
        others.into_iter().map(path).collect(),
    )
}

/// The base address the kernel loaded this process's ELF interpreter at, read
/// from its auxiliary vector: `AT_BASE`, which is 0 where no interpreter ran,
/// as for a statically linked binary.
///
/// The vector is pairs of native words, a type and a value, ended by
/// `AT_NULL`. `None` where it ends without naming `AT_BASE`, or is cut short.
fn loader_base(auxv: &[u8]) -> Option<usize> {
    const AT_NULL: usize = 0;
    const AT_BASE: usize = 7;
    const WORD: usize = std::mem::size_of::<usize>();
    let (words, _) = auxv.as_chunks::<WORD>();
    for [kind, value] in words.as_chunks::<2>().0 {
        match usize::from_ne_bytes(*kind) {
            AT_NULL => return None,
            AT_BASE => return Some(usize::from_ne_bytes(*value)),
            _ => {}
        }
    }
    None
}

/// What a failure of the library's adds where the profile is what decides it,
/// for the message `fcage` gives: the installed `fcage`, or the profile, where
/// AppArmor's restriction of unprivileged user namespaces stopped a launch,
/// and the child profile where a command of an installed `fcage` is itself an
/// `fcage` whose launch was refused a user namespace.
pub(crate) fn advice(error: &Error) -> Option<String> {
    match error {
        Error::UsernsUnavailable {
            blocker: Some(UsernsBlocker::ApparmorRestrictsUnprivilegedUserns),
            ..
        } => Some(Install::read().remedy()),
        Error::UsernsUnavailable { blocker: None, .. } if under_command_profile() => Some(format!(
            "this fcage runs as a command of an installed fcage, and the AppArmor profile \
             {COMMAND} refuses a command a user namespace of its own"
        )),
        _ => None,
    }
}

/// Whether this process runs under the child profile, on its own or in a
/// stack, as a command of an installed `fcage` does.
fn under_command_profile() -> bool {
    matches!(
        host::confinement(),
        Some(Confinement::AppArmor { profile, .. })
            if profile.split("//&").any(|member| member == COMMAND)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_names_the_paths_it_attaches_to() {
        assert_eq!(
            attached_paths().collect::<Vec<_>>(),
            ["/usr/bin/fcage", "/usr/local/bin/fcage"]
        );
    }

    /// The auxiliary vector as the kernel writes it: native-endian pairs, the
    /// interpreter's base among them, ended by a null pair.
    fn auxv(pairs: &[(usize, usize)]) -> Vec<u8> {
        pairs
            .iter()
            .flat_map(|&(kind, value)| [kind.to_ne_bytes(), value.to_ne_bytes()])
            .flatten()
            .collect()
    }

    #[test]
    fn the_loader_base_is_read_from_the_auxiliary_vector() {
        assert_eq!(
            loader_base(&auxv(&[(6, 4096), (7, 0x7000), (0, 0)])),
            Some(0x7000)
        );
        assert_eq!(loader_base(&auxv(&[(7, 0), (0, 0)])), Some(0));
        assert_eq!(loader_base(&auxv(&[(6, 4096), (0, 0), (7, 1)])), None);
        // A vector cut inside the pair that names the base says nothing of it.
        let cut = auxv(&[(6, 4096), (7, 0x7000)]);
        assert_eq!(loader_base(&cut[..cut.len() - 1]), None);
    }

    /// An install as the guide's steps leave one, with `ptrace_scope` at 2.
    fn held() -> Install {
        Install {
            binary: Some(PathBuf::from("/usr/local/bin/fcage")),
            in_force: true,
            confined_by: None,
            file: InstalledFile::Current,
            statically_linked: Some(true),
            c_library: "musl",
            installed_at: Some(PathBuf::from("/usr/local/bin/fcage")),
            other_installed: Vec::new(),
            writable_by_others: Vec::new(),
            unconfined_restriction: SysctlReading::Value(1),
            ptrace_scope: SysctlReading::Value(2),
        }
    }

    #[test]
    fn an_install_with_every_setting_holds_both_statements() {
        let install = held();
        assert_eq!(install.commands_held(), Verdict::Holds);
        assert_eq!(install.other_code_kept_off(), Verdict::Holds);
        assert!(install.unread().is_empty());
    }

    #[test]
    fn a_setting_that_does_not_hold_fails_the_second_statement() {
        let install = Install {
            ptrace_scope: SysctlReading::Value(1),
            statically_linked: Some(false),
            ..held()
        };
        assert_eq!(install.commands_held(), Verdict::Holds);
        let Verdict::Fails(reasons) = install.other_code_kept_off() else {
            panic!("a scope of 1 and a dynamic binary hold the statement");
        };
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert!(
            reasons[0].contains("kernel.yama.ptrace_scope is 1"),
            "{reasons:?}"
        );
        assert!(reasons[1].contains("dynamically linked"), "{reasons:?}");
    }

    /// A static glibc still loads the name service's modules, so only a static
    /// musl closes the loader's route; and a path the profile attaches to that
    /// another user can write opens a route of its own.
    #[test]
    fn a_static_glibc_or_a_path_others_write_fails_the_second_statement() {
        let install = Install {
            c_library: "glibc",
            ..held()
        };
        let Verdict::Fails(reasons) = install.other_code_kept_off() else {
            panic!("a static glibc holds the statement");
        };
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(reasons[0].contains("LD_LIBRARY_PATH"), "{reasons:?}");

        let install = Install {
            writable_by_others: vec![PathBuf::from("/usr/local")],
            ..held()
        };
        let Verdict::Fails(reasons) = install.other_code_kept_off() else {
            panic!("a path another user writes holds the statement");
        };
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(
            reasons[0].starts_with("a user other than root can write /usr/local,"),
            "{reasons:?}"
        );
        assert_eq!(install.commands_held(), Verdict::Holds);
    }

    /// A directory the caller owns is one root does not, and so are those
    /// beneath it; a path through directories root owns and alone writes is
    /// none, and a link is judged by the directory that holds it.
    #[test]
    fn a_path_is_writable_by_others_where_an_entry_on_it_is() {
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("fcage-apparmor-writable");
        let dir = scratch.join("bin");
        std::fs::create_dir(&dir).expect("the directory is made");
        std::os::unix::fs::symlink("/usr/bin", scratch.join("link")).expect("the link is made");
        let found = writable_by_others(
            [dir.join("fcage"), scratch.join("link").join("fcage")]
                .iter()
                .map(PathBuf::as_path),
        );
        assert!(found.contains(&dir), "{found:?}");
        assert!(found.contains(&scratch.to_path_buf()), "{found:?}");
        assert!(!found.contains(&scratch.join("link")), "{found:?}");

        // The chain above the root directory itself is root's on any host the
        // suite runs on.
        assert_eq!(
            writable_by_others(std::iter::once(Path::new("/fcage"))),
            Vec::<PathBuf>::new()
        );
    }

    /// A setting only root reads leaves the statement unknown where nothing
    /// else fails it, and is still named where something does.
    #[test]
    fn a_setting_only_root_reads_leaves_the_second_statement_unknown() {
        let install = Install {
            unconfined_restriction: SysctlReading::Unreadable,
            ..held()
        };
        let Verdict::Unknown(reasons) = install.other_code_kept_off() else {
            panic!("an unread setting decided the statement");
        };
        assert!(
            reasons[0].contains("run this report as root"),
            "{reasons:?}"
        );
        assert_eq!(
            install.unread(),
            ["kernel.apparmor_restrict_unprivileged_unconfined: this process may not read it"]
        );

        let install = Install {
            ptrace_scope: SysctlReading::Absent,
            ..install
        };
        let Verdict::Fails(reasons) = install.other_code_kept_off() else {
            panic!("a kernel without Yama holds the statement");
        };
        assert_eq!(reasons.len(), 2, "{reasons:?}");
        assert!(
            reasons[0].contains("has no kernel.yama.ptrace_scope"),
            "{reasons:?}"
        );
    }

    /// What a restriction built on this host resolves its hardening to, with
    /// `landlock` adding whatever Landlock settings the case needs, over a
    /// curated seccomp policy that makes it a restriction without them. `None`
    /// where the build refuses it.
    fn resolved(
        landlock: impl FnOnce(ferroday_cage::RestrictionBuilder) -> ferroday_cage::RestrictionBuilder,
    ) -> Option<ResolvedHardening> {
        use ferroday_cage::{Restriction, SeccompPolicy, SeccompRules};
        let builder = Restriction::builder()
            .command("/bin/true")
            .seccomp(SeccompPolicy::Rules(SeccompRules::curated()));
        let restriction = landlock(builder).build().ok()?;
        Some(restriction.resolved_inputs().hardening)
    }

    /// A restriction with no Landlock grant, no scope and no unix-socket
    /// restriction has no domain, and is refused under the profile on any
    /// kernel; a grant gives it one wherever the kernel has Landlock, and the
    /// default scopes give it one wherever the kernel enforces a scope.
    #[test]
    fn a_restriction_runs_under_the_profile_only_with_a_landlock_domain() {
        let abi = host::landlock_abi();
        let none = resolved(|builder| builder.landlock_scope([]).landlock_resolve_unix(false))
            .expect("a seccomp policy alone makes a restriction");
        let refusal = restriction_refusal(&none).expect("no domain is refused");
        assert!(
            refusal.contains("a restriction needs a Landlock domain"),
            "{refusal}"
        );
        let remedy = if abi.is_none() {
            "this kernel offers no Landlock, so no restriction runs under the profile"
        } else {
            "unix-socket restriction at their defaults"
        };
        assert!(refusal.ends_with(remedy), "{refusal}");

        let granted =
            resolved(|builder| builder.landlock_fs(ferroday_cage::FsAccess::READ, "/usr"));
        assert_eq!(abi.is_some(), granted.is_some(), "{granted:?}");
        if let Some(granted) = granted {
            assert_eq!(restriction_refusal(&granted), None);
        }

        // The defaults give a domain from ABI 2, whatever of them the kernel
        // enforces.
        let defaults = resolved(|builder| builder).expect("the defaults never refuse");
        assert_eq!(
            restriction_refusal(&defaults).is_none(),
            abi.is_some_and(|abi| abi >= 2),
            "{defaults:?}"
        );
    }

    /// A binary the profile does not attach to holds commands to nothing, and
    /// the install it would hold is the installed binary's to weigh, which the
    /// verdict names.
    #[test]
    fn a_binary_under_no_profile_holds_neither_statement() {
        let install = Install {
            binary: Some(PathBuf::from("/nonexistent/fcage")),
            in_force: false,
            statically_linked: Some(false),
            installed_at: None,
            other_installed: vec![PathBuf::from("/usr/local/bin/fcage")],
            ..held()
        };
        let Verdict::Fails(reasons) = install.commands_held() else {
            panic!("a binary under no profile holds its commands");
        };
        assert!(
            reasons[0].ends_with(
                "the fcage at /usr/local/bin/fcage is the one the profile \
                 attaches to: run that one"
            ),
            "{reasons:?}"
        );
        assert!(matches!(install.other_code_kept_off(), Verdict::Unknown(_)));

        // The installed binary itself is told to load the profile.
        let install = Install {
            in_force: false,
            ..held()
        };
        let Verdict::Fails(reasons) = install.commands_held() else {
            panic!("a binary under no profile holds its commands");
        };
        assert!(
            reasons[0].contains("which attaches to /usr/local/bin/fcage, is not loaded"),
            "{reasons:?}"
        );
    }
}
