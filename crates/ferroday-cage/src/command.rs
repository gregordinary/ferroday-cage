//! A command as a launch executes it: its program, arguments, environment,
//! working directory and resource limits, each checked and marshaled into the
//! form a launch replays. A sandbox's command, a restriction's, and a further
//! command run in a sandbox already started are all lowered through these, so
//! the three accept the same commands and refuse them in the same words.

use std::collections::BTreeMap;
use std::ffi::{CString, OsStr, OsString};
use std::fmt;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use crate::error::{ConfigError, Error};
use crate::limits::{Limit, Resource};
use crate::mechanism::RlimitPlan;
use crate::path;

/// Converts an `OsStr` to a `CString`, rejecting interior NUL bytes.
pub(crate) fn cstring(value: &OsStr) -> Result<CString, ConfigError> {
    CString::new(value.as_bytes()).map_err(|err| embedded_nul(err.into_vec()))
}

/// The refusal of a configured value that holds a NUL, naming the value.
pub(crate) fn embedded_nul(value: Vec<u8>) -> ConfigError {
    ConfigError::EmbeddedNul {
        value: OsString::from_vec(value),
    }
}

/// The deterministic base `PATH`, shared by the cage's and the restriction's
/// base environments.
pub(crate) const BASE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// The base environment a sandboxed command starts with, where it runs as
/// uid 0 of its namespace.
///
/// Deterministic: nothing is read from the host. Caller-supplied variables
/// are added on top and override these on collision. `HOME` is `/root`,
/// root's home. A command running as another identity starts from
/// [`BASE_ENV_UNPRIVILEGED`] instead.
pub(crate) const BASE_ENV: [(&str, &str); 2] = [("PATH", BASE_PATH), ("HOME", "/root")];

/// The base environment of a command running as an identity other than uid 0:
/// a sandbox's under a
/// [presented identity](crate::spec::CageBuilder::present_as) or a non-root
/// [run-as identity](crate::spec::CageBuilder::run_as), and a restriction's,
/// which runs as the calling user.
///
/// It carries no `HOME`. The library cannot know where that identity's home is
/// in a sandbox, and reading the host's for a restriction would leave the
/// environment no longer deterministic, so it contributes nothing rather than
/// something wrong: a program that needs one falls back to its passwd entry,
/// and the caller sets `HOME` where it knows better. `USER` and `LOGNAME` are
/// the caller's to set for every identity.
pub(crate) const BASE_ENV_UNPRIVILEGED: [(&str, &str); 1] = [("PATH", BASE_PATH)];

/// One method of a builder that configures a command: its documentation, and
/// the name that chooses its signature and its body.
///
/// [`CageBuilder`](crate::CageBuilder),
/// [`RestrictionBuilder`](crate::RestrictionBuilder) and [`Exec`](crate::Exec)
/// set a command up through methods of the same names, and what one means is
/// each type's own to document. So the documentation stays with the type, and
/// the method is written here:
///
/// ```ignore
/// setting! {
///     /// Appends one argument.
///     arg
/// }
/// ```
///
/// An arm reads the fields of the type it is used in, which hold a setting
/// under one name in all three. A method whose type or body differs from one
/// builder to another is written out where it is.
macro_rules! setting {
    ($(#[$doc:meta])* command) => {
        $(#[$doc])*
        pub fn command(mut self, program: impl AsRef<Path>) -> Self {
            self.command = Some(program.as_ref().to_path_buf());
            self
        }
    };
    ($(#[$doc:meta])* path_lookup) => {
        $(#[$doc])*
        pub fn path_lookup(mut self, enabled: bool) -> Self {
            self.path_lookup = enabled;
            self
        }
    };
    ($(#[$doc:meta])* arg) => {
        $(#[$doc])*
        pub fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
            self.args.push(arg.as_ref().to_os_string());
            self
        }
    };
    ($(#[$doc:meta])* args) => {
        $(#[$doc])*
        pub fn args<I, S>(mut self, args: I) -> Self
        where
            I: IntoIterator<Item = S>,
            S: AsRef<OsStr>,
        {
            self.args
                .extend(args.into_iter().map(|arg| arg.as_ref().to_os_string()));
            self
        }
    };
    ($(#[$doc:meta])* env) => {
        $(#[$doc])*
        pub fn env(mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
            self.env.push(name, value);
            self
        }
    };
    ($(#[$doc:meta])* envs) => {
        $(#[$doc])*
        pub fn envs<I, K, V>(mut self, vars: I) -> Self
        where
            I: IntoIterator<Item = (K, V)>,
            K: AsRef<OsStr>,
            V: AsRef<OsStr>,
        {
            self.env.extend(vars);
            self
        }
    };
    ($(#[$doc:meta])* current_dir) => {
        $(#[$doc])*
        pub fn current_dir(mut self, path: impl AsRef<Path>) -> Self {
            self.workdir = Some(path.as_ref().to_path_buf());
            self
        }
    };
    ($(#[$doc:meta])* stdin) => {
        $(#[$doc])*
        pub fn stdin(mut self, stdin: Stdio) -> Self {
            self.stdin = stdin;
            self
        }
    };
    ($(#[$doc:meta])* stdout) => {
        $(#[$doc])*
        pub fn stdout(mut self, stdout: Stdio) -> Self {
            self.stdout = stdout;
            self
        }
    };
    ($(#[$doc:meta])* stderr) => {
        $(#[$doc])*
        pub fn stderr(mut self, stderr: Stdio) -> Self {
            self.stderr = stderr;
            self
        }
    };
    ($(#[$doc:meta])* rlimit) => {
        $(#[$doc])*
        pub fn rlimit(
            mut self,
            resource: Resource,
            soft: impl Into<Limit>,
            hard: impl Into<Limit>,
        ) -> Self {
            self.rlimits.insert(resource, (soft.into(), hard.into()));
            self
        }
    };
    ($(#[$doc:meta])* cgroup_parent) => {
        $(#[$doc])*
        pub fn cgroup_parent(mut self, parent: impl AsRef<Path>) -> Self {
            self.cgroup.parent = Some(parent.as_ref().to_path_buf());
            self
        }
    };
    ($(#[$doc:meta])* cgroup_limit) => {
        $(#[$doc])*
        pub fn cgroup_limit(mut self, limit: CgroupLimit) -> Self {
            self.cgroup.set(limit);
            self
        }
    };
    ($(#[$doc:meta])* cgroup_required) => {
        $(#[$doc])*
        pub fn cgroup_required(mut self, required: bool) -> Self {
            self.cgroup.required = Some(required);
            self
        }
    };
    ($(#[$doc:meta])* get_command) => {
        $(#[$doc])*
        pub fn get_command(&self) -> Option<&Path> {
            self.command.as_deref()
        }
    };
    ($(#[$doc:meta])* get_args) => {
        $(#[$doc])*
        pub fn get_args(&self) -> &[OsString] {
            &self.args
        }
    };
    ($(#[$doc:meta])* get_path_lookup) => {
        $(#[$doc])*
        pub fn get_path_lookup(&self) -> bool {
            self.path_lookup
        }
    };
    ($(#[$doc:meta])* get_envs) => {
        $(#[$doc])*
        pub fn get_envs(&self) -> impl Iterator<Item = (&OsStr, &OsStr)> {
            self.env
                .iter()
                .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
        }
    };
    ($(#[$doc:meta])* get_current_dir) => {
        $(#[$doc])*
        pub fn get_current_dir(&self) -> Option<&Path> {
            self.workdir.as_deref()
        }
    };
    ($(#[$doc:meta])* get_stdin) => {
        $(#[$doc])*
        pub fn get_stdin(&self) -> &Stdio {
            &self.stdin
        }
    };
    ($(#[$doc:meta])* get_stdout) => {
        $(#[$doc])*
        pub fn get_stdout(&self) -> &Stdio {
            &self.stdout
        }
    };
    ($(#[$doc:meta])* get_stderr) => {
        $(#[$doc])*
        pub fn get_stderr(&self) -> &Stdio {
            &self.stderr
        }
    };
    ($(#[$doc:meta])* get_rlimits) => {
        $(#[$doc])*
        pub fn get_rlimits(&self) -> impl Iterator<Item = (Resource, Limit, Limit)> {
            self.rlimits
                .iter()
                .map(|(resource, (soft, hard))| (*resource, *soft, *hard))
        }
    };
    ($(#[$doc:meta])* get_cgroup_parent) => {
        $(#[$doc])*
        pub fn get_cgroup_parent(&self) -> Option<&Path> {
            self.cgroup.parent.as_deref()
        }
    };
    ($(#[$doc:meta])* get_cgroup_limits) => {
        $(#[$doc])*
        pub fn get_cgroup_limits(&self) -> Vec<CgroupLimit> {
            self.cgroup.limits()
        }
    };
    ($(#[$doc:meta])* get_cgroup_required) => {
        $(#[$doc])*
        pub fn get_cgroup_required(&self) -> bool {
            self.cgroup.required()
        }
    };
    ($(#[$doc:meta])* landlock_fs) => {
        $(#[$doc])*
        pub fn landlock_fs(
            mut self,
            access: $crate::hardening::FsAccess,
            path: impl AsRef<Path>,
        ) -> Self {
            self.hardening.grant_fs(access, path.as_ref());
            self
        }
    };
    ($(#[$doc:meta])* landlock_net) => {
        $(#[$doc])*
        pub fn landlock_net(mut self, access: $crate::hardening::NetAccess, port: u16) -> Self {
            self.hardening.grant_net(access, port);
            self
        }
    };
    ($(#[$doc:meta])* landlock_resolve_unix) => {
        $(#[$doc])*
        pub fn landlock_resolve_unix(mut self, restrict: bool) -> Self {
            self.hardening.set_resolve_unix(restrict);
            self
        }
    };
    ($(#[$doc:meta])* seccomp) => {
        $(#[$doc])*
        pub fn seccomp(mut self, policy: $crate::hardening::SeccompPolicy) -> Self {
            self.hardening.set_seccomp(policy);
            self
        }
    };
    ($(#[$doc:meta])* seccomp_reports) => {
        $(#[$doc])*
        pub fn seccomp_reports(mut self, report: bool) -> Self {
            self.hardening.set_seccomp_reports(report);
            self
        }
    };
    ($(#[$doc:meta])* get_landlock_fs) => {
        $(#[$doc])*
        pub fn get_landlock_fs(&self) -> impl Iterator<Item = ($crate::hardening::FsAccess, &Path)> {
            self.hardening.fs_grants()
        }
    };
    ($(#[$doc:meta])* get_landlock_net) => {
        $(#[$doc])*
        pub fn get_landlock_net(&self) -> impl Iterator<Item = ($crate::hardening::NetAccess, u16)> {
            self.hardening.net_grants()
        }
    };
    ($(#[$doc:meta])* get_landlock_scope) => {
        $(#[$doc])*
        pub fn get_landlock_scope(&self) -> impl Iterator<Item = $crate::hardening::LandlockScope> {
            self.hardening.scopes()
        }
    };
    ($(#[$doc:meta])* get_seccomp) => {
        $(#[$doc])*
        pub fn get_seccomp(&self) -> Option<&$crate::hardening::SeccompPolicy> {
            self.hardening.seccomp()
        }
    };
    ($(#[$doc:meta])* get_seccomp_reports) => {
        $(#[$doc])*
        pub fn get_seccomp_reports(&self) -> bool {
            self.hardening.seccomp_reports()
        }
    };
}
pub(crate) use setting;

/// What a builder states of a command, borrowed for its lowering: the fields
/// the sandbox's builder, the restriction's and an [`Exec`](crate::Exec) each
/// hold of their own.
pub(crate) struct CommandRequest<'a> {
    /// The command as it was configured, or `None` where none was.
    pub(crate) command: Option<&'a Path>,
    /// Whether a bare name is resolved against `PATH`: the builder's setting,
    /// or `None` for a builder that has none. A restriction never searches the
    /// host's `PATH`, and its refusal of a bare name says so rather than
    /// offering a lookup it cannot do.
    pub(crate) path_lookup: Option<bool>,
    /// The arguments, excluding `argv[0]`.
    pub(crate) args: &'a [OsString],
    /// The deterministic base the environment is composed over.
    pub(crate) base_env: &'a [(&'a str, &'a str)],
    /// The variables composed over the base, a later one replacing an earlier.
    pub(crate) env: &'a [(OsString, OsString)],
}

/// A command lowered into the form a launch replays.
pub(crate) struct LoweredCommand {
    /// Whether there is a command, which only
    /// [`CommandRequest::lower_optional`] leaves false.
    pub(crate) runs_command: bool,
    /// The command as `execve` is handed it, and as `argv[0]`. Empty where
    /// there is none.
    pub(crate) program: CString,
    /// The candidates a bare name is executed through, in order. Empty for a
    /// command given as a path.
    pub(crate) program_search: Vec<CString>,
    /// The label a failed exec step reports as its subject.
    pub(crate) exec_label: String,
    /// The arguments, excluding `argv[0]`.
    pub(crate) args: Vec<CString>,
    /// The environment.
    pub(crate) env: ComposedEnv,
}

impl CommandRequest<'_> {
    /// Lowers a request that must name a command, as a restriction's and an
    /// exec's must, and refuses one that names none with
    /// [`ConfigError::CommandMissing`].
    ///
    /// The one lowering every way of running a command goes through, so each
    /// accepts the same commands and reports the first fault of a request in
    /// the same order: the command, the environment, the candidates a bare
    /// name is executed through, and the arguments.
    pub(crate) fn lower(&self) -> Result<LoweredCommand, Error> {
        let command = validate_command(self.command, self.path_lookup)?;
        self.lower_around(Some(command))
    }

    /// Lowers a request that may name no command, as a sandbox's may: one
    /// built without a command is a sandbox to start, and to run further
    /// commands in. A command it does name is held to what
    /// [`lower`](Self::lower) holds one to, in the same order.
    pub(crate) fn lower_optional(&self) -> Result<LoweredCommand, Error> {
        let command = self
            .command
            .map(|command| validate_command(Some(command), self.path_lookup))
            .transpose()?;
        self.lower_around(command)
    }

    /// Lowers the rest of the request around a command already checked.
    fn lower_around(&self, command: Option<ValidCommand<'_>>) -> Result<LoweredCommand, Error> {
        // Composed before the search below, so a NUL in `PATH` is reported
        // against the value that carries it rather than a candidate built
        // from it.
        let env = compose_env(self.base_env, self.env)?;
        let program_search = match &command {
            Some(command) => lookup_candidates(command, &env)?,
            None => Vec::new(),
        };
        // The label a failed exec step reports. `ENOENT` from `execve` means
        // either "no such binary" or "no such ELF interpreter", so naming the
        // command — and, for a path lookup, every candidate that was tried —
        // is what makes the report actionable.
        let exec_label = command
            .as_ref()
            .map(|command| exec_label(command.path, &program_search))
            .unwrap_or_default();
        let args = self
            .args
            .iter()
            .map(|arg| cstring(arg))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(LoweredCommand {
            runs_command: command.is_some(),
            program: command.map(|command| command.program).unwrap_or_default(),
            program_search,
            exec_label,
            args,
            env,
        })
    }
}

/// The variables a builder was given, each a name and a value, in order.
///
/// Its `Debug` names each variable and leaves its value out, so a builder can
/// be rendered into a log: a token or a password reaches a command through its
/// environment as readily as anything does, and [`std::process::Command`]
/// renders none of it either. The profile a builder serializes to carries the
/// values, since it is the configuration.
#[derive(Clone, Default)]
pub(crate) struct Variables(Vec<(OsString, OsString)>);

impl Variables {
    /// Whether none was given, so a profile leaves the table out.
    #[cfg(feature = "serde")]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Adds a variable after those already here.
    pub(crate) fn push(&mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) {
        let (name, value) = (name.as_ref(), value.as_ref());
        self.0.push((name.to_os_string(), value.to_os_string()));
    }

    /// Adds each of `vars`, as [`push`](Self::push) adds one.
    pub(crate) fn extend<K, V>(&mut self, vars: impl IntoIterator<Item = (K, V)>)
    where
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        for (name, value) in vars {
            self.push(name, value);
        }
    }
}

impl std::ops::Deref for Variables {
    type Target = [(OsString, OsString)];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for Variables {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(name, _)| name))
            .finish()
    }
}

/// A command's whole environment as `execve` takes it: `NAME=value` strings,
/// sorted. Its `Debug` leaves the values out, as [`Variables`]' does.
#[derive(Clone, Default)]
pub(crate) struct ComposedEnv(Vec<CString>);

impl std::ops::Deref for ComposedEnv {
    type Target = [CString];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for ComposedEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = env_pairs(&self.0).into_iter().map(|(name, _)| name);
        f.debug_list().entries(names).finish()
    }
}

/// Composes a command's environment: the given deterministic base plus the
/// caller's variables, later entries overriding earlier ones, frozen as
/// sorted `NAME=value` strings.
fn compose_env(base: &[(&str, &str)], vars: &[(OsString, OsString)]) -> Result<ComposedEnv, Error> {
    let mut env: BTreeMap<OsString, OsString> = base
        .iter()
        .map(|(name, value)| (OsString::from(name), OsString::from(value)))
        .collect();
    for (name, value) in vars {
        // A NUL in the name is the name's fault, and is reported against it; a
        // NUL in the value is reported as the value it is.
        if name.is_empty() || name.as_bytes().contains(&b'=') || cstring(name).is_err() {
            return Err(ConfigError::EnvNameInvalid { name: name.clone() }.into());
        }
        cstring(value)?;
        env.insert(name.clone(), value.clone());
    }
    env.iter()
        .map(|(name, value)| {
            let mut entry = Vec::with_capacity(name.len() + value.len() + 1);
            entry.extend_from_slice(name.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            CString::new(entry).map_err(|err| embedded_nul(err.into_vec()).into())
        })
        .collect::<Result<_, _>>()
        .map(ComposedEnv)
}

/// The variables of a composed environment, each `NAME=value` entry split at
/// its first `=`, which no composed name contains; see [`compose_env`].
pub(crate) fn env_pairs(env: &[CString]) -> Vec<(OsString, OsString)> {
    env.iter()
        .map(|entry| {
            let bytes = entry.as_bytes();
            let split = bytes
                .iter()
                .position(|&byte| byte == b'=')
                .unwrap_or(bytes.len());
            let (name, value) = bytes.split_at(split);
            (
                OsStr::from_bytes(name).to_os_string(),
                OsStr::from_bytes(value.get(1..).unwrap_or_default()).to_os_string(),
            )
        })
        .collect()
}

/// A command validated for execution.
struct ValidCommand<'a> {
    /// The command as it was configured, for the label a failed exec reports.
    path: &'a Path,
    /// The command as `execve` is handed it, and as `argv[0]`.
    program: CString,
    /// Whether the command is a bare name, resolved against the sandbox's
    /// `PATH` rather than executed as a path.
    searched: bool,
}

/// Validates the command a builder was given: present, not empty, holding no
/// NUL, and either an absolute path or a bare name that `path_lookup` resolves.
///
/// `path_lookup` is [`CommandRequest::path_lookup`].
///
/// An empty path is the absence of a command written down, and every later
/// check reads it as something else: it carries no slash, so a path lookup takes
/// it for a bare name to search, and joining it onto a `PATH` entry yields that
/// entry. What would survive is an `execve` of a directory at launch, reported
/// as a failure of the sandbox rather than of the configuration.
///
/// A bare name is one ordinary path component, as
/// [`path::is_ordinary_component`] defines it. `.` and `..` carry no slash and
/// are still not names: joined onto a `PATH` entry, each names a directory,
/// which `execve` refuses only at launch. They are relative paths, and are
/// refused as one whether path lookup is on or not.
fn validate_command(
    command: Option<&Path>,
    path_lookup: Option<bool>,
) -> Result<ValidCommand<'_>, Error> {
    let command = command.ok_or(ConfigError::CommandMissing)?;
    if command.as_os_str().is_empty() {
        return Err(ConfigError::CommandMissing.into());
    }
    let program = cstring(command.as_os_str())?;
    // The execvp rule plus the absolute-path requirement: a bare name is
    // resolved against `PATH` only when path lookup is opted into, and anything
    // else must be absolute. A relative path is never searched.
    let searched = path_lookup == Some(true) && is_command_name(command);
    if !command.is_absolute() && !searched {
        return Err(ConfigError::CommandNotAbsolute {
            command: command.to_path_buf(),
            lookup_offered: path_lookup.is_some(),
        }
        .into());
    }
    Ok(ValidCommand {
        path: command,
        program,
        searched,
    })
}

/// Whether a command is a bare name, which path lookup resolves against `PATH`,
/// rather than a path naming a location.
pub(crate) fn is_command_name(command: &Path) -> bool {
    path::is_ordinary_component(command.as_os_str().as_bytes())
}

/// The candidates a command is executed through: none for a command given as a
/// path, and for a bare name one per absolute directory of the `PATH` its
/// composed environment carries, in order.
///
/// The `PATH` searched is the one the command's own environment will carry, so
/// lookup and the running command agree on it: the caller's last, or the base
/// environment's, or none where the base is opted out of and the caller set
/// none. A `PATH` with no absolute entry leaves nothing to search, and is
/// refused with [`ConfigError::SearchPathUnusable`] rather than fall through to
/// an `execve` of the bare name, which the kernel would resolve against the
/// sandbox's working directory, the relative resolution path lookup exists to
/// avoid.
fn lookup_candidates(command: &ValidCommand<'_>, env: &[CString]) -> Result<Vec<CString>, Error> {
    if !command.searched {
        return Ok(Vec::new());
    }
    let path = env_pairs(env)
        .into_iter()
        .find(|(name, _)| name == "PATH")
        .map(|(_, value)| value)
        .unwrap_or_default();
    let candidates = search_candidates(&path, command.path)?;
    if candidates.is_empty() {
        return Err(ConfigError::SearchPathUnusable { path }.into());
    }
    Ok(candidates)
}

/// The candidate absolute paths a bare `command` resolves to: one per absolute
/// directory in `path`, in order. Empty and relative `PATH` entries are
/// skipped rather than resolved against the working directory, so lookup never
/// depends on the sandbox's current directory. The candidates are executed in
/// order by the command stage.
///
/// The list may come back empty, when `path` holds no absolute entry at all;
/// [`lookup_candidates`] turns that into a configuration error rather than
/// letting the command stage fall back to the bare name.
fn search_candidates(path: &OsStr, command: &Path) -> Result<Vec<CString>, ConfigError> {
    path.as_bytes()
        .split(|byte| *byte == b':')
        .filter_map(|entry| {
            let dir = Path::new(OsStr::from_bytes(entry));
            dir.is_absolute()
                .then(|| cstring(dir.join(command).as_os_str()))
        })
        .collect()
}

/// The label a failed exec step reports as its subject.
///
/// For an ordinary command it is the path that was executed. For a path lookup
/// it is the bare name followed by every candidate the search tried, since the
/// reported errno is the search's verdict rather than any one candidate's.
///
/// Each is named with `{:?}`, as every configured path a setup error names is:
/// a profile nothing vouches for can supply the command and the `PATH` the
/// candidates come from.
fn exec_label(command: &Path, search: &[CString]) -> String {
    if search.is_empty() {
        return format!("{command:?}");
    }
    let candidates: Vec<String> = search
        .iter()
        .map(|candidate| format!("{:?}", Path::new(OsStr::from_bytes(candidate.as_bytes()))))
        .collect();
    format!("{command:?}, searched {}", candidates.join(", "))
}

/// Validates a working directory: an absolute path of plain components, as
/// [`path::absolute_components`] holds every configured absolute path, with no
/// NUL. Returns `None` for the root, where no `chdir` is needed.
///
/// A `..` is refused rather than left to `chdir`, as it is in a mount target:
/// nothing composes a working directory with one on purpose.
pub(crate) fn validate_workdir(path: &Path) -> Result<Option<CString>, Error> {
    let components =
        path::absolute_components(path).map_err(|_| ConfigError::WorkdirNotAbsolute {
            path: path.to_path_buf(),
        })?;
    if components.is_empty() {
        return Ok(None);
    }
    Ok(Some(cstring(path.as_os_str())?))
}

/// Validates the configured resource limits and lowers them into the plan's
/// frozen form, paired with the labels that name each in a setup error.
///
/// The map's iteration order is the resource's own, so the applied order does
/// not depend on the order the caller configured them in.
pub(crate) fn lower_rlimits(
    rlimits: &BTreeMap<Resource, (Limit, Limit)>,
) -> Result<(Vec<RlimitPlan>, Vec<String>), Error> {
    let mut plans = Vec::with_capacity(rlimits.len());
    let mut labels = Vec::with_capacity(rlimits.len());
    for (resource, (soft, hard)) in rlimits {
        if !soft.fits_within(*hard) {
            return Err(ConfigError::RlimitInvalid {
                resource: *resource,
                soft: *soft,
                hard: *hard,
            }
            .into());
        }
        plans.push(RlimitPlan {
            resource: *resource,
            kernel: resource.to_kernel(),
            limit: rustix::process::Rlimit {
                current: soft.amount(),
                maximum: hard.amount(),
            },
        });
        labels.push(format!("{resource} soft {soft}, hard {hard}"));
    }
    Ok((plans, labels))
}

/// Refuses a process-count limit on a command whose host user, `host_uid`, is
/// root: the kernel lets such a process fork past `RLIMIT_NPROC` in whatever
/// user namespace it runs, and a limit that holds nothing is refused rather
/// than set. An unlimited one asks for nothing and passes.
pub(crate) fn ensure_rlimits_hold(
    rlimits: &BTreeMap<Resource, (Limit, Limit)>,
    host_uid: u32,
) -> Result<(), ConfigError> {
    match rlimits.get(&Resource::Processes) {
        Some((soft, hard))
            if host_uid == 0 && (soft.amount().is_some() || hard.amount().is_some()) =>
        {
            Err(ConfigError::RlimitRootExempt {
                resource: Resource::Processes,
            })
        }
        _ => Ok(()),
    }
}

/// The most descriptors a command stage holds when it installs a seccomp filter
/// whose refusals are reported, each from its [`Context`]: the three standard
/// streams, and the channels, pipes and files the launch runs over. The install
/// takes the lowest number free, which is no higher.
///
/// [`Context`]: crate::mechanism
#[cfg(feature = "hardening")]
const STAGE_DESCRIPTORS: u64 = 24;

/// Refuses a limit on open files that leaves no room for the listener of a
/// seccomp policy whose refusals are reported. `held` is how many descriptors
/// the command stage keeps for the sandbox's mounts: one for each file a bind
/// covers where the stage sets the sandbox up itself, without a PID namespace.
///
/// Every other descriptor a launch opens for itself comes before the limit. The
/// listener comes with the filter, under which the stage cannot count on the
/// call that sets one.
#[cfg(feature = "hardening")]
pub(crate) fn ensure_listener_fits(
    rlimits: &BTreeMap<Resource, (Limit, Limit)>,
    held: usize,
) -> Result<(), ConfigError> {
    let needed = STAGE_DESCRIPTORS.saturating_add(u64::try_from(held).unwrap_or(u64::MAX));
    match rlimits.get(&Resource::OpenFiles) {
        Some((soft, _)) if soft.amount().is_some_and(|soft| soft < needed) => {
            Err(ConfigError::SeccompReportsDescriptorLimit {
                limit: *soft,
                needed,
            })
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A composed environment reads back as its variables, each entry split
    /// at its first `=`, which is the separator because no name holds one: a
    /// value holding one survives whole, and an empty value stays empty. An
    /// entry with no separator, which nothing composes, is a name alone.
    #[test]
    fn a_composed_environment_reads_back_as_its_variables() {
        let entries: Vec<CString> = ["CFLAGS=-DA=1 -DB=2", "EMPTY=", "BARE"]
            .into_iter()
            .map(|entry| CString::new(entry).unwrap())
            .collect();
        let pair = |name: &str, value: &str| (OsString::from(name), OsString::from(value));
        assert_eq!(
            env_pairs(&entries),
            [
                pair("CFLAGS", "-DA=1 -DB=2"),
                pair("EMPTY", ""),
                pair("BARE", "")
            ]
        );
    }

    #[test]
    fn a_process_count_limit_on_the_host_s_root_user_is_refused() {
        // The kernel lets a process whose real user is the host's root fork
        // past `RLIMIT_NPROC`, so a limit there would hold nothing.
        let limited = BTreeMap::from([(Resource::Processes, (Limit::of(64), Limit::of(64)))]);
        assert!(matches!(
            ensure_rlimits_hold(&limited, 0),
            Err(ConfigError::RlimitRootExempt {
                resource: Resource::Processes
            })
        ));
        assert!(ensure_rlimits_hold(&limited, 1000).is_ok());
        // An unlimited one asks for nothing, and other limits hold for root.
        let unlimited =
            BTreeMap::from([(Resource::Processes, (Limit::UNLIMITED, Limit::UNLIMITED))]);
        assert!(ensure_rlimits_hold(&unlimited, 0).is_ok());
        let files = BTreeMap::from([(Resource::OpenFiles, (Limit::of(64), Limit::of(64)))]);
        assert!(ensure_rlimits_hold(&files, 0).is_ok());
    }
}
