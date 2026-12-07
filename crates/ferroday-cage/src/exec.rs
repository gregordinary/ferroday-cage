//! A further command run in a sandbox that is already running.
//!
//! [`Exec`] states the command; [`Running::exec`] runs it. The sandbox is the
//! one the handle's own command runs in, and everything that confines a
//! command there is the launch's: its identity, its resource limits and its
//! hardening. Only what names the command and its streams is the exec's own.
//!
//! [`Running::exec`]: crate::Running::exec

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::command::{self, CommandRequest};
use crate::error::Error;
use crate::mechanism::{LaunchPlan, ManagedPlaceholders, StdioPlan};
use crate::spec::Stdio;

/// A further command to run in a sandbox that is already running, confined as
/// its first command is.
///
/// Built with [`Exec::new`] and run with [`Running::exec`]:
///
/// ```no_run
/// # fn main() -> ferroday_cage::Result<()> {
/// # let cage = ferroday_cage::Cage::builder().rootfs("/r").command("/bin/x").build()?;
/// use ferroday_cage::Exec;
///
/// let sandbox = cage.spawn()?;
/// let mut make = sandbox.exec(&Exec::new("/usr/bin/make").arg("test").current_dir("/src"))?;
/// let status = make.wait()?;
/// # Ok(())
/// # }
/// ```
///
/// # What an exec states, and what it inherits
///
/// An exec names a command, its arguments, variables added to its
/// environment, its working directory, its standard streams, and whether it
/// ends with the caller. Everything that confines it is the launch's: the
/// identity the first command runs as, its resource limits, and its hardening,
/// the Landlock grants and scopes, the seccomp policy and its reports, and the
/// capabilities kept. So is the environment it starts from: the launch's, with
/// the exec's variables composed over it, a later value replacing an earlier
/// one. A working directory left unset is the launch's.
///
/// What it states is checked when it runs, against the launch it runs in: a
/// bare command name is found on the `PATH` its composed environment carries,
/// as [`CageBuilder::path_lookup`](crate::CageBuilder::path_lookup) finds the
/// first command's.
///
/// # A Landlock domain of its own
///
/// The launch's Landlock rules are its, but the domain they make is not
/// shared: a domain is enforced by the process it confines, so the first
/// command and each exec enforce the same rules as a domain each. The scopes
/// and the unix-socket restriction confine a process's reach to its own
/// domain, and so they part the commands of one sandbox from each other.
/// Under the `Signal` scope no command signals another, under the
/// `AbstractUnixSocket` scope none connects to an abstract socket another
/// created, and under the unix-socket restriction none connects to a pathname
/// socket another created, unless a grant of `FsAccess::RESOLVE_UNIX` lies
/// above it. A process a command starts shares that command's domain, so a
/// command's own processes reach one another as before. Without a scope or
/// the restriction, or with a loopback TCP port, commands reach each other as
/// any two processes of the sandbox do.
///
/// An `Exec` holds no live resources and is a plain description, so it is
/// `Clone` and runs in any number of sandboxes.
///
/// [`Running::exec`]: crate::Running::exec
#[derive(Debug, Clone)]
pub struct Exec {
    /// The command, as given.
    command: PathBuf,
    /// Whether a bare command name is found on the sandbox's `PATH`.
    path_lookup: bool,
    /// The arguments, excluding `argv[0]`.
    args: Vec<OsString>,
    /// The variables composed over the launch's environment, in order.
    env: Vec<(OsString, OsString)>,
    /// The working directory, where the exec names one of its own.
    workdir: Option<PathBuf>,
    /// The standard input's disposition.
    stdin: Stdio,
    /// The standard output's disposition.
    stdout: Stdio,
    /// The standard error's disposition.
    stderr: Stdio,
    /// Whether the command is ended once the caller lets go of its handle.
    stop_with_caller: bool,
}

impl Exec {
    /// A further command running `command`: an absolute path, executed
    /// directly, or with [`path_lookup`](Self::path_lookup) a bare name.
    ///
    /// The command is checked when the exec runs, as
    /// [`CageBuilder::command`](crate::CageBuilder::command)'s is at build.
    pub fn new(command: impl AsRef<Path>) -> Exec {
        Exec {
            command: command.as_ref().to_path_buf(),
            path_lookup: false,
            args: Vec::new(),
            env: Vec::new(),
            workdir: None,
            stdin: Stdio::default(),
            stdout: Stdio::default(),
            stderr: Stdio::default(),
            stop_with_caller: false,
        }
    }

    /// Resolves a command with no slash against the `PATH` the command's
    /// environment carries, as
    /// [`CageBuilder::path_lookup`](crate::CageBuilder::path_lookup) does for
    /// the first command.
    ///
    /// Off by default: a command must be an absolute path. The `PATH` searched
    /// is the exec's own, where it sets one through [`env`](Self::env), or else
    /// the launch's.
    pub fn path_lookup(mut self, enabled: bool) -> Self {
        self.path_lookup = enabled;
        self
    }

    /// Appends one argument.
    pub fn arg(mut self, arg: impl AsRef<OsStr>) -> Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    /// Appends several arguments, in order.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|arg| arg.as_ref().to_os_string()));
        self
    }

    /// Sets one variable in the command's environment, over the launch's.
    ///
    /// The environment starts as the launch's, and each variable set here is
    /// composed over it in order, a later value replacing an earlier one, as
    /// [`CageBuilder::env`](crate::CageBuilder::env) composes over the base.
    pub fn env(mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.env
            .push((name.as_ref().to_os_string(), value.as_ref().to_os_string()));
        self
    }

    /// Sets several variables, in order; see [`env`](Self::env).
    pub fn envs<I, K, V>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.env
            .extend(vars.into_iter().map(|(name, value)| {
                (name.as_ref().to_os_string(), value.as_ref().to_os_string())
            }));
        self
    }

    /// Sets the working directory, an absolute path inside the sandbox.
    ///
    /// Unset, the command starts in the launch's working directory.
    pub fn current_dir(mut self, path: impl AsRef<Path>) -> Self {
        self.workdir = Some(path.as_ref().to_path_buf());
        self
    }

    /// Selects the disposition of the command's standard input, as
    /// [`CageBuilder::stdin`](crate::CageBuilder::stdin) does for the first
    /// command. The default is [`Stdio::Inherit`].
    pub fn stdin(mut self, stdin: Stdio) -> Self {
        self.stdin = stdin;
        self
    }

    /// Selects the disposition of the command's standard output. The default
    /// is [`Stdio::Inherit`].
    pub fn stdout(mut self, stdout: Stdio) -> Self {
        self.stdout = stdout;
        self
    }

    /// Selects the disposition of the command's standard error. The default
    /// is [`Stdio::Inherit`].
    pub fn stderr(mut self, stderr: Stdio) -> Self {
        self.stderr = stderr;
        self
    }

    /// Ends the command once the caller lets go of it: when the last of its
    /// handle and that handle's kill handles drops, or the caller exits.
    ///
    /// Off by default. It ends this command, and never the sandbox, which its
    /// own handle governs.
    pub fn stop_with_caller(mut self, tie: bool) -> Self {
        self.stop_with_caller = tie;
        self
    }

    /// The command, as given to [`new`](Self::new).
    pub fn get_command(&self) -> &Path {
        &self.command
    }

    /// Whether a bare command name is looked up; see
    /// [`path_lookup`](Self::path_lookup).
    pub fn get_path_lookup(&self) -> bool {
        self.path_lookup
    }

    /// The arguments, in order.
    pub fn get_args(&self) -> &[OsString] {
        &self.args
    }

    /// The variables set over the launch's environment, in the order they
    /// were set.
    pub fn get_envs(&self) -> impl Iterator<Item = (&OsStr, &OsStr)> {
        self.env
            .iter()
            .map(|(name, value)| (name.as_os_str(), value.as_os_str()))
    }

    /// The working directory, where the exec names one of its own.
    pub fn get_current_dir(&self) -> Option<&Path> {
        self.workdir.as_deref()
    }

    /// The standard input's disposition.
    pub fn get_stdin(&self) -> &Stdio {
        &self.stdin
    }

    /// The standard output's disposition.
    pub fn get_stdout(&self) -> &Stdio {
        &self.stdout
    }

    /// The standard error's disposition.
    pub fn get_stderr(&self) -> &Stdio {
        &self.stderr
    }

    /// Whether the command ends with the caller; see
    /// [`stop_with_caller`](Self::stop_with_caller).
    pub fn get_stop_with_caller(&self) -> bool {
        self.stop_with_caller
    }

    /// The plan of this command run in the sandbox `sandbox` plans: the
    /// sandbox's own, with the command's fields replaced by this exec's.
    ///
    /// The command is lowered by the lowering the builder's own goes through,
    /// so the two cannot disagree: the command check, the environment's
    /// composition, path lookup over the composed `PATH`, and the working
    /// directory's check. The setup's fields are emptied, since the setup is
    /// the sandbox's and is behind it: a joining launch mounts nothing, places
    /// no target, sets no hostname, and creates no cgroup.
    pub(crate) fn plan(&self, sandbox: &LaunchPlan) -> Result<LaunchPlan, Error> {
        // The launch's environment is the base, with nothing of the library's
        // beneath it a second time.
        let mut vars = command::env_pairs(&sandbox.env);
        vars.extend(self.env.iter().cloned());
        let command = CommandRequest {
            command: Some(&self.command),
            path_lookup: Some(self.path_lookup),
            args: &self.args,
            base_env: &[],
            env: &vars,
        }
        .lower()?;
        let workdir = match &self.workdir {
            Some(path) => command::validate_workdir(path)?,
            None => sandbox.workdir.clone(),
        };
        Ok(LaunchPlan {
            program: command.program,
            runs_command: command.runs_command,
            program_search: command.program_search,
            args: command.args,
            env: command.env,
            stdin: StdioPlan::of(&self.stdin),
            stdout: StdioPlan::of(&self.stdout),
            stderr: StdioPlan::of(&self.stderr),
            // The session follows standard input alone, as the builder's does.
            own_session: self.stdin.takes_own_session(),
            stop_with_caller: self.stop_with_caller,
            workdir,
            exec_label: command.exec_label,
            hostname: None,
            configure_loopback: false,
            ops: Vec::new(),
            op_labels: Vec::new(),
            managed_placeholders: ManagedPlaceholders::default(),
            cgroup: None,
            cgroup_unapplied: Vec::new(),
            // What the sandbox is, which holds a command run in it as it holds
            // the sandbox's own. Each field is named rather than taken with
            // the rest, so a field the plan gains is decided here, as the
            // command's or the sandbox's, before it compiles.
            confinement: sandbox.confinement,
            identity: sandbox.identity.clone(),
            nested: sandbox.nested.clone(),
            run_as: sandbox.run_as.clone(),
            present_as: sandbox.present_as,
            root: sandbox.root.clone(),
            unshare: sandbox.unshare,
            pid_namespace: sandbox.pid_namespace,
            network: sandbox.network,
            mount_filter: sandbox.mount_filter,
            rlimits: sandbox.rlimits.clone(),
            rlimit_labels: sandbox.rlimit_labels.clone(),
            #[cfg(feature = "hardening")]
            hardening: sandbox.hardening.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage_testkit::scratch::Scratch;

    use super::*;
    use crate::Cage;

    /// A sandbox with a hostname, a working directory and a variable of its
    /// own, as `CageBuilder::build` freezes it, over a scratch root that lives
    /// as long as it.
    fn sandbox() -> (Scratch, Cage) {
        let root = Scratch::new("exec-plan");
        let cage = Cage::builder()
            .rootfs(&*root)
            .command("/bin/sh")
            .hostname("box")
            .current_dir("/work")
            .env("FROM", "sandbox")
            .build()
            .expect("the sandbox builds");
        (root, cage)
    }

    /// Every field of a further command is classified against the sandbox
    /// builder's, and stays classified because this stops compiling otherwise.
    ///
    /// An `Exec` states a command a third time, beside `CageBuilder` and
    /// `RestrictionBuilder`, and all three are lowered by one answer. The
    /// destructure below is exhaustive, with no `..`, the technique
    /// `CageBuilder::check_restricted` uses and the restriction's builder
    /// after it: a field added to `Exec` fails to compile here until someone
    /// says what it is to the sandbox's.
    #[test]
    fn every_exec_field_is_classified_against_the_cage_builder() {
        let Exec {
            // The same field, meaning the same thing, on `CageBuilder`.
            path_lookup: _,
            args: _,
            stdin: _,
            stdout: _,
            stderr: _,
            // The sandbox's may be absent, for a sandbox to start; an exec is
            // a command, so its own is always there.
            command: _,
            // Composed over the launch's environment, where the sandbox's are
            // composed over the library's base.
            env: _,
            // Unset, the launch's working directory, where the sandbox's is
            // the root.
            workdir: _,
            // Deliberately different in type. `CageBuilder` holds an
            // `Option<bool>`, because a profile that says nothing has to be
            // distinguishable from one that says `false`. An exec has no
            // profile, and its tie is to the handle that ran it.
            stop_with_caller: _,
        } = Exec::new("/bin/sh");
    }

    /// A plan's environment, as variables.
    fn vars(plan: &LaunchPlan) -> Vec<(OsString, OsString)> {
        command::env_pairs(&plan.env)
    }

    #[test]
    fn the_command_s_environment_is_composed_over_the_sandbox_s() {
        let (_root, cage) = sandbox();
        let plan = Exec::new("/bin/true")
            .env("FROM", "exec")
            .env("ONLY", "exec")
            .plan(cage.plan())
            .expect("the exec plans");
        let vars = vars(&plan);
        let value = |name: &str| {
            vars.iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(value("FROM"), Some("exec".into()), "{vars:?}");
        assert_eq!(value("ONLY"), Some("exec".into()), "{vars:?}");
        assert_eq!(value("PATH"), Some(command::BASE_PATH.into()), "{vars:?}");
        assert_eq!(vars.iter().filter(|(key, _)| key == "FROM").count(), 1);
    }

    #[test]
    fn the_setup_is_the_sandbox_s_and_is_not_made_again() {
        let (_root, cage) = sandbox();
        assert!(cage.plan().hostname.is_some());
        let plan = Exec::new("/bin/true")
            .plan(cage.plan())
            .expect("the exec plans");
        assert!(plan.hostname.is_none());
        assert!(!plan.configure_loopback);
        assert!(plan.ops.is_empty() && plan.op_labels.is_empty());
        assert!(plan.cgroup.is_none() && plan.cgroup_unapplied.is_empty());
        assert!(plan.runs_command);
    }

    #[test]
    fn an_unset_working_directory_is_the_sandbox_s() {
        let (_root, cage) = sandbox();
        let inherited = Exec::new("/bin/true")
            .plan(cage.plan())
            .expect("the exec plans");
        assert_eq!(inherited.workdir, cage.plan().workdir);
        let own = Exec::new("/bin/true")
            .current_dir("/elsewhere")
            .plan(cage.plan())
            .expect("the exec plans");
        assert_eq!(own.workdir.as_deref(), Some(c"/elsewhere"));
    }

    #[test]
    fn the_session_follows_standard_input_alone() {
        let (_root, cage) = sandbox();
        let inherit = Exec::new("/bin/true")
            .plan(cage.plan())
            .expect("the exec plans");
        assert!(!inherit.own_session);
        let null = Exec::new("/bin/true")
            .stdin(Stdio::Null)
            .plan(cage.plan())
            .expect("the exec plans");
        assert!(null.own_session);
    }

    #[test]
    fn what_the_command_does_not_set_is_the_sandbox_s() {
        let (_root, cage) = sandbox();
        let plan = Exec::new("/bin/true")
            .plan(cage.plan())
            .expect("the exec plans");
        let sandbox = cage.plan();
        assert_eq!(plan.unshare, sandbox.unshare);
        assert_eq!(
            format!("{:?}", plan.identity),
            format!("{:?}", sandbox.identity)
        );
        assert_eq!(
            format!("{:?}", plan.rlimits),
            format!("{:?}", sandbox.rlimits)
        );
    }

    #[test]
    fn a_relative_command_is_refused_unless_it_is_looked_up() {
        let (_root, cage) = sandbox();
        let err = Exec::new("true").plan(cage.plan()).unwrap_err();
        assert!(matches!(err, Error::Config(_)), "{err:?}");
        Exec::new("true")
            .path_lookup(true)
            .plan(cage.plan())
            .expect("a bare name is looked up over the composed PATH");
    }
}
