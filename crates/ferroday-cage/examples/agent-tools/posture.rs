//! The sandbox a tool command runs in, short of the command: what the command
//! sees of the host and of the working tree, what it may do, the network it
//! reaches, and the limits on each process and on the whole tree.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use ferroday_cage::{
    Cage, CageBuilder, CgroupLimit, DestinationRule, NetStack, NetStackBuilder, Network, Overlay,
    PresentedIdentity, Resource, SeccompPolicy, SeccompRules, Stdio, host,
};

use crate::git;

/// Paths of a working tree hidden by default: they conventionally hold the
/// project's secrets.
const HIDDEN: &[&str] = &[".env"];

/// The home directory the command runs with: the sandbox's own `/tmp`, empty at
/// each launch and discarded with the sandbox.
const HOME: &str = "/tmp";

/// The package registries a build fetches from, as the destination rules
/// `--registries` admits: each a name, on HTTPS's port alone.
///
/// - crates.io: the sparse index, and the crate files.
/// - PyPI: the index, and the distribution files.
/// - npm: the registry, which serves both, and Yarn's name for it.
/// - Go: the module proxy, and the checksum database `go` verifies against.
///
/// A name rule admits a TCP flow only to an address the stack's own nameserver
/// resolved for one of these names, and a server name the flow sends must be
/// one of them too. A flow that sends none is held to the address alone.
const REGISTRIES: &[&str] = &[
    "index.crates.io:443",
    "static.crates.io:443",
    "pypi.org:443",
    "files.pythonhosted.org:443",
    "registry.npmjs.org:443",
    "registry.yarnpkg.com:443",
    "proxy.golang.org:443",
    "sum.golang.org:443",
];

/// The memory the command may use: each process's writable memory, and the
/// whole tree's under a cgroup.
const MEMORY_MAX: u64 = 4 << 30;

/// The processes and threads the command may run: per user id, and at once
/// across the tree under a cgroup.
const PROCESSES_MAX: u64 = 1024;

/// The limits on the whole tree. Without the swap limit, a tree past its memory
/// limit goes on in swap.
const CGROUP_LIMITS: [CgroupLimit; 3] = [
    CgroupLimit::MemoryMax(MEMORY_MAX),
    CgroupLimit::MemorySwapMax(0),
    CgroupLimit::PidsMax(PROCESSES_MAX),
];

/// What a run asks of its sandbox beyond the working tree it runs over: what
/// the command sees of the host, what it may do, and what it is given.
pub(crate) struct Posture<'a> {
    /// A root composed from the host's `/usr` and `/etc` alone, rather than
    /// the host's whole tree.
    pub(crate) empty_root: bool,
    /// Paths of the host bound read-only at their own paths.
    pub(crate) expose: &'a [PathBuf],
    /// The directory the command's writes land in, where the working tree is
    /// overlaid rather than bound.
    pub(crate) overlay: Option<&'a Path>,
    /// Paths hidden, so they read empty and cannot be written, beside the
    /// default ones; a relative one is in the working tree.
    pub(crate) hide: &'a [PathBuf],
    /// Paths made read-only; a relative one is in the working tree.
    pub(crate) read_only: &'a [PathBuf],
    /// Syscalls whose entries the curated seccomp roster leaves out, so the
    /// command may make them.
    pub(crate) relax: &'a [i64],
    /// Variables set in the command's environment.
    pub(crate) env: &'a [(OsString, OsString)],
}

/// The sandbox a tool command runs in, short of the command itself, with its
/// limits on the whole tree in a cgroup beneath `cgroup` where one is given,
/// and its `resolv.conf` naming the nameserver of `stack` where one is attached.
pub(crate) fn posture(
    wanted: &Posture<'_>,
    worktree: &Path,
    session: Option<&git::Session>,
    cgroup: Option<&Path>,
    resolve_unix: bool,
    stack: Option<&NetStack>,
) -> CageBuilder {
    let mut builder = root(wanted);
    // The caller's tree, or an isolated session's checkout of it, at the
    // working tree's path.
    let tree = session.map_or(worktree, git::Session::tree);
    builder = match wanted.overlay {
        Some(upper) => builder.overlay_at(worktree, Overlay::new().lower(tree).upper(upper)),
        None => builder.bind(tree, worktree),
    }
    .current_dir(worktree);
    if let Some(session) = session {
        builder = session.mount(builder);
    }
    // In order: each hide and read-only path lands on the working tree's bind.
    builder = hidden(builder, wanted, worktree);
    for path in within(worktree, wanted.read_only) {
        builder = builder.read_only(path);
    }

    builder = limited(builder, cgroup)
        .network(Network::Isolated)
        .seccomp(SeccompPolicy::Rules(
            wanted
                .relax
                .iter()
                .fold(SeccompRules::curated(), |rules, &syscall| {
                    rules.relax(syscall)
                }),
        ))
        .seccomp_reports(true)
        .landlock_resolve_unix(resolve_unix)
        .stdin(Stdio::Null)
        .envs(wanted.env.iter().map(|(name, value)| (name, value)));

    if let Some(stack) = stack {
        // The name rules admit the addresses the stack's nameserver resolved,
        // so the command asks that nameserver, and waits for it as long as the
        // stack waits for an answer of the caller's.
        builder = builder
            .nameservers(stack.nameservers())
            .resolver_wait(stack.resolver_wait());
    }
    builder
}

/// The sandbox the host's git takes the command's commits from, short of the
/// gitdir it serves: the command's root, with what is hidden from the command
/// hidden here, and its limits. The working tree is not bound, the curated
/// roster is whole, and the command's variables are not set.
///
/// What runs in it is the host's git, over a gitdir the command wrote. It can be
/// led to read whatever it sees, and to quote that in what it says, so it sees
/// no more than the command did.
pub(crate) fn import_posture(
    wanted: &Posture<'_>,
    worktree: &Path,
    cgroup: Option<&Path>,
) -> CageBuilder {
    limited(hidden(root(wanted), wanted, worktree), cgroup)
        .seccomp(SeccompPolicy::Rules(SeccompRules::curated()))
}

/// The root `wanted` asks for, with the host paths it exposes.
fn root(wanted: &Posture<'_>) -> CageBuilder {
    let builder = match wanted.empty_root {
        true => host_userland(),
        false => Cage::builder().host_rootfs(),
    };
    wanted
        .expose
        .iter()
        .fold(builder, |builder, path| builder.bind_ro(path, path))
}

/// `builder` with the default hidden paths of the working tree, and those
/// `wanted` adds, hidden.
fn hidden(builder: CageBuilder, wanted: &Posture<'_>, worktree: &Path) -> CageBuilder {
    defaults(worktree, HIDDEN)
        .chain(within(worktree, wanted.hide))
        .fold(builder, CageBuilder::hide)
}

/// `builder` run as the caller, found on the `PATH`, stopped with the caller,
/// and held to the limits on each process, and on the whole tree in a cgroup
/// beneath `cgroup` where one is given.
fn limited(builder: CageBuilder, cgroup: Option<&Path>) -> CageBuilder {
    let builder = builder
        .present_as(PresentedIdentity::Own)
        // A core dump would land in the working tree.
        .rlimit(Resource::CoreDump, 0, 0)
        // Each process alone, whether or not a cgroup holds the tree.
        .rlimit(Resource::Data, MEMORY_MAX, MEMORY_MAX)
        .rlimit(Resource::Processes, PROCESSES_MAX, PROCESSES_MAX)
        // The whole tree, where a parent is named; without one the launch runs
        // without these, and its resolved inputs say so.
        .cgroup_required(false)
        .stop_with_caller(true)
        .path_lookup(true)
        // The base environment gives a command that is not root inside no HOME,
        // and the caller's own is hidden.
        .env("HOME", HOME);
    let builder = CGROUP_LIMITS
        .into_iter()
        .fold(builder, CageBuilder::cgroup_limit);
    match cgroup {
        Some(parent) => builder.cgroup_parent(parent),
        None => builder,
    }
}

/// The network stack `--registries` attaches: the [`REGISTRIES`] admitted, with
/// `allow`'s rules beside them. Any allow rule refuses whatever no allow rule
/// admits, so the command reaches the registries, the caller's additions, and
/// nothing else through the stack.
pub(crate) fn registries(allow: &[DestinationRule]) -> NetStackBuilder {
    REGISTRIES
        .iter()
        .map(|rule| {
            rule.parse::<DestinationRule>()
                .expect("each registry is a destination rule")
        })
        .chain(allow.iter().cloned())
        .fold(NetStack::builder(), NetStackBuilder::allow)
}

/// An empty root holding the host's userland, read-only: `/usr`, `/etc`, and
/// the top-level directories, or the links a merged `/usr` makes of them, as
/// the host has them.
fn host_userland() -> CageBuilder {
    let mut builder = Cage::builder()
        .empty_rootfs()
        .bind_ro("/usr", "/usr")
        .bind_ro("/etc", "/etc");
    for top in ["/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32"] {
        let Ok(meta) = std::fs::symlink_metadata(top) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            if let Ok(target) = std::fs::read_link(top) {
                builder = builder.symlink(target, top);
            }
        } else if meta.is_dir() {
            builder = builder.bind_ro(top, top);
        }
    }
    builder
}

/// `names` joined to the working tree.
fn defaults<'a>(worktree: &'a Path, names: &'a [&str]) -> impl Iterator<Item = PathBuf> + 'a {
    names.iter().map(move |name| worktree.join(name))
}

/// The paths a caller named, a relative one taken inside the working tree.
fn within<'a>(worktree: &'a Path, paths: &'a [PathBuf]) -> impl Iterator<Item = PathBuf> + 'a {
    paths.iter().map(move |path| worktree.join(path))
}

/// The cgroup this process runs in, made ready to hold each command's cgroup,
/// or why it cannot be.
///
/// A delegated cgroup is one the process may create cgroups in, as systemd
/// arranges for a service or a scope with `Delegate=yes`. A cgroup that holds
/// processes cannot enable a controller for its children, so the example takes
/// its cgroup only where it runs there alone, and steps into a leaf of its own
/// first. The commands' cgroups then sit beside that leaf, and the library
/// answers whether the cgroup can hold them.
pub(crate) fn delegated_cgroup() -> Result<PathBuf, String> {
    let cgroup = host::own_cgroup().ok_or("this process runs in no cgroup v2 hierarchy")?;
    let members = std::fs::read_to_string(cgroup.join("cgroup.procs"))
        .map_err(|err| format!("cannot list the processes of {}: {err}", cgroup.display()))?;
    let me = std::process::id().to_string();
    if members.lines().any(|pid| pid != me) {
        return Err(format!(
            "{} holds processes besides this one",
            cgroup.display()
        ));
    }
    let leaf = cgroup.join("agent-tools");
    match std::fs::create_dir(&leaf) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(format!(
                "cannot create a cgroup in {}: {err}",
                cgroup.display()
            ));
        }
    }
    std::fs::write(leaf.join("cgroup.procs"), "0")
        .map_err(|err| format!("cannot move into {}: {err}", leaf.display()))?;
    match host::cgroup_blocker(&cgroup, &CGROUP_LIMITS) {
        None => Ok(cgroup),
        Some(refusal) => Err(format!(
            "{} cannot hold the commands' cgroups: {refusal}",
            cgroup.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use ferroday_cage::{ErrorChain, FsAccess};

    use super::*;
    use crate::fixture::parse_run;
    #[cfg(feature = "serde")]
    use crate::fixture::repository;

    /// A working tree with a git directory, made fresh for the test.
    fn worktree(name: &str) -> PathBuf {
        let dir = ferroday_cage_testkit::scratch::scratch_dir(&format!("agent-tools-{name}"));
        std::fs::create_dir(dir.join(".git")).expect("the git directory is created");
        dir
    }

    #[test]
    fn a_relative_path_is_taken_inside_the_working_tree() {
        let tree = Path::new("/home/user/project");
        let paths = [PathBuf::from("secrets"), PathBuf::from("/etc/token")];
        let joined: Vec<PathBuf> = within(tree, &paths).collect();
        assert_eq!(
            joined,
            [
                PathBuf::from("/home/user/project/secrets"),
                PathBuf::from("/etc/token")
            ]
        );
    }

    #[test]
    fn the_posture_builds_on_either_root_with_or_without_a_cgroup() {
        let tree = worktree("posture");
        for empty_root in [false, true] {
            for cgroup in [None, Some(Path::new("/sys/fs/cgroup/agent"))] {
                let line: &[&str] = if empty_root {
                    &["--empty-root", "git", "status"]
                } else {
                    &["git", "status"]
                };
                let config = parse_run(line);
                let built = posture(
                    &config.posture(),
                    &tree,
                    None,
                    cgroup,
                    host::landlock_enforces_fs(FsAccess::RESOLVE_UNIX),
                    None,
                )
                .command("git")
                .arg("status")
                .build();
                if let Err(error) = built {
                    panic!(
                        "empty root {empty_root}, cgroup {cgroup:?}: {}",
                        ErrorChain::new(&error)
                    );
                }
            }
        }
    }

    #[test]
    fn the_registries_build_a_stack_the_sandbox_resolves_through() {
        let extra: DestinationRule = "github.com:443".parse().unwrap();
        let builder = registries(std::slice::from_ref(&extra));
        assert_eq!(builder.get_allow().len(), REGISTRIES.len() + 1);
        assert_eq!(builder.get_allow().last(), Some(&extra));
        let stack = builder.build().expect("the registries build a stack");

        let tree = worktree("registries");
        let config = parse_run(&["--registries", "cargo", "fetch"]);
        let built = posture(
            &config.posture(),
            &tree,
            None,
            None,
            host::landlock_enforces_fs(FsAccess::RESOLVE_UNIX),
            Some(&stack),
        );
        assert_eq!(built.get_nameservers(), stack.nameservers());
        if let Err(error) = built.command("cargo").arg("fetch").build() {
            panic!("{}", ErrorChain::new(&error));
        }
    }

    /// A lookup held for an answer outlasts a resolver's own patience, so the
    /// sandbox's is told to wait where the stack asks.
    #[test]
    fn a_stack_that_asks_has_the_sandbox_s_resolver_wait() {
        let tree = worktree("asking");
        let config = parse_run(&["--registries", "cargo", "fetch"]);
        let waits = |builder: NetStackBuilder| {
            let stack = builder.build().expect("the registries build a stack");
            posture(&config.posture(), &tree, None, None, false, Some(&stack)).get_resolver_wait()
        };
        assert!(waits(registries(&[]).ask(crate::ask::WINDOW)) >= Some(crate::ask::WINDOW));
        assert_eq!(waits(registries(&[])), None);
    }

    /// `fcage` reads `agent-tools.toml` with what it extends, and the guide's
    /// command line adds the working tree. Composed the way `fcage` composes
    /// them, the two give the sandbox the example builds, with a cgroup parent
    /// and without one, and with `--netstack` the stack `--registries` attaches.
    ///
    /// What the profile and its bases come to is read from its record, which
    /// `fcage`'s suite holds to what `fcage` makes of them.
    #[cfg(feature = "serde")]
    #[test]
    fn the_profile_describes_the_example_s_sandbox() {
        const PROFILE: &str = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/composed-profiles/agent-tools.toml"
        );
        let text = std::fs::read_to_string(PROFILE).expect("the profile is readable");
        // `fcage` takes the [netstack] table apart, as the stack's own format,
        // and reads the rest as the sandbox's.
        let mut table: toml::Table = text.parse().expect("the profile parses");
        let stack: NetStackBuilder = table
            .remove("netstack")
            .expect("the profile configures a stack")
            .try_into()
            .expect("the stack's table parses");
        let profile: CageBuilder = table.try_into().expect("the sandbox's keys parse");

        // The table is the stack `--registries` attaches, setting for setting.
        let serialized = |builder: &NetStackBuilder| {
            toml::to_string(builder).expect("a stack's settings serialize")
        };
        assert_eq!(serialized(&stack), serialized(&registries(&[])));
        let stack = stack.build().expect("the profile's stack builds");

        let tree = repository("profile");
        // `fcage` can offer the read-only posture alone: the private ones need
        // the example's own steps before and after the command.
        let session =
            git::Session::open(&tree, git::Mode::ReadOnly, None, false).expect("the session opens");
        let parent = Path::new("/sys/fs/cgroup/agent");
        for (cgroup, attached) in [None, Some(parent)]
            .into_iter()
            .flat_map(|cgroup| [(cgroup, None), (cgroup, Some(&stack))])
        {
            // The flags the guide gives: --bind, --chdir, --hide and
            // --read-only, each extending the profile's lists or replacing its
            // value, and --cgroup-parent where a delegated cgroup is available.
            let from_profile = profile
                .clone()
                .bind(&tree, &tree)
                .current_dir(&tree)
                .read_only(tree.join(".git"))
                .hide(tree.join(".env"))
                .command("git");
            let from_profile = match cgroup {
                Some(parent) => from_profile.cgroup_parent(parent),
                None => from_profile,
            };
            // `fcage --netstack` names the stack's nameserver, as
            // `--registries` does.
            let from_profile = match attached {
                Some(stack) => from_profile.nameservers(stack.nameservers()),
                None => from_profile,
            };
            let example = posture(
                &parse_run(&["git"]).posture(),
                &tree,
                Some(&session),
                cgroup,
                host::landlock_enforces_fs(FsAccess::RESOLVE_UNIX),
                attached,
            )
            .command("git");
            // Two settings the resolved inputs do not record.
            assert_eq!(
                from_profile.get_stop_with_caller(),
                example.get_stop_with_caller()
            );
            assert_eq!(from_profile.get_path_lookup(), example.get_path_lookup());
            // The profile leaves the unix-socket restriction to the host root's
            // default, which holds where the kernel enforces it, as the
            // example's own choice does.
            let [from_profile, example] = [from_profile, example].map(|builder| {
                builder
                    .build()
                    .unwrap_or_else(|error| panic!("{}", ErrorChain::new(&error)))
            });
            assert_eq!(
                from_profile.resolved_inputs(),
                example.resolved_inputs(),
                "cgroup {cgroup:?}, stack attached {}",
                attached.is_some()
            );
        }
        session.discard();
    }
}
