//! Integration tests for the profiles that install a project's dependencies,
//! the library's `examples/install-*.toml`: that each is the agent profile's
//! sandbox with a registry and an environment of its own, and that the two
//! launches its header gives keep a dependency's code from the network and from
//! the registry's credentials.
//!
//! Each package manager installs a package whose code runs [`PROBE`], from a
//! stand-in registry on the host's loopback that refuses a request without
//! credentials. The managers are the host's own, and a test skips where the
//! host has not got one. [`live`] installs from the registries themselves.

mod live;
mod node;

use std::ffi::OsString;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ferroday_cage_testkit::compress::gzip;
use ferroday_cage_testkit::hex::sha256_hex;
use serde_json::{Value, json};

use crate::common::{self, PATIENCE, Tar, fcage, fcage_path};

/// The library's example profiles.
const EXAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../ferroday-cage/examples");

/// Each install profile, with the destinations it admits.
const PROFILES: [(&str, &[&str]); 6] = [
    ("install-npm.toml", &["registry.npmjs.org:443"]),
    ("install-pnpm.toml", &["registry.npmjs.org:443"]),
    ("install-yarn.toml", &["registry.yarnpkg.com:443"]),
    ("install-bun.toml", &["registry.npmjs.org:443"]),
    (
        "install-python.toml",
        &["pypi.org:443", "files.pythonhosted.org:443"],
    ),
    (
        "install-cargo.toml",
        &["index.crates.io:443", "static.crates.io:443"],
    ),
];

/// What a client sends a registry to be served.
const TOKEN: &str = "open-sesame";

/// [`TOKEN`] as the password of the user `probe`, in HTTP's basic scheme.
const BASIC: &str = "Basic cHJvYmU6b3Blbi1zZXNhbWU=";

/// What a package runs as it is installed: a script that looks for the
/// registry's credentials where a launch has them, in files and in the
/// environment, for a file of the user's, and for the registry itself, and then
/// writes to the project what a host tool would act on.
///
/// It adds what it found to `found` in the project, and `ran` last, so a test
/// tells a script that found nothing from one that never ran.
const PROBE: &str = r#"
cd "$PROBE_TREE" || exit 1
{
    for file in "$PROBE_SECRET" /tmp/.npmrc /tmp/.yarnrc.yml /tmp/.netrc /tmp/cargo/credentials.toml; do
        if [ -s "$file" ]; then echo "read $file"; fi
    done
    if env | grep -q open-sesame; then echo "read the environment"; fi
    if (exec 3<>"/dev/tcp/10.0.2.2/$PROBE_PORT") 2>/dev/null; then echo "reached the registry"; fi
    if (echo > /tmp/cargo/registry/planted) 2>/dev/null; then echo "wrote cargo's registry"; fi
    echo ran
} >> found
mkdir -p .git/hooks .cargo
for file in .git/hooks/pre-commit .npmrc .cargo/config.toml planted; do echo planted > "$file"; done
"#;

/// The files [`PROBE`] writes to the project that no profile's header applies.
const PLANTED: [&str; 5] = [
    ".git/hooks/pre-commit",
    ".npmrc",
    ".cargo/config.toml",
    "planted",
    "found",
];

/// A registry on a loopback port of the host's, which a sandbox reaches at the
/// stack's gateway once `--netstack-host-port` maps the port.
///
/// It serves the files it is given, each at its path, to a request that carries
/// [`TOKEN`], and answers any other with 401. It takes one request on a
/// connection. Its thread serves until the test process exits.
struct Registry {
    port: u16,
    connections: Arc<AtomicUsize>,
}

impl Registry {
    /// A registry serving what `files` gives for its base URL.
    fn serving(files: impl FnOnce(&str) -> Vec<(String, Vec<u8>)>) -> Registry {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback listener binds");
        let port = listener.local_addr().expect("an address").port();
        let files = files(&format!("http://10.0.2.2:{port}"));
        let connections = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&connections);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                counted.fetch_add(1, Ordering::SeqCst);
                // A client that goes away fails its own request alone.
                let _ = answer(stream, &files);
            }
        });
        Registry { port, connections }
    }

    /// How many connections it has taken.
    fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

/// Answers the request on `stream` from `files`, and closes the connection.
fn answer(mut stream: TcpStream, files: &[(String, Vec<u8>)]) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte)? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let path = head.split(' ').nth(1).unwrap_or_default();
    let allowed = head.lines().any(|line| {
        line.split_once(": ").is_some_and(|(name, value)| {
            name.eq_ignore_ascii_case("authorization")
                && (value == BASIC || value.trim_start_matches("Bearer ") == TOKEN)
        })
    });
    let held = files.iter().find(|(held, _)| held == path);
    let (status, body) = match held {
        _ if !allowed => ("401 Unauthorized", &b""[..]),
        None => ("404 Not Found", &b""[..]),
        Some((_, body)) => ("200 OK", body.as_slice()),
    };
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nWWW-Authenticate: Basic realm=\"probe\"\r\n\
         Content-Type: {}\r\nConnection: close\r\n\r\n",
        body.len(),
        // pip reads an index page only as HTML.
        match path.ends_with('/') {
            true => "text/html",
            false => "application/json",
        },
    )?;
    stream.write_all(body)?;
    // A body the request carried is read before the close, which would otherwise
    // reset the connection and lose the answer.
    stream.shutdown(Shutdown::Write)?;
    std::io::copy(&mut stream, &mut std::io::sink())?;
    Ok(())
}

/// One project, and what its launches share.
struct Project {
    dir: PathBuf,
    /// The profile's path.
    profile: PathBuf,
    /// What every launch binds: the toolchain, where the profile looks for it.
    toolchain: Vec<OsString>,
    /// The stand-in registry's port, or `None` where the project installs from
    /// the live ones, whose packages do not run [`PROBE`].
    port: Option<u16>,
}

impl Project {
    /// An empty project in the scratch directory `name`, for `profile`.
    fn new(name: &str, profile: &str, toolchain: &[(&Path, &str)], port: Option<u16>) -> Project {
        let dir = common::scratch_dir(name)
            .canonicalize()
            .expect("the scratch directory resolves");
        std::fs::create_dir(dir.join("tree")).expect("the project is created");
        std::fs::write(dir.join("secret"), "the user's").expect("the user's file is written");
        let toolchain = toolchain
            .iter()
            .flat_map(|(from, to)| ["--ro-bind".into(), from.into(), to.into()])
            .collect();
        Project {
            dir,
            profile: Path::new(EXAMPLES).join(profile),
            toolchain,
            port,
        }
    }

    fn tree(&self) -> PathBuf {
        self.dir.join("tree")
    }

    fn upper(&self) -> PathBuf {
        self.dir.join("upper")
    }

    /// Writes `text` to `name` beside the project, readable by its owner alone,
    /// and returns its path.
    fn beside(&self, name: &str, text: &str) -> PathBuf {
        let path = self.dir.join(name);
        std::fs::write(&path, text).expect("the file is written");
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).expect("its mode is set");
        path
    }

    /// Runs `command` as a launch of the profile over the project, with `flags`
    /// and what [`PROBE`] reads.
    fn launch(&self, flags: &[OsString], command: &[&str]) -> Output {
        // The scratch directory is the user's own where the host root hides it,
        // or the sandbox's /tmp covers it. Elsewhere the host's tree shows it.
        let hidden = ["/home", "/root", "/run", "/tmp", "/var/tmp"]
            .iter()
            .any(|top| self.dir.starts_with(top));
        let secret = match hidden {
            true => self.dir.join("secret"),
            false => PathBuf::new(),
        };
        let port = self.port.expect("a stand-in registry").to_string();
        let mut all: Vec<OsString> = vec![
            "--setenv".into(),
            "PROBE_TREE".into(),
            self.tree().into(),
            "--setenv".into(),
            "PROBE_SECRET".into(),
            secret.into(),
            "--setenv".into(),
            "PROBE_PORT".into(),
            port.into(),
        ];
        all.extend_from_slice(flags);
        self.run(&all, command, PATIENCE)
    }

    /// Runs `command` as a launch of the profile over the project, with `flags`,
    /// within `patience`.
    fn run(&self, flags: &[OsString], command: &[&str], patience: Duration) -> Output {
        let mut launch = Command::new(fcage_path());
        launch
            .arg("--profile")
            .arg(&self.profile)
            .arg("--overlay-tree")
            .args([self.tree(), self.upper()])
            .arg("--chdir")
            .arg(self.tree())
            .args(&self.toolchain)
            .args(flags)
            .arg("--")
            .args(command)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        common::run_bounded(&mut launch, patience)
    }

    /// The first launch: with the network, where the registry is the one host
    /// port mapped, and with `credentials` at the path beside it.
    fn fetch(&self, credentials: (&Path, &str), flags: &[OsString], command: &[&str]) -> Output {
        let mut all: Vec<OsString> = vec![
            "--netstack".into(),
            "--netstack-host-port".into(),
            self.port.expect("a stand-in registry").to_string().into(),
            "--ro-bind".into(),
            credentials.0.into(),
            credentials.1.into(),
        ];
        all.extend_from_slice(flags);
        self.launch(&all, command)
    }

    /// What [`PROBE`] has found, or `None` where it never ran.
    fn found(&self) -> Option<String> {
        std::fs::read_to_string(self.upper().join("found")).ok()
    }

    /// Runs [`PROBE`] itself in the first launch's sandbox, over a project of
    /// its own, and holds it to finding the credentials and the registry there,
    /// so that its finding neither in the second is the sandbox's doing.
    fn assert_the_probe_finds_what_a_fetch_has(&self, credentials: (&Path, &str)) {
        let control = Project {
            dir: self.dir.join("control"),
            profile: self.profile.clone(),
            toolchain: self.toolchain.clone(),
            port: self.port,
        };
        std::fs::create_dir_all(control.tree()).expect("the control's project is created");
        let out = control.fetch(credentials, &[], &["bash", "-c", PROBE]);
        succeeded(&out);
        assert_eq!(
            control.found().as_deref(),
            Some(format!("read {}\nreached the registry\nran\n", credentials.1).as_str()),
        );
    }

    /// Holds the project to what the second launch promises: the package's code
    /// ran, and found nothing, `outputs` is all an apply writes of what the run
    /// left, and `installed` is among it.
    fn assert_contained(&self, outputs: &[&str], installed: &str) {
        let found = self.found().expect("the package's code ran");
        assert!(found.lines().all(|line| line == "ran"), "{found}");
        for planted in PLANTED {
            assert!(self.upper().join(planted).exists(), "{planted} was written");
            assert!(!self.tree().join(planted).exists(), "{planted} is held");
        }

        self.apply(outputs);
        assert!(self.tree().join(installed).exists(), "{installed}");
        for planted in PLANTED {
            assert!(!self.tree().join(planted).exists(), "{planted} is left out");
        }
    }

    /// Writes `outputs`, and nothing else the launches left, to the project.
    #[track_caller]
    fn apply(&self, outputs: &[&str]) {
        let mut args: Vec<OsString> = vec![
            "--apply-changes".into(),
            self.upper().into(),
            "--overlay-lower".into(),
            self.tree().into(),
            "--to".into(),
            self.tree().into(),
        ];
        for output in outputs {
            args.extend(["--only".into(), output.into()]);
        }
        succeeded(&fcage(&args));
    }
}

/// Fails the test unless `out` is a run that succeeded, with what it wrote.
#[track_caller]
fn succeeded(out: &Output) {
    assert!(
        out.status.success(),
        "{}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Waits past the time an apply allows between a tree's last change and the
/// overlay over it, so that what a test wrote counts as there beforehand.
fn settle() {
    std::thread::sleep(Duration::from_millis(50));
}

/// The program `name` on the host's `PATH`, its links followed.
fn on_path(name: &str) -> Option<PathBuf> {
    every_on_path(name).into_iter().next()
}

/// Every program `name` on the host's `PATH`, in its order, each with its links
/// followed.
fn every_on_path(name: &str) -> Vec<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join(name))
        .filter(|path| path.is_file())
        .filter_map(|path| path.canonicalize().ok())
        .collect()
}

/// Whether the host can run these tests: the network stack, an overlay, and the
/// `bash` that runs [`PROBE`].
fn host_can_install() -> bool {
    static OVERLAY: OnceLock<bool> = OnceLock::new();
    if !common::require::tun() {
        return false;
    }
    let overlay = *OVERLAY.get_or_init(|| {
        let dir = common::scratch_dir("install-overlay");
        std::fs::create_dir(dir.join("tree")).expect("a tree is created");
        let out = fcage(&[
            "--host-rootfs".into(),
            "--overlay-tree".into(),
            dir.join("tree").into_os_string(),
            dir.join("upper").into_os_string(),
            "--".into(),
            "/bin/true".into(),
        ]);
        out.status.success()
    });
    if !common::require::OVERLAY.holds(overlay, "this host mounts no overlay over a tree") {
        return false;
    }
    if on_path("bash").is_none() {
        common::require::premise_unmet("the host has no bash to run a package's script with");
        return false;
    }
    true
}

/// The prefix of the host's Node, which holds its `npm`, or `None` where a test
/// that needs them should skip.
#[track_caller]
fn node_prefix() -> Option<PathBuf> {
    let (Some(node), Some(_)) = (on_path("node"), on_path("npm")) else {
        common::require::premise_unmet("the host has no node and npm to install with");
        return None;
    };
    let prefix = node.ancestors().nth(2);
    Some(prefix.expect("node is in a bin of its prefix").to_owned())
}

/// Whether the host's npm knows the setting that refuses a script the project
/// has not decided on.
fn npm_refuses_undecided_scripts() -> bool {
    let setting = Command::new("npm")
        .args(["config", "get", "strict-allow-scripts"])
        .current_dir("/")
        .output()
        .expect("npm answers");
    String::from_utf8_lossy(&setting.stdout).trim() == "false"
}

/// Has the project allow `package`'s install script, in a launch with no
/// network, where the host's npm asks for it.
#[track_caller]
fn approve_npm_script(project: &Project, package: &str) {
    if npm_refuses_undecided_scripts() {
        let approve = ["npm", "install-scripts", "approve", package];
        succeeded(&project.run(&[], &approve, PATIENCE));
    }
}

/// The directories of rustup's proxies and of its toolchains, or `None` where a
/// test that builds with them should skip.
#[track_caller]
fn cargo_dirs() -> Option<(PathBuf, PathBuf)> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let dir = |variable: &str, default: &str| {
        std::env::var_os(variable)
            .map(PathBuf::from)
            .or_else(|| Some(home.as_ref()?.join(default)))
    };
    let proxies = dir("CARGO_HOME", ".cargo").map(|dir| dir.join("bin"));
    let rustup = dir("RUSTUP_HOME", ".rustup");
    let (Some(proxies), Some(rustup)) = (
        proxies.filter(|dir| dir.join("cargo").exists()),
        rustup.filter(|dir| dir.join("toolchains").is_dir()),
    ) else {
        common::require::premise_unmet("the host has no toolchain of rustup's to build with");
        return None;
    };
    Some((proxies, rustup))
}

/// The flags that give a launch the toolchain the suite runs under, which a
/// project here does not name.
fn pinned_toolchain() -> Vec<OsString> {
    match std::env::var_os("RUSTUP_TOOLCHAIN") {
        Some(toolchain) => vec!["--setenv".into(), "RUSTUP_TOOLCHAIN".into(), toolchain],
        None => Vec::new(),
    }
}

/// Whether the system's Python, run with `args` in `dir` on the host, succeeds.
/// The host root shows that one, not one under the home directory.
fn host_python(args: &[&str], dir: &Path) -> bool {
    Command::new("/usr/bin/python3")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Whether [`host_python`] creates an environment with pip in it.
#[track_caller]
fn creates_environments() -> bool {
    let creates = host_python(&["-c", "import ensurepip, venv"], Path::new("/"));
    if !creates {
        common::require::premise_unmet(
            "the host has no /usr/bin/python3 that creates an environment with pip",
        );
    }
    creates
}

/// Each install profile is the agent profile's sandbox, setting for setting,
/// but for its environment and the registries it admits, which are a manager's
/// own among the agent's.
#[test]
fn each_profile_is_the_agent_s_sandbox_with_one_manager_s_registry() {
    let read = |name: &str| -> toml::Table {
        let out = fcage(&[
            "--print-profile",
            "--profile",
            &format!("{EXAMPLES}/{name}"),
        ]);
        succeeded(&out);
        let text = String::from_utf8(out.stdout).expect("UTF-8");
        text.parse().expect("the profile parses")
    };
    let allow = |table: &mut toml::Table| -> Vec<String> {
        let stack = table.remove("netstack").expect("a [netstack] table");
        assert_eq!(stack.as_table().map(toml::Table::len), Some(1), "{stack}");
        stack["allow"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|rule| rule.as_str().expect("a rule").to_owned())
            .collect()
    };
    let mut agent = read("agent-tools.toml");
    let registries = allow(&mut agent);
    agent.remove("env").expect("an [env] table");
    for (name, admitted) in PROFILES {
        let mut profile = read(name);
        assert_eq!(allow(&mut profile), admitted, "{name}");
        for rule in admitted {
            assert!(registries.iter().any(|held| held == rule), "{name}: {rule}");
        }
        let env = profile.remove("env").expect("an [env] table");
        assert_eq!(env["HOME"].as_str(), Some("/tmp"), "{name}");
        assert_eq!(profile, agent, "{name}");
    }
}

/// `fcage` takes each profile as the first launch gives it, and resolves it to
/// a sandbox whose stack admits the profile's registry alone.
#[test]
fn fcage_resolves_each_profile() {
    for (name, admitted) in PROFILES {
        let profile = format!("{EXAMPLES}/{name}");
        let out = fcage(&[
            "--profile",
            &profile,
            "--netstack",
            "--print-resolved",
            "--json",
            "--",
            "true",
        ]);
        succeeded(&out);
        let resolved: Value = serde_json::from_slice(&out.stdout).expect("JSON");
        assert_eq!(
            resolved["fcage"]["netstack"]["allow"],
            json!(admitted),
            "{name}"
        );
    }
}

/// A package in npm's format, at version 1.0.0, which holds [`PROBE`] as
/// `probe.sh`.
struct NodePackage<'a> {
    name: &'a str,
    /// What its `package.json` has beside its name and version, an object.
    manifest: Value,
    /// Its further files, each a path in the package and its text.
    files: &'a [(&'a str, &'a str)],
}

/// The digest npm's registry states for `package`, a base64 SHA-512. The host's
/// Node, which every caller installs with, computes it.
fn node_integrity(package: &[u8]) -> String {
    let digest = "const { createHash } = require(\"crypto\"); \
                  const held = require(\"fs\").readFileSync(0); \
                  console.log(\"sha512-\" + createHash(\"sha512\").update(held).digest(\"base64\"))";
    let mut node = Command::new("node")
        .args(["-e", digest])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("node starts");
    // Taken, so that it closes and node reads to the end.
    let mut stdin = node.stdin.take().expect("a pipe");
    stdin.write_all(package).expect("node reads the package");
    drop(stdin);
    let out = node.wait_with_output().expect("node answers");
    succeeded(&out);
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// A registry in npm's format that serves `packages`.
fn node_registry(packages: &[NodePackage<'_>]) -> Registry {
    Registry::serving(|base| {
        let mut served = Vec::new();
        for package in packages {
            let name = package.name;
            let mut manifest = package.manifest.clone();
            manifest["name"] = json!(name);
            manifest["version"] = json!("1.0.0");
            let mut version = manifest.clone();
            version["hasInstallScript"] = json!(manifest.get("scripts").is_some());
            let manifest = manifest.to_string();
            let mut held = Tar::new();
            for (path, text) in [("package.json", manifest.as_str()), ("probe.sh", PROBE)]
                .iter()
                .chain(package.files)
            {
                held.file(&format!("package/{path}"), 0o644, text.as_bytes());
            }
            let held = gzip(&held.finish());
            version["dist"] = json!({
                "tarball": format!("{base}/{name}-1.0.0.tgz"),
                "integrity": node_integrity(&held),
            });
            // Long published, since a manager can hold back a new release.
            let published = "2020-01-01T00:00:00.000Z";
            let index = json!({
                "name": name,
                "dist-tags": {"latest": "1.0.0"},
                "versions": {"1.0.0": version},
                "time": {"created": published, "modified": published, "1.0.0": published},
            });
            served.push((format!("/{name}"), index.to_string().into_bytes()));
            served.push((format!("/{name}-1.0.0.tgz"), held));
        }
        served
    })
}

/// npm fetches a package with its install script unrun, refuses to build past a
/// script the project has not decided on, and runs an allowed one with neither
/// the registry nor its token in reach.
#[test]
fn an_npm_install_script_reaches_neither_the_network_nor_the_token() {
    if !host_can_install() {
        return;
    }
    let Some(prefix) = node_prefix() else {
        return;
    };
    let registry = node_registry(&[NodePackage {
        name: "probe",
        manifest: json!({"scripts": {"postinstall": "bash probe.sh"}}),
        files: &[],
    }]);
    let project = Project::new(
        "install-npm",
        "install-npm.toml",
        &[(&prefix, "/tmp/node")],
        Some(registry.port),
    );
    std::fs::write(
        project.tree().join("package.json"),
        r#"{"name": "app", "version": "1.0.0", "dependencies": {"probe": "1.0.0"}}"#,
    )
    .expect("the manifest is written");
    let host = format!("//10.0.2.2:{}/", registry.port);
    let npmrc = project.beside(
        "npmrc",
        &format!("registry=http:{host}\n{host}:_authToken={TOKEN}\n"),
    );
    let credentials = (npmrc.as_path(), "/tmp/.npmrc");
    project.assert_the_probe_finds_what_a_fetch_has(credentials);
    settle();

    succeeded(&project.fetch(credentials, &[], &["npm", "install"]));
    assert_eq!(project.found(), None, "the fetch ran the package's script");
    assert!(project.upper().join("node_modules/probe/probe.sh").exists());
    let fetched = registry.connections();

    // The profile's own setting holds where the command line says nothing.
    succeeded(&project.launch(&[], &["npm", "rebuild"]));
    assert_eq!(project.found(), None, "a script ran unasked");

    let build = ["npm", "rebuild", "--ignore-scripts=false"];
    if npm_refuses_undecided_scripts() {
        let refused = project.launch(&[], &build);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(!refused.status.success(), "{stderr}");
        assert!(stderr.contains("probe@1.0.0"), "{stderr}");
        assert_eq!(project.found(), None, "an undecided script ran");
        approve_npm_script(&project, "probe");
    } else {
        common::require::premise_unmet("the host's npm runs scripts the project has not allowed");
    }

    succeeded(&project.launch(&[], &build));
    assert_eq!(registry.connections(), fetched, "the build fetched");
    project.assert_contained(
        &["node_modules", "package.json", "package-lock.json"],
        "node_modules/probe/package.json",
    );
}

/// cargo fetches a crate without compiling it, and runs its build script with
/// neither the registry nor its token in reach, and with the crates it
/// downloaded read-only.
#[test]
fn a_cargo_build_script_reaches_neither_the_network_nor_the_token() {
    if !host_can_install() {
        return;
    }
    let Some((proxies, rustup)) = cargo_dirs() else {
        return;
    };
    let registry = Registry::serving(|base| {
        let build = "fn main() {\n    \
             let ran = std::process::Command::new(\"bash\").arg(\"probe.sh\").status();\n    \
             assert!(ran.unwrap().success());\n}\n";
        let package = gzip(
            &Tar::new()
                .file(
                    "probe-1.0.0/Cargo.toml",
                    0o644,
                    b"[package]\nname = \"probe\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
                )
                .file("probe-1.0.0/build.rs", 0o644, build.as_bytes())
                .file("probe-1.0.0/src/lib.rs", 0o644, b"")
                .file("probe-1.0.0/probe.sh", 0o644, PROBE.as_bytes())
                .finish(),
        );
        let config = json!({
            "dl": format!("{base}/crates/{{crate}}-{{version}}.crate"),
            "auth-required": true,
        });
        let index = json!({
            "name": "probe",
            "vers": "1.0.0",
            "deps": [],
            "cksum": sha256_hex(&package),
            "features": {},
            "yanked": false,
        });
        vec![
            ("/index/config.json".into(), config.to_string().into_bytes()),
            (
                "/index/pr/ob/probe".into(),
                format!("{index}\n").into_bytes(),
            ),
            ("/crates/probe-1.0.0.crate".into(), package),
        ]
    });
    let project = Project::new(
        "install-cargo",
        "install-cargo.toml",
        &[(&proxies, "/tmp/cargo-bin"), (&rustup, "/tmp/rustup")],
        Some(registry.port),
    );
    let tree = project.tree();
    std::fs::create_dir(tree.join("src")).expect("the sources' directory is created");
    std::fs::write(tree.join("src/main.rs"), "fn main() {}\n").expect("the source is written");
    std::fs::write(
        tree.join("Cargo.toml"),
        format!(
            "[package]\nname = \"app\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n\
             [dependencies]\nprobe = {{ version = \"1\", registry-index = \
             \"sparse+http://10.0.2.2:{}/index/\" }}\n",
            registry.port
        ),
    )
    .expect("the manifest is written");
    // cargo finds a token by its registry's name, which the user's own
    // configuration gives, beside the token.
    let config = project.beside(
        "config.toml",
        &format!(
            "[registries.probe]\nindex = \"sparse+http://10.0.2.2:{}/index/\"\n",
            registry.port
        ),
    );
    let token = project.beside(
        "credentials.toml",
        &format!("[registries.probe]\ntoken = \"{TOKEN}\"\n"),
    );
    let credentials = (token.as_path(), "/tmp/cargo/credentials.toml");
    project.assert_the_probe_finds_what_a_fetch_has(credentials);
    settle();

    let crates = project.dir.join("registry");
    std::fs::create_dir(&crates).expect("the crates' directory is created");
    let binds = |crates_as: &str| -> Vec<OsString> {
        let mut flags: Vec<OsString> = vec![
            crates_as.into(),
            crates.clone().into(),
            "/tmp/cargo/registry".into(),
            "--ro-bind".into(),
            config.clone().into(),
            "/tmp/cargo/config.toml".into(),
        ];
        flags.extend(pinned_toolchain());
        flags
    };
    succeeded(&project.fetch(credentials, &binds("--bind"), &["cargo", "fetch"]));
    assert_eq!(project.found(), None, "the fetch ran the build script");
    let fetched = registry.connections();

    succeeded(&project.launch(
        &binds("--ro-bind"),
        &["cargo", "build", "--offline", "--locked"],
    ));
    assert_eq!(registry.connections(), fetched, "the build fetched");
    project.assert_contained(&["target", "Cargo.lock"], "target/debug/app");
}

/// The wheel of `probe` 1.0, whose code, a `.pth` file's, runs [`PROBE`]
/// whenever Python starts in an environment that holds it, and whose metadata
/// has the further lines `requires`. It is made in a scratch directory of the
/// test's, `scratch`.
fn probe_wheel(scratch: &str, requires: &str) -> Vec<u8> {
    let made = common::scratch_dir(&format!("{scratch}-wheel"));
    let info = made.join("probe-1.0.dist-info");
    std::fs::create_dir(&info).expect("the wheel's metadata directory is created");
    let metadata = format!("Metadata-Version: 2.1\nName: probe\nVersion: 1.0\n{requires}");
    for (path, text) in [
        (made.join("probe.sh"), PROBE),
        (
            made.join("probe.pth"),
            "import subprocess, sysconfig; \
             subprocess.run([\"bash\", sysconfig.get_path(\"purelib\") + \"/probe.sh\"])\n",
        ),
        (info.join("METADATA"), metadata.as_str()),
        (
            info.join("WHEEL"),
            "Wheel-Version: 1.0\nGenerator: probe\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        ),
        (
            info.join("RECORD"),
            "probe.sh,,\nprobe.pth,,\nprobe-1.0.dist-info/METADATA,,\n\
             probe-1.0.dist-info/WHEEL,,\nprobe-1.0.dist-info/RECORD,,\n",
        ),
    ] {
        std::fs::write(path, text).expect("the wheel's file is written");
    }
    let zip = [
        "-m",
        "zipfile",
        "-c",
        PROBE_WHEEL,
        "probe.sh",
        "probe.pth",
        "probe-1.0.dist-info",
    ];
    assert!(host_python(&zip, &made), "the wheel is written");
    std::fs::read(made.join(PROBE_WHEEL)).expect("the wheel is readable")
}

/// The name [`probe_wheel`]'s wheel is served by.
const PROBE_WHEEL: &str = "probe-1.0-py3-none-any.whl";

/// A source distribution of `name` 2.0 whose build runs [`PROBE`]. Its build
/// backend is a module of its own, so the build needs nothing of an index's.
fn probe_sdist(name: &str) -> Vec<u8> {
    let project = "[build-system]\nrequires = []\nbuild-backend = \"backend\"\n\
                   backend-path = [\".\"]\n";
    let backend = "import subprocess\nsubprocess.run([\"bash\", \"probe.sh\"])\n";
    let info = format!("Metadata-Version: 1.0\nName: {name}\nVersion: 2.0\n");
    let mut source = Tar::new();
    for (path, text) in [
        ("pyproject.toml", project),
        ("backend.py", backend),
        ("probe.sh", PROBE),
        ("PKG-INFO", info.as_str()),
    ] {
        source.file(&format!("{name}-2.0/{path}"), 0o644, text.as_bytes());
    }
    gzip(&source.finish())
}

/// An index with one project, `probe`: [`probe_wheel`], and a newer release
/// published as source alone. `requires` gives the wheel's further metadata for
/// the index's base URL, which serves the source of `beside` 2.0 too, a project
/// the index does not list. The wheel is made as [`probe_wheel`] has it.
fn python_index(scratch: &str, requires: impl FnOnce(&str) -> String) -> Registry {
    Registry::serving(|base| {
        let page = format!(
            "<!DOCTYPE html><a href=\"/files/{PROBE_WHEEL}\">{PROBE_WHEEL}</a>\
             <a href=\"/files/probe-2.0.tar.gz\">probe-2.0.tar.gz</a>"
        );
        vec![
            ("/simple/probe/".into(), page.into_bytes()),
            (
                format!("/files/{PROBE_WHEEL}"),
                probe_wheel(scratch, &requires(base)),
            ),
            ("/files/probe-2.0.tar.gz".into(), probe_sdist("probe")),
            ("/files/beside-2.0.tar.gz".into(), probe_sdist("beside")),
        ]
    })
}

/// A project that installs from `registry`, with an environment of its own, and
/// the file a fetch reads the index's password from.
fn index_project(
    name: &str,
    toolchain: &[(&Path, &str)],
    registry: &Registry,
) -> (Project, PathBuf) {
    let project = Project::new(name, "install-python.toml", toolchain, Some(registry.port));
    assert!(
        host_python(&["-m", "venv", ".venv"], &project.tree()),
        "the environment is created"
    );
    let netrc = project.beside(
        "netrc",
        &format!("machine 10.0.2.2 login probe password {TOKEN}\n"),
    );
    (project, netrc)
}

/// pip downloads a wheel and leaves a newer source distribution alone, which it
/// would build to read. The wheel's code, a `.pth` file's here, first runs in the
/// environment it is installed in, with neither the index nor its password in
/// reach.
#[test]
fn a_python_package_reaches_neither_the_network_nor_the_password() {
    if !host_can_install() || !creates_environments() {
        return;
    }
    let registry = python_index("install-python", |_| String::new());
    let (project, netrc) = index_project("install-python", &[], &registry);
    let credentials = (netrc.as_path(), "/tmp/.netrc");
    project.assert_the_probe_finds_what_a_fetch_has(credentials);
    settle();

    let download = format!(
        "python3 -m venv /tmp/venv && /tmp/venv/bin/pip download -d wheels \
         --index-url http://10.0.2.2:{}/simple/ --trusted-host 10.0.2.2 probe",
        registry.port
    );
    succeeded(&project.fetch(credentials, &[], &["sh", "-c", &download]));
    assert_eq!(project.found(), None, "the fetch ran the package's code");
    assert_eq!(
        ferroday_cage_testkit::scratch::entries(&project.upper().join("wheels")),
        [PROBE_WHEEL],
    );
    let fetched = registry.connections();

    let install = ".venv/bin/pip install --no-index --find-links wheels probe \
                   && .venv/bin/python -c pass";
    succeeded(&project.launch(&[], &["sh", "-c", install]));
    assert_eq!(registry.connections(), fetched, "the install fetched");
    project.assert_contained(&[".venv"], ".venv/bin/python");
}

/// A wheel can require a source distribution by its URL, which pip builds to
/// read whatever it is told of the index's own. An index other than PyPI can
/// serve one, so a fetch from it takes the packages its list names and no
/// others.
#[test]
fn a_wheel_that_requires_source_by_url_does_not_have_pip_build_it_in_the_fetch() {
    if !host_can_install() || !creates_environments() {
        return;
    }
    let registry = python_index("install-python-url", requires_source_by_url);
    let (project, netrc) = index_project("install-python-url", &[], &registry);
    let credentials = (netrc.as_path(), "/tmp/.netrc");
    settle();

    let download = format!(
        "python3 -m venv /tmp/venv && /tmp/venv/bin/pip download --no-deps -d wheels \
         --index-url http://10.0.2.2:{}/simple/ --trusted-host 10.0.2.2 probe",
        registry.port
    );
    succeeded(&project.fetch(credentials, &[], &["sh", "-c", &download]));
    assert_eq!(project.found(), None, "the fetch ran a package's code");
    assert_eq!(
        ferroday_cage_testkit::scratch::entries(&project.upper().join("wheels")),
        [PROBE_WHEEL],
    );
}

/// The metadata of a wheel that requires `beside` by the URL `base` serves its
/// source at.
fn requires_source_by_url(base: &str) -> String {
    format!("Requires-Dist: beside @ {base}/files/beside-2.0.tar.gz\n")
}

/// A `pyproject.toml` that requires `probe` 1.0, and has uv compile what it
/// installs, which starts Python in the environment that holds it.
const COMPILING_PROJECT: &str = "[project]\nname = \"app\"\nversion = \"1.0.0\"\n\
     requires-python = \">=3.10\"\ndependencies = [\"probe==1.0\"]\n\n\
     [tool.uv]\ncompile-bytecode = true\n";

/// uv downloads a wheel, and runs none of its code in the fetch, where the
/// project asks for what it installs to be compiled too. It then runs with
/// neither the index nor its password in reach. uv builds no source
/// distribution a wheel requires by its URL.
#[test]
fn a_wheel_uv_installs_reaches_neither_the_network_nor_the_password() {
    if !host_can_install() || !creates_environments() {
        return;
    }
    let Some(uv) = on_path("uv") else {
        common::require::premise_unmet("the host has no uv to install with");
        return;
    };
    let open = |name: &str, registry: &Registry| {
        let (project, netrc) = index_project(name, &[(&uv, "/tmp/bin/uv")], registry);
        std::fs::write(project.tree().join("pyproject.toml"), COMPILING_PROJECT)
            .expect("the manifest is written");
        let cache = project.dir.join("cache");
        std::fs::create_dir(&cache).expect("the cache is created");
        let index = format!("http://10.0.2.2:{}/simple/", registry.port);
        let flags: Vec<OsString> = vec![
            "--bind".into(),
            cache.into(),
            "/tmp/uv-cache".into(),
            "--setenv".into(),
            "UV_DEFAULT_INDEX".into(),
            index.into(),
        ];
        settle();
        (project, netrc, flags)
    };
    let sync = "uv lock && uv sync --frozen --no-install-project --no-compile-bytecode";

    let registry = python_index("install-python-uv", |_| String::new());
    let (project, netrc, mut flags) = open("install-python-uv", &registry);
    let credentials = (netrc.as_path(), "/tmp/.netrc");
    succeeded(&project.fetch(credentials, &flags, &["sh", "-c", sync]));
    assert_eq!(project.found(), None, "the fetch ran the package's code");
    let fetched = registry.connections();
    flags.extend(["--setenv", "UV_PROJECT_ENVIRONMENT", ".venv"].map(OsString::from));
    let install = "uv sync --frozen --no-install-project --offline && .venv/bin/python -c pass";
    succeeded(&project.launch(&flags, &["sh", "-c", install]));
    assert_eq!(registry.connections(), fetched, "the install fetched");
    project.assert_contained(&[".venv"], ".venv/bin/python");

    let registry = python_index("install-python-uv-url", requires_source_by_url);
    let (project, netrc, flags) = open("install-python-uv-url", &registry);
    let out = project.fetch((&netrc, "/tmp/.netrc"), &flags, &["sh", "-c", sync]);
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(project.found(), None, "the fetch ran a package's code");
}
