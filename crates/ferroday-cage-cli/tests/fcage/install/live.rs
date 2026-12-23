//! The install profiles against the live registries, which run only where
//! `FERRODAY_CAGE_INSTALL_NETWORK_TEST` opts in. The stand-in registry of this
//! module's parent shows what the sandbox keeps from a dependency's code. These
//! show that each manager installs published packages through it: that the
//! fetch's allow rules are the names the registry is served from, and that the
//! build then needs no network.
//!
//! The packages are small, each at a version of its own, and the npm and cargo
//! ones have code to run as they build.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use super::{
    PROFILES, Project, approve_npm_script, cargo_dirs, creates_environments, host_can_install,
    host_python, node_prefix, on_path, pinned_toolchain, settle, succeeded,
};
use crate::common;

/// The environment variable that opts into these tests. They fetch from npm's
/// registry, PyPI and crates.io, and are off by default, so a plain `cargo test
/// --all-features`, CI's included, reaches none of them.
const NETWORK_GATE: &str = "FERRODAY_CAGE_INSTALL_NETWORK_TEST";

/// How long one launch may take: a download, or a debug build of a few crates.
const LIVE_PATIENCE: Duration = Duration::from_secs(300);

/// Whether these tests run: [`NETWORK_GATE`] opts in, and
/// `FERRODAY_CAGE_REQUIRE_NETWORK_TEST` turns not opting in into a failure.
fn network_enabled() -> bool {
    common::require::network_suite(NETWORK_GATE, "the installs from the live registries")
}

/// The first launch: runs `command` with the network the profile admits, and
/// holds it to asking for every server the profile names, and for nothing the
/// stack refused.
#[track_caller]
fn fetch(project: &Project, flags: &[OsString], command: &[&str]) {
    let events = project.dir.join("events");
    let mut all: Vec<OsString> = vec![
        "--netstack".into(),
        "--netstack-log".into(),
        "--events".into(),
        events.clone().into(),
    ];
    all.extend_from_slice(flags);
    let out = project.run(&all, command, LIVE_PATIENCE);

    let events = common::events_in(&events);
    let refused: Vec<_> = events
        .iter()
        .filter(|event| {
            matches!(
                event["report"].as_str(),
                Some("flow-refused" | "question-refused")
            )
        })
        .collect();
    // First, since a refusal is what a manager's own failure does not name.
    assert!(refused.is_empty(), "the stack refused {refused:?}");
    succeeded(&out);
    let asked: BTreeSet<&str> = events
        .iter()
        .filter(|event| event["report"] == "server-asked")
        .filter_map(|event| event["server-name"].as_str())
        .collect();
    let (_, admitted) = PROFILES
        .iter()
        .find(|(name, _)| project.profile.ends_with(name))
        .expect("the project's profile is listed");
    let admitted: BTreeSet<&str> = admitted
        .iter()
        .map(|rule| rule.strip_suffix(":443").expect("a rule for port 443"))
        .collect();
    assert_eq!(asked, admitted, "the servers the fetch asked for");
}

/// A launch with no network, returning what `command` printed.
#[track_caller]
fn offline(project: &Project, flags: &[OsString], command: &[&str]) -> String {
    let out = project.run(flags, command, LIVE_PATIENCE);
    succeeded(&out);
    String::from_utf8(out.stdout).expect("the command prints text")
}

/// What `program`, a path in the project, prints when it runs with `args` in a
/// launch with no network, over what the launches before it wrote.
#[track_caller]
fn printed(project: &Project, flags: &[OsString], program: &str, args: &[&str]) -> String {
    let program = project.tree().join(program);
    let mut command = vec![program.to_str().expect("a UTF-8 path")];
    command.extend(args);
    offline(project, flags, &command)
}

/// npm fetches esbuild with its install script unrun, and the script, once
/// allowed, puts the native binary in the launcher's place with no network.
#[test]
fn npm_installs_a_published_package() {
    if !network_enabled() || !host_can_install() {
        return;
    }
    let Some(prefix) = node_prefix() else {
        return;
    };
    let project = Project::new(
        "install-live-npm",
        "install-npm.toml",
        &[(&prefix, "/tmp/node")],
        None,
    );
    std::fs::write(
        project.tree().join("package.json"),
        r#"{"name": "app", "version": "1.0.0", "dependencies": {"esbuild": "0.28.2"}}"#,
    )
    .expect("the manifest is written");
    settle();

    let install = "npm install --package-lock-only && npm ci";
    fetch(&project, &[], &["sh", "-c", install]);
    let program = "node_modules/esbuild/bin/esbuild";
    let native = |root: &Path| {
        std::fs::read(root.join(program))
            .expect("the package's program is readable")
            .starts_with(b"\x7fELF")
    };
    assert!(!native(&project.upper()), "the fetch ran the script");

    approve_npm_script(&project, "esbuild");
    offline(&project, &[], &["npm", "rebuild", "--ignore-scripts=false"]);
    assert!(native(&project.upper()), "the script ran");
    let version = printed(&project, &[], "node_modules/.bin/esbuild", &["--version"]);
    assert_eq!(version.trim(), "0.28.2");

    project.apply(&["node_modules", "package.json", "package-lock.json"]);
    assert!(native(&project.tree()), "the install is applied");
}

/// cargo fetches serde and what its derive macro is built from, and compiles
/// them, build scripts and macro included, with no network.
#[test]
fn cargo_builds_published_crates() {
    if !network_enabled() || !host_can_install() {
        return;
    }
    let Some((proxies, rustup)) = cargo_dirs() else {
        return;
    };
    let project = Project::new(
        "install-live-cargo",
        "install-cargo.toml",
        &[(&proxies, "/tmp/cargo-bin"), (&rustup, "/tmp/rustup")],
        None,
    );
    let tree = project.tree();
    std::fs::create_dir(tree.join("src")).expect("the sources' directory is created");
    std::fs::write(
        tree.join("src/main.rs"),
        "#[derive(serde::Serialize)]\nstruct Built;\n\n\
         fn main() {\n    \
             fn derived<T: serde::Serialize>(_: T) {}\n    \
             derived(Built);\n    \
             println!(\"built\");\n}\n",
    )
    .expect("the source is written");
    std::fs::write(
        tree.join("Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"1.0.0\"\nedition = \"2021\"\n\n\
         [dependencies]\nserde = { version = \"=1.0.228\", features = [\"derive\"] }\n",
    )
    .expect("the manifest is written");
    let crates = project.dir.join("registry");
    std::fs::create_dir(&crates).expect("the crates' directory is created");
    settle();

    let binds = |crates_as: &str| -> Vec<OsString> {
        let mut flags = vec![
            crates_as.into(),
            crates.clone().into(),
            "/tmp/cargo/registry".into(),
        ];
        flags.extend(pinned_toolchain());
        flags
    };
    let resolve = "cargo generate-lockfile && cargo fetch --locked";
    fetch(&project, &binds("--bind"), &["sh", "-c", resolve]);
    let built = project.upper().join("target");
    assert!(!built.exists(), "the fetch compiled something");

    let offline_flags = binds("--ro-bind");
    offline(
        &project,
        &offline_flags,
        &["cargo", "build", "--offline", "--locked"],
    );
    let said = printed(&project, &offline_flags, "target/debug/app", &[]);
    assert_eq!(said, "built\n");

    project.apply(&["target", "Cargo.lock"]);
    assert!(tree.join("target/debug/app").exists());
    assert!(tree.join("Cargo.lock").exists());
}

/// What the Python tests install, a package with a dependency of its own, and
/// a program that imports both and prints the version.
const PYTHON_PACKAGE: &str = "markdown-it-py==4.0.0";
const PYTHON_PROGRAM: &str = "import markdown_it, mdurl; print(markdown_it.__version__)";

/// A project for `install-python.toml` in the scratch directory `name`, with
/// the environment its header has the user create on the host.
fn python_project(name: &str, toolchain: &[(&Path, &str)]) -> Project {
    let project = Project::new(name, "install-python.toml", toolchain, None);
    assert!(
        host_python(&["-m", "venv", ".venv"], &project.tree()),
        "the environment is created"
    );
    project
}

/// Holds the project's environment to holding [`PYTHON_PACKAGE`], and applies
/// it.
#[track_caller]
fn assert_python_installed(project: &Project) {
    let version = printed(project, &[], ".venv/bin/python", &["-c", PYTHON_PROGRAM]);
    assert_eq!(version, "4.0.0\n");
    project.apply(&[".venv"]);
    let lib = project.tree().join(".venv/lib");
    let installed = std::fs::read_dir(lib)
        .expect("the environment has a library")
        .flatten()
        .any(|version| version.path().join("site-packages/markdown_it").is_dir());
    assert!(installed, "the environment is applied");
}

/// pip downloads the wheels of a package and its dependency, and installs them
/// with no network.
#[test]
fn pip_installs_published_wheels() {
    if !network_enabled() || !host_can_install() || !creates_environments() {
        return;
    }
    let project = python_project("install-live-pip", &[]);
    std::fs::write(
        project.tree().join("requirements.txt"),
        format!("{PYTHON_PACKAGE}\n"),
    )
    .expect("the requirements are written");
    settle();

    let download = "python3 -m venv /tmp/venv && \
                    /tmp/venv/bin/pip download -d wheels -r requirements.txt";
    fetch(&project, &[], &["sh", "-c", download]);
    let install = ".venv/bin/pip install --no-index --find-links wheels -r requirements.txt";
    offline(&project, &[], &["sh", "-c", install]);
    assert_python_installed(&project);
}

/// uv locks and downloads the same wheels into the project's cache, and
/// installs them from it with no network.
#[test]
fn uv_installs_published_wheels() {
    if !network_enabled() || !host_can_install() || !creates_environments() {
        return;
    }
    let Some(uv) = on_path("uv") else {
        common::require::premise_unmet("the host has no uv to install with");
        return;
    };
    let project = python_project("install-live-uv", &[(&uv, "/tmp/bin/uv")]);
    std::fs::write(
        project.tree().join("pyproject.toml"),
        format!(
            "[project]\nname = \"app\"\nversion = \"1.0.0\"\nrequires-python = \">=3.10\"\n\
             dependencies = [\"{PYTHON_PACKAGE}\"]\n"
        ),
    )
    .expect("the manifest is written");
    let cache = project.dir.join("cache");
    std::fs::create_dir(&cache).expect("the cache is created");
    settle();

    let mut flags: Vec<OsString> = vec!["--bind".into(), cache.into(), "/tmp/uv-cache".into()];
    let sync = "uv lock && uv sync --frozen --no-install-project --no-compile-bytecode";
    fetch(&project, &flags, &["sh", "-c", sync]);
    flags.extend(["--setenv", "UV_PROJECT_ENVIRONMENT", ".venv"].map(OsString::from));
    offline(
        &project,
        &flags,
        &[
            "uv",
            "sync",
            "--frozen",
            "--no-install-project",
            "--offline",
        ],
    );
    assert_python_installed(&project);
}
