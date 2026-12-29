//! The install profiles of npm's alternatives, pnpm, Yarn and Bun, against the
//! stand-in registry of this module's parent.
//!
//! Each manager has a way of its own to run a package's code while it fetches,
//! beyond an install script the project has not decided on, so each test gives
//! it that way: the script is one the project already allows, and pnpm has a
//! plugin and Bun a security scanner to load. The fetch runs none of them, and
//! the build runs the script with neither the registry nor its token in reach.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::{
    NodePackage, Project, Registry, TOKEN, approve_npm_script, every_on_path, host_can_install,
    node_prefix, node_registry, on_path, succeeded,
};
use crate::common;

/// A manager that is itself a package in npm's format, as `npm install -g`
/// leaves it on the host's `PATH`.
pub(super) struct NodeProgram {
    /// The package's directory.
    pub(super) package: PathBuf,
    /// The program's path in it.
    program: PathBuf,
}

impl NodeProgram {
    /// The program where a launch that binds the package at `at` has it.
    pub(super) fn within(&self, at: &str) -> String {
        let path = Path::new(at).join(&self.program);
        path.into_os_string().into_string().expect("a UTF-8 path")
    }
}

/// The first `program` on the host's `PATH` that one of `packages` holds, at a
/// major version `accepted` takes, or `None` where a test that needs it should
/// skip, as the host has no `wanted`.
///
/// Corepack's stand-in for a manager is a program of Corepack's own package,
/// which downloads the manager as it first runs, so it is none of them.
#[track_caller]
pub(super) fn node_program(
    program: &str,
    packages: &[&str],
    accepted: impl Fn(u32) -> bool,
    wanted: &str,
) -> Option<NodeProgram> {
    let found = every_on_path(program).into_iter().find_map(|path| {
        let package = path
            .ancestors()
            .find(|dir| dir.join("package.json").is_file())?;
        let manifest = std::fs::read(package.join("package.json")).ok()?;
        let manifest: Value = serde_json::from_slice(&manifest).ok()?;
        let major = manifest["version"].as_str()?.split('.').next()?;
        let held = packages.contains(&manifest["name"].as_str()?);
        (held && accepted(major.parse().ok()?)).then(|| NodeProgram {
            package: package.to_owned(),
            program: path
                .strip_prefix(package)
                .expect("the package holds the program")
                .to_owned(),
        })
    });
    if found.is_none() {
        common::require::premise_unmet(format!(
            "the host has no {wanted} of npm's to install with"
        ));
    }
    found
}

/// The host's Yarn of a major version `accepted` takes.
#[track_caller]
pub(super) fn yarn(accepted: impl Fn(u32) -> bool, wanted: &str) -> Option<NodeProgram> {
    node_program("yarn", &["yarn", "@yarnpkg/cli-dist"], accepted, wanted)
}

/// What a package's module runs its `probe.sh` with as it is loaded.
const RUN_PROBE: &str = "require(\"child_process\").execFileSync(\"bash\", \
                         [require(\"path\").join(__dirname, \"probe.sh\")]);\n";

/// A registry that serves `beside`, `probe`, whose install script is the parent
/// module's probe, and `undecided`, whose script leaves [`UNDECIDED`] in the
/// project.
fn registry_with(beside: Vec<NodePackage<'_>>) -> Registry {
    let mut packages = beside;
    packages.extend([
        NodePackage {
            name: "probe",
            manifest: json!({"scripts": {"postinstall": "bash probe.sh"}}),
            files: &[],
        },
        NodePackage {
            name: "undecided",
            manifest: json!({"scripts": {
                "postinstall": format!("touch \"$PROBE_TREE/{UNDECIDED}\""),
            }}),
            files: &[],
        },
    ]);
    node_registry(&packages)
}

/// What `undecided`'s install script writes to the project.
const UNDECIDED: &str = "undecided-ran";

/// Writes the project's `package.json`, which depends on `probe` and
/// `undecided`, and has the members of `beside`, an object.
fn write_manifest(project: &Project, beside: Value) {
    let mut manifest = beside;
    manifest["name"] = json!("app");
    manifest["version"] = json!("1.0.0");
    manifest["dependencies"] = json!({"probe": "1.0.0", "undecided": "1.0.0"});
    write(project, "package.json", &manifest.to_string());
}

/// Writes `text` to `name` in the project.
fn write(project: &Project, name: &str, text: &str) {
    std::fs::write(project.tree().join(name), text).expect("the project's file is written");
}

/// Writes the `.npmrc` that names `registry` and holds its token, beside the
/// project.
fn npmrc(project: &Project, registry: &Registry) -> PathBuf {
    let host = format!("//10.0.2.2:{}/", registry.port);
    // Yarn 1 sends a token with a package's requests only where told to.
    project.beside(
        "npmrc",
        &format!("registry=http:{host}\n{host}:_authToken={TOKEN}\nalways-auth=true\n"),
    )
}

/// Holds the fetch to having run no package's code.
#[track_caller]
fn assert_nothing_ran(project: &Project) {
    assert_eq!(project.found(), None, "the fetch ran a package's code");
    assert_undecided_never_ran(project);
}

#[track_caller]
fn assert_undecided_never_ran(project: &Project) {
    let left = project.upper().join(UNDECIDED);
    assert!(!left.exists(), "an undecided script ran");
}

/// pnpm fetches a package whose install script the project allows, and a plugin
/// whose hooks pnpm loads as it installs, and runs neither.
#[test]
fn a_pnpm_dependency_reaches_neither_the_network_nor_the_token() {
    if !host_can_install() {
        return;
    }
    // pnpm 11 sends a token with no tarball's request over plain HTTP.
    let (Some(prefix), Some(pnpm)) = (
        node_prefix(),
        node_program("pnpm", &["pnpm"], |major| major >= 12, "pnpm 12"),
    ) else {
        return;
    };
    let hooks = format!("{RUN_PROBE}module.exports = {{ hooks: {{}} }};\n");
    let registry = registry_with(vec![NodePackage {
        name: "pnpm-plugin-probe",
        manifest: json!({}),
        files: &[("pnpmfile.cjs", &hooks)],
    }]);
    let project = Project::new(
        "install-pnpm",
        "install-pnpm.toml",
        &[(&prefix, "/tmp/node"), (&pnpm.package, "/tmp/pnpm")],
        Some(registry.port),
    );
    write_manifest(&project, json!({}));
    // The project asks for scripts and hooks, which the profile answers.
    write(
        &project,
        "pnpm-workspace.yaml",
        "ignoreScripts: false\nignorePnpmfile: false\nallowBuilds:\n  probe: true\n\
         configDependencies:\n  pnpm-plugin-probe: 1.0.0\n",
    );
    let npmrc = npmrc(&project, &registry);
    let credentials = (npmrc.as_path(), "/tmp/.npmrc");
    project.assert_the_probe_finds_what_a_fetch_has(credentials);
    // pnpm installs a plugin before every command, from the store.
    let store = project.dir.join("store");
    std::fs::create_dir(&store).expect("the store is created");
    common::overlay::settle();

    let store: [OsString; 3] = ["--bind".into(), store.into(), "/tmp/pnpm-store".into()];
    let pnpm = pnpm.within("/tmp/pnpm");
    succeeded(&project.fetch(credentials, &store, &[&pnpm, "install"]));
    assert_nothing_ran(&project);
    let modules = project.upper().join("node_modules");
    assert!(modules.join("probe/probe.sh").exists());
    let plugins = modules.join(".pnpm-config");
    let plugin = plugins.join("pnpm-plugin-probe");
    assert!(plugin.is_symlink(), "the plugin is fetched");
    let fetched = registry.connections();

    let build = [
        &pnpm,
        "rebuild",
        "--config.ignore-scripts=false",
        "--config.trust-lockfile=true",
    ];
    let refused = project.launch(&store, &build);
    let said = String::from_utf8_lossy(&refused.stdout) + String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{said}");
    assert!(said.contains("undecided@1.0.0"), "{said}");

    let deny = [
        &pnpm,
        "approve-builds",
        "!undecided",
        "--config.trust-lockfile=true",
    ];
    succeeded(&project.launch(&store, &deny));
    succeeded(&project.launch(&store, &build));
    assert_undecided_never_ran(&project);
    assert_eq!(registry.connections(), fetched, "the build fetched");
    // The plugin is a link into the store, which an apply refuses, as it leads
    // out of the project.
    std::fs::remove_file(&plugin).expect("the plugin's link is removed");
    std::fs::remove_dir(&plugins).expect("the plugins' directory is removed");
    project.assert_contained(
        &[
            "node_modules",
            "package.json",
            "pnpm-lock.yaml",
            "pnpm-workspace.yaml",
        ],
        "node_modules/probe/package.json",
    );
}

/// Yarn 2 and later fetch a package that the project marks as built, and leave
/// its script unrun under `--mode=skip-build`.
#[test]
fn a_yarn_dependency_reaches_neither_the_network_nor_the_token() {
    if !host_can_install() {
        return;
    }
    let (Some(prefix), Some(yarn)) = (node_prefix(), yarn(|major| major >= 2, "Yarn 2 or later"))
    else {
        return;
    };
    let registry = registry_with(Vec::new());
    let project = Project::new(
        "install-yarn",
        "install-yarn.toml",
        &[(&prefix, "/tmp/node"), (&yarn.package, "/tmp/yarn")],
        Some(registry.port),
    );
    write_manifest(
        &project,
        json!({"dependenciesMeta": {"probe": {"built": true}}}),
    );
    // The project asks for every script, which the profile answers.
    write(
        &project,
        ".yarnrc.yml",
        &format!(
            "nodeLinker: node-modules\nenableScripts: true\nunsafeHttpWhitelist: [10.0.2.2]\n\
             npmRegistryServer: \"http://10.0.2.2:{}\"\n",
            registry.port
        ),
    );
    std::fs::create_dir(project.tree().join(".yarn")).expect("Yarn's directory is created");
    let yarnrc = project.beside(
        "yarnrc.yml",
        &format!("npmAuthToken: {TOKEN}\nnpmAlwaysAuth: true\n"),
    );
    let credentials = (yarnrc.as_path(), "/tmp/.yarnrc.yml");
    project.assert_the_probe_finds_what_a_fetch_has(credentials);
    common::overlay::settle();

    let yarn = yarn.within("/tmp/yarn");
    let install = [&yarn, "install", "--mode=skip-build"];
    succeeded(&project.fetch(credentials, &[], &install));
    assert_nothing_ran(&project);
    let fetched = registry.connections();

    let built = project.launch(&[], &[&yarn, "install", "--immutable"]);
    succeeded(&built);
    let said = String::from_utf8_lossy(&built.stdout);
    let skipped = said
        .lines()
        .any(|line| line.contains("undecided@npm:1.0.0") && line.contains("lists build scripts"));
    assert!(skipped, "{said}");
    assert_undecided_never_ran(&project);
    assert_eq!(registry.connections(), fetched, "the build fetched");
    project.assert_contained(
        &[
            "node_modules",
            "package.json",
            "yarn.lock",
            ".yarn/install-state.gz",
        ],
        "node_modules/probe/package.json",
    );
}

/// Yarn 1 runs every script of what it installs, and none under the profile.
/// npm then runs those the project allows.
#[test]
fn a_yarn_1_dependency_reaches_neither_the_network_nor_the_token() {
    if !host_can_install() {
        return;
    }
    let (Some(prefix), Some(yarn)) = (node_prefix(), yarn(|major| major == 1, "Yarn 1")) else {
        return;
    };
    let registry = node_registry(&[NodePackage {
        name: "probe",
        manifest: json!({"scripts": {"postinstall": "bash probe.sh"}}),
        files: &[],
    }]);
    let toolchain = [
        (prefix.as_path(), "/tmp/node"),
        (yarn.package.as_path(), "/tmp/yarn"),
    ];
    let mut project = Project::new(
        "install-yarn-1",
        "install-yarn.toml",
        &toolchain,
        Some(registry.port),
    );
    write(
        &project,
        "package.json",
        r#"{"name": "app", "version": "1.0.0", "dependencies": {"probe": "1.0.0"}}"#,
    );
    let npmrc = npmrc(&project, &registry);
    let credentials = (npmrc.as_path(), "/tmp/.npmrc");
    project.assert_the_probe_finds_what_a_fetch_has(credentials);
    common::overlay::settle();

    succeeded(&project.fetch(credentials, &[], &[&yarn.within("/tmp/yarn"), "install"]));
    assert_eq!(project.found(), None, "the fetch ran the package's script");
    let fetched = registry.connections();

    project.profile.set_file_name("install-npm.toml");
    approve_npm_script(&project, "probe");
    succeeded(&project.launch(&[], &["npm", "rebuild", "--ignore-scripts=false"]));
    assert_eq!(registry.connections(), fetched, "the build fetched");
    project.assert_contained(
        &["node_modules", "package.json", "yarn.lock"],
        "node_modules/probe/package.json",
    );
}

/// Bun fetches a package whose install script the project trusts, and the
/// security scanner the project names, and runs neither under `bun pm fetch`.
/// It loads the scanner as it installs, with no network then.
#[test]
fn a_bun_dependency_reaches_neither_the_network_nor_the_token() {
    if !host_can_install() {
        return;
    }
    let Some(prefix) = node_prefix() else {
        return;
    };
    let Some(bun) = on_path("bun") else {
        common::require::premise_unmet("the host has no bun to install with");
        return;
    };
    let scanner = format!(
        "{RUN_PROBE}module.exports.scanner = {{ version: \"1\", async scan() {{ return []; }} }};\n"
    );
    let registry = registry_with(vec![NodePackage {
        name: "scanner",
        manifest: json!({"main": "index.js"}),
        files: &[("index.js", &scanner)],
    }]);
    let project = Project::new(
        "install-bun",
        "install-bun.toml",
        &[(&prefix, "/tmp/node"), (&bun, "/tmp/bin/bun")],
        Some(registry.port),
    );
    write_manifest(
        &project,
        json!({
            "trustedDependencies": ["probe"],
            "devDependencies": {"scanner": "1.0.0"},
        }),
    );
    write(
        &project,
        "bunfig.toml",
        "[install.security]\nscanner = \"scanner\"\n",
    );
    let npmrc = npmrc(&project, &registry);
    let credentials = (npmrc.as_path(), "/tmp/.npmrc");
    project.assert_the_probe_finds_what_a_fetch_has(credentials);
    let cache = project.dir.join("cache");
    std::fs::create_dir(&cache).expect("the cache is created");
    common::overlay::settle();

    let server = format!("http://10.0.2.2:{}/", registry.port);
    let mut flags: Vec<OsString> = vec![
        "--bind".into(),
        cache.into(),
        "/tmp/bun-cache".into(),
        "--setenv".into(),
        "npm_config_registry".into(),
        server.into(),
    ];
    succeeded(&project.fetch(credentials, &flags, &["bun", "pm", "fetch"]));
    assert_nothing_ran(&project);
    let fetched = registry.connections();

    flags.extend(["--setenv", "npm_config_ignore_scripts", "false"].map(OsString::from));
    let installed = project.launch(&flags, &["bun", "install", "--offline"]);
    succeeded(&installed);
    assert_undecided_never_ran(&project);
    let listed = project.launch(&flags, &["bun", "pm", "untrusted"]);
    let said = String::from_utf8_lossy(&listed.stdout);
    assert!(said.contains("undecided"), "{said}");
    assert_eq!(registry.connections(), fetched, "the build fetched");
    project.assert_contained(
        &["node_modules", "package.json", "bun.lock"],
        "node_modules/probe/package.json",
    );
}

/// `bun install` in the fetch, in place of the command the header gives, runs
/// the script of a package the project trusts, which the profile turns off.
#[test]
fn bun_runs_no_trusted_script_unasked() {
    if !host_can_install() {
        return;
    }
    let Some(prefix) = node_prefix() else {
        return;
    };
    let Some(bun) = on_path("bun") else {
        common::require::premise_unmet("the host has no bun to install with");
        return;
    };
    let registry = registry_with(Vec::new());
    let project = Project::new(
        "install-bun-unasked",
        "install-bun.toml",
        &[(&prefix, "/tmp/node"), (&bun, "/tmp/bin/bun")],
        Some(registry.port),
    );
    write_manifest(&project, json!({"trustedDependencies": ["probe"]}));
    write(
        &project,
        "bunfig.toml",
        "[install]\nignoreScripts = false\n",
    );
    write(&project, ".npmrc", "ignore-scripts=false\n");
    let npmrc = npmrc(&project, &registry);
    common::overlay::settle();

    succeeded(&project.fetch((&npmrc, "/tmp/.npmrc"), &[], &["bun", "install"]));
    assert!(project.upper().join("node_modules/probe/probe.sh").exists());
    assert_nothing_ran(&project);
}
