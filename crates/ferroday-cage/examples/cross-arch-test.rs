//! A foreign-architecture build-and-test sandbox built on ferroday-cage.
//!
//! `cross-arch-test` bootstraps a Debian root filesystem for an architecture
//! the host cannot execute, then compiles and runs a C program inside it. Every
//! binary involved after the bootstrap is a foreign one: the compiler, the
//! linker, and the program they produce all run through the host's `qemu-user`
//! binfmt handler.
//!
//! ```sh
//! cross-arch-test --rootfs ./trixie-arm64 --cache ./deb-cache
//! ```
//!
//! It is the demonstration of the one host mode the library claims and the
//! other examples do not exercise: [`deb-build`](../deb-build) builds a package
//! for the host's own architecture, where nothing is emulated and no
//! interpreter is involved.
//!
//! # What it proves
//!
//! That the whole path holds with a foreign binary at the end of it. The
//! provisioner already takes an architecture, checks for a handler, and offers
//! extract-only where target binaries cannot run at all; what this exercises is
//! everything above the provisioner — the cage, the identity map, the mounts,
//! and optionally the hardening layer — with a command the host CPU cannot
//! execute.
//!
//! The default task compiles a program that checks what it was built for against
//! what was asked for. A compiler that silently produced host binaries, or a
//! handler that quietly failed over to one, would pass a test that only checked
//! the program ran; this one fails, because the program compares its own
//! architecture, pointer width and byte order with those of the architecture
//! named on the command line.
//!
//! # Hardening under emulation
//!
//! `--harden` applies the curated seccomp policy, and what it filters is worth
//! understanding before reading a failure.
//!
//! A seccomp filter gates on the audit architecture of the task making the
//! syscall. Under `qemu-user` that task is qemu itself — a native binary — so
//! the syscalls reaching the kernel are the *host's*, issued by the emulator on
//! the guest's behalf. The filter therefore applies correctly, with no
//! translation and nothing architecture-specific to get wrong.
//!
//! What changes is the set of syscalls a given workload makes. An emulator maps
//! the guest's address space, keeps its own threads, and translates guest calls
//! into host ones that need not correspond one to one, so a filter narrow enough
//! for a native workload can be too narrow for the same workload emulated.
//!
//! The curated policy turns out to be wide enough for this one: `--harden`
//! compiles and runs the probe under it unchanged. It stays a flag because the
//! caveat holds for a caller-authored allowlist, which is narrow by construction
//! and was written against whatever the workload did natively.
//!
//! # Usage
//!
//! ```text
//! cross-arch-test [OPTIONS] --rootfs DIR
//! cross-arch-test [OPTIONS] --rootfs DIR -- COMMAND [ARGS...]
//! ```
//!
//! With no trailing command the sandbox compiles and runs the built-in probe.
//! With a command after `--` it runs that instead, in the same foreign root.
//! The command path is interpreted inside the sandbox and must be absolute.
//!
//! Either runs over the root in an overlay. What it writes into the root, the
//! probe included, lands in a directory of the run's own beside `--rootfs` and
//! is removed when the run ends, so the root stays as it was provisioned.
//!
//! # Requirements
//!
//! A registered `qemu-user` binfmt handler for the target architecture, with
//! the fix-binary (`F`) flag. On Debian and Ubuntu that is the
//! `qemu-user-static` and `binfmt-support` packages. The sandbox reports
//! exactly what is missing before it provisions anything.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use ferroday_cage::provision::debian::{Debian, DebianEvent, foreign_interpreter};
use ferroday_cage::provision::{self, Provisioned};
use ferroday_cage::{Cage, ConfigError, Error, ErrorChain, Network, SeccompPolicy, SeccompRules};

mod common;

use common::{RunUpper, failure, flag_value, into_string, string_value, usage_error, value_for};

/// The suite bootstrapped when `--suite` is not given.
const DEFAULT_SUITE: &str = "trixie";
/// The architecture bootstrapped when `--architecture` is not given. arm64 is
/// the one a `qemu-user` installation is most likely to already cover.
const DEFAULT_ARCHITECTURE: &str = "arm64";
/// The toolchain the probe needs: a C compiler, a linker, and `readelf`.
const TOOLING: [&str; 2] = ["build-essential", "binutils"];
/// The shell that drives the default task, addressed by absolute path: the cage
/// does not resolve the command against `PATH`.
const SHELL: &str = "/bin/sh";

/// The probe compiled and run inside the foreign root.
///
/// It checks what it was *built* for rather than reporting what it observes,
/// which is the distinction that makes it a test. The macros are the compiler's
/// own view of its target, and the script that compiles it states what was asked
/// for ([`Target`]), so a toolchain that silently produced host binaries makes
/// one that fails rather than one that prints something reassuring.
const PROBE_SOURCE: &str = r#"#include <stdint.h>
#include <stdio.h>
#include <string.h>

#if defined(__aarch64__)
#  define TARGET "arm64"
#elif defined(__x86_64__)
#  define TARGET "amd64"
#elif defined(__riscv) && __riscv_xlen == 64
#  define TARGET "riscv64"
#elif defined(__s390x__)
#  define TARGET "s390x"
#elif defined(__loongarch64)
#  define TARGET "loong64"
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#  define TARGET "ppc64el"
#elif defined(__arm__) && defined(__ARM_PCS_VFP)
#  define TARGET "armhf"
#elif defined(__arm__)
#  define TARGET "armel"
#elif defined(__i386__)
#  define TARGET "i386"
#else
#  error "the probe does not know this architecture"
#endif

/* Real work, not a constant the compiler can fold away to a printf: a CRC32
   over a table the program fills in at runtime. The expected value is the same
   on every architecture -- verified equal between an emulated arm64 build and a
   native x86_64 one -- so a wrong answer means arithmetic went wrong rather than
   that the target differs. */
static uint32_t checksum(void) {
    uint32_t table[256];
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int bit = 0; bit < 8; bit++) {
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        table[i] = c;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (const char *p = "ferroday-cage"; *p; p++) {
        crc = table[(crc ^ (unsigned char)*p) & 0xFF] ^ (crc >> 8);
    }
    return crc ^ 0xFFFFFFFFu;
}

int main(void) {
    int failures = 0;
    const uint32_t union_probe = 1;
    const int little_endian = *(const unsigned char *)&union_probe == 1;

    printf("probe: built for %s, %zu-bit pointers, %s-endian\n",
           TARGET, sizeof(void *) * 8, little_endian ? "little" : "big");

    if (strcmp(TARGET, EXPECTED_TARGET) != 0) {
        printf("probe: FAIL built for %s, expected %s\n", TARGET, EXPECTED_TARGET);
        failures++;
    }
    if (little_endian != EXPECTED_LITTLE_ENDIAN) {
        printf("probe: FAIL byte order is %s-endian, expected the other\n",
               little_endian ? "little" : "big");
        failures++;
    }
    if (sizeof(void *) * 8 != POINTER_BITS) {
        printf("probe: FAIL pointer width is %zu, expected %d\n",
               sizeof(void *) * 8, POINTER_BITS);
        failures++;
    }
    const uint32_t got = checksum();
    if (got != 0xDD45671Au) {
        printf("probe: FAIL checksum is 0x%08X, expected 0xDD45671A\n", got);
        failures++;
    }
    printf("probe: %s\n", failures ? "FAILED" : "all checks passed");
    return failures ? 1 : 0;
}
"#;

/// What a program built for a Debian architecture is, as the probe checks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Target {
    pointer_bits: u32,
    little_endian: bool,
}

/// What a program built for `architecture` is, or `None` for one the probe's own
/// source does not tell apart: each the Debian provisioner maps onto a
/// `qemu-user` interpreter is here.
fn target(architecture: &str) -> Option<Target> {
    let (pointer_bits, little_endian) = match architecture {
        "amd64" | "arm64" | "loong64" | "ppc64el" | "riscv64" => (64, true),
        "armel" | "armhf" | "i386" => (32, true),
        "s390x" => (64, false),
        _ => return None,
    };
    Some(Target {
        pointer_bits,
        little_endian,
    })
}

const USAGE: &str = "\
Build and run a C program for a foreign architecture, under emulation.

Usage:
  cross-arch-test [OPTIONS] --rootfs DIR
  cross-arch-test [OPTIONS] --rootfs DIR -- COMMAND [ARGS...]

Root filesystem:
  --architecture ARCH   Bootstrap this Debian architecture (default: arm64);
                        ignored once the root exists
  --suite SUITE         Bootstrap this Debian suite (default: trixie); ignored
                        once the root exists
  --rootfs DIR          The provisioned root (required); provisioned on the
                        first run, reused thereafter
  --cache DIR           Cache downloaded packages here, content-addressed and
                        reused across bootstraps

Running:
  --harden              Apply the curated seccomp policy to the command. Off
                        by default: an emulator makes syscalls of its own, so a
                        filter narrow enough for a native workload can be too
                        narrow for the same workload emulated
  --network             Share the host network with the command; by default it
                        runs with an isolated network. Provisioning always
                        fetches from the archive over the host network

  -h, --help            Print this help
  -V, --version         Print the version

With no trailing command the sandbox compiles the built-in probe with the
foreign toolchain and runs it; with a command after --, it runs that instead.
What either writes into the root is discarded with the sandbox. The command's
exit code is the sandbox's exit code, or 128 plus the signal
number when it is terminated by a signal; 125 announces a sandbox that could
not be provisioned, built, or launched, 126 a command that cannot be executed,
127 a command that does not exist, and 2 a usage error.
";

/// A parsed command line.
enum Invocation {
    Help,
    Version,
    Run(Config),
}

/// A resolved `run` configuration.
struct Config {
    architecture: String,
    suite: String,
    rootfs: PathBuf,
    cache: Option<PathBuf>,
    harden: bool,
    network: bool,
    task: Task,
}

/// What to run inside the sandbox.
enum Task {
    /// Compile and run the built-in probe.
    Probe,
    /// An explicit command line given after `--`.
    Command(Vec<OsString>),
}

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(Invocation::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Invocation::Version) => {
            println!("cross-arch-test {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Invocation::Run(config)) => run(config),
        Err(message) => usage_error("cross-arch-test", &message),
    }
}

/// Parses the command line, excluding the program name.
fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Invocation, String> {
    let mut architecture = None;
    let mut suite = None;
    let mut rootfs = None;
    let mut cache = None;
    let mut harden = false;
    let mut network = false;
    let mut command_line = None;

    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Invocation::Help);
        } else if arg == "-V" || arg == "--version" {
            return Ok(Invocation::Version);
        } else if arg == "--" {
            command_line = Some(args.by_ref().collect::<Vec<_>>());
            break;
        } else if arg == "--architecture" {
            architecture = Some(string_value("--architecture", &mut args)?);
        } else if let Some(value) = flag_value(&arg, b"--architecture=") {
            architecture = Some(into_string("--architecture", value)?);
        } else if arg == "--suite" {
            suite = Some(string_value("--suite", &mut args)?);
        } else if let Some(value) = flag_value(&arg, b"--suite=") {
            suite = Some(into_string("--suite", value)?);
        } else if arg == "--rootfs" {
            rootfs = Some(PathBuf::from(value_for("--rootfs", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--rootfs=") {
            rootfs = Some(PathBuf::from(value));
        } else if arg == "--cache" {
            cache = Some(PathBuf::from(value_for("--cache", &mut args)?));
        } else if let Some(value) = flag_value(&arg, b"--cache=") {
            cache = Some(PathBuf::from(value));
        } else if arg == "--harden" {
            harden = true;
        } else if arg == "--network" {
            network = true;
        } else {
            return Err(format!("unrecognized argument {}", arg.to_string_lossy()));
        }
    }

    let task = match command_line {
        Some(argv) if argv.is_empty() => return Err("-- was given with no command".to_string()),
        Some(argv) => Task::Command(argv),
        None => Task::Probe,
    };
    Ok(Invocation::Run(Config {
        architecture: architecture.unwrap_or_else(|| DEFAULT_ARCHITECTURE.to_string()),
        suite: suite.unwrap_or_else(|| DEFAULT_SUITE.to_string()),
        rootfs: rootfs.ok_or("--rootfs DIR is required")?,
        cache,
        harden,
        network,
        task,
    }))
}

/// Provisions the foreign root if it is absent, then runs the task in it.
fn run(config: Config) -> ExitCode {
    if let Err(code) = report_interpreter(&config.architecture) {
        return code;
    }
    // Asked before a bootstrap that could end in nothing the probe can judge.
    let probe = match (&config.task, target(&config.architecture)) {
        (Task::Probe, None) => {
            return failure(
                "cross-arch-test",
                &format!(
                    "the built-in probe does not know {}; give a command after -- to run in \
                     its root instead",
                    config.architecture
                ),
            );
        }
        (_, target) => target.map(|target| probe_script(&config.architecture, target)),
    };
    if let Err(code) = provision(&config) {
        return code;
    }

    // What the run writes into the root lands in an upper of its own, so the
    // root stays as it was provisioned.
    let upper = match RunUpper::beside(&config.rootfs, "cross-arch-test") {
        Ok(upper) => upper,
        Err(message) => return failure("cross-arch-test", &message),
    };
    let mut builder = Cage::builder()
        .overlay_rootfs(&config.rootfs, upper.path())
        .network(if config.network {
            Network::Host
        } else {
            Network::Isolated
        });
    if config.harden {
        builder = builder.seccomp(SeccompPolicy::Rules(SeccompRules::curated()));
    }
    builder = match &config.task {
        Task::Probe => builder.command(SHELL).args([
            "-e",
            "-u",
            "-c",
            &probe.expect("the probe knows the architecture, as asked above"),
        ]),
        Task::Command(argv) => common::with_command(builder, argv),
    };

    let cage = match builder.build() {
        Ok(cage) => cage,
        Err(error) => {
            report_build_error(&error);
            return ExitCode::from(error.shell_code());
        }
    };
    match cage.run() {
        Ok(status) => ExitCode::from(status.shell_code()),
        Err(error) => {
            eprintln!("cross-arch-test: {}", ErrorChain::new(&error));
            ExitCode::from(error.shell_code())
        }
    }
}

/// Reports the interpreter the command will run through, and refuses to go on
/// where it cannot run at all.
///
/// The three refusals are three different problems with three different fixes,
/// so they are told apart rather than collapsed into one message. The
/// provisioner's own preflight refuses the same hosts before it downloads
/// anything, but only when it bootstraps. This runs on every launch, because a
/// root that already exists is reused as it stands and its command needs the
/// handler all the same. It also refuses a host that runs the architecture
/// natively, where the example would demonstrate nothing. The library answers
/// `None` for both, and takes an amd64 host to run i386 itself, through the
/// kernel's IA-32 support, so that pair is told from a missing handler here.
fn report_interpreter(architecture: &str) -> Result<(), ExitCode> {
    let Some(interpreter) = foreign_interpreter(architecture) else {
        // Either the host runs this architecture natively, in which case the
        // example demonstrates nothing, or no handler is registered for it.
        let host = provision::debian::host_architecture();
        let reason = if runs_natively(&host, architecture) {
            format!(
                "this {host} host runs {architecture} itself, so nothing here would be \
                 emulated; pass --architecture with a foreign one"
            )
        } else {
            format!(
                "no qemu-user binfmt handler is registered for {architecture}; install \
                 qemu-user-static and binfmt-support"
            )
        };
        return Err(failure("cross-arch-test", &reason));
    };
    if !interpreter.enabled {
        return Err(failure(
            "cross-arch-test",
            &format!(
                "the qemu-{} binfmt handler is registered but disabled; enable it by writing 1 \
                 to /proc/sys/fs/binfmt_misc/qemu-{}",
                interpreter.name, interpreter.name,
            ),
        ));
    }
    // The fix-binary flag makes the kernel hold the interpreter open from
    // registration, which is what keeps it working after the cage pivots into a
    // root where the interpreter's own path does not exist.
    if !interpreter.flags.contains('F') {
        return Err(failure(
            "cross-arch-test",
            &format!(
                "the qemu-{} binfmt handler lacks the fix-binary (F) flag, and its flags are \
                 {:?}; without F the interpreter is looked up inside the sandbox root, where it \
                 does not exist",
                interpreter.name, interpreter.flags,
            ),
        ));
    }
    eprintln!(
        "cross-arch-test: {architecture} runs through {} (flags {})",
        interpreter.path.display(),
        interpreter.flags,
    );
    Ok(())
}

/// Whether the Debian provisioner takes a `host` to run `architecture` with no
/// interpreter.
fn runs_natively(host: &str, architecture: &str) -> bool {
    host == architecture || (host, architecture) == ("amd64", "i386")
}

/// The shell script that writes the probe, compiles it for a check against
/// `architecture` and its `target`, and runs it.
///
/// `readelf` reads the machine out of the ELF header of what the compiler
/// actually produced, which is the check the probe itself cannot make: a
/// program that runs and prints its own architecture has already been executed,
/// and the point is to see what was built before trusting what it says.
fn probe_script(architecture: &str, target: Target) -> String {
    let Target {
        pointer_bits,
        little_endian,
    } = target;
    let little_endian = u32::from(little_endian);
    format!(
        r#"mkdir /build
cd /build
echo "uname -m inside the cage: $(uname -m)"
cat > probe.c <<'PROBE_EOF'
{PROBE_SOURCE}
PROBE_EOF
cc -O2 -DPOINTER_BITS={pointer_bits} -DEXPECTED_LITTLE_ENDIAN={little_endian} \
    -DEXPECTED_TARGET='"{architecture}"' -o probe probe.c
readelf -h probe | sed -n 's/^ *Machine: */readelf: machine is /p'
./probe
"#
    )
}

/// Bootstraps the foreign root. An already-provisioned root is reused as it
/// stands.
fn provision(config: &Config) -> Result<(), ExitCode> {
    let mut builder = Debian::builder(&config.suite)
        .architecture(&config.architecture)
        .include(TOOLING);
    if let Some(cache) = &config.cache {
        builder = builder.cache_dir(cache);
    }
    let mut debian = builder.build().map_err(|error| {
        failure(
            "cross-arch-test",
            &format!(
                "cannot configure the bootstrap: {}",
                ErrorChain::new(&error)
            ),
        )
    })?;
    let mut progress = print_progress;
    match provision::ensure(&config.rootfs, &mut debian.observe(&mut progress)) {
        Ok(Provisioned::Created) => {
            eprintln!(
                "cross-arch-test: provisioned {} for {}",
                config.rootfs.display(),
                config.architecture,
            );
            Ok(())
        }
        // A published root is reused silently, so the flags stay in an
        // invocation permanently at no cost after the first run.
        Ok(_) => Ok(()),
        Err(error) => Err(failure(
            "cross-arch-test",
            &format!("cannot provision the root: {}", ErrorChain::new(&error)),
        )),
    }
}

/// Prints a Debian bootstrap progress event to stderr.
fn print_progress(event: DebianEvent<'_>) {
    use std::io::Write;
    // Two levels of openness, and each needs its own escape: the `_` arm
    // absorbs a future variant, and the `..` in every struct arm absorbs a
    // future field within a variant already matched here.
    match event {
        DebianEvent::Fetching { url, .. } => eprintln!("cross-arch-test: fetching {url}"),
        DebianEvent::Resolving => eprintln!("cross-arch-test: resolving the package set"),
        DebianEvent::Unsatisfiable {
            requirement,
            required_by,
            reason,
            ..
        } => eprintln!("cross-arch-test: {required_by} requires {requirement}, and {reason}"),
        DebianEvent::Conflict {
            relation,
            stated_by,
            against,
            ..
        } => eprintln!("cross-arch-test: {stated_by} states {relation}, against {against}"),
        DebianEvent::Downloading {
            package,
            index,
            total,
            ..
        } => eprintln!("cross-arch-test: downloading {package} ({index}/{total})"),
        DebianEvent::Extracting { package, .. } => {
            eprintln!("cross-arch-test: extracting {package}")
        }
        // dpkg's own output during configuration flows straight to stderr. Under
        // emulation this is where the handler first proves itself: every one of
        // those processes is a foreign binary.
        DebianEvent::CommandOutput { bytes, .. } => {
            let _ = std::io::stderr().write_all(bytes);
        }
        _ => {}
    }
}

/// Explains a build failure, pointing at the fix for the configuration errors
/// an invocation most often omits.
fn report_build_error(error: &Error) {
    match error {
        Error::Config(ConfigError::RootfsMissing) => {
            eprintln!("cross-arch-test: no root; pass --rootfs DIR")
        }
        Error::Config(ConfigError::RootfsUnusable { path, .. }) => eprintln!(
            "cross-arch-test: root {} is unusable; it is provisioned on the first run",
            path.display()
        ),
        other => eprintln!("cross-arch-test: {}", ErrorChain::new(other)),
    }
}

/// The command lines this file and the guide document, held to the parser.
///
/// A run needs a foreign root an archive supplies and a handler to run it
/// through, which a test does not reach, so these go as far as the
/// configuration a command line parses to.
#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// Parses `line` as a run invocation.
    fn parse_run(line: &[&str]) -> Config {
        match parse(line.iter().map(OsString::from)) {
            Ok(Invocation::Run(config)) => config,
            Ok(_) => panic!("{line:?} is a run invocation"),
            Err(message) => panic!("{line:?}: {message}"),
        }
    }

    /// What `line` is refused with.
    fn refusal(line: &[&str]) -> String {
        match parse(line.iter().map(OsString::from)) {
            Err(message) => message,
            Ok(_) => panic!("{line:?} parses"),
        }
    }

    /// The probe passes where it is built for what was asked for, and fails,
    /// saying how, where it is not: a native compiler's output is not what a
    /// foreign one was asked for, however well it runs. The script runs here as
    /// it runs in the root, over a directory of the test's for `/build`.
    #[test]
    fn the_probe_fails_where_it_was_built_for_another_architecture() {
        let host = provision::debian::host_architecture();
        let Some(own) = target(&host) else {
            ferroday_cage_testkit::require::premise_unmet("the probe does not know the host");
            return;
        };
        if std::process::Command::new("cc")
            .arg("--version")
            .output()
            .is_err()
        {
            ferroday_cage_testkit::require::premise_unmet("no C compiler on the host");
            return;
        }
        let scratch = ferroday_cage_testkit::scratch::Scratch::new("cross-probe");
        let probed = |name: &str, architecture: &str, target: Target| {
            let build = scratch.join(name);
            let script = probe_script(architecture, target)
                .replace("/build", build.to_str().expect("a scratch path is text"));
            let output = std::process::Command::new(SHELL)
                .args(["-e", "-u", "-c", &script])
                .output()
                .expect("the shell runs");
            let said = String::from_utf8_lossy(&output.stdout).into_owned();
            (output.status.success(), said)
        };
        let (passed, said) = probed("own", &host, own);
        assert!(passed, "{said}");
        assert!(said.contains(&format!("built for {host}, ")), "{said}");

        let foreign = if host == "arm64" { "riscv64" } else { "arm64" };
        for (name, architecture, target, failure) in [
            (
                "architecture",
                foreign,
                own,
                format!("FAIL built for {host}, expected {foreign}"),
            ),
            (
                "order",
                &host,
                Target {
                    little_endian: !own.little_endian,
                    ..own
                },
                "FAIL byte order is".to_string(),
            ),
            (
                "width",
                &host,
                Target {
                    pointer_bits: 96 - own.pointer_bits,
                    ..own
                },
                "FAIL pointer width is".to_string(),
            ),
        ] {
            let (passed, said) = probed(name, architecture, target);
            assert!(!passed, "{name}: {said}");
            assert!(said.contains(&failure), "{name}: {said}");
        }
    }

    /// Every architecture the probe knows is one its source names, with the
    /// width and order its port has, and the 32-bit ports are told apart.
    #[test]
    fn the_probe_names_each_architecture_it_knows() {
        for architecture in [
            "amd64", "arm64", "armel", "armhf", "i386", "loong64", "ppc64el", "riscv64", "s390x",
        ] {
            assert!(target(architecture).is_some(), "{architecture}");
            assert!(
                PROBE_SOURCE.contains(&format!("define TARGET \"{architecture}\"")),
                "{architecture}"
            );
        }
        assert_eq!(target("armel").unwrap().pointer_bits, 32);
        assert!(!target("s390x").unwrap().little_endian);
        assert_eq!(target("hppa"), None);
        assert!(runs_natively("amd64", "i386") && !runs_natively("i386", "amd64"));
    }

    #[test]
    fn the_documented_invocations_parse() {
        let config = parse_run(&["--rootfs", "./trixie-arm64", "--cache", "./deb-cache"]);
        assert_eq!(config.architecture, DEFAULT_ARCHITECTURE);
        assert_eq!(config.suite, DEFAULT_SUITE);
        assert_eq!(config.rootfs, Path::new("./trixie-arm64"));
        assert_eq!(config.cache.as_deref(), Some(Path::new("./deb-cache")));
        assert!(!config.harden, "the seccomp policy is asked for");
        assert!(
            !config.network,
            "the command's network is isolated by default"
        );
        assert!(matches!(config.task, Task::Probe));

        // The same, under the curated seccomp policy.
        let config = parse_run(&["--rootfs", "./trixie-arm64", "--harden"]);
        assert!(config.harden);
        assert_eq!(config.cache, None);
        assert!(matches!(config.task, Task::Probe));

        // A shell in the foreign root.
        let config = parse_run(&["--rootfs", "./trixie-arm64", "--", "/bin/bash"]);
        let Task::Command(command) = &config.task else {
            panic!("a command after -- is what runs");
        };
        assert_eq!(command, &["/bin/bash"]);
    }

    #[test]
    fn the_options_the_usage_lists_parse() {
        let config = parse_run(&[
            "--architecture",
            "riscv64",
            "--suite=bookworm",
            "--rootfs=/r",
            "--network",
            "--",
            "/bin/sh",
            "-c",
            "uname -m",
        ]);
        assert_eq!(config.architecture, "riscv64");
        assert_eq!(config.suite, "bookworm");
        assert_eq!(config.rootfs, Path::new("/r"));
        assert!(config.network);
        // Everything after `--` is the command's, flags included.
        let Task::Command(command) = &config.task else {
            panic!("a command after -- is what runs");
        };
        assert_eq!(command, &["/bin/sh", "-c", "uname -m"]);

        for line in [&["--help"][..], &["-h"], &["--rootfs", "/r", "--help"]] {
            assert!(
                matches!(parse(line.iter().map(OsString::from)), Ok(Invocation::Help)),
                "{line:?}"
            );
        }
        for line in [&["--version"][..], &["-V"]] {
            assert!(
                matches!(
                    parse(line.iter().map(OsString::from)),
                    Ok(Invocation::Version)
                ),
                "{line:?}"
            );
        }
    }

    #[test]
    fn a_command_line_the_example_cannot_run_is_a_usage_error() {
        for (line, said) in [
            (&[][..], "--rootfs DIR is required"),
            (&["--harden"], "--rootfs DIR is required"),
            (&["--rootfs"], "--rootfs requires a value"),
            (
                &["--rootfs", "/r", "--no-such-flag"],
                "unrecognized argument --no-such-flag",
            ),
            // A command is named after `--`, never as a bare word.
            (
                &["--rootfs", "/r", "/bin/bash"],
                "unrecognized argument /bin/bash",
            ),
            (&["--rootfs", "/r", "--"], "-- was given with no command"),
            (
                &["--rootfs", "/r", "--architecture"],
                "--architecture requires a value",
            ),
        ] {
            assert_eq!(refusal(line), said, "{line:?}");
        }
    }
}
