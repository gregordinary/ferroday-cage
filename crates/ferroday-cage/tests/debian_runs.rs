//! What a Debian bootstrap, and a layer over it, do as they stand: what an
//! observer is told, what each dpkg wave is run with and finds set up around
//! it, and the tree each call leaves.
//!
//! The archive is hermetic, and its `dpkg` is a stand-in: a script over the
//! fixture root's busybox that records each wave it is run for and, run for a
//! configure wave, leaves what a configure wave's maintainer scripts leave. So
//! every step a bootstrap takes around its waves runs, in a real sandbox,
//! without a network. `tests/fixtures/debian-runs/single.txt` records the
//! single-identity calls and `ranged.txt` beside it the range-mapped ones;
//! `FERRODAY_CAGE_BLESS=1` rewrites them, and the diff is the change.
//!
//! The fixture root is built for the host and a root's layout follows its
//! architecture, so the record is x86_64's, and the binary is empty on any
//! other.
#![cfg(target_arch = "x86_64")]

mod common;

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ferroday_cage::IdentityMap;
use ferroday_cage::provision::debian::{Debian, DebianBuilder, DebianEvent, Observed, Plan};
use ferroday_cage::provision::{
    self, BuildLayer, Fetch, FetchError, FetchRequest, HttpFetch, Provisioned, Stream,
};

use common::deb_repo::{Pkg, Tar, deb, sha256_hex, write_repo};

/// The mirror every call names. The archive is served from disk under it, so a
/// root's sources name a mirror a sandbox could reach rather than a host path,
/// which a bootstrap leaves out of them.
const MIRROR: &str = "https://archive.invalid/debian";

/// The `SOURCE_DATE_EPOCH` every call is given: in 1970's first day, so the
/// accounts a configure wave creates are dated as well.
const EPOCH: i64 = 3600;

/// The stand-in `dpkg`.
///
/// It appends to `/fake-dpkg.log` the arguments it was run with, the ids it
/// runs as, what it finds at each path the bootstrap prepares around a wave,
/// and its environment. Run for a configure wave, it records every package
/// whose marker the root holds as installed, and leaves what maintainer
/// scripts leave: the run records, a machine id, and an account dated with a
/// zero.
const STAND_IN: &str = r#"#!/bin/sh
bb=/usr/bin/busybox
show() {
    if [ -L "$1" ]; then
        echo "  $1 -> $($bb readlink "$1")"
    elif [ -f "$1" ]; then
        echo "  $1: $($bb tr '\n' '|' < "$1")"
    elif [ -e "$1" ]; then
        echo "  $1: not a file"
    else
        echo "  $1: absent"
    fi
}
{
    echo "dpkg $*"
    echo "  as $($bb id -u):$($bb id -g)"
    for path in /usr/sbin/policy-rc.d /usr/bin/chown /usr/bin/chown.fcage-real \
        /usr/bin/chgrp /usr/bin/chgrp.fcage-real /usr/sbin/start-stop-daemon \
        /usr/sbin/start-stop-daemon.fcage-real /usr/bin/awk \
        /var/lib/dpkg/statoverride /var/lib/dpkg/cmethopt /etc/shadow \
        /etc/fake.conf /etc/tool.conf
    do
        show "$path"
    done
    echo "  env: $($bb env | $bb sort | $bb tr '\n' ' ')"
} >> /fake-dpkg.log
case " $* " in
*" --configure "*)
    for marker in /usr/share/fake-dpkg/*; do
        printf 'Package: %s\nStatus: install ok installed\nVersion: 1.0\n\n' "${marker##*/}"
    done > /var/lib/dpkg/status.new
    $bb mv /var/lib/dpkg/status.new /var/lib/dpkg/status
    $bb mkdir -p /var/log /var/cache/ldconfig /var/lib/dbus
    echo "configured" > /var/log/dpkg.log
    echo "cache" > /var/cache/ldconfig/aux-cache
    echo "0123456789abcdef0123456789abcdef" > /etc/machine-id
    echo "0123456789abcdef0123456789abcdef" > /var/lib/dbus/machine-id
    if $bb grep -q '^first:' /etc/shadow 2>/dev/null; then
        account=second
    else
        account=first
    fi
    echo "$account:!:0:0:99999:7:::" >> /etc/shadow
    ;;
esac
echo "dpkg: $*"
"#;

/// The stand-in's record, at the root of the tree a call installs into.
const LOG: &str = "fake-dpkg.log";

/// What the record files say of themselves.
const HEADER: &str = "\
What a Debian bootstrap and a layer over it do, written by tests/debian_runs.rs.
FERRODAY_CAGE_BLESS=1 rewrites it.

The archive is hermetic and its dpkg a stand-in that records each wave. Each
section is one call: what its observer was told, the stand-in's record of each
wave (its arguments, the ids it ran as, what it found at each path a bootstrap
prepares around its waves, and its environment), and the tree the call left.
A package's file is named by the package rather than by its digest.
";

/// Serves [`MIRROR`] from a repository on disk.
struct Served {
    /// The repository's `file://` URL.
    at: String,
}

impl Fetch for Served {
    fn fetch(
        &mut self,
        request: &FetchRequest<'_>,
        sink: &mut dyn std::io::Write,
    ) -> Result<(), FetchError> {
        let Some(rest) = request.url().strip_prefix(MIRROR) else {
            return Err(FetchError::not_found(request.url()));
        };
        let url = format!("{}{rest}", self.at);
        let mut served = FetchRequest::new(&url);
        if let Some(bytes) = request.size() {
            served = served.sized(bytes);
        }
        HttpFetch::new().fetch(&served, sink)
    }
}

/// The hermetic archive, and what every call over it is configured with.
struct Archive {
    /// The repository's `file://` URL.
    at: String,
    /// Each package's file name in a bootstrap's package directory, its digest,
    /// with the package's name.
    files: Vec<(String, String)>,
    /// The pre-configure overlay.
    overlay: PathBuf,
}

impl Archive {
    /// Writes the archive and the overlay into `dir`, the stand-in's busybox
    /// and loader taken from the fixture root.
    fn write(dir: &Path, fixture: &Path) -> Archive {
        let packages = packages(fixture);
        let at = write_repo(&dir.join("repo"), "trixie", "amd64", &packages);
        let files = packages
            .iter()
            .map(|package| {
                (
                    format!("{}.deb", sha256_hex(&package.deb)),
                    format!("{}.deb", package.name),
                )
            })
            .collect();
        let overlay = dir.join("overlay");
        std::fs::create_dir_all(overlay.join("etc")).unwrap();
        std::fs::write(overlay.join("etc/fake.conf"), b"from the overlay\n").unwrap();
        std::fs::write(overlay.join("etc/tool.conf"), b"from the overlay\n").unwrap();
        // Into a directory its package states another owner for.
        std::fs::create_dir_all(overlay.join("var/cache/man")).unwrap();
        std::fs::write(overlay.join("var/cache/man/index"), b"from the overlay\n").unwrap();
        Archive { at, files, overlay }
    }

    /// A builder for this archive with what every call shares.
    fn builder(&self, map: &IdentityMap) -> DebianBuilder {
        Debian::builder("trixie")
            .architecture("amd64")
            .mirror(MIRROR)
            .trust_unsigned(true)
            .fetcher(Served {
                at: self.at.clone(),
            })
            .identity_map(map.clone())
            .source_date_epoch(EPOCH)
            .pre_configure_overlay(&self.overlay)
    }

    /// `text` with each package's file named by the package.
    fn named(&self, text: &str) -> String {
        self.files
            .iter()
            .fold(text.to_string(), |text, (file, name)| {
                text.replace(file, name)
            })
    }
}

/// The archive's packages: the base system a whole root is seeded with,
/// `apt`, which its seed names too, and the two packages a layer asks for.
///
/// Every package carries a marker under `/usr/share/fake-dpkg`, which is how
/// the stand-in knows what the root holds.
fn packages(fixture: &Path) -> Vec<Pkg> {
    let busybox = std::fs::read(fixture.join("bin/busybox")).expect("the fixture has busybox");
    let loader =
        std::fs::read(fixture.join("lib/ld-musl-x86_64.so.1")).expect("the fixture has its loader");
    let marked = |name: &str, tar: &mut Tar| {
        deb(&tar
            .file(&format!("./usr/share/fake-dpkg/{name}"), 0o644, b"")
            .finish())
    };
    vec![
        Pkg::required(
            "busybox",
            marked(
                "busybox",
                Tar::new()
                    .file("./usr/bin/busybox", 0o755, &busybox)
                    .symlink("./usr/bin/sh", "busybox")
                    .file("./usr/lib/ld-musl-x86_64.so.1", 0o755, &loader)
                    .symlink("./usr/lib/libc.musl-x86_64.so.1", "ld-musl-x86_64.so.1"),
            ),
            "",
        ),
        Pkg::required(
            "dpkg",
            marked(
                "dpkg",
                Tar::new().file("./usr/bin/dpkg", 0o755, STAND_IN.as_bytes()),
            ),
            "busybox",
        ),
        Pkg::required(
            "base-passwd",
            marked(
                "base-passwd",
                Tar::new().file("./etc/passwd", 0o644, b"root:x:0:0:root:/root:/bin/sh\n"),
            ),
            "",
        ),
        Pkg::required(
            "base-files",
            marked(
                "base-files",
                Tar::new()
                    .file("./etc/fake.conf", 0o644, b"as shipped\n")
                    .dir_owned("./var/local/", 0o2775, 0, 50)
                    .dir_owned("./var/cache/man/", 0o755, 6, 12)
                    .file_owned("./usr/bin/helper", 0o2755, 0, 42, b"helper\n"),
            ),
            "",
        ),
        Pkg::required("libc6", marked("libc6", &mut Tar::new()), ""),
        Pkg::required("perl-base", marked("perl-base", &mut Tar::new()), ""),
        Pkg::required(
            "mawk",
            marked(
                "mawk",
                Tar::new().file("./usr/bin/mawk", 0o755, b"#!/bin/sh\n# mawk\n"),
            ),
            "",
        ),
        Pkg::required(
            "coreutils",
            marked(
                "coreutils",
                Tar::new()
                    .file("./usr/bin/chown", 0o755, b"#!/bin/sh\n# the real chown\n")
                    .file("./usr/bin/chgrp", 0o755, b"#!/bin/sh\n# the real chgrp\n"),
            ),
            "",
        ),
        Pkg::ordinary("apt", marked("apt", &mut Tar::new())),
        Pkg::ordinary(
            "tool",
            marked(
                "tool",
                Tar::new()
                    .file("./usr/bin/tool", 0o755, b"#!/bin/sh\n# tool\n")
                    // A directory the base holds keeps the base's owner.
                    .dir_owned("./var/local/", 0o2775, 5, 9)
                    .dir_owned("./var/spool/tool/", 0o2770, 0, 7)
                    .file_owned("./usr/lib/tool/state", 0o640, 0, 43, b"state\n"),
            ),
        )
        .depending_on("daemon"),
        Pkg::ordinary(
            "daemon",
            marked(
                "daemon",
                Tar::new()
                    .file(
                        "./usr/sbin/start-stop-daemon",
                        0o755,
                        b"#!/bin/sh\n# the real start-stop-daemon\n",
                    )
                    .file(
                        "./usr/sbin/policy-rc.d",
                        0o755,
                        b"#!/bin/sh\n# the real policy\n",
                    ),
            ),
        ),
    ]
}

/// What an observer is told, a line an event, with each wave's output on a
/// line of its own per line it wrote.
#[derive(Default)]
struct Told {
    /// The lines so far.
    lines: Vec<String>,
    /// Output not yet put into lines, and the stream it came from: a stream's
    /// bytes arrive in chunks of no particular size.
    output: Option<(Stream, Vec<u8>)>,
}

impl Told {
    /// Takes in one event.
    fn hear(&mut self, event: DebianEvent<'_>) {
        let line = match event {
            DebianEvent::CommandOutput { stream, bytes, .. } => {
                match &mut self.output {
                    Some((held, output)) if *held == stream => output.extend_from_slice(bytes),
                    _ => {
                        self.flush();
                        self.output = Some((stream, bytes.to_vec()));
                    }
                }
                return;
            }
            DebianEvent::Fetching { url, .. } => format!("fetching {url}"),
            DebianEvent::Index {
                packages, skipped, ..
            } => format!("an index of {packages} packages, {skipped} skipped"),
            DebianEvent::Resolving => "resolving".to_string(),
            DebianEvent::Resolved { plan, .. } => format!("resolved {}", planned(plan)),
            DebianEvent::Downloading {
                package,
                index,
                total,
                ..
            } => format!("downloading {index} of {total}: {package}"),
            DebianEvent::Extracting { package, .. } => format!("extracting {package}"),
            other => format!("{other:?}"),
        };
        self.flush();
        self.lines.push(line);
    }

    /// Puts the output held into lines.
    fn flush(&mut self) {
        if let Some((stream, output)) = self.output.take() {
            for line in String::from_utf8_lossy(&output).lines() {
                self.lines.push(format!("{stream:?}: {line}"));
            }
        }
    }

    /// Everything told, a line each.
    fn render(mut self) -> String {
        self.flush();
        self.lines.iter().map(|line| format!("{line}\n")).collect()
    }
}

/// A plan as one line: its coordinate, its archives' mirrors, and each package
/// with its version.
fn planned(plan: &Plan) -> String {
    let mirrors: Vec<&str> = plan
        .archives
        .iter()
        .map(|archive| archive.mirror.as_str())
        .collect();
    let packages: Vec<String> = plan
        .packages
        .iter()
        .map(|package| format!("{} {}", package.name, package.version))
        .collect();
    format!(
        "{}/{} from {}: {}",
        plan.suite,
        plan.architecture,
        mirrors.join(", "),
        packages.join(", "),
    )
}

/// Runs `call` with an observer attached, returning what the observer was told
/// and what the call returned.
fn observed<T>(debian: &mut Debian, call: impl FnOnce(&mut Observed<'_>) -> T) -> (String, T) {
    let mut told = Told::default();
    let returned = {
        let mut sink = |event: DebianEvent<'_>| told.hear(event);
        call(&mut debian.observe(&mut sink))
    };
    (told.render(), returned)
}

/// Each entry under `root`, a line each, in path order: a directory's mode, a
/// link's target, and a file's mode and what it holds.
///
/// Text of one line is quoted where it stands and longer text follows it, a
/// line each; anything else is binary. The stand-in's record is left out, as
/// it is read on its own, and so is the stand-in itself. An entry not owned by
/// the caller says whose it is.
fn tree(root: &Path) -> String {
    let mut out = String::new();
    entry(root, root, &mut out);
    out
}

/// One entry of [`tree`], and every entry beneath it.
fn entry(root: &Path, path: &Path, out: &mut String) {
    let shown = format!("/{}", path.strip_prefix(root).unwrap().display());
    let meta = std::fs::symlink_metadata(path).unwrap();
    let kind = meta.file_type();
    let mode = meta.permissions().mode() & 0o7777;
    let mut body = String::new();
    let mut line = if kind.is_symlink() {
        format!("{shown} -> {}", std::fs::read_link(path).unwrap().display())
    } else if kind.is_dir() {
        format!("{shown} directory {mode:o}")
    } else if kind.is_file() && shown == "/usr/bin/dpkg" {
        format!("{shown} {mode:o} the stand-in")
    } else if kind.is_file() {
        let bytes = std::fs::read(path).unwrap();
        let held = match std::str::from_utf8(&bytes) {
            Err(_) => "binary".to_string(),
            Ok(text) if text.lines().count() <= 1 => format!("{text:?}"),
            Ok(text) => {
                for line in text.lines() {
                    body.push_str(&format!("    | {line}\n"));
                }
                "text".to_string()
            }
        };
        format!("{shown} {mode:o} {held}")
    } else if kind.is_char_device() && meta.rdev() == 0 {
        format!("{shown} whiteout")
    } else {
        format!("{shown} {kind:?}")
    };
    let caller = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    if (meta.uid(), meta.gid()) != caller {
        let whose = |id: u32, callers: u32| if id == callers { "caller" } else { "mapped" };
        line.push_str(&format!(
            " owned {}:{}",
            whose(meta.uid(), caller.0),
            whose(meta.gid(), caller.1),
        ));
    }
    if kind.is_dir() && common::xattr::get(path, "user.overlay.opaque").is_some() {
        line.push_str(" opaque");
    }
    out.push_str(&line);
    out.push('\n');
    out.push_str(&body);
    if kind.is_dir() {
        let mut names: Vec<_> = std::fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        names.sort();
        for name in names {
            if path == root && name == LOG {
                continue;
            }
            entry(root, &path.join(name), out);
        }
    }
}

/// The stand-in's record in `root`, after the record `beneath` it holds where
/// a layer's waves add to its base's. A tree no wave ran in holds none.
fn waves(root: &Path, beneath: &str) -> String {
    let Ok(record) = std::fs::read_to_string(root.join(LOG)) else {
        return String::new();
    };
    record
        .strip_prefix(beneath)
        .expect("a layer's record follows its base's")
        .to_string()
}

/// Appends one call's section to `record`.
fn section(record: &mut String, title: &str, parts: &[(&str, &str)]) {
    record.push_str(&format!("\n== {title}\n"));
    for (name, text) in parts {
        if text.is_empty() {
            record.push_str(&format!("-- {name}: nothing\n"));
        } else {
            record.push_str(&format!("-- {name}\n{text}"));
        }
    }
}

/// What a call left that another call left too, said once.
fn again<'t>(text: &'t str, earlier: &str, said: &'t str) -> &'t str {
    if text == earlier { said } else { text }
}

/// The calls of one identity map, rendered into its record.
///
/// A whole root, from a resolution, extract-only and from a plan; then layers
/// over the first of them, from a resolution, from a plan, and of an increment
/// its base already carries; and the read halves of both.
///
/// The umask is fixed first: a directory a package's entries imply, and a file
/// a script writes, take their modes from it.
fn calls(dir: &Path, fixture: &Path, map: &IdentityMap) -> String {
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let archive = Archive::write(dir, fixture);
    let mut record = String::from(HEADER);

    let (told, plan) = observed(&mut archive.builder(map).build().unwrap(), |observed| {
        observed.resolve()
    });
    let plan = plan.expect("the archive resolves");
    section(&mut record, "resolve", &[("told", &told)]);

    let (told, _) = observed(
        &mut archive.builder(map).plan(plan.clone()).build().unwrap(),
        |observed| observed.resolve().expect("a plan is its own resolution"),
    );
    section(
        &mut record,
        "resolve, with the plan resolve answered",
        &[("told", &told)],
    );

    let rootfs = dir.join("rootfs");
    let (told, provisioned) = observed(&mut archive.builder(map).build().unwrap(), |observed| {
        provision::ensure(&rootfs, observed)
    });
    assert_eq!(
        provisioned.expect("the whole root is bootstrapped"),
        Provisioned::Created,
    );
    let whole = (told, waves(&rootfs, ""), tree(&rootfs));
    section(
        &mut record,
        "provision::ensure",
        &[
            ("told", &whole.0),
            ("waves", &whole.1),
            ("tree", &whole.2),
            ("beside it", &format!("{:?}\n", common::entries(dir))),
        ],
    );

    let extracted = dir.join("extracted");
    let (told, provisioned) = observed(
        &mut archive.builder(map).extract_only(true).build().unwrap(),
        |observed| provision::ensure(&extracted, observed),
    );
    provisioned.expect("the extract-only root is bootstrapped");
    let tree_of_extracted = tree(&extracted);
    section(
        &mut record,
        "provision::ensure, extract-only",
        &[
            ("told", &told),
            ("waves", &waves(&extracted, "")),
            ("tree", &tree_of_extracted),
        ],
    );
    provision::remove(&extracted).unwrap();

    let planned_root = dir.join("planned");
    let (told, provisioned) = observed(
        &mut archive.builder(map).plan(plan.clone()).build().unwrap(),
        |observed| provision::ensure(&planned_root, observed),
    );
    provisioned.expect("the plan is bootstrapped");
    let (planned_waves, planned_tree) = (waves(&planned_root, ""), tree(&planned_root));
    section(
        &mut record,
        "provision::ensure, with the plan resolve answered",
        &[
            ("told", &told),
            (
                "waves",
                again(
                    &planned_waves,
                    &whole.1,
                    "the same as provision::ensure's\n",
                ),
            ),
            (
                "tree",
                again(&planned_tree, &whole.2, "the same as provision::ensure's\n"),
            ),
        ],
    );
    provision::remove(&planned_root).unwrap();

    let base_record = std::fs::read_to_string(rootfs.join(LOG)).unwrap();
    let layered = || archive.builder(map);

    let (told, layer_plan) = observed(
        &mut layered().include(["tool"]).build().unwrap(),
        |observed| observed.resolve_layer(&rootfs),
    );
    let layer_plan = layer_plan.expect("the layer resolves");
    section(&mut record, "resolve_layer", &[("told", &told)]);

    let (told, _) = observed(
        &mut layered().plan(layer_plan.clone()).build().unwrap(),
        |observed| {
            observed
                .resolve_layer(&rootfs)
                .expect("a plan is its own resolution")
        },
    );
    section(
        &mut record,
        "resolve_layer, with the plan resolve_layer answered",
        &[("told", &told)],
    );

    let staged = |debian: &mut Debian, upper: &Path| {
        let (told, layer) = observed(debian, |observed| observed.stage_layer(&rootfs, upper));
        let layer: BuildLayer = layer.expect("the layer is staged");
        assert_eq!(layer.path(), upper);
        let left = (
            told,
            waves(upper, &base_record),
            tree(upper),
            format!("{:?}\n", common::entries(dir)),
        );
        drop(layer);
        assert!(!upper.exists(), "a dropped layer takes its upper with it");
        left
    };

    let increment = staged(
        &mut layered().include(["tool"]).build().unwrap(),
        &dir.join("upper"),
    );
    section(
        &mut record,
        "stage_layer",
        &[
            ("told", &increment.0),
            ("waves", &increment.1),
            ("upper", &increment.2),
            ("beside it", &increment.3),
        ],
    );

    let from_plan = staged(
        &mut layered().plan(layer_plan).build().unwrap(),
        &dir.join("upper"),
    );
    section(
        &mut record,
        "stage_layer, with the plan resolve_layer answered",
        &[
            ("told", &from_plan.0),
            (
                "waves",
                again(&from_plan.1, &increment.1, "the same as stage_layer's\n"),
            ),
            (
                "upper",
                again(&from_plan.2, &increment.2, "the same as stage_layer's\n"),
            ),
        ],
    );

    let carried = staged(
        &mut layered().include(["coreutils"]).build().unwrap(),
        &dir.join("upper"),
    );
    section(
        &mut record,
        "stage_layer, of a package the base already carries",
        &[
            ("told", &carried.0),
            ("waves", &carried.1),
            ("upper", &carried.2),
        ],
    );

    assert_eq!(
        tree(&rootfs),
        whole.2,
        "staging a layer leaves its base as it was",
    );
    archive.named(&record)
}

/// Holds `record` to the file `name` in `tests/fixtures/debian-runs`.
fn as_recorded(record: &str, name: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/debian-runs")
        .join(name);
    ferroday_cage_testkit::record::as_recorded(&path, record);
}

#[test]
fn a_bootstrap_and_layers_over_it_run_as_recorded() {
    let Some(fixture) = common::fixture_rootfs() else {
        return;
    };
    let dir = common::scratch_dir("debian-runs");
    if !common::require::overlay(&dir) {
        return;
    }
    let record = calls(&dir, fixture, &IdentityMap::Single);
    as_recorded(&record, "single.txt");
}

#[cfg(feature = "subid")]
#[test]
fn a_range_mapped_bootstrap_and_layers_over_it_run_as_recorded() {
    let Some(fixture) = common::fixture_rootfs() else {
        return;
    };
    if !common::require::range_map() {
        return;
    }
    let dir = common::ranged_scratch("debian-runs-ranged");
    if !common::require::overlay(&dir) {
        return;
    }
    let record = calls(&dir, fixture, &IdentityMap::Subordinate);
    as_recorded(&record, "ranged.txt");
}
