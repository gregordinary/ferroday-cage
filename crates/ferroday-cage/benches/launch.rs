//! What a launch costs: how long `Cage::run` takes to run `/bin/true` in the
//! fixture root, as the default configuration has it, with parts of it left
//! out, and with [`MANY`] files hidden beneath a bind.
//!
//! ```sh
//! cargo bench -p ferroday-cage --features tarball --bench launch
//! ```
//!
//! It prints the median of each case, with the 10th and the 90th percentile.
//! The cases take turns, so that a host that slows down or speeds up partway does
//! so for all of them alike. A turn is a block of launches rather than one,
//! because a launch leaves the kernel work that the next one pays for: taken
//! turn about singly, most of the network filter's cost falls on the other
//! cases, and it reads as about a quarter of what it is. The medians are the host's as
//! much as the library's: compare two versions on one host, in one sitting.
//!
//! No release of the library is held to a figure, since a shared host is too
//! noisy for one. What fails is a default launch whose median is past
//! [`CEILING`], which noise does not reach.
//!
//! `cargo test --bench launch` runs the same against a debug build, which is
//! what CI does. Most of a launch is the kernel's work, so that is only about a
//! quarter slower.

use std::path::Path;
use std::time::{Duration, Instant};

use ferroday_cage::{Cage, CageBuilder, Network};

#[path = "../tests/common/mod.rs"]
mod common;

/// The median a default launch may not exceed: about ten times what one takes
/// on an ordinary developer machine.
const CEILING: Duration = Duration::from_millis(20);

/// How many times every case is taken in turn.
const ROUNDS: usize = 20;

/// The launches of one case measured in a row, each round.
const BLOCK: usize = 25;

/// The launches ahead of each block, which are not measured: they pay for what
/// the case before them left the kernel to do.
const SETTLE: usize = 10;

/// The files hidden in the case with many mounts, each a mount of its own that
/// the launch resolves beneath the bind. What one costs must not grow with how
/// many there are.
const MANY: usize = 100;

/// How many launches run at once, from a thread each, in the case measured last
/// and on its own.
const AT_ONCE: usize = 8;

fn main() {
    let Some(rootfs) = common::fixture_rootfs() else {
        return;
    };
    let default = cage(rootfs, |builder| builder);
    // Vsock allowed, the launch installs no network filter, and so no seccomp
    // filter at all.
    let no_filter = cage(rootfs, |builder| builder.allow_vsock(true));
    let host_network = cage(rootfs, |builder| builder.network(Network::Host));
    let shared_pids = cage(rootfs, |builder| builder.pid_namespace(false));

    let many_hides = {
        let tree = common::scratch_dir("launch-many-hides");
        let hidden: Vec<String> = (0..MANY).map(|at| format!("hidden-{at}")).collect();
        for name in &hidden {
            std::fs::write(tree.join(name), b"").expect("the file to hide is written");
        }
        cage(rootfs, |builder| {
            let names = hidden.iter().map(|name| Path::new("/work").join(name));
            names.fold(builder.bind(&tree, "/work"), CageBuilder::hide)
        })
    };

    let cases = [
        ("default", &default),
        ("no network filter", &no_filter),
        ("host network", &host_network),
        ("shared PID namespace", &shared_pids),
        ("100 hides in a bind", &many_hides),
    ];
    let mut took = cases.map(|_| Vec::with_capacity(ROUNDS * BLOCK));
    for _ in 0..ROUNDS {
        for ((_, cage), took) in cases.iter().zip(&mut took) {
            for launched in 0..SETTLE + BLOCK {
                let elapsed = timed(|| launch(cage));
                if launched >= SETTLE {
                    took.push(elapsed);
                }
            }
        }
    }
    let mut at_once: Vec<Duration> = (0..ROUNDS * BLOCK)
        .map(|_| {
            timed(|| {
                std::thread::scope(|scope| {
                    for _ in 0..AT_ONCE {
                        scope.spawn(|| launch(&default));
                    }
                });
            })
        })
        .collect();

    println!("{} launches of each, in microseconds", ROUNDS * BLOCK);
    println!("{:<22}{:>8}{:>8}{:>8}", "", "median", "10th", "90th");
    for ((name, _), took) in cases.iter().zip(&mut took) {
        report(name, took);
    }
    report(&format!("{AT_ONCE} at once, default"), &mut at_once);

    let median = percentile(&took[0], 50);
    assert!(
        median <= CEILING,
        "a default launch took {median:?} at the median, past the ceiling of {CEILING:?}"
    );
}

/// A sandbox running `/bin/true` in the fixture root, as `configure` sets it up.
fn cage(rootfs: &Path, configure: impl FnOnce(CageBuilder) -> CageBuilder) -> Cage {
    configure(Cage::builder().rootfs(rootfs).command("/bin/true"))
        .build()
        .expect("a valid sandbox configuration")
}

/// One launch, from the call to the command's outcome.
fn launch(cage: &Cage) {
    assert!(cage.run().expect("the sandbox launches").success());
}

/// How long `run` takes.
fn timed(run: impl FnOnce()) -> Duration {
    let started = Instant::now();
    run();
    started.elapsed()
}

/// Sorts `took`, which is not empty, and prints its line of the table.
fn report(name: &str, took: &mut [Duration]) {
    took.sort_unstable();
    let [median, low, high] = [50, 10, 90].map(|percent| percentile(took, percent).as_micros());
    println!("{name:<22}{median:>8}{low:>8}{high:>8}");
}

/// The value `percent` of the way through `sorted`, which is not empty.
fn percentile(sorted: &[Duration], percent: usize) -> Duration {
    sorted[(sorted.len() - 1) * percent / 100]
}
