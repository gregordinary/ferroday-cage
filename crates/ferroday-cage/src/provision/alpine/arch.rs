//! The architectures Alpine publishes, as this host meets them: the host's own
//! name among them ([`host_architecture`]), and whether a bootstrap for another
//! can run here.

use super::super::binfmt;
use super::error::AlpineError;

/// The Alpine architecture name for the host.
///
/// This is what [`AlpineBuilder::architecture`] defaults to when a caller names
/// none, and it is exposed so a caller composing its own defaults — a cache key,
/// an artifact record — reaches the same answer the bootstrap will.
///
/// The name comes from `uname` rather than from `std::env::consts::ARCH`, as the
/// Debian layer's does and for the same reason: `ARCH` reports the architecture
/// the *calling binary* was compiled for, and reports `arm` for both the ARMv6
/// and ARMv7 userlands that Alpine publishes as `armhf` and `armv7`.
///
/// Returns the raw machine name when it is not one this table knows, so a caller
/// on an unusual host can still proceed by naming the architecture explicitly.
///
/// # Example
///
/// ```no_run
/// use ferroday_cage::provision::alpine::{Alpine, host_architecture};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let architecture = host_architecture();
/// let alpine = Alpine::builder("v3.23").architecture(&architecture).build()?;
/// # let _ = alpine;
/// # Ok(())
/// # }
/// ```
///
/// [`AlpineBuilder::architecture`]: crate::provision::alpine::AlpineBuilder::architecture
pub fn host_architecture() -> String {
    let uname = rustix::system::uname();
    let machine = uname.machine().to_string_lossy();
    match machine.as_ref() {
        "armv7l" => "armv7",
        "armv6l" => "armhf",
        "i686" | "i586" | "i386" => "x86",
        other => other,
    }
    .to_string()
}

/// Checks that a full bootstrap for `target` can execute on `host`.
///
/// A bootstrap the host runs natively needs nothing. A foreign one runs the
/// target's `busybox` and install scripts through a `qemu-user` binfmt handler,
/// which is the kernel-side question [`binfmt::preflight`] answers and words for
/// every layer. The names here are Alpine's, and the mapping onto qemu's is this
/// layer's own because each distribution spells its architectures differently.
pub(super) fn preflight_foreign(host: &str, target: &str) -> Result<(), AlpineError> {
    // Identical architectures always run. Beyond that, an x86_64 host runs x86
    // binaries through the near-universal IA-32 compatibility mode, and the
    // relation is directional. Other nominally-compatible pairs — aarch64
    // running armv7 — depend on optional kernel support that is absent on many
    // hosts, so they are treated as foreign.
    if host == target || (host == "x86_64" && target == "x86") {
        return Ok(());
    }
    binfmt::preflight(host, target, qemu_interpreter(target))
        .map_err(|refusal| refusal.into_error(AlpineError::config, AlpineError::io))
}

/// The `qemu-user` interpreter that runs `architecture`'s binaries, by the name
/// its binfmt handler is registered under, or `None` where qemu has none.
fn qemu_interpreter(architecture: &str) -> Option<&'static str> {
    Some(match architecture {
        "x86_64" => "x86_64",
        "x86" => "i386",
        "aarch64" => "aarch64",
        "armv7" | "armhf" => "arm",
        "ppc64le" => "ppc64le",
        "s390x" => "s390x",
        "riscv64" => "riscv64",
        "loongarch64" => "loongarch64",
        _ => return None,
    })
}
