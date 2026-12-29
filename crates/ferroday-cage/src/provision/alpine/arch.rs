//! The architectures Alpine publishes, as this host meets them: the host's own
//! name among them ([`host_architecture`]), and whether a bootstrap for another
//! can run here.

use super::super::binfmt::{Architecture, Architectures};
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
    ARCHITECTURES.host()
}

/// Alpine's architectures: each name, the machine names of a host it is native
/// to, and qemu's name for it.
const ARCHITECTURES: Architectures = Architectures(&[
    Architecture::new("x86_64", &["x86_64"], "x86_64"),
    Architecture::new("x86", &["i686", "i586", "i386"], "i386"),
    Architecture::new("aarch64", &["aarch64"], "aarch64"),
    Architecture::new("armv7", &["armv7l"], "arm"),
    Architecture::new("armhf", &["armv6l"], "arm"),
    Architecture::new("ppc64le", &["ppc64le"], "ppc64le"),
    Architecture::new("s390x", &["s390x"], "s390x"),
    Architecture::new("riscv64", &["riscv64"], "riscv64"),
    Architecture::new("loongarch64", &["loongarch64"], "loongarch64"),
]);

/// Checks that a full bootstrap for `target` can execute on `host`.
///
/// A bootstrap the host runs natively needs nothing. A foreign one runs the
/// target's `busybox` and install scripts through a `qemu-user` binfmt handler,
/// which is the kernel-side question [`Architectures::preflight`] answers and
/// words for every layer. The names are this layer's own, because each
/// distribution spells its architectures differently.
pub(super) fn preflight_foreign(host: &str, target: &str) -> Result<(), AlpineError> {
    ARCHITECTURES
        .preflight(host, target)
        .map_err(AlpineError::config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_32_bit_arm_machine_and_qemu_go_by_the_archives_names() {
        // Alpine's armhf is ARMv6 where Debian's is ARMv7, and one interpreter
        // runs either.
        assert_eq!(ARCHITECTURES.of_machine("armv7l"), "armv7");
        assert_eq!(ARCHITECTURES.of_machine("armv6l"), "armhf");
        assert_eq!(ARCHITECTURES.interpreter("armhf"), Some("arm"));
        assert_eq!(ARCHITECTURES.of_machine("sparc64"), "sparc64");
        assert_eq!(ARCHITECTURES.interpreter("sparc64"), None);
    }

    #[test]
    fn an_x86_64_host_runs_x86_and_not_the_other_way() {
        assert!(preflight_foreign("x86_64", "x86").is_ok());
        assert!(!ARCHITECTURES.runs_natively("x86", "x86_64"));
        assert!(!ARCHITECTURES.runs_natively("aarch64", "armv7"));
    }
}
