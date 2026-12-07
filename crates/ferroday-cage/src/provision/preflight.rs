//! What a provisioning run asks before it downloads anything: whether the
//! sandboxes a bootstrap runs its commands in can launch on this host, whether
//! an overlay can be established over a layered build's upper, and whether the
//! entry point called is one this provisioner is used through.

#[cfg(any(feature = "debian", feature = "alpine"))]
use std::path::Path;
#[cfg(any(feature = "debian", feature = "alpine"))]
use std::sync::Arc;

#[cfg(any(feature = "debian", feature = "alpine"))]
use crate::{IdMapper, IdentityMap};

/// Whether the cages a bootstrap's waves run in can launch on this host, as far
/// as the network filter they carry decides it: the preflight a layer takes
/// before it downloads anything, beside
/// [`idmap::establishable`](crate::idmap::establishable).
///
/// [`Rooting::script_cage`] leaves a wave's cage the default network, a namespace of
/// its own, so every wave installs the network filter. A host where
/// [`host::seccomp_available`](crate::host::seccomp_available) answers `false`
/// fails each one at its launch, and asked before the download the refusal
/// costs nothing and names its remedy.
///
/// [`Rooting::script_cage`]: crate::provision::layer::Rooting::script_cage
#[cfg(any(feature = "debian", feature = "alpine"))]
pub(crate) fn network_filter_preflight() -> Result<(), String> {
    if crate::host::seccomp_available() {
        return Ok(());
    }
    Err(
        "a bootstrap runs the target's binaries in sandboxes that carry a seccomp network \
         filter, and this host cannot install one: its kernel lacks CONFIG_SECCOMP_FILTER, or a \
         seccomp policy this process runs under refuses the seccomp syscall; use extract_only \
         to lay out the root filesystem without running its binaries"
            .to_string(),
    )
}

/// Whether the sandboxes a bootstrap runs the target's binaries in can launch on
/// this host, asked before it downloads anything: the network filter they carry
/// ([`network_filter_preflight`]) and the identity map they run under
/// ([`idmap::establishable`](crate::idmap::establishable)).
///
/// Each is a configuration problem, cheaper to report now than once a closure
/// has been fetched, and the identity posture is never quietly downgraded to
/// the single-identity form. Whether the host can execute the target's
/// architecture at all is asked beside this, by each layer under its own
/// architecture names.
///
/// # Errors
///
/// Returns the reason the first check refuses, for the layer to wrap in its own
/// configuration failure.
#[cfg(any(feature = "debian", feature = "alpine"))]
pub(crate) fn sandbox_preflight(
    identity_map: &IdentityMap,
    id_mapper: Option<&Arc<dyn IdMapper>>,
) -> Result<(), String> {
    network_filter_preflight()?;
    crate::idmap::establishable(identity_map, id_mapper)
        .map_err(|refusal| crate::ErrorChain::new(&refusal).to_string())
}

/// Whether an overlay-rooted build layer can be established over `upper`,
/// asked before a layered build downloads anything: the check the cage would
/// make when its build roots one, hoisted ahead of the work.
///
/// The probe runs on the upper's parent, its own filesystem, so its scratch
/// files land beside the upper.
///
/// # Errors
///
/// Returns what the host lacks, for the layer to wrap in its own configuration
/// failure.
#[cfg(any(feature = "debian", feature = "alpine"))]
pub(crate) fn overlay_preflight(upper: &Path) -> Result<(), String> {
    match crate::host::overlay_blocker(crate::path::parent_of(upper)) {
        None => Ok(()),
        Some(blocker) => Err(format!(
            "an overlay-rooted build layer cannot be established: {blocker}"
        )),
    }
}
