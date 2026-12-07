//! A range request resolved to the delegate that applies it and the extents it
//! resolved ([`resolve_delegate`]): the configured delegate, whose refusal is
//! final, or the bundled chain, [`DirectMapper`] and then the subordinate one.

use super::checks::{validate_request, validate_resolved};
use super::direct::DirectMapper;
#[cfg(feature = "subid")]
use super::subid::SubidMapper;
use super::{IdMapError, IdMapper, IdentityMap, ResolvedMap};
use crate::error::ConfigError;
use crate::failure::ErrorChain;

/// Resolves a range request to the delegate that applies it and the extents
/// it resolved: the configured delegate, whose refusal is final, and the
/// bundled chain where none is configured.
///
/// The step every range map passes through: a build, a provisioner's
/// preflight, an export, a copy in, and a map-assisted removal alike. The
/// request is validated before any delegate sees it and the delegate's answer
/// after, so a malformed map is a typed refusal naming its defect rather than
/// an `EINVAL` from the kernel at the write.
pub(crate) fn resolve_delegate(
    request: &IdentityMap,
    configured: Option<&std::sync::Arc<dyn IdMapper>>,
) -> Result<(std::sync::Arc<dyn IdMapper>, ResolvedMap), ConfigError> {
    match configured {
        Some(mapper) => {
            let map = resolve_range(request, mapper.as_ref())?;
            Ok((std::sync::Arc::clone(mapper), map))
        }
        None => resolve_range_bundled(request),
    }
}

/// Resolves a range request through the caller's own delegate, whose refusal
/// is final.
///
/// One of the two halves of [`resolve_delegate`], with
/// [`resolve_range_bundled`].
fn resolve_range(request: &IdentityMap, mapper: &dyn IdMapper) -> Result<ResolvedMap, ConfigError> {
    // The delegate's refusal is carried whole, as the error's source, as well as
    // rendered with its causes into the reason.
    checked(request, || {
        mapper
            .resolve(request)
            .map(|map| ((), map))
            .map_err(|err| (ErrorChain::new(&err).to_string(), Some(err)))
    })
    .map(|((), map)| map)
}

/// Resolves a range request through the bundled delegates, returning the one
/// that accepted it with the map it resolved.
///
/// The other half of [`resolve_delegate`], for a caller that configured no
/// delegate of its own.
fn resolve_range_bundled(
    request: &IdentityMap,
) -> Result<(std::sync::Arc<dyn IdMapper>, ResolvedMap), ConfigError> {
    // The chain's reason collects a refusal from each delegate, so there is no
    // one error to carry as the source.
    checked(request, || {
        resolve_default_chain(request).map_err(|reason| (reason, None))
    })
}

/// The validation both entry points share: the request before `resolve` runs,
/// and the map it resolved after.
///
/// A refusal is the reason text and, where one delegate's error is the whole
/// story, that error.
fn checked<T>(
    request: &IdentityMap,
    resolve: impl FnOnce() -> Result<(T, ResolvedMap), (String, Option<IdMapError>)>,
) -> Result<(T, ResolvedMap), ConfigError> {
    validate_request(request)?;
    let (delegate, map) = resolve()
        .map_err(|(reason, source)| ConfigError::IdentityMapUnavailable { reason, source })?;
    validate_resolved(&map)?;
    Ok((delegate, map))
}

/// Resolves a range request through the bundled delegate chain:
/// [`DirectMapper`] first, then the subordinate delegate when the `subid`
/// feature is enabled. On failure the reason collects one refusal from each,
/// so the error names what to fix.
///
/// The subordinate delegate's refusal is the host probe's diagnosis already:
/// it refuses a host the helpers cannot work on with the condition
/// [`host::range_map_blocker`](crate::host::range_map_blocker) names, and an
/// unusable allocation in the probe's words. Without the feature the chain says
/// that delegate is absent, which is the probe's one other diagnosis.
///
/// Reached only through [`resolve_range_bundled`], which validates around it.
fn resolve_default_chain(
    request: &IdentityMap,
) -> Result<(std::sync::Arc<dyn IdMapper>, ResolvedMap), String> {
    let mut reasons: Vec<String> = Vec::new();

    let direct: std::sync::Arc<dyn IdMapper> = std::sync::Arc::new(DirectMapper::new());
    match direct.resolve(request) {
        Ok(map) => return Ok((direct, map)),
        Err(err) => reasons.push(format!("direct: {}", ErrorChain::new(&err))),
    }

    #[cfg(feature = "subid")]
    {
        let subid: std::sync::Arc<dyn IdMapper> = std::sync::Arc::new(SubidMapper::new());
        match subid.resolve(request) {
            Ok(map) => return Ok((subid, map)),
            Err(err) => reasons.push(format!("subid: {}", ErrorChain::new(&err))),
        }
    }
    #[cfg(not(feature = "subid"))]
    reasons.push(
        "subid: the library was built without the `subid` feature, whose delegate runs the \
         shadow suite's helpers and reports a subordinate allocation"
            .to_string(),
    );

    Err(reasons.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idmap::fixture::{range, ranges_map};

    /// A delegate that resolves whatever it is given, verbatim, or a map of its
    /// own choosing.
    #[derive(Debug)]
    struct Verbatim(Option<ResolvedMap>);

    impl IdMapper for Verbatim {
        fn resolve(&self, request: &IdentityMap) -> Result<ResolvedMap, IdMapError> {
            match (&self.0, request) {
                (Some(map), _) => Ok(map.clone()),
                (None, IdentityMap::Ranges { uid, gid }) => {
                    Ok(ResolvedMap::new(uid.clone(), gid.clone()))
                }
                (None, _) => Err(IdMapError::unsatisfiable("ranges only")),
            }
        }

        fn apply(&self, _pid: u32, _map: &ResolvedMap) -> Result<(), IdMapError> {
            Ok(())
        }
    }

    #[test]
    fn a_range_request_is_validated_whichever_delegate_resolves_it() {
        // A delegate that would answer anything does not let a malformed request
        // through: the request is held to the kernel's rules before it is
        // asked, even by a delegate whose answer would be a valid map.
        let valid = ResolvedMap::new(vec![range(0, 1000, 1)], vec![range(0, 1000, 1)]);
        let empty_uid = ranges_map(vec![], vec![range(0, 1000, 1)]);
        let err = resolve_range(&empty_uid, &Verbatim(Some(valid))).unwrap_err();
        assert!(
            matches!(&err, ConfigError::IdentityMapInvalid { reason } if reason.contains("uid range list is empty")),
            "{err}",
        );

        // Nor does a delegate's own malformed answer reach the kernel.
        let no_root = ResolvedMap::new(vec![range(1, 1000, 1)], vec![range(0, 1000, 1)]);
        let request = ranges_map(vec![range(0, 1000, 1)], vec![range(0, 1000, 1)]);
        let err = resolve_range(&request, &Verbatim(Some(no_root))).unwrap_err();
        assert!(
            matches!(&err, ConfigError::IdentityMapInvalid { reason } if reason.contains("delegate resolved an invalid map")),
            "{err}",
        );

        // A refusal is the delegate's, reported as unavailability.
        let err = resolve_range(&IdentityMap::Subordinate, &Verbatim(None)).unwrap_err();
        assert!(
            matches!(&err, ConfigError::IdentityMapUnavailable { reason, .. } if reason == "ranges only"),
            "{err}",
        );

        // And a well-formed request through a willing delegate resolves.
        assert_eq!(
            resolve_range(&request, &Verbatim(None)).unwrap().uid(),
            [range(0, 1000, 1)],
        );
    }
}
