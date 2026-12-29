//! The identity map a provisioning child works inside.
//!
//! Four operations fork a child into a user namespace to touch a tree at the
//! ownership that tree intends: the export, the copy in, the map-assisted
//! removal, and a layered build giving the directories it carried up from its
//! base the base's owners. Each has to answer the same question before the
//! fork — who establishes the map, and over what extents — and the answer is
//! policy rather than mechanism: the single-identity map is written by the
//! child itself under the kernel's one-id exception, and any range map is
//! applied from outside by a delegate, which is the caller's when one was
//! supplied and the bundled chain's otherwise.
//!
//! The answer is composed here so the four agree on it. What differs between
//! them is only the error each reports, so the failure leaves as the reason
//! text and each caller wraps it in its own variant.
//!
//! What an id on one side of such a map is on the other is asked here too
//! ([`Translation`]).

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use super::Delegate;
use super::error::ProvisionError;
use crate::IdentityMap;
use crate::error::ConfigError;
use crate::failure::ErrorChain;
use crate::idmap::{IdMapError, IdMapper, IdRange, ResolvedMap};
use crate::mechanism::ChildMap;

/// The identity map a tree is owned through, and the delegate that establishes
/// it where the caller supplied one: what a step needs to re-enter that map.
///
/// The pair every builder that writes ownership takes, held by the internal
/// steps that do the same for it. The default is the single-identity map, as
/// it is for each of those builders: a tree built with every default was built
/// under it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Ownership {
    /// The map.
    map: IdentityMap,
    /// The caller's delegate for a range map, where one was supplied.
    mapper: Option<Arc<dyn IdMapper>>,
}

impl Ownership {
    /// The ownership of a tree built under `map`, through `mapper` where the
    /// caller supplied one.
    pub(crate) fn new(map: &IdentityMap, mapper: Option<&Arc<dyn IdMapper>>) -> Ownership {
        Ownership {
            map: map.clone(),
            mapper: mapper.cloned(),
        }
    }

    /// Replaces the map, for a builder's own setter.
    pub(crate) fn set_map(&mut self, map: IdentityMap) {
        self.map = map;
    }

    /// Replaces the delegate, for a builder's own setter.
    pub(crate) fn set_mapper(&mut self, mapper: impl IdMapper + 'static) {
        self.mapper = Some(Arc::new(mapper));
    }

    /// Whether the map is the single-identity one, under which no id but root
    /// exists and nothing is given another owner.
    pub(crate) fn is_single(&self) -> bool {
        matches!(self.map, IdentityMap::Single)
    }

    /// The map.
    pub(super) fn map(&self) -> &IdentityMap {
        &self.map
    }

    /// The caller's delegate, where one was supplied.
    pub(super) fn mapper(&self) -> Option<&Arc<dyn IdMapper>> {
        self.mapper.as_ref()
    }

    /// Has the sandbox `cage` builds run under this map, through this delegate.
    pub(super) fn entered_by(&self, cage: crate::CageBuilder) -> crate::CageBuilder {
        let cage = cage.identity_map(self.map.clone());
        match &self.mapper {
            Some(mapper) => cage.id_mapper(Arc::clone(mapper)),
            None => cage,
        }
    }

    /// Adds the two to a rendering of what holds this, as the fields its
    /// builder's setters name: the map, and the delegate by its presence rather
    /// than its contents, since it is a caller's trait object.
    pub(super) fn render<'r, 'a, 'b>(
        &self,
        out: &'r mut fmt::DebugStruct<'a, 'b>,
    ) -> &'r mut fmt::DebugStruct<'a, 'b> {
        let Ownership { map, mapper } = self;
        out.field("identity_map", map).field(
            "id_mapper",
            &mapper.as_ref().map(|_| Delegate("dyn IdMapper")),
        )
    }

    /// This ownership with its range map resolved, or why the map cannot be
    /// established: the preflight a provisioner takes before it downloads
    /// anything, so an unavailable range map is a configuration refusal rather
    /// than a failure partway through a run. The single-identity map needs no
    /// delegate and always can be.
    ///
    /// Through the bundled chain the map is resolved here for the whole run.
    /// The ownership answered carries it, so every sandbox built under it and
    /// every child forked under it is given the map this read, and the host's
    /// allocation is asked for once rather than once a script. An allocation
    /// edited meanwhile is not seen: the helpers hold each map to the
    /// allocation as they write it, and refuse one it no longer covers.
    ///
    /// A delegate of the caller's own is asked here and again at each
    /// sandbox's build, which is when [`IdMapper::resolve`] says it is asked.
    pub(crate) fn settle(&self) -> Result<Ownership, ConfigError> {
        if self.map == IdentityMap::Single {
            return Ok(self.clone());
        }
        let (mapper, map) = crate::idmap::resolve_delegate(&self.map, self.mapper.as_ref())?;
        Ok(match &self.mapper {
            Some(_) => self.clone(),
            None => Ownership {
                map: self.map.clone(),
                mapper: Some(Arc::new(Settled {
                    mapper,
                    request: self.map.clone(),
                    map,
                })),
            },
        })
    }

    /// The child's map for this ownership; see [`compose_child_map`].
    pub(super) fn child_map(&self) -> Result<ChildMapSource, String> {
        compose_child_map(&self.map, self.mapper.as_ref())
    }
}

/// A delegate that answers one request with the map another resolved for it,
/// which [`Ownership::settle`] gives a run.
#[derive(Debug)]
struct Settled {
    /// The delegate that resolved the map, and applies it.
    mapper: Arc<dyn IdMapper>,
    /// The request it resolved the map for.
    request: IdentityMap,
    /// The map.
    map: ResolvedMap,
}

impl IdMapper for Settled {
    fn resolve(&self, request: &IdentityMap) -> Result<ResolvedMap, IdMapError> {
        if *request == self.request {
            Ok(self.map.clone())
        } else {
            self.mapper.resolve(request)
        }
    }

    fn apply(&self, pid: u32, map: &ResolvedMap) -> Result<(), IdMapError> {
        self.mapper.apply(pid, map)
    }
}

/// A resolved range-map delegate: the mapper that applies the map, and the
/// extents it resolved.
///
/// Held by the caller across the fork because a [`ChildMap`] borrows both.
pub(super) struct ResolvedDelegate {
    /// The delegate that applies the map: the caller's, or the bundled one that
    /// accepted the request.
    mapper: Arc<dyn IdMapper>,
    /// The extents the mapper resolved.
    map: ResolvedMap,
}

/// The child's identity map, together with the storage a [`ChildMap`] borrows
/// from: the formatted map lines, or the delegate and its extents.
pub(super) enum ChildMapSource {
    /// The single-identity map, which the child writes itself.
    SelfMap {
        /// The `uid_map` line.
        uid_line: Vec<u8>,
        /// The `gid_map` line.
        gid_line: Vec<u8>,
    },
    /// A range map, applied from outside by the delegate.
    Delegated(ResolvedDelegate),
}

impl ChildMapSource {
    /// Refuses to fork a child for the tree at `path` that would write its own
    /// map from a caller whose children cannot; see
    /// [`idmap::caller_undumpable`](crate::idmap::caller_undumpable). A range
    /// map's delegate writes it from outside, and is not judged here.
    pub(super) fn ensure_writable(&self, path: &Path) -> Result<(), ProvisionError> {
        match self {
            ChildMapSource::SelfMap { .. } if crate::idmap::caller_undumpable() => {
                Err(ProvisionError::NotDumpable {
                    path: path.to_path_buf(),
                })
            }
            _ => Ok(()),
        }
    }

    /// The map to hand the child, borrowed from this.
    pub(super) fn child_map(&self) -> ChildMap<'_> {
        match self {
            ChildMapSource::SelfMap { uid_line, gid_line } => {
                ChildMap::SelfMap { uid_line, gid_line }
            }
            ChildMapSource::Delegated(delegate) => ChildMap::Delegated {
                mapper: delegate.mapper.as_ref(),
                map: &delegate.map,
            },
        }
    }
}

/// Composes the child's map: the single map it writes itself, a range map a
/// delegate applies.
///
/// The self-map lines are formatted here, before the fork, as a launch formats
/// its own: the child allocates nothing.
///
/// The error is the reason the range map could not be resolved, for the caller
/// to wrap in the error its own operation reports.
pub(super) fn compose_child_map(
    map: &IdentityMap,
    mapper: Option<&Arc<dyn IdMapper>>,
) -> Result<ChildMapSource, String> {
    match map {
        IdentityMap::Single => {
            let (uid_line, gid_line) = crate::idmap::single_identity_lines();
            Ok(ChildMapSource::SelfMap { uid_line, gid_line })
        }
        IdentityMap::Ranges { .. } | IdentityMap::Subordinate => {
            // The step a build resolves its own range map with, so a malformed
            // request, or a malformed map from the delegate, is refused here by
            // name rather than reaching the kernel as an `EINVAL` at the write.
            // The caller's own error already says no delegate could establish
            // the map, so a refusal contributes its reason alone; an invalid
            // map says so.
            let (mapper, map) =
                crate::idmap::resolve_delegate(map, mapper).map_err(|err| match err {
                    ConfigError::IdentityMapUnavailable { reason, .. } => reason,
                    other => ErrorChain::new(&other).to_string(),
                })?;
            Ok(ChildMapSource::Delegated(ResolvedDelegate { mapper, map }))
        }
    }
}

/// The map, read backwards: host id to the id inside the rootfs.
///
/// The source tree's ownership is read through the identity map, which is what
/// makes a copy the exact mirror of an export. An export forks a child into the
/// map so a file the host stores at `100000 + 42` reads as uid 42, the id the
/// tree means; a copy takes the id the tree means and stores it back at the
/// host id the map puts it at. So a tree an earlier mapped sandbox produced
/// copies into a rootfs owned through the same map with its ownership intact —
/// which is what a caller wants from a copy and what `cp` running outside the
/// map cannot do.
///
/// Reading the host id as an *inside* id instead would make the common cases
/// wrong in both directions: a subordinate tree's `100042` is not an id any
/// rootfs holds, and a caller's own tree could never name a system id at all,
/// since an unprivileged process cannot create a file owned by one.
///
/// The single map falls out of the same rule rather than needing a case of its
/// own: it maps inside 0 to the calling user, so a caller-owned source lands as
/// root — what a single-mapped sandbox sees, and what it could have written
/// itself.
///
/// The extractor reads it forwards, with `host_uid` and `host_gid`: an access
/// control list an export wrote names the ids the root means, and the
/// extraction writes as the calling user outside the map.
pub(super) struct Translation {
    uid: Vec<IdRange>,
    gid: Vec<IdRange>,
}

impl Translation {
    /// The extents the map `ownership` names establishes, or why they cannot be
    /// resolved.
    #[cfg(feature = "tarball")]
    pub(super) fn of_ownership(ownership: &Ownership) -> Result<Translation, String> {
        Ok(Translation::of(&ownership.child_map()?.child_map()))
    }

    /// The extents the child's map establishes.
    pub(super) fn of(map: &ChildMap<'_>) -> Translation {
        match map {
            // The one-id map the child writes itself: the calling user is root
            // inside and nothing else is mapped.
            ChildMap::SelfMap { .. } => {
                let (uid, gid) = crate::idmap::single_identity_extents();
                Translation {
                    uid: vec![uid],
                    gid: vec![gid],
                }
            }
            ChildMap::Delegated { map, .. } => Translation {
                uid: map.uid().to_vec(),
                gid: map.gid().to_vec(),
            },
        }
    }

    /// The inside uid a host uid stands for.
    pub(super) fn uid(&self, host: u32, path: &Path) -> Result<u32, ProvisionError> {
        inside(&self.uid, host, "uid", path)
    }

    /// The inside gid a host gid stands for.
    pub(super) fn gid(&self, host: u32, path: &Path) -> Result<u32, ProvisionError> {
        inside(&self.gid, host, "gid", path)
    }

    /// The inside uid a host uid stands for, where the map has one.
    pub(super) fn maps_uid(&self, host: u32) -> Option<u32> {
        crate::idmap::inside_id(&self.uid, host)
    }

    /// The inside gid a host gid stands for, where the map has one.
    pub(super) fn maps_gid(&self, host: u32) -> Option<u32> {
        crate::idmap::inside_id(&self.gid, host)
    }

    /// Whether the map holds the inside uid `inside`.
    pub(super) fn holds_uid(&self, inside: u32) -> bool {
        crate::idmap::maps_inside_id(&self.uid, inside)
    }

    /// The host uid the inside uid `inside` is, where the map holds it.
    #[cfg(feature = "tarball")]
    pub(super) fn host_uid(&self, inside: u32) -> Option<u32> {
        crate::idmap::outside_id(&self.uid, inside)
    }

    /// The host gid the inside gid `inside` is, where the map holds it.
    #[cfg(feature = "tarball")]
    pub(super) fn host_gid(&self, inside: u32) -> Option<u32> {
        crate::idmap::outside_id(&self.gid, inside)
    }

    /// Whether the map holds the inside gid `inside`.
    pub(super) fn holds_gid(&self, inside: u32) -> bool {
        crate::idmap::maps_inside_id(&self.gid, inside)
    }
}

/// Finds the inside id `host` falls to, refusing one no extent covers.
///
/// A host id outside every extent is one the rootfs cannot hold, and the copy
/// says so with the path that carries it rather than letting the child fail
/// with an `EINVAL` naming nothing.
fn inside(extents: &[IdRange], host: u32, which: &str, path: &Path) -> Result<u32, ProvisionError> {
    crate::idmap::inside_id(extents, host).ok_or_else(|| {
        ProvisionError::entry_refused(
            path,
            format!(
                "the source entry's {which} {host} is outside the identity map, so the rootfs \
             has no id for it",
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idmap::IdRange;
    use crate::idmap::testing::{Asked, Scripted};

    #[test]
    fn a_provisioning_child_map_is_validated_as_a_build_is() {
        // An export, a copy in, and a removal compose their map here, and a
        // malformed request is refused by name before a delegate is asked,
        // rather than reaching the kernel as an EINVAL at the write.
        let malformed = IdentityMap::ranges(Vec::new(), Vec::new());
        let root = IdRange {
            inside: 0,
            outside: 1000,
            count: 1,
        };
        let obliging = Scripted::resolving(ResolvedMap::new(vec![root], vec![root]));
        let delegate: Arc<dyn IdMapper> = Arc::new(obliging.clone());
        let reason = match compose_child_map(&malformed, Some(&delegate)) {
            Err(reason) => reason,
            Ok(_) => panic!("a malformed request is refused"),
        };
        assert!(reason.contains("the identity map is invalid"), "{reason}");
        assert_eq!(obliging.asked(), []);
    }

    /// The mapper a settled ownership hands a sandbox answers the map that was
    /// resolved, and asks the one it was resolved through nothing but to apply
    /// it and to resolve another request.
    #[test]
    fn a_settled_map_is_answered_without_asking_again() {
        let extents = vec![IdRange {
            inside: 0,
            outside: 1000,
            count: 1,
        }];
        let request = IdentityMap::ranges(extents.clone(), extents.clone());
        let map = ResolvedMap::new(extents.clone(), extents);
        let resolved = Scripted::requested();
        let settled = Settled {
            mapper: Arc::new(resolved.clone()),
            request: IdentityMap::Subordinate,
            map: map.clone(),
        };
        for _ in 0..2 {
            assert_eq!(settled.resolve(&IdentityMap::Subordinate).unwrap(), map);
        }
        assert_eq!(resolved.asked(), []);

        settled.resolve(&request).expect("the delegate answers");
        assert_eq!(resolved.asked(), [Asked::Resolve(request)]);
    }

    /// A delegate of the caller's own is asked at the preflight and by each
    /// sandbox, as its trait says it is.
    #[test]
    fn a_caller_s_delegate_is_asked_again_after_the_preflight() {
        let root = IdRange {
            inside: 0,
            outside: 1000,
            count: 1,
        };
        let own = Scripted::resolving(ResolvedMap::new(vec![root], vec![root]));
        let delegate: Arc<dyn IdMapper> = Arc::new(own.clone());
        let ownership = Ownership::new(&IdentityMap::Subordinate, Some(&delegate))
            .settle()
            .expect("the delegate answers");
        assert_eq!(own.asked(), [Asked::Resolve(IdentityMap::Subordinate)]);
        ownership.child_map().expect("the delegate answers");
        assert_eq!(own.asked().len(), 2);
    }

    /// Through the bundled chain, a run holds the map its preflight resolved:
    /// what is asked of the ownership later is answered with it.
    #[test]
    fn a_run_through_the_bundled_chain_resolves_its_map_once() {
        let asked = Ownership::new(&IdentityMap::Subordinate, None);
        let settled = match asked.settle() {
            Ok(settled) => settled,
            Err(refusal) => {
                ferroday_cage_testkit::require::SUBID.skip(ErrorChain::new(&refusal));
                return;
            }
        };
        let mapper = settled.mapper().expect("the resolved map's own delegate");
        let map = mapper.resolve(settled.map()).unwrap();
        // Settled again, the ownership keeps the delegate it has.
        let again = settled.settle().expect("the map is in hand");
        assert!(Arc::ptr_eq(mapper, again.mapper().unwrap()));
        assert!(asked.mapper().is_none());
        assert!(!map.uid().is_empty() && !map.gid().is_empty());
    }

    #[test]
    fn a_host_id_maps_back_through_the_extent_that_covers_it() {
        // The ordinary reading: a subordinate tree's 100042 is uid 42 inside,
        // and a host id no extent covers is one the rootfs has no name for.
        let extents = [IdRange {
            inside: 0,
            outside: 100_000,
            count: 65_536,
        }];
        let path = Path::new("/src/file");
        assert_eq!(inside(&extents, 100_042, "uid", path).unwrap(), 42);
        assert_eq!(inside(&extents, 100_000, "uid", path).unwrap(), 0);
        // The extent is half-open: its last id maps, the one past it does not.
        assert_eq!(inside(&extents, 165_535, "uid", path).unwrap(), 65_535);
        let err = inside(&extents, 165_536, "uid", path).unwrap_err();
        assert!(
            err.to_string().contains("outside the identity map"),
            "{err}"
        );
    }

    #[test]
    fn an_id_reads_back_through_the_extent_that_holds_it_in_both_directions() {
        // Root as one id, the rest from a range, with the gid map's extents in
        // the other order and at other host ids, so each side and each extent
        // answers for itself.
        let uid = [
            IdRange {
                inside: 0,
                outside: 1_000,
                count: 1,
            },
            IdRange {
                inside: 1,
                outside: 100_000,
                count: 65_536,
            },
        ];
        let gid = [
            IdRange {
                inside: 1,
                outside: 200_000,
                count: 1_000,
            },
            IdRange {
                inside: 0,
                outside: 2_000,
                count: 1,
            },
        ];
        let map = ResolvedMap::new(uid.to_vec(), gid.to_vec());
        let ids = Translation::of(&ChildMap::Delegated {
            mapper: &crate::DirectMapper::new(),
            map: &map,
        });
        let path = Path::new("/src/file");
        // Each extent's first and last id, inside and on the host.
        for (inside, host) in [(0, 1_000), (1, 100_000), (65_536, 165_535)] {
            assert!(ids.holds_uid(inside), "uid {inside}");
            assert_eq!(ids.maps_uid(host), Some(inside), "host uid {host}");
            assert_eq!(ids.uid(host, path).unwrap(), inside, "host uid {host}");
            #[cfg(feature = "tarball")]
            assert_eq!(ids.host_uid(inside), Some(host), "uid {inside}");
        }
        for (inside, host) in [(0, 2_000), (1, 200_000), (1_000, 200_999)] {
            assert!(ids.holds_gid(inside), "gid {inside}");
            assert_eq!(ids.maps_gid(host), Some(inside), "host gid {host}");
            assert_eq!(ids.gid(host, path).unwrap(), inside, "host gid {host}");
            #[cfg(feature = "tarball")]
            assert_eq!(ids.host_gid(inside), Some(host), "gid {inside}");
        }
        // The ids just past each extent, on either side, are not mapped.
        for inside in [65_537, u32::MAX] {
            assert!(!ids.holds_uid(inside), "uid {inside}");
            #[cfg(feature = "tarball")]
            assert_eq!(ids.host_uid(inside), None, "uid {inside}");
        }
        for host in [999, 1_001, 99_999, 165_536] {
            assert_eq!(ids.maps_uid(host), None, "host uid {host}");
            assert!(ids.uid(host, path).is_err(), "host uid {host}");
        }
        for inside in [1_001, u32::MAX] {
            assert!(!ids.holds_gid(inside), "gid {inside}");
            #[cfg(feature = "tarball")]
            assert_eq!(ids.host_gid(inside), None, "gid {inside}");
        }
        for host in [1_999, 2_001, 199_999, 201_000] {
            assert_eq!(ids.maps_gid(host), None, "host gid {host}");
            assert!(ids.gid(host, path).is_err(), "host gid {host}");
        }
    }

    #[test]
    fn the_single_map_holds_root_alone_as_the_caller() {
        // The map the child writes itself: inside 0 is the caller's effective
        // uid and gid, and no other id is mapped either way.
        let (euid, egid) = (
            rustix::process::geteuid().as_raw(),
            rustix::process::getegid().as_raw(),
        );
        let map = compose_child_map(&IdentityMap::Single, None).expect("the single map");
        let ids = Translation::of(&map.child_map());
        assert!(ids.holds_uid(0) && ids.holds_gid(0));
        assert!(!ids.holds_uid(1) && !ids.holds_gid(1));
        assert_eq!(ids.maps_uid(euid), Some(0));
        assert_eq!(ids.maps_gid(egid), Some(0));
        assert_eq!(ids.maps_uid(euid.wrapping_add(1)), None);
        assert_eq!(ids.maps_gid(egid.wrapping_add(1)), None);
        #[cfg(feature = "tarball")]
        {
            assert_eq!(ids.host_uid(0), Some(euid));
            assert_eq!(ids.host_gid(0), Some(egid));
            assert_eq!(ids.host_uid(1), None);
            assert_eq!(ids.host_gid(1), None);
        }
    }

    #[test]
    fn a_mapped_id_that_would_not_fit_a_u32_is_refused_rather_than_wrapped() {
        // An extent is three `u32`s, so `inside + count` can pass `u32::MAX`.
        // Computed unchecked the sum wraps in a release build and panics in a
        // debug one; checked, an id past `u32::MAX` is not one the kernel
        // names, so the extent maps nothing there and the copy refuses the
        // host id as one no extent covers, with the path that carries it.
        let extents = [IdRange {
            inside: u32::MAX - 1,
            outside: 1_000,
            count: 10,
        }];
        let path = Path::new("/src/file");
        // Still within `u32`: the last id that fits maps.
        assert_eq!(inside(&extents, 1_001, "uid", path).unwrap(), u32::MAX);
        let err = inside(&extents, 1_002, "gid", path).unwrap_err();
        assert!(
            err.to_string()
                .contains("gid 1002 is outside the identity map"),
            "{err}",
        );
    }
}
