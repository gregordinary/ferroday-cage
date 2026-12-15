//! An identity-map delegate a test scripts.
//!
//! [`Scripted`] stands in for a caller's `IdMapper`: it resolves a request to
//! the caller alone, to a map the test gives it, or to the ranges the request
//! names, or it refuses; it applies the map or refuses to; and it records what
//! it was asked, as [`Asked`].
//!
//! The library's unit tests need the same delegate, and cannot take this one:
//! it implements the trait of the library's ordinary build, which is not the
//! trait their own build of the library has (the crate documentation says
//! why). So the delegate is defined once, as [`scripted_delegate!`](crate::scripted_delegate),
//! and expanded twice: here, over `ferroday_cage`, for the integration suites,
//! and in the library's `idmap::testing`, over `crate`, for its unit tests.
//! One definition keeps the two from drifting apart.

crate::scripted_delegate!(ferroday_cage);

/// The real uid and gid of this process, which [`Scripted::caller`] maps
/// inside id 0 to.
pub fn caller_ids() -> (u32, u32) {
    (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    )
}

/// A delegate that writes the single-identity map from outside, as a range
/// map's delegate writes any map, and then takes every descriptor number free
/// in the caller, keeping them in `taken`.
#[derive(Debug)]
pub struct TakesEveryNumber {
    /// The descriptors taken, for the test to let go of.
    pub taken: std::sync::Arc<std::sync::Mutex<Vec<std::os::fd::OwnedFd>>>,
}

impl ferroday_cage::IdMapper for TakesEveryNumber {
    fn resolve(
        &self,
        request: &ferroday_cage::IdentityMap,
    ) -> Result<ferroday_cage::ResolvedMap, ferroday_cage::IdMapError> {
        match request {
            ferroday_cage::IdentityMap::Ranges { uid, gid, .. } => {
                Ok(ferroday_cage::ResolvedMap::new(uid.clone(), gid.clone()))
            }
            _ => Err(ferroday_cage::IdMapError::unsatisfiable(
                "only an explicit map",
            )),
        }
    }

    fn apply(
        &self,
        pid: u32,
        _map: &ferroday_cage::ResolvedMap,
    ) -> Result<(), ferroday_cage::IdMapError> {
        let write = |which: &'static str, line: String| {
            std::fs::write(format!("/proc/{pid}/{which}"), line)
                .map_err(|err| ferroday_cage::IdMapError::map_write(which, err))
        };
        write("setgroups", "deny".to_string())?;
        write(
            "gid_map",
            format!("0 {} 1", rustix::process::getgid().as_raw()),
        )?;
        write(
            "uid_map",
            format!("0 {} 1", rustix::process::getuid().as_raw()),
        )?;
        let mut taken = self.taken.lock().expect("the taken numbers");
        loop {
            match rustix::io::fcntl_dupfd_cloexec(rustix::stdio::stderr(), 0) {
                Ok(fd) => taken.push(fd),
                Err(rustix::io::Errno::MFILE) => return Ok(()),
                Err(errno) => {
                    return Err(ferroday_cage::IdMapError::map_write(
                        "a descriptor",
                        errno.into(),
                    ));
                }
            }
        }
    }
}

/// Defines `Scripted` and `Asked` over the library at `$library`: the
/// identity-map delegate a test scripts, and the record of what it was asked.
///
/// Expanded over `ferroday_cage` in [`delegate`](crate::delegate), and over
/// `crate` in the library's unit tests, so both have the one definition.
#[macro_export]
macro_rules! scripted_delegate {
    ($library:ident) => {
        /// What a [`Scripted`] delegate was asked, in the order it was asked.
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum Asked {
            /// `resolve`, with the request.
            Resolve($library::IdentityMap),
            /// `apply`, with the map.
            Apply($library::ResolvedMap),
        }

        /// An identity-map delegate a test scripts: what it resolves a request
        /// to, or that it refuses one; whether it applies the map; and a record
        /// of what it was asked.
        ///
        /// It writes no map. A launch it applies a map for would run with
        /// none, so a test that reaches a launch scripts a refusal to apply,
        /// or uses a delegate that writes the map. A request it refuses is
        /// never to be applied, and `apply` panics if it is.
        ///
        /// Clones share one record, so a test keeps a clone to read what was
        /// asked after it hands the delegate over.
        #[derive(Debug, Clone)]
        pub struct Scripted {
            resolves: Resolves,
            refuses_to_apply: ::std::option::Option<&'static str>,
            asked: ::std::sync::Arc<::std::sync::Mutex<::std::vec::Vec<Asked>>>,
        }

        /// What a [`Scripted`] delegate resolves a request to.
        #[derive(Debug, Clone)]
        enum Resolves {
            /// The caller alone: inside id 0 to the caller's own uid and gid.
            Caller,
            /// A map the test gave.
            Map($library::ResolvedMap),
            /// The ranges an explicit map names; any other request is refused.
            Requested,
            /// Nothing: every request is refused, for this reason.
            Refuses(&'static str),
        }

        impl Scripted {
            fn with(resolves: Resolves) -> Self {
                Self {
                    resolves,
                    refuses_to_apply: None,
                    asked: ::std::default::Default::default(),
                }
            }

            /// Resolves every request to the caller alone: inside id 0 to
            /// the caller's own uid, and to its own gid, one id each.
            pub fn caller() -> Self {
                Self::with(Resolves::Caller)
            }

            /// Resolves every request to `map`.
            pub fn resolving(map: $library::ResolvedMap) -> Self {
                Self::with(Resolves::Map(map))
            }

            /// Resolves an explicit map to the ranges it names, and refuses
            /// any other request.
            pub fn requested() -> Self {
                Self::with(Resolves::Requested)
            }

            /// Refuses every request, as unsatisfiable for `reason`.
            pub fn refusing(reason: &'static str) -> Self {
                Self::with(Resolves::Refuses(reason))
            }

            /// Refuses to apply the map it resolved, as unsatisfiable for
            /// `reason`.
            #[must_use]
            pub fn refusing_to_apply(mut self, reason: &'static str) -> Self {
                self.refuses_to_apply = Some(reason);
                self
            }

            /// What it has been asked so far, by this instance and its
            /// clones, in order.
            pub fn asked(&self) -> ::std::vec::Vec<Asked> {
                self.record().clone()
            }

            fn record(&self) -> ::std::sync::MutexGuard<'_, ::std::vec::Vec<Asked>> {
                self.asked
                    .lock()
                    .unwrap_or_else(::std::sync::PoisonError::into_inner)
            }
        }

        impl $library::IdMapper for Scripted {
            fn resolve(
                &self,
                request: &$library::IdentityMap,
            ) -> ::std::result::Result<$library::ResolvedMap, $library::IdMapError> {
                self.record().push(Asked::Resolve(request.clone()));
                match &self.resolves {
                    Resolves::Caller => {
                        let (uid, gid) = $crate::delegate::caller_ids();
                        let alone = |outside| $library::IdRange {
                            inside: 0,
                            outside,
                            count: 1,
                        };
                        Ok($library::ResolvedMap::new(
                            ::std::vec![alone(uid)],
                            ::std::vec![alone(gid)],
                        ))
                    }
                    Resolves::Map(map) => Ok(map.clone()),
                    Resolves::Requested => match request {
                        $library::IdentityMap::Ranges { uid, gid, .. } => {
                            Ok($library::ResolvedMap::new(uid.clone(), gid.clone()))
                        }
                        _ => Err($library::IdMapError::unsatisfiable(
                            "only an explicit map is resolved",
                        )),
                    },
                    Resolves::Refuses(reason) => Err($library::IdMapError::unsatisfiable(*reason)),
                }
            }

            fn apply(
                &self,
                _pid: u32,
                map: &$library::ResolvedMap,
            ) -> ::std::result::Result<(), $library::IdMapError> {
                self.record().push(Asked::Apply(map.clone()));
                assert!(
                    !matches!(self.resolves, Resolves::Refuses(_)),
                    "a refused map is never applied",
                );
                match self.refuses_to_apply {
                    Some(reason) => Err($library::IdMapError::unsatisfiable(reason)),
                    None => Ok(()),
                }
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use ferroday_cage::{IdMapError, IdMapper as _, IdRange, IdentityMap, ResolvedMap};

    use super::{Asked, Scripted, caller_ids};

    fn range(inside: u32, outside: u32, count: u32) -> IdRange {
        IdRange {
            inside,
            outside,
            count,
        }
    }

    fn unsatisfiable(err: IdMapError) -> String {
        match err {
            IdMapError::Unsatisfiable { reason, .. } => reason,
            other => panic!("not a refusal: {other:?}"),
        }
    }

    #[test]
    fn the_caller_alone_is_its_own_ids_at_root() {
        let (uid, gid) = caller_ids();
        let map = Scripted::caller()
            .resolve(&IdentityMap::Subordinate)
            .expect("the caller is resolved");
        assert_eq!(
            map,
            ResolvedMap::new(vec![range(0, uid, 1)], vec![range(0, gid, 1)])
        );
    }

    #[test]
    fn a_given_map_answers_every_request() {
        let given = ResolvedMap::new(vec![range(0, 100_000, 65_536)], vec![range(0, 100_000, 1)]);
        let delegate = Scripted::resolving(given.clone());
        assert_eq!(
            delegate.resolve(&IdentityMap::Subordinate).ok(),
            Some(given.clone())
        );
        let other = IdentityMap::ranges(vec![range(0, 5, 1)], vec![range(0, 5, 1)]);
        assert_eq!(delegate.resolve(&other).ok(), Some(given));
    }

    #[test]
    fn an_explicit_map_is_resolved_to_what_it_names_and_nothing_else_is() {
        let delegate = Scripted::requested();
        let uid = vec![range(0, 5, 1), range(1, 100_000, 10)];
        let gid = vec![range(0, 6, 1)];
        let request = IdentityMap::ranges(uid.clone(), gid.clone());
        assert_eq!(
            delegate.resolve(&request).ok(),
            Some(ResolvedMap::new(uid, gid))
        );
        let refused = delegate.resolve(&IdentityMap::Subordinate).unwrap_err();
        assert_eq!(unsatisfiable(refused), "only an explicit map is resolved");
    }

    #[test]
    fn a_refusal_names_its_reason_and_is_recorded() {
        let delegate = Scripted::refusing("no allocation");
        let refused = delegate.resolve(&IdentityMap::Subordinate).unwrap_err();
        assert_eq!(unsatisfiable(refused), "no allocation");
        assert_eq!(delegate.asked(), [Asked::Resolve(IdentityMap::Subordinate)]);
    }

    #[test]
    #[should_panic(expected = "a refused map is never applied")]
    fn a_refused_map_applied_fails_the_test() {
        let delegate = Scripted::refusing("no allocation");
        let _ = delegate.apply(
            1,
            &ResolvedMap::new(vec![range(0, 1, 1)], vec![range(0, 1, 1)]),
        );
    }

    #[test]
    fn a_resolved_map_is_applied_or_refused_as_scripted() {
        let map = Scripted::caller()
            .resolve(&IdentityMap::Subordinate)
            .expect("the caller is resolved");
        assert!(Scripted::caller().apply(1, &map).is_ok());
        let refused = Scripted::caller()
            .refusing_to_apply("will not apply")
            .apply(1, &map)
            .unwrap_err();
        assert_eq!(unsatisfiable(refused), "will not apply");
    }

    #[test]
    fn clones_share_one_record_in_the_order_asked() {
        let delegate = Scripted::caller();
        let handed_over = delegate.clone();
        let map = handed_over
            .resolve(&IdentityMap::Subordinate)
            .expect("the caller is resolved");
        handed_over.apply(1, &map).expect("the map is applied");
        assert_eq!(
            delegate.asked(),
            [Asked::Resolve(IdentityMap::Subordinate), Asked::Apply(map)]
        );
    }
}
