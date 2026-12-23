//! The two halves of how an error reports a failure: the constructors an error
//! type carries an OS failure through, and the rendering that reads a failure
//! back out whole.
//!
//! `CONTRIBUTING.md` states the rule: an OS failure is carried as an
//! `io::Error` and returned from `source()`, never as a raw errno, and a
//! failure reports what it was doing and what it was operating on. Every error
//! type here that can meet one therefore has the same `Io { op, path, source }`
//! variant and the same pair of constructors -- `io`, which takes the cause
//! now, and `at`, which names the operation and the path now and takes the
//! cause when a `map_err` hands it over, as anything that converts into an
//! `io::Error`.
//!
//! Written out, that is the same two bodies and the same two doc comments per
//! error type, differing in the type name. [`path_io_error`] declares them
//! once instead. The vocabulary table lists "each error type's `io` and `at`
//! constructors" as one answer per type, which records the convention; this is
//! the convention as code.
//!
//! The same rule keeps a cause out of the message of the error that carries
//! it. Each error's `Display` says what failed and on what, and a cause is
//! reached through `source()` alone, so a renderer that walks the chain prints
//! each layer once. [`ErrorChain`] is that renderer, for every place the crate
//! or one of its consumers turns an error into text.
//!
//! A message names a string that nothing vouches for with `{:?}`: what a
//! mirror, an unsigned index or a package's container supplied, read before or
//! without a signature over it, what a sandbox's own output carried, and what a
//! profile from an untrusted source states. `{:?}` writes a control character
//! as an escape, so an error printed on a terminal cannot carry an escape
//! sequence onto it that rewrites the screen or sets the clipboard. A value an
//! alphabet without control characters has already admitted, such as a package
//! name an index reader checked, is named bare.
//!
//! A progress report reaches the same terminal and follows the same rule.
//! `fcage` quotes the dependency a refusal names and names a package bare: every
//! reader whose packages are reported, of an index, a plan or a root's package
//! database, holds a package's name to its format's alphabet first, and no such
//! alphabet holds a control character.

use std::error::Error as StdError;
use std::fmt;

/// An error rendered on one line with every cause beneath it, as
/// `error: cause: cause`.
///
/// Every error type in this crate states what failed and what it was operating
/// on in its own [`Display`](fmt::Display), and leaves the cause underneath,
/// such as the OS error a syscall returned, to
/// [`source`](StdError::source). Printing an error with `{}` therefore prints
/// one layer of it. This prints them all, which is what a diagnostic for a
/// person wants.
///
/// A cause whose message the rendering already ends with is not repeated. An
/// error from outside this crate, such as one a caller's
/// [`Provisioner`](crate::provision::Provisioner) returns, may carry its cause
/// in its own message as well as in `source()`.
///
/// # Example
///
/// ```
/// use ferroday_cage::{Cage, ErrorChain};
///
/// let error = Cage::builder()
///     .rootfs("/nonexistent/rootfs")
///     .command("/bin/true")
///     .build()
///     .unwrap_err();
/// let rendered = ErrorChain::new(&error).to_string();
/// assert!(rendered.starts_with("invalid sandbox configuration: cannot use"));
/// assert!(rendered.ends_with("No such file or directory (os error 2)"));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ErrorChain<'a> {
    /// The outermost error, whose `source()` chain is walked from here.
    error: &'a (dyn StdError + 'static),
}

impl<'a> ErrorChain<'a> {
    /// Renders `error` together with its causes.
    pub fn new(error: &'a (dyn StdError + 'static)) -> ErrorChain<'a> {
        ErrorChain { error }
    }
}

impl fmt::Display for ErrorChain<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut last_written = self.error.to_string();
        f.write_str(&last_written)?;
        let mut next = self.error.source();
        while let Some(cause) = next {
            let message = cause.to_string();
            if !last_written.ends_with(&message) {
                write!(f, ": {message}")?;
                last_written = message;
            }
            next = cause.source();
        }
        Ok(())
    }
}

/// Declares an error type's `io` and `at` constructors.
///
/// The type must be an enum with an
/// `Io { op: &'static str, path: PathBuf, source: io::Error }` variant, and
/// `io::Error` and `PathBuf` must be in scope where the macro is invoked.
///
/// Documentation written after the type name is appended to `at`'s, which is
/// where a type has something of its own to say about the form its callers
/// reach for:
///
/// ```ignore
/// path_io_error! {
///     ArchiveError,
///     /// This is the form the steps on a contained tree use, where the path
///     /// is composed from the tree's own.
/// }
/// ```
macro_rules! path_io_error {
    (
        $name:ident
        $(, $(#[$at_meta:meta])* )?
        $(,)?
    ) => {
        impl $name {
            /// A host I/O failure, naming what the operation was doing and the
            /// path it concerned.
            ///
            /// Arguments run operation, then locator, then cause, which is the
            /// order every constructor in the crate takes them in.
            pub fn io(
                op: &'static str,
                path: impl Into<PathBuf>,
                source: io::Error,
            ) -> $name {
                $name::Io {
                    op,
                    path: path.into(),
                    source,
                }
            }

            /// The same failure as a [`map_err`](Result::map_err) argument:
            /// names the operation and the path now, and takes the cause when
            /// it arrives.
            ///
            /// The cause is anything that converts into an `io::Error`, a
            /// rustix `Errno` among them. The path is converted when the cause
            /// arrives, so a call that succeeds converts nothing.
            $($(#[$at_meta])*)?
            pub fn at<E: Into<io::Error>>(
                op: &'static str,
                path: impl Into<PathBuf>,
            ) -> impl FnOnce(E) -> $name {
                move |source| $name::Io {
                    op,
                    path: path.into(),
                    source: source.into(),
                }
            }
        }
    };
}

pub(crate) use path_io_error;

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::PathBuf;

    use ferroday_cage_testkit::causes::{assert_layered, os_error};

    use super::*;
    use crate::error::{ConfigError, Error, OverlayLayer, SetupStep};
    use crate::idmap::IdMapError;
    use crate::provision::ProvisionError;

    /// Representatives of every variant that carries a cause, of every error
    /// type outside the archive layers, built through the crate's constructors
    /// where it has them. The layers' errors are held to the same check where
    /// each is defined.
    ///
    /// A variant added with a cause belongs here. Its `Display` is where the
    /// cause is easiest to repeat by accident, and this is what notices.
    fn representatives() -> Vec<Box<dyn StdError + 'static>> {
        let delegate_refusal = || IdMapError::helper_spawn("newuidmap", Some(os_error()));
        let mut all: Vec<Box<dyn StdError + 'static>> = Vec::new();
        all.extend([
            Box::new(delegate_refusal()) as Box<dyn StdError>,
            Box::new(IdMapError::map_write("uid_map", os_error())),
            Box::new(ConfigError::RootfsUnusable {
                path: PathBuf::from("/srv/rootfs"),
                source: os_error(),
            }),
            Box::new(ConfigError::BindSourceUnusable {
                path: PathBuf::from("/srv/data"),
                source: os_error(),
            }),
            Box::new(ConfigError::OverlayDirUnusable {
                layer: OverlayLayer::Upper,
                path: PathBuf::from("/srv/upper"),
                source: os_error(),
            }),
            Box::new(ConfigError::IdentityMapUnavailable {
                reason: ErrorChain::new(&delegate_refusal()).to_string(),
                source: Some(delegate_refusal()),
            }),
            Box::new(Error::Config(ConfigError::RootfsUnusable {
                path: PathBuf::from("/srv/rootfs"),
                source: os_error(),
            })),
            Box::new(Error::UsernsUnavailable {
                blocker: None,
                source: os_error(),
            }),
            Box::new(Error::UsernsUnavailable {
                blocker: Some(crate::host::UsernsBlocker::MaxUserNamespacesIsZero),
                source: os_error(),
            }),
            Box::new(Error::NamespaceLimitReached {
                step: SetupStep::NestedUnshare,
                source: os_error(),
            }),
            Box::new(Error::KeyQuotaExhausted { source: os_error() }),
            Box::new(Error::Setup {
                step: SetupStep::BindMount,
                source: os_error(),
                detail: Some("/srv/data at /data".to_string()),
            }),
            Box::new(Error::Setup {
                step: SetupStep::PivotRoot,
                source: os_error(),
                detail: None,
            }),
            Box::new(Error::Spawn { source: os_error() }),
            Box::new(Error::Wait { source: os_error() }),
            Box::new(Error::LaunchChannel { source: os_error() }),
            Box::new(Error::Signal { source: os_error() }),
            Box::new(Error::KillHandle { source: os_error() }),
            Box::new(Error::IdentityMap(IdMapError::map_write(
                "gid_map",
                os_error(),
            ))),
            Box::new(Error::Terminal { source: os_error() }),
            Box::new(Error::TerminalsExhausted { source: os_error() }),
            Box::new(Error::Listen {
                address: std::net::SocketAddr::from(([127, 0, 0, 1], 4100)),
                op: "binding the listening socket",
                source: Some(os_error()),
            }),
            Box::new(Error::Cgroup {
                op: "creating the sandbox's cgroup beneath",
                path: PathBuf::from("/sys/fs/cgroup/delegated"),
                source: os_error(),
            }),
            Box::new(Error::ProcfsRefused {
                blocker: crate::host::ProcfsBlocker::Covered {
                    mounts: vec![PathBuf::from("/proc/kcore")],
                },
                source: os_error(),
            }),
            Box::new(Error::MountRefused {
                step: SetupStep::MountTmpfs,
                confinement: crate::host::Confinement::AppArmor {
                    profile: "docker-default".to_string(),
                    mode: "enforce".to_string(),
                },
                detail: Some("tmpfs at /tmp".to_string()),
                source: os_error(),
            }),
            Box::new(ProvisionError::io("opening", "/srv/rootfs.tar", os_error())),
            Box::new(ProvisionError::other(ProvisionError::io(
                "opening",
                "/srv/rootfs.tar",
                os_error(),
            ))),
            Box::new(ProvisionError::Archive {
                path: PathBuf::from("/srv/rootfs.tar.gz"),
                offset: 512,
                reason: "the gzip stream does not decode".to_string(),
                source: Some(os_error()),
            }),
            Box::new(ProvisionError::RemoveUnprivileged {
                path: PathBuf::from("/srv/rootfs"),
                source: os_error(),
                reason: "no delegate".to_string(),
            }),
            Box::new(crate::relay::RelayError::io("polling", os_error())),
            Box::new(crate::relay::RelayError::Cage(Error::Spawn {
                source: os_error(),
            })),
        ]);
        #[cfg(feature = "netstack")]
        {
            use crate::netstack::NetStackError;
            let host = std::net::SocketAddr::from(([127, 0, 0, 1], 8080));
            all.extend([
                Box::new(NetStackError::Publish {
                    host,
                    source: os_error(),
                }) as Box<dyn StdError>,
                Box::new(NetStackError::NamespaceJoin {
                    which: "opening the namespace",
                    source: Some(os_error()),
                }),
                Box::new(NetStackError::TapOpen { source: os_error() }),
                Box::new(NetStackError::TapCreate {
                    name: "tap0".to_string(),
                    source: os_error(),
                }),
                Box::new(NetStackError::TapConfigure {
                    detail: "setting the MTU",
                    source: os_error(),
                }),
                Box::new(NetStackError::TapHandoff { source: os_error() }),
                Box::new(NetStackError::Spawn { source: os_error() }),
                Box::new(NetStackError::Pump {
                    op: "reading the tap",
                    source: Some(os_error()),
                }),
            ]);
        }
        all
    }

    #[test]
    fn no_message_repeats_its_cause() {
        for error in representatives() {
            assert_layered(error.as_ref(), &ErrorChain::new(error.as_ref()).to_string());
        }
    }

    #[test]
    fn a_chain_is_rendered_layer_by_layer() {
        let error =
            ProvisionError::other(ProvisionError::io("opening", "/srv/rootfs.tar", os_error()));
        assert_eq!(
            ErrorChain::new(&error).to_string(),
            "provisioning failed: provisioning failed while opening \"/srv/rootfs.tar\": \
             Permission denied (os error 13)",
        );
        assert_eq!(
            ErrorChain::new(&os_error()).to_string(),
            "Permission denied (os error 13)"
        );
    }

    /// An error outside the crate that carries its cause in its own message as
    /// well as in `source()`.
    #[derive(Debug)]
    struct Embeds(io::Error);

    impl fmt::Display for Embeds {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "the helper failed: {}", self.0)
        }
    }

    impl StdError for Embeds {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn a_cause_the_message_already_ends_with_is_not_repeated() {
        let error = ProvisionError::other(Embeds(os_error()));
        assert_eq!(
            ErrorChain::new(&error).to_string(),
            "provisioning failed: the helper failed: Permission denied (os error 13)",
        );
    }
}
