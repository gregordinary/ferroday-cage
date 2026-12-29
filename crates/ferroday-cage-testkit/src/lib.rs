//! Test fixtures and harnesses shared by the workspace's tests.
//!
//! Both crates' suites need the same things: the pinned Alpine minirootfs,
//! scratch directories that clear themselves, the rule for skipping a test the
//! host cannot run, a tar writer, `ar` and `.deb` writers, a hex encoder, a
//! pseudoterminal to play the user at, a stand-in resolver for the network
//! stack's nameserver to ask, a string a hostile source would write and the
//! check that a rendering escaped it, the check that an error's message leaves
//! its cause to the chain, the comparison of a rendered text with
//! the file that records it, a wait for what a test cannot be told of, a count
//! of the connections waiting at a listener, what a test run again as a probe
//! reports to the one that started it, and a few descriptor, process, sandbox
//! and extended-attribute helpers.
//! One copy of each is what keeps them agreeing: a skip that honors its
//! `REQUIRE` variable in one suite honors it in every suite.
//!
//! Nothing here ships. The crate is `publish = false` and is a dev-dependency
//! of both crates.
//!
//! # Features
//!
//! None of this crate's features enables one of the library's. Cargo resolves
//! a dev-dependency's features once for every test and example of a package,
//! so a feature here that forwarded to the library's would give every test
//! build of the library that feature. The `features` job's featureless and
//! powerset checks would then build what no combination selects, and a test
//! reaching past its `required-features` would compile anyway.
//!
//! So where a fixture needs a library feature, the dependent supplies that
//! part under a `cfg` of its own: the fixture root's provisioning
//! ([`fixture`]), and a fixture repository's `file://` URL ([`deb`]). The
//! features that remain gate this crate's own dependencies:
//!
//! - `compress`: gzip, xz and zstd encoders, for `compress`.
//! - `hex`: SHA-256, for `hex` and the repository half of [`deb`].
//! - `pty`: rustix's terminal calls, for `pty`.
//!
//! # What lives in the library instead
//!
//! The library's unit tests use this crate as well, but a test double that
//! implements one of the library's traits cannot serve them from here.
//! `cargo test --lib` builds the library again, as a test, while this crate
//! links its ordinary build, so the `ferroday_cage::provision::Fetch` a type
//! here would implement is not the `crate::provision::Fetch` a unit test hands
//! a provisioner. Such a double lives in the library under `#[cfg(test)]`,
//! beside its trait. One the integration suites need as well is defined once,
//! here, as a macro that this crate expands over `ferroday_cage` for them and
//! the library expands over `crate` for its own tests, as
//! [`scripted_delegate!`] defines the identity-map delegate both script. A
//! helper that deals only in paths, bytes, processes or text is the same on
//! both sides, and belongs here.

pub mod causes;
#[cfg(feature = "compress")]
pub mod compress;
pub mod deb;
pub mod delegate;
pub mod dns;
pub mod fd;
pub mod fixture;
#[cfg(feature = "hex")]
pub mod hex;
pub mod hostile;
pub mod net;
pub mod overlay;
pub mod probe;
pub mod process;
#[cfg(feature = "pty")]
pub mod pty;
pub mod record;
pub mod require;
pub mod sandbox;
pub mod scratch;
pub mod tar;
pub mod wait;
pub mod xattr;
