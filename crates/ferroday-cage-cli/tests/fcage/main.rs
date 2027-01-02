//! The integration tests of `fcage`, the built binary: a module for each
//! concern, every one driving the binary as a caller would and holding it to
//! what it prints, writes and exits with.
//!
//! The modules are one test binary, built and linked once, so their tests run
//! side by side in one process. A test that changes what is process-wide runs
//! its part again as a process of its own, through `common::rerun`.

mod common;

mod apparmor;
mod approve;
mod ask;
mod changes;
mod events;
mod explain;
mod fixed_programs;
mod forward;
mod gentoo_installed;
mod install;
mod json;
mod keyring_horizon;
mod launch;
mod learn;
mod mcp;
mod netstack;
mod output;
mod parent;
mod profiles;
mod provision;
mod rootfs;
mod session;
mod streams;
mod terminal;
mod usage;
