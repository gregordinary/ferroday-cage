//! The code that runs after a fork: the launch's stages, and the modules they
//! and the library's other forked children share.
//!
//! Everything here is fit to run between a [`sys::fork`] and the `execve` or
//! `exit_group` that ends the child, under the rule [`child`] states. The
//! caller runs the shared modules too: the process-level system calls, the
//! stream frames, the scoped open and the process handles. The rest of the
//! crate names those through [`mechanism`](super), which re-exports them.

pub(super) mod child;
pub(crate) mod frame;
#[cfg(feature = "hardening")]
pub(super) mod harden;
#[cfg(feature = "hardening")]
pub(crate) mod landlock;
pub(super) mod process;
pub(crate) mod resolve;
pub(crate) mod sys;
