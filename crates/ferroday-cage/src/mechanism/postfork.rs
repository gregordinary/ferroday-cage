//! The code that runs after a fork: the launch's stages, the post-fork halves
//! of the library's other forked work, and the modules they share.
//!
//! Everything here is fit to run between a [`sys::fork`] and the `execve` or
//! `exit_group` that ends the child, under the rule stated below. Beside
//! the stages ([`child`]) and the modules they share sit the halves: each is
//! the post-fork part of a module outside the subtree and is named for it,
//! and that module keeps the caller's part and what passes between the two,
//! and re-exports what the rest of the crate calls. Mechanism's own modules
//! give the copy-in, export and removal children, the overlay mount and the
//! overlay, procfs and cgroup probes, the network namespace helper, the
//! seccomp filter's install and evaluator, and the stages' report writers;
//! from outside it come containment's primitives, the cover comparisons and
//! the terminal's allocation.
//!
//! The caller runs much of this too: the process-level system calls, the
//! stream frames, the scoped open, the process handles, the seccomp
//! evaluator, the containment primitives and the cover comparisons. The rest
//! of the crate names the shared modules through [`mechanism`](super), which
//! re-exports them, and a half through the module it is named for.
//!
//! # The post-fork rule
//!
//! A forked child is a single-threaded copy of a caller that may be
//! multithreaded, so it must not:
//!
//! - allocate from the global allocator, whose lock may be held by a caller
//!   thread that does not exist in the copy;
//! - acquire any other lock, for the same reason;
//! - panic, since unwinding formats and allocates;
//! - call into libc or the thread runtime, whose state is stale in the
//!   copy.
//!
//! Every fork's child branch runs inside [`sys::in_child`], and every process
//! forked from one carries that in the stack the fork copied, so a panic that
//! broke the rule would end the process with `exit_group(127)` rather than
//! unwind into the caller's code.
//!
//! Every operation here is a raw syscall, through rustix or [`sys`], over
//! data frozen by the caller before the fork. The exception is a dropped
//! [`OwnedFd`], which the standard library closes through libc's `close`, an
//! async-signal-safe wrapper of the one syscall; the [`mechanism`](super)
//! documentation states why that is safe here.
//!
//! [`OwnedFd`]: std::os::fd::OwnedFd

pub(super) mod cgroup;
pub(super) mod child;
pub(crate) mod containment;
pub(super) mod copyin;
pub(crate) mod cover;
#[cfg(feature = "tarball")]
pub(super) mod export;
pub(crate) mod frame;
#[cfg(feature = "hardening")]
pub(super) mod harden;
#[cfg(feature = "hardening")]
pub(crate) mod landlock;
pub(super) mod netns;
pub(super) mod overlay;
pub(super) mod process;
pub(super) mod procfs;
pub(super) mod protocol;
pub(super) mod remove;
pub(crate) mod resolve;
pub(super) mod seccomp;
pub(crate) mod sys;
pub(crate) mod terminal;
