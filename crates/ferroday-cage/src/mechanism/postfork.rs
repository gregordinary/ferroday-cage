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
//! # The lints
//!
//! Outside its tests the subtree denies the lints that catch the rule's common
//! breaches: the allocating, locking and panicking types and macros
//! `clippy.toml` lists, `expect` and `unwrap`, indexing and slicing, and
//! arithmetic that can overflow. Where the code would index, it asks with
//! `get`; a count the code bounds itself saturates, and a length a peer
//! states is checked. A compile-time layout check is an `assert!` the compiler
//! evaluates, so each carries an `expect` that says so.
//!
//! The lints see the code here, not what it calls: the standard library,
//! rustix and the kernel are not linted, and a method the lints do not name
//! passes them, such as `to_vec`, which allocates, or `copy_from_slice`, which
//! panics on a length it does not expect. They narrow what review has to
//! find; they do not replace it. The network namespace helper's configuration
//! (`netstack::tap::helper`) runs after a fork outside the subtree, and denies
//! the same lints.
//!
//! [`OwnedFd`]: std::os::fd::OwnedFd

#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::disallowed_macros,
        clippy::disallowed_types,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used,
    )
)]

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
#[cfg(feature = "subid")]
pub(super) mod tool;
pub(super) mod userns;
