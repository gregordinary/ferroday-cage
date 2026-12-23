//! The rule every error type's message keeps with its cause: a message says what
//! failed and on what, and leaves the cause to `source()`, so a renderer that
//! walks the chain prints each layer once.
//!
//! Each module that defines an error holds representatives of it to the rule.
//! The chain's rendering is the library's `ErrorChain`, which its unit tests
//! hand over as text, since the `ErrorChain` this crate links is another
//! build's.

use std::error::Error;
use std::io;

/// The OS error a representative carries at the bottom of its chain, with a
/// message no layer above it would write on its own.
pub fn os_error() -> io::Error {
    io::Error::from_raw_os_error(13)
}

/// Holds `error`, whose chain ends in [`os_error`], to the rule: no layer's
/// message contains the message of any layer beneath it, and `rendered`, the
/// chain as `ErrorChain` renders it, is each layer once and names the OS error
/// exactly once.
///
/// # Panics
///
/// Where it does not hold.
#[track_caller]
pub fn assert_layered(error: &(dyn Error + 'static), rendered: &str) {
    let mut layers = Vec::new();
    let mut next = Some(error);
    while let Some(layer) = next {
        layers.push(layer.to_string());
        next = layer.source();
    }
    for (depth, outer) in layers.iter().enumerate() {
        for inner in &layers[depth + 1..] {
            assert!(
                !outer.contains(inner.as_str()),
                "{outer:?} repeats its cause {inner:?}",
            );
        }
    }
    let os = os_error().to_string();
    assert_eq!(
        rendered.matches(os.as_str()).count(),
        1,
        "{rendered:?} names the OS error once",
    );
    assert_eq!(rendered, layers.join(": "));
}
