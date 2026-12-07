//! What a hostile source could write into a string an error names, and the
//! check that the error renders it inert. Such a string reaches an error
//! through a provisioner, an archive's entry names through the tarball one that
//! every userland layer builds on, the network stack, which names an interface
//! the kernel refused, or a profile loaded from an untrusted source.

/// OSC 52, which sets the terminal's clipboard, then a screen clear.
pub const TEXT: &str = "\u{1b}]52;c;cm0gLXJmIH4K\u{7}\u{1b}[2J";

/// Asserts that `rendered` carries none of [`TEXT`]'s control characters,
/// and carries them as the escapes `{:?}` writes instead.
#[track_caller]
pub fn assert_escaped(rendered: &str) {
    assert!(
        !rendered.contains(['\u{1b}', '\u{7}']),
        "a control character reached the rendering: {rendered:?}",
    );
    assert!(
        rendered.contains("\\u{1b}"),
        "the rendering does not name the string at all: {rendered:?}",
    );
}
