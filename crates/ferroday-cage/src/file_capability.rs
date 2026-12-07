//! A file's capabilities, as the `security.capability` extended attribute holds
//! them ([`FileCapability`]).
//!
//! The attribute is a little-endian magic word, which holds a revision and the
//! effective flag, then the permitted and inheritable masks, the low word of
//! each and then the high word, and in the namespaced form the uid of the root
//! of the user namespace the capabilities count in. One reading serves the two
//! questions the crate asks of it: what a privileged helper's attribute grants
//! it, which the host probe asks, and what a copied file's attribute comes to
//! once its root is read across an identity map, which the provisioners ask.
//! The readings only the host probe takes are built with its `subid` feature.

use std::ffi::CStr;

/// The attribute holding a file's capabilities.
pub(crate) const NAME: &CStr = c"security.capability";

/// The magic word's effective flag: the file's capabilities are raised in the
/// effective set at exec, rather than only permitted to a program that raises
/// them itself.
#[cfg(feature = "subid")]
pub(crate) const FLAGS_EFFECTIVE: u32 = 0x0000_0001;

/// The magic word's revision field.
const REVISION_MASK: u32 = 0xFF00_0000;

/// The plain form, which names no root: the capabilities are the exec's in the
/// reader's own user namespace.
pub(crate) const REVISION_2: u32 = 0x0200_0000;

/// The namespaced form, which names the root of the user namespace its
/// capabilities count in.
pub(crate) const REVISION_3: u32 = 0x0300_0000;

/// The length of a value of the plain form: the magic word and four masks.
const PLAIN_LEN: usize = 20;

/// The length of a value of the namespaced form: the plain form's, then the
/// root.
const ROOTED_LEN: usize = 24;

/// A `security.capability` value of a revision, and a length, the kernel
/// stores and reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileCapability<'a> {
    /// The value, of its revision's length.
    value: &'a [u8],
}

impl<'a> FileCapability<'a> {
    /// `value` read as a file capability, or `None` where it is not one the
    /// kernel stores: a revision other than the two it accepts, the obsolete
    /// first one among them, or a length other than its revision's.
    pub(crate) fn decode(value: &'a [u8]) -> Option<FileCapability<'a>> {
        let magic = u32::from_le_bytes(*value.first_chunk::<4>()?);
        let len = match magic & REVISION_MASK {
            REVISION_2 => PLAIN_LEN,
            REVISION_3 => ROOTED_LEN,
            _ => return None,
        };
        (value.len() == len).then_some(FileCapability { value })
    }

    /// The little-endian word at `index`, within the length
    /// [`decode`](Self::decode) held the value to.
    fn word(&self, index: usize) -> u32 {
        let (words, _) = self.value.as_chunks::<4>();
        u32::from_le_bytes(words[index])
    }

    /// Whether the capabilities are raised in the effective set at exec.
    #[cfg(feature = "subid")]
    pub(crate) fn effective(&self) -> bool {
        self.word(0) & FLAGS_EFFECTIVE != 0
    }

    /// The permitted set's low word, which holds `CAP_SETUID` and
    /// `CAP_SETGID`.
    #[cfg(feature = "subid")]
    pub(crate) fn permitted_low(&self) -> u32 {
        self.word(1)
    }

    /// The root of the user namespace the capabilities count in, for the
    /// namespaced form, and `None` for the plain form, which names none.
    pub(crate) fn root(&self) -> Option<u32> {
        (self.value.len() == ROOTED_LEN).then(|| self.word(5))
    }

    /// The value, its root replaced by `root` where it names one.
    pub(crate) fn rooted_at(&self, root: u32) -> Vec<u8> {
        let mut value = self.value.to_vec();
        if self.root().is_some() {
            value[PLAIN_LEN..].copy_from_slice(&root.to_le_bytes());
        }
        value
    }
}
