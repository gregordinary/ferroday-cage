//! Bytes assembled on the stack, for the processes that run after a fork and
//! cannot allocate: [`StackBuf`], a fixed buffer that is always a C string,
//! and [`fd_path`], the `/proc/self/fd` path that names a descriptor to a
//! mount call that takes only paths.

use std::ffi::CStr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

/// Bytes assembled into a stack buffer of `N`, for the post-fork stages that
/// cannot allocate: a path, as [`StackPath`], or the overlay's mount options.
///
/// A push that would not fit is dropped rather than truncating mid-way — these
/// processes must not panic, and a short path fails its `open` with `ENOENT`
/// instead of naming something else. A caller for whom a dropped push changes
/// what the bytes mean, rather than leaving a path that names nothing, asks
/// [`dropped`](Self::dropped).
pub(in crate::mechanism) struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
    dropped: bool,
}

/// A path in a [`StackBuf`] that holds every path formatted here with room to
/// spare: the longest is `/proc/self/fd/` and ten decimal digits.
pub(super) type StackPath = StackBuf<48>;

impl<const N: usize> StackBuf<N> {
    /// An empty buffer.
    pub(in crate::mechanism) fn new() -> StackBuf<N> {
        StackBuf {
            buf: [0u8; N],
            len: 0,
            dropped: false,
        }
    }

    /// Appends bytes, if they fit alongside the terminating NUL and hold no NUL
    /// of their own; anything else is dropped whole. Every caller appends
    /// literals and digits, which always pass.
    pub(in crate::mechanism) fn push(&mut self, bytes: &[u8]) {
        // Room is kept for the terminating NUL after the bytes.
        let end = self
            .len
            .checked_add(bytes.len())
            .filter(|end| *end < self.buf.len() && !bytes.contains(&0));
        match end.and_then(|end| Some((end, self.buf.get_mut(self.len..end)?))) {
            Some((end, slot)) => {
                slot.copy_from_slice(bytes);
                self.len = end;
            }
            None => self.dropped = true,
        }
    }

    /// Appends a value in decimal.
    pub(in crate::mechanism) fn push_decimal(&mut self, mut value: u32) {
        // The widest u32 is ten digits, filled from the end, least significant
        // first; `start` is where the most significant one is.
        let mut digits = [0u8; 10];
        let mut start = digits.len();
        for slot in digits.iter_mut().rev() {
            *slot = b'0'.saturating_add((value % 10) as u8);
            value /= 10;
            start = start.saturating_sub(1);
            if value == 0 {
                break;
            }
        }
        self.push(digits.get(start..).unwrap_or_default());
    }

    /// Appends the `/proc/self/fd` path that names `fd`.
    pub(in crate::mechanism) fn push_fd_path(&mut self, fd: BorrowedFd<'_>) {
        self.push(b"/proc/self/fd/");
        // Descriptors are non-negative, so the cast is lossless.
        self.push_decimal(fd.as_raw_fd() as u32);
    }

    /// Whether a push was dropped.
    pub(in crate::mechanism) fn dropped(&self) -> bool {
        self.dropped
    }

    pub(in crate::mechanism) fn as_cstr(&self) -> &CStr {
        // The buffer is zero-initialized, `push` never lets `len` reach the
        // final byte, and it appends no NUL, so the first NUL is the one after
        // the bytes.
        CStr::from_bytes_until_nul(&self.buf).unwrap_or_default()
    }
}

/// Formats the `/proc/self/fd` path that names `fd`, so a descriptor
/// resolved with `RESOLVE_IN_ROOT` can anchor a mount syscall that only
/// accepts paths.
pub(in crate::mechanism) fn fd_path<Fd: AsFd>(fd: &Fd) -> StackPath {
    let mut path = StackPath::new();
    path.push_fd_path(fd.as_fd());
    path
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stack_path_drops_what_would_end_it_early_or_overrun_it() {
        let mut path = StackPath::new();
        path.push(b"/proc/self/fd/");
        path.push(b"3\0/etc");
        path.push_decimal(7);
        assert_eq!(path.as_cstr(), c"/proc/self/fd/7");
        assert!(path.dropped());
        let mut path = StackPath::new();
        path.push(b"/proc/self/fd/7");
        assert!(!path.dropped());
        path.push(&[b'x'; 48]);
        assert_eq!(path.as_cstr(), c"/proc/self/fd/7");
        assert!(path.dropped());
    }

    /// The terminator always has its byte: a push that would fill the buffer
    /// to its last byte is dropped, and one that leaves that byte is kept.
    #[test]
    fn a_stack_buffer_keeps_its_last_byte_for_the_terminator() {
        let mut fits = StackBuf::<8>::new();
        fits.push(b"1234567");
        assert_eq!(fits.as_cstr(), c"1234567");
        assert!(!fits.dropped());

        let mut fills = StackBuf::<8>::new();
        fills.push(b"12345678");
        assert_eq!(fills.as_cstr(), c"");
        assert!(fills.dropped());
    }
}
